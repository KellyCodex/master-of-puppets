"""Is each bot set up safely? Looks for loose keys, swapped packages and hijacked schedules.

Reports never include a key, a file's contents or a full path.
"""
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import sysconfig
from email.parser import HeaderParser
from pathlib import Path

from . import controls, guard
from .rules import finding

KEYS = re.compile(rb"xox[abeprs]-[0-9A-Za-z-]{20,}|xapp-\d-[0-9A-Za-z-]{20,}|hooks\.slack\.com/services/T\w{6,}/B\w{6,}/\w{16,}"
                  rb"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{40,}|sk-ant-[\w-]{30,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|ATATT[\w=-]{40,}"
                  rb"|\b\d{8,10}:AA[\w-]{33}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
SKIP = {".git", "venv", ".venv", "node_modules", "__pycache__", "cve", "evidence", "tests", "demo"}
KEY_DAYS = 90
SYNCED = ("onedrive", "dropbox", "google drive", "googledrive", "icloud")
OSV = "https://api.osv.dev/v1/querybatch"
NEEDS = {"threat-bot": ["slack_bolt"], "ir-paperwork-bot": ["slack_bolt", "requests", "anthropic", "boto3", "google-auth"]}


def check(bot, state, now, online=True):
    """All the checks for one bot. state is the master's own memory. The demo is offline, so it never looks at this PC's real setup."""
    folder = Path(bot["code"])
    out, add = [], lambda *a, **k: out.append(finding(a[0], bot["id"], *a[1:], **k))
    loose_keys(folder, add)
    env = folder / ".env"
    if env.exists():
        key_file(env, now, add)
    names = NEEDS.get(bot["id"])
    if names and online:
        packages(bot["id"], folder, names, state, now, add)
    if bot["id"] == "threat-bot" and online and controls.on_windows():
        schedule(folder, controls.THREAT_TASK, "daily.bat", add)
    return out


def loose_keys(folder, add, leave_out=()):
    """A key anywhere except .env is one upload or screenshot away from being stolen."""
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP and (Path(root) / d).resolve() not in leave_out]
        for name in files:
            path = Path(root) / name
            if name == ".env" or path.is_symlink():
                continue
            try:
                if path.stat().st_size > 5 << 20:
                    continue
                hit = KEYS.search(path.read_bytes())
            except OSError:
                continue
            if hit:
                part = path.relative_to(folder).parts
                where = f"its {part[0]} folder" if len(part) > 1 else name
                add("key_exposed", "critical", f"What looks like a real key is in {where}.", key=hashlib.sha256(str(path).encode()).hexdigest()[:12])
    index = folder / ".git" / "index"
    if index.exists() and re.search(rb"(?:/|[^\w.\-])\.env\x00", index.read_bytes()):
        add("key_exposed", "critical", "Its .env file has been added to git, so its keys would be uploaded.", key="git")


def key_file(env, now, add):
    if any(word in str(env.resolve()).lower() for word in SYNCED):
        add("key_unsafe", "medium", "Its keys are in a folder that syncs to the cloud.", key="synced")
    if others_can_read(env):
        add("key_unsafe", "high", "Other accounts on this computer can read its keys.", key="readable")
    days = (now - dt.datetime.fromtimestamp(env.stat().st_mtime)).days
    if days > KEY_DAYS:
        add("key_old", "low", f"Its keys haven't changed in {days} days.")


def others_can_read(path):
    if os.name != "nt":
        return bool(path.stat().st_mode & 0o077)
    # Well-known groups by number, because their names change with the Windows language
    script = ("(Get-Acl -LiteralPath $env:MOP_FILE).Access | Where-Object {$_.AccessControlType -eq 'Allow'} | ForEach-Object "
              "{$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value}")
    done = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", controls.encoded(script)], capture_output=True, text=True,
                          env={**os.environ, "MOP_FILE": str(path)})
    return bool({"S-1-1-0", "S-1-5-11", "S-1-5-32-545"} & set(done.stdout.split()))


def libraries(folder):
    """Where this bot's packages are installed."""
    for venv in ("venv", ".venv"):
        found = [p for p in (folder / venv / "Lib" / "site-packages", *(folder / venv).glob("lib/python*/site-packages")) if p.is_dir()]
        if found:
            return found[:1]
    import site
    return [Path(p) for p in dict.fromkeys([sysconfig.get_path("purelib"), site.getusersitepackages()]) if Path(p).is_dir()]


def plain(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def installed(places, wanted):
    """The packages a bot needs, and theirs. Returns ({name: [version, fingerprint]}, altered files, startup files)."""
    shelf, startup = {}, {}
    for place in places:
        for info in place.glob("*.dist-info"):
            try:
                meta = HeaderParser().parsestr((info / "METADATA").read_text(encoding="utf-8", errors="replace"), headersonly=True)
                shelf.setdefault(plain(meta["Name"]), (meta["Version"], info, [re.match(r"[\w.\-]+", r)[0] for r in meta.get_all("Requires-Dist") or [] if "extra ==" not in r]))
            except (OSError, TypeError):
                continue
        for file in (*place.glob("*.pth"), place / "sitecustomize.py", place / "usercustomize.py"):  # these run whenever Python starts
            if file.is_file():
                startup[file.name] = hashlib.sha256(file.read_bytes()).hexdigest()
    todo, out, altered = [plain(w) for w in wanted], {}, []
    while todo:
        name = todo.pop()
        if name in out or name not in shelf:
            continue
        version, info, needs = shelf[name]
        record = info / "RECORD"
        raw = record.read_text(encoding="utf-8", errors="replace") if record.exists() else ""
        out[name] = [version, hashlib.sha256(raw.encode()).hexdigest()]
        altered += [name] if edited(info.parent, raw) else []
        todo += [plain(n) for n in needs]
    return out, altered, startup


def edited(place, record):
    """True if a package's code no longer matches the list it was installed with."""
    import base64
    import csv
    for row in csv.reader(record.splitlines()):
        if len(row) < 2 or not row[0].endswith((".py", ".pyd", ".so", ".dll")) or not row[1].startswith("sha256="):
            continue
        try:
            digest = base64.urlsafe_b64encode(hashlib.sha256((place / row[0]).read_bytes()).digest()).rstrip(b"=").decode()
        except OSError:
            continue
        if digest != row[1][7:]:
            return True
    return False


def packages(bot_id, folder, names, state, now, add):
    have, altered, startup = installed(libraries(folder), names)
    if not have:
        return add("cannot_verify", "low", "I couldn't find its installed packages.", key="packages")
    for name in altered:
        add("package_altered", "critical", f"The installed code of {name} was edited after it was installed.", key=name)
    current = {**{f"package {n}": v[1] for n, v in have.items()}, **{f"startup file {n}": h for n, h in startup.items()}}
    before = state.setdefault("packages", {}).get(bot_id)
    if before is None:
        state["packages"][bot_id] = current  # the first look becomes the baseline, like the code approval
    else:
        changed = sorted(k for k in {*before, *current} if before.get(k) != current.get(k))
        if changed:
            more = f" and {len(changed) - 3} more" if len(changed) > 3 else ""
            add("package_changed", "high", "Changed: " + ", ".join(changed[:3]) + more + ".")
    known = state.setdefault("osv", {}).get(bot_id, {})
    versions = {n: v[0] for n, v in have.items()}
    if known.get("versions") != versions or now - dt.datetime.fromisoformat(known["at"]) > dt.timedelta(hours=20):
        try:
            known = {"versions": versions, "at": now.isoformat(), "hits": flaws(versions)}
            state["osv"][bot_id] = known
        except (OSError, ValueError, KeyError):
            add("cannot_verify", "low", "Its packages couldn't be checked for known flaws today.", key="osv")
    for name, ids in known.get("hits", {}).items():
        bad = any(i.startswith("MAL-") for i in ids)
        add("package_malicious" if bad else "package_flaw", "critical" if bad else "medium",
            f"{name} {versions.get(name, '')} is " + ("a known malicious package." if bad else f"affected by {ids[0]}" + (f" and {len(ids) - 1} more." if len(ids) > 1 else ".")),
            key=name)


def flaws(versions):
    """Asks OSV about each package. Sends only public package names and versions."""
    import urllib.request
    body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in versions.items()]}).encode()
    with guard.direct.open(urllib.request.Request(OSV, body, {"Content-Type": "application/json"}), timeout=30) as r:
        answers = json.loads(r.read(5 << 20))["results"]
    return {n: [x["id"] for x in a["vulns"]] for n, a in zip(versions, answers) if a.get("vulns")}


def schedule(folder, task, expected, add):
    """A scheduled task that points somewhere else would run an attacker's program every morning."""
    done = controls.powershell(f"(Get-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue).Actions | ForEach-Object {{$_.Execute + '|' + $_.Arguments}}")
    lines = [x.strip() for x in done.stdout.splitlines() if x.strip()]
    want = str(folder / expected).lower()
    if lines and [x.strip('"|').lower().replace('"', "") for x in lines] != [want]:
        add("task_hijacked", "critical", "Its scheduled task runs something other than the file in its folder.")
