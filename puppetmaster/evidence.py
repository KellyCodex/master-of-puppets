"""Reads what each bot left behind and puts it in one common shape. Read-only.

Five kinds of log:
  events  a .jsonl file written with botlog.py (best, use this for new bots)
  sheet   CSV downloads of mom-ops-bot's Audit and Approvals tabs
  daily   the log of the last scheduled run (Threat Bot)
  cases   the custody records in Evidence Bot's cases folder
  incidents  the IR Paperwork Bot's own database, incidents.db
"""
import csv
import datetime as dt
import hashlib
import json
import re
import sqlite3
from pathlib import Path

CODE = {".py", ".gs", ".js", ".bat", ".cmd", ".ps1", ".yaml", ".yml", ".toml", ".exe", ".dll", ".pyd", ".vbs", ".lnk", ".hta", ".msi", ".scr"}
PACKED = re.compile(r"requirements.*\.(txt|in)|dockerfile", re.I)  # these decide what gets installed
SKIP = {"output", ".threatbot", ".evidencebot", ".puppetmaster", "cases", "stacks", "__pycache__", ".git", "node_modules", ".venv", "venv"}

SYNC_HOURS = 1  # an open incident should reach Jira at least this often
REVIEW_DAYS = 7
STOPPED_MINUTES = 15  # the IR bot reports in every 30 seconds while it runs


def empty():
    return {"events": [], "approvals": {}, "approvals_as_of": None, "last_seen": None,
            "gaps": [], "edited": None, "paused_at": None, "lines": None,
            "problems": [], "blind": False, "shares": 0, "beats": None}


def when(text):
    """Any time format the logs use, as local time."""
    text = str(text).strip()
    try:
        t = dt.datetime.fromisoformat(text)
        return t.astimezone().replace(tzinfo=None) if t.tzinfo else t
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y"):
        try:
            return dt.datetime.strptime(text, fmt)
        except ValueError:
            pass
    return None


def modified(path):
    return dt.datetime.fromtimestamp(path.stat().st_mtime)


def read(bot, before, pauses, now):
    """before: what we remembered about this log last time."""
    ev, log = empty(), bot.get("log", {})
    flag = Path(pauses) / bot["id"]
    if flag.exists():
        ev["paused_at"] = modified(flag)
    path = Path(log["path"]) if log.get("path") else None
    if not path:
        ev["gaps"].append("No log is connected yet. Run setup.")
        ev["blind"] = True
        return ev
    if not path.exists():
        ev["gaps"].append(f"Its log is missing ({path.name}).")
        ev["blind"] = True
        return ev
    try:
        if log["kind"] == "incidents":
            read_incidents(ev, path, now)
        elif log["kind"] == "daily":
            read_daily(ev, path, bot, now)
        else:
            {"events": read_events, "sheet": read_sheet, "cases": read_cases}[log["kind"]](ev, path, log, before)
    except (OSError, UnicodeError, csv.Error, KeyError, sqlite3.Error) as e:
        ev["blind"] = True
        ev["gaps"].append(f"Its log couldn't be read ({type(e).__name__}).")
    ev["events"].sort(key=lambda e: e["ts"])
    if ev["events"]:
        ev["last_seen"] = max(ev["last_seen"] or dt.datetime.min, ev["events"][-1]["ts"])
    return ev


def read_events(ev, path, log, before):
    lines = path.read_text(encoding="utf-8").splitlines()
    digest = lambda n: hashlib.sha256("\n".join(lines[:n]).encode()).hexdigest()
    ev["lines"] = {"count": len(lines), "hash": digest(len(lines))}
    if before and (len(lines) < before["count"] or digest(before["count"]) != before["hash"]):
        ev["edited"] = ev["lines"]["hash"][:12]
    bad = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            e["ts"] = when(e["ts"])
            if not e["ts"] or not isinstance(e["type"], str) or (e["type"] == "action" and not e.get("action")):
                raise ValueError
            for k in ("action", "target", "approval"):
                e[k] = None if e.get(k) is None else str(e[k])
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        ev["events"].append(e)
        if e["type"] in ("approved", "rejected") and e.get("approval"):
            ev["approvals"][e["approval"]] = {
                "decision": e["type"], "action": e.get("action"), "target": e.get("target"),
                "by": str(e.get("by", "")), "at": e["ts"], "expires": e["ts"] + dt.timedelta(hours=24)}
    if bad:
        ev["gaps"].append("Some log lines couldn't be read.")


def read_sheet(ev, path, log, before):
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))[1:]
    ev["lines"] = {"count": len(rows), "hash": ""}
    if before and len(rows) < before["count"]:
        ev["edited"] = f"{before['count']}-{len(rows)}"
    bad = 0
    for r in rows:
        ts = when(r[0]) if len(r) >= 3 else None
        if not ts:
            bad += 1
            continue
        name, detail = r[1].strip(), r[2]
        e = {"ts": ts, "type": "note", "action": name}
        if name == "approval_executed":
            parts = [p.strip() for p in detail.split("|")]
            e.update(type="action", action=parts[0], approval=parts[1] if len(parts) > 1 else None)
        elif name == "approval_rejected":
            e["type"] = "rejected"
        elif name.lower() in ("blocked_send", "tg_blocked"):
            e["type"] = "blocked"
        elif re.search(r"error|failed", name, re.I):
            e["type"] = "error"
        ev["events"].append(e)
    if bad:
        ev["gaps"].append("Some log lines couldn't be read.")
    approvals = Path(log["approvals"]) if log.get("approvals") else None
    if not approvals or not approvals.exists():
        ev["approvals"] = None
        ev["gaps"].append("The approvals file is missing.")
        return
    ev["approvals_as_of"] = modified(approvals)
    with approvals.open(encoding="utf-8-sig", newline="") as f:
        for r in list(csv.reader(f))[1:]:
            if len(r) < 10 or not r[0].strip():
                continue
            person = re.search(r"\((\d+)\)\s*$", r[8])
            # The sheet can show dates without times, so only compare times it really has.
            expires = when(r[2]) if ":" in r[2] else None
            decided = when(r[9]) if ":" in r[9] else None
            ev["approvals"][r[0].strip()] = {
                "decision": r[7].strip(), "action": r[3].strip(), "by": person.group(1) if person else "",
                "at": decided, "expires": expires + dt.timedelta(minutes=5) if expires else None,
                "hash_ok": hashlib.sha256(r[5].encode()).hexdigest() == r[6].strip()}


def read_daily(ev, path, bot, now):
    """Did the scheduled run happen, and did it finish? The log can name clients, so none of it is repeated."""
    ev["last_seen"] = seen = modified(path)
    text = path.read_text(encoding="utf-8", errors="replace")
    due = last_due(bot.get("runs") or {}, now)
    if due and seen.date() < due.date():
        ev["problems"].append(("missed_run", "high", f"It was due {due:%A, %b} {due.day} at {due:%H:%M}. It last ran {seen:%A, %b} {seen.day}.",
                               str(due.date())))
    elif "Posted to Slack." not in text and now - seen > dt.timedelta(minutes=15):
        ev["problems"].append(("failed_run", "high", f"It ran {seen:%A, %b} {seen.day} at {seen:%H:%M}, but nothing was posted to Slack.",
                               seen.isoformat(timespec="minutes")))
    elif "INCOMPLETE. Some checks did not run" in text:
        ev["problems"].append(("partial_run", "medium", f"The alert on {seen:%A, %b} {seen.day} was posted, but some checks didn't run.",
                               seen.isoformat(timespec="minutes")))


def last_due(runs, now):
    """The last time it should have run, once an hour has passed."""
    if not runs.get("at"):
        return None
    hour, minute = map(int, runs["at"].split(":"))
    for back in range(8):
        due = dt.datetime.combine(now.date() - dt.timedelta(days=back), dt.time(hour, minute))
        if due.weekday() in runs.get("days", range(7)) and due + dt.timedelta(hours=1) <= now:
            return due
    return None


def case_label(name, n):
    """A ticket number is fine to share. Any other case name might say too much."""
    return f"Case {name}" if re.fullmatch(r"[A-Za-z]{2,10}-\d{1,8}", name) else f"Case number {n} in its cases folder"


def read_cases(ev, path, log, before):
    """Re-checks Evidence Bot's custody records from the outside. Never opens a log to read it, only to fingerprint it."""
    before, now_known = (before or {}).get("cases", {}), {}
    folders = sorted(p for p in path.iterdir() if p.is_dir() and p.name != "Demo")
    for n, case in enumerate(folders, 1):
        label, record = case_label(case.name, n), case / "custody.jsonl"
        if not record.exists():
            if case.name in before:
                ev["problems"].append(("custody_broken", "high", f"{label}: its custody record was deleted.", f"{case.name}|gone"))
                now_known[case.name] = before[case.name]
            continue
        try:
            rows = [json.loads(x) for x in record.read_text(encoding="utf-8").splitlines() if x.strip()]
            last, good = "0" * 64, True
            for r in rows:
                body = json.dumps({k: v for k, v in r.items() if k != "seal"}, sort_keys=True)
                good = good and r["before"] == last and r["seal"] == hashlib.sha256(body.encode()).hexdigest()
                last = r["seal"]
            added = {r["file"]: r for r in rows if r["action"] == "added"}
        except (ValueError, KeyError, TypeError):
            rows, good, added, last = [], False, {}, "unreadable"
        old = before.get(case.name)
        if good and old and (len(rows) < old["count"] or rows[old["count"] - 1]["seal"] != old["seal"]):
            good = False  # cutting lines off the end leaves a valid chain, but it's shorter than last time
        if not good:
            ev["problems"].append(("custody_broken", "high", f"{label}: its custody record was edited or shortened.", f"{case.name}|{last[:12]}"))
        now_known[case.name] = {"count": len(rows), "seal": last} if good else old or {"count": 0, "seal": ""}
        for name, r in added.items():
            file = case / "evidence" / name
            if not file.resolve().is_relative_to((case / "evidence").resolve()):
                continue
            if not file.exists():
                ev["problems"].append(("evidence_changed", "high", f"{label}: an evidence file is missing.", f"{case.name}|{name}|gone"))
                continue
            touched = dt.datetime.fromtimestamp(file.stat().st_mtime, dt.timezone.utc) > dt.datetime.fromisoformat(r["when"])
            if file.stat().st_size != r["size"] or touched and file_hash(file) != r["sha256"]:
                ev["problems"].append(("evidence_changed", "high", f"{label}: an evidence file changed after it was added.",
                                       f"{case.name}|{name}|{file.stat().st_mtime_ns}"))
        if rows:
            ev["last_seen"] = max(ev["last_seen"] or dt.datetime.min, when(rows[-1]["when"]))
    for name in before.keys() - {p.name for p in folders}:
        ev["problems"].append(("custody_broken", "high", "A whole case folder was deleted or renamed.", f"{name}|folder"))
        now_known[name] = before[name]
    ev["lines"] = {"cases": now_known}


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while piece := f.read(1 << 20):
            h.update(piece)
    return h.hexdigest()


def read_incidents(ev, path, now):
    """Opens the database read-only. Reads times and counts, never titles or notes."""
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        rows = db.execute(
            "SELECT id, state, resolved, last_activity, last_sync, "
            "(SELECT COUNT(*) FROM notes n WHERE n.incident = i.id AND n.synced = 0) FROM incidents i").fetchall()
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        beat = db.execute("SELECT since, at FROM heartbeat").fetchone() if "heartbeat" in tables else None
        unnamed = []
        if "shares" in tables and beat:
            ev["shares"] = db.execute("SELECT COUNT(*) FROM shares WHERE uid != ''").fetchone()[0]
            unnamed = [r[0] for r in db.execute(
                "SELECT id FROM incidents i WHERE pm_shared = 1 AND resolved > ? AND NOT EXISTS "
                "(SELECT 1 FROM shares s WHERE s.incident = i.id AND s.kind = 'post-mortem' AND s.uid != '')", (beat[0],))]
    finally:
        db.close()
    t, found = now.timestamp(), []
    if beat:
        ev["beats"] = ev["last_seen"] = dt.datetime.fromtimestamp(beat[1])
        if t - beat[1] > STOPPED_MINUTES * 60 and any(r[1] in ("open", "review") for r in rows):
            found.append(("bot_stopped", "high", f"It stopped {round((t - beat[1]) / 60)} minutes ago with an incident still open.", ""))
    else:
        ev["gaps"].append("This copy of the bot is too old to report that it's running. Update it.")
    for number in unnamed:
        found.append(("share_unrecorded", "high", f"The post-mortem for incident {number} was shared, and nobody's name is on it.", str(number)))
    for number, state, resolved, active, synced, unsent in rows:
        if not beat:
            ev["last_seen"] = max(ev["last_seen"] or dt.datetime.min, dt.datetime.fromtimestamp(max(active or 0, synced or 0)))
        if state in ("open", "review") and t - (synced or 0) > SYNC_HOURS * 3600:
            hours = round((t - (synced or 0)) / 3600)
            found.append(("notes_stuck", "high", f"Incident {number} last synced {hours} hour{'s' * (hours != 1)} ago.", str(number)))
        if state == "archived" and unsent:
            found.append(("notes_lost", "high", f"Incident {number} has {unsent} unsent note{'s' * (unsent != 1)}.", str(number)))
        if state == "review" and resolved and t - resolved > REVIEW_DAYS * 86400:
            found.append(("review_waiting", "medium", f"Incident {number} was resolved {round((t - resolved) / 86400)} days ago.", str(number)))
    ev["problems"] = found


def fingerprint(folder):
    """A hash of every code file. Keys (.env) and data files are never opened."""
    root = Path(folder)
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_file() and (p.suffix.lower() in CODE or PACKED.fullmatch(p.name)) and not SKIP & set(rel.parts):
            out[rel.as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out
