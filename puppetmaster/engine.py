"""One full check: gather evidence, apply the rules, remember what's already known."""
import datetime as dt
import json
import os
from pathlib import Path

from . import evidence, guard, posture, rules
from .rules import LEVELS


def load(path, default):
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save(path, data):
    """Writes to a spare file first, so a crash can't leave half a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    spare = path.with_suffix(".tmp")
    spare.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(spare, path)


def stamp():
    return dt.datetime.now().isoformat(timespec="seconds")


MASTER = "master-of-puppets"  # it watches itself too


class Master:
    def __init__(self, home=".", online=True):
        self.online = online
        self.slack = False  # set when its Slack buttons are in use
        self.home = Path(home)
        self.private = self.home / ".puppetmaster"
        self.seal = guard.Seal(self.home)
        self.state, ok = self.seal.load(self.private / "state.json", {"findings": {}, "logs": {}, "code": {}})
        self.local, ok_local = self.seal.load(self.private / "local.json", {})
        self.tampered = [n for n, good in (("its memory", ok), ("its settings", ok_local or not self.local and self.seal.new)) if not good]
        self.state.setdefault("controls", [])
        if ok and not ok_local and "local" in self.state:
            self.local = self.state["local"]  # don't use settings someone else wrote

    def bots(self):
        """bots.json can be shared. What the controls miss, folder paths and approver IDs stay private."""
        local, out, gaps = self.local, [], load(self.home / "gaps.private.json", {})
        for b in load(self.home / "bots.json", {"bots": []})["bots"]:
            mine = local.get(b["id"], {})
            known = gaps.get(b["id"], {})
            b["risks"] = [{**r, "left_over": known.get(r["risk"], r.get("left_over", "Not written down yet"))} for r in b.get("risks", [])]
            out.append({**b, **mine, "log": {**b.get("log", {}), **mine.get("log", {})}})
        return out

    def save(self):
        self.state["local"] = json.loads(json.dumps(self.local))
        self.seal.save(self.private / "state.json", self.state)
        self.seal.save(self.private / "local.json", self.local)

    def check(self, now=None):
        now = now or dt.datetime.now()
        bots, found, stats = self.bots(), [], {}
        for b in bots:
            ev = evidence.read(b, self.state["logs"].get(b["id"]), self.home / "paused", now)
            f, stats[b["id"]] = rules.check(b, ev, now)
            found += f + self.check_code(b)
            if b.get("code") and Path(b["code"]).is_dir():
                found += posture.check(b, self.state, now, self.online)
            if ev["lines"]:
                self.state["logs"][b["id"]] = ev["lines"]
        found += self.check_itself(now)
        known = {b["id"] for b in bots}
        for p in sorted((self.home / "logs").glob("*.jsonl")):
            if p.stem not in known:
                found.append(rules.finding("unknown_bot", p.stem[:60], "high", "It's writing logs but isn't in bots.json."))
        for f in found:
            if f["rule"] == "missed_run" and not self.still_missing(f["key"], now):
                f["severity"] = "medium"  # a PC that just woke up may be about to run it
        self.remember(found, now, stats)
        return bots, stats

    def still_missing(self, key, now):
        old = self.state["findings"].get(key)
        return bool(old and old["status"] == "open" and now - dt.datetime.fromisoformat(old["first_seen"]) >= dt.timedelta(minutes=30))

    def note(self, bot_id, what, who, worked):
        """Remembers who controlled which bot. The next check sends it to the SIEM."""
        self.state["controls"].append({"at": dt.datetime.now().isoformat(timespec="seconds"), "bot": bot_id, "what": what,
                                       "by": who, "worked": worked, "siem": False})

    def itself(self):
        """Its own code and its rules about what each bot may do."""
        here = Path(__file__).resolve().parent.parent
        files = {k: v for k, v in evidence.fingerprint(here).items() if not k.startswith(("demo/", "tests/"))}
        for name in ("bots.json", "gaps.private.json"):
            if (self.home / name).exists():
                files[name] = evidence.file_hash(self.home / name)
        return files

    def check_itself(self, now):
        out = [rules.finding("master_tampered", MASTER, "critical", f"Someone changed or deleted {part}.", now.isoformat(timespec="minutes"))
               for part in self.tampered]
        self.tampered = []
        approved = self.state["code"].get(MASTER)
        if approved is None:
            out.append(rules.finding("cannot_verify", MASTER, "low", "You haven't approved Master of Puppets' own code yet.", "code"))
        else:
            now_files = self.itself()
            changed = sorted(f for f in {*now_files, *approved["files"]} if now_files.get(f) != approved["files"].get(f))
            if changed:
                what = "The rules in bots.json changed." if changed == ["bots.json"] else f"Changed: {', '.join(changed[:3])}" + (f" and {len(changed) - 3} more." if len(changed) > 3 else ".")
                out.append(rules.finding("master_changed", MASTER, "critical", what))
        out += [rules.finding("locked_out", MASTER, "high", f"Five wrong passcodes in a row on {dt.datetime.fromtimestamp(t):%b %d at %H:%M}.", str(t))
                for t in self.state.get("lockouts", [])]
        out += [rules.finding("slack_denied", MASTER, "high", f"Slack user {d['user']} isn't on the list, and tried a button at {d['at'][11:16]} on {d['at'][:10]}.", d["at"] + d["user"])
                for d in self.state.get("denied", [])]
        add = lambda rule, level, detail, key="": out.append(rules.finding(rule, MASTER, level, detail, key))
        posture.loose_keys(self.home, add, {Path(b["code"]).resolve() for b in self.bots() if b.get("code")})
        if (self.home / ".env").exists():
            posture.key_file(self.home / ".env", now, add)
        if self.online and (self.home / "requirements-slack.txt").exists() and self.slack:
            posture.packages(MASTER, self.home, ["slack_bolt"], self.state, now, add)
        return out

    def digest(self):
        """One short code for its rules, code and memory. Datadog keeps a copy that nobody at this PC can edit."""
        return self.seal.sign("heartbeat", {"files": self.itself(), "findings": {k: f["status"] for k, f in self.state["findings"].items()}})[:16]

    def check_code(self, bot):
        if not bot.get("code"):
            return [rules.finding("cannot_verify", bot["id"], "low", "Its code isn't being watched for changes.", "code")]
        if not Path(bot["code"]).is_dir():
            return [rules.finding("cannot_verify", bot["id"], "medium", "Its code folder is missing.", "code")]
        approved = self.state["code"].get(bot["id"])
        if approved is None:
            return [rules.finding("cannot_verify", bot["id"], "low", "You haven't approved its code yet.", "code")]
        current = evidence.fingerprint(bot["code"])
        changed = sorted(f for f in {*current, *approved["files"]} if current.get(f) != approved["files"].get(f))
        if not changed:
            return []
        more = f" and {len(changed) - 3} more" if len(changed) > 3 else ""
        return [rules.finding("code_changed", bot["id"], "high", "Changed: " + ", ".join(changed[:3]) + more + ".")]

    def remember(self, found, now, stats):
        book, stamp = self.state["findings"], now.isoformat(timespec="seconds")
        current = {f["key"]: f for f in found}
        for key, f in current.items():
            old = book.get(key)
            if old and old["status"] == "closed" and f["rule"] not in rules.CONDITIONS:
                continue  # a person already dealt with this event
            if not old or old["status"] != "open":
                number = 1 + max((x["number"] for x in book.values()), default=0)
                book[key] = {**f, "number": number, "status": "open", "first_seen": stamp, "siem": False, "slack": False}
            else:
                worse = LEVELS.index(f["severity"]) > LEVELS.index(old["severity"])
                severity = f["severity"] if worse or f["rule"] in rules.CONDITIONS else old["severity"]
                old.update(f, severity=severity)
                if worse:
                    old.update(siem=False, slack=False)
        for key, f in book.items():
            s = stats.get(f["bot"], {})  # if its log is gone, an alarm must not look fixed
            blind = (s.get("blind") and f["rule"] in ("notes_stuck", "review_waiting", "missed_run", "failed_run", "partial_run", "bot_stopped")) or (
                f["rule"] == "missed_check_in" and s.get("last_seen") is None)
            if f["status"] == "open" and f["rule"] in rules.CONDITIONS and key not in current and not blind:
                f.update(status="cleared", closed_at=stamp, siem=False)

    def open(self):
        return sorted((f for f in self.state["findings"].values() if f["status"] == "open"),
                      key=lambda f: (-LEVELS.index(f["severity"]), f["number"]))

    def close(self, number, who, why):
        f = next((f for f in self.state["findings"].values() if f["number"] == number and f["status"] == "open"), None)
        if not f:
            raise ValueError(f"There's no open finding #{number}.")
        if f["rule"] in rules.CONDITIONS:
            raise ValueError("That one clears by itself once it's fixed.")
        f.update(status="closed", closed_at=dt.datetime.now().isoformat(timespec="seconds"),
                 closed_by=who, reason=why, siem=False)
        return f

    def approve_code(self, bot, who):
        files = self.itself() if bot["id"] == MASTER else evidence.fingerprint(bot["code"])
        self.state.get("packages", {}).pop(bot["id"], None)  # the next check takes a new baseline
        self.state["code"][bot["id"]] = {"files": files, "by": who, "at": dt.datetime.now().isoformat(timespec="seconds")}
        return len(files)
