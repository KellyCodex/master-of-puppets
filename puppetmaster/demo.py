"""Your four bots with made-up activity, where things go wrong. Sends nothing."""
import csv
import datetime as dt
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path


def build(home):
    home = Path(home)
    shutil.rmtree(home, ignore_errors=True)
    for d in ("logs", "mom", "threat/output", "evidence/evidencebot", "evidence/cases/SIR-12/evidence", "ir", ".puppetmaster"):
        (home / d).mkdir(parents=True)
    shutil.copy("bots.json", home / "bots.json")
    if Path("gaps.private.json").exists():
        shutil.copy("gaps.private.json", home / "gaps.private.json")
    now = dt.datetime.now()
    ago = lambda **k: now - dt.timedelta(**k)
    show = lambda t: f"{t:%m/%d/%Y %H:%M:%S}"

    # mom-ops-bot: one good approval, then an email that was rejected but sent anyway
    def sheet(name, *rows):
        with (home / "mom" / name).open("w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(rows)

    def request(ref, kind, status, hours):
        body = json.dumps({"demo": ref})
        return [ref, show(ago(hours=hours)), show(ago(hours=hours - 24)), kind, "demo", body,
                hashlib.sha256(body.encode()).hexdigest(), status, "Demo (111)", show(ago(hours=hours - 1)), ""]

    sheet("audit.csv", ["Time", "Action", "Detail"],
          [show(ago(hours=6)), "approval_executed", "cardly_order | a1 | demo"],
          [show(ago(hours=3)), "approval_rejected", "email | a2 | demo"],
          [show(ago(hours=2)), "approval_executed", "email | a2 | demo"])
    sheet("approvals.csv", ["ID"] + [""] * 10, request("a1", "cardly_order", "approved", 8), request("a2", "email", "rejected", 4))

    # Threat Bot: ran just now and posted
    (home / "threat/output/daily-log.txt").write_text("Posted to Slack.")
    (home / "threat/threatbot.py").write_text("# demo\n")

    # ...but an old log has a key in it (made up, and built here so scanners don't mistake it for a real one)
    (home / "threat/output/old-log.txt").write_text("token=" + "xoxb-" + "0EXAMPLE" * 4)

    # Evidence Bot: a case whose evidence was fine when it was collected
    (home / "evidence/evidencebot/rules.py").write_text("# demo\n")
    log = home / "evidence/cases/SIR-12/evidence/okta.csv"
    log.write_text("demo log")
    row = {"when": (ago(hours=1)).astimezone(dt.timezone.utc).isoformat(timespec="seconds"), "by": "Demo", "action": "added", "file": "okta.csv",
           "sha256": hashlib.sha256(log.read_bytes()).hexdigest(), "size": log.stat().st_size, "before": "0" * 64}
    row["seal"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
    (home / "evidence/cases/SIR-12/custody.jsonl").write_text(json.dumps(row) + "\n")

    # IR Paperwork Bot: one healthy incident, one whose notes stopped reaching Jira
    (home / "ir/app.py").write_text("# demo\n")
    db = sqlite3.connect(home / "ir/incidents.db")
    db.execute("CREATE TABLE incidents(id INTEGER, state TEXT, resolved REAL, last_activity REAL, last_sync REAL, pm_shared INTEGER)")
    db.execute("CREATE TABLE notes(incident INTEGER, synced INTEGER)")
    db.executemany("INSERT INTO incidents VALUES(?,?,?,?,?,0)", [
        (1, "open", None, ago(minutes=9).timestamp(), ago(minutes=4).timestamp()),
        (2, "open", None, ago(minutes=20).timestamp(), ago(hours=5).timestamp())])
    db.execute("CREATE TABLE heartbeat(id INTEGER, since REAL, at REAL)")
    db.execute("INSERT INTO heartbeat VALUES(1,?,?)", (ago(days=9).timestamp(), now.timestamp()))
    db.execute("CREATE TABLE shares(incident INTEGER, kind TEXT, uid TEXT, at REAL)")
    db.execute("INSERT INTO shares VALUES(1,'status','U1',0)")
    db.commit()
    db.close()

    # A bot nobody registered
    (home / "logs/mystery-bot.jsonl").write_text(json.dumps({"ts": now.isoformat(), "bot": "mystery-bot", "type": "check_in"}) + "\n")
    p = lambda x: str((home / x).resolve())
    (home / ".puppetmaster/local.json").write_text(json.dumps({
        "mom-ops-bot": {"log": {"path": p("mom/audit.csv"), "approvals": p("mom/approvals.csv")}, "approvers": ["111"]},
        "threat-bot": {"log": {"path": p("threat/output/daily-log.txt")}, "code": p("threat")},
        "evidence-bot": {"log": {"path": p("evidence/cases")}, "code": p("evidence")},
        "ir-paperwork-bot": {"log": {"path": p("ir/incidents.db")}, "code": p("ir")}}))


def tamper(home):
    """Someone edits Threat Bot after its code was approved, and evidence after it was collected."""
    (Path(home) / "threat/threatbot.py").write_text("# changed\n")
    (Path(home) / "evidence/cases/SIR-12/evidence/okta.csv").write_text("edited!!")
