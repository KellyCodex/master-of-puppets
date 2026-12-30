import base64
import csv
import datetime as dt
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path, PureWindowsPath
from unittest import mock

import botlog
import puppetmaster.__main__ as cli
from puppetmaster import controls, engine, evidence, guard, posture, report, send

NOW = dt.datetime(2026, 12, 29, 12, 0)


def at(**k):
    return (NOW - dt.timedelta(**k)).isoformat()


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "logs").mkdir()
        (self.home / "code").mkdir()
        (self.home / "code" / "bot.py").write_text("ok")
        self.bot = {"id": "b", "name": "B", "owner": "K", "purpose": "p", "review_by": "2027-06-01", "check_in_hours": 24,
                    "allowed_actions": ["post"], "allowed_destinations": ["hooks.slack.com"], "needs_approval": ["pay"],
                    "approvers": ["U1"], "code": str(self.home / "code"),
                    "log": {"kind": "events", "path": str(self.home / "logs" / "b.jsonl")}}

    def log(self, *rows):
        Path(self.home / "logs" / "b.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))

    def master(self):
        (self.home / "bots.json").write_text(json.dumps({"bots": [self.bot]}))
        m = engine.Master(self.home, online=False)
        if "b" not in m.state["code"]:
            m.approve_code(self.bot, "K")
        m.approve_code({"id": engine.MASTER}, "K")
        return m

    def forget(self):
        shutil.rmtree(self.home / ".puppetmaster", ignore_errors=True)
        shutil.rmtree(self.home / ".key", ignore_errors=True)

    def rules(self, m=None, now=NOW):
        m = m or self.master()
        m.check(now)
        m.save()
        return {(f["rule"], f["severity"]) for f in m.open()}


class Rules(Base):
    alive = {"ts": at(minutes=1), "type": "check_in"}
    yes = {"ts": at(hours=2), "type": "approved", "approval": "1", "action": "pay", "target": "x", "by": "U1"}
    pay = {"ts": at(hours=1), "type": "action", "action": "pay", "target": "x", "approval": "1"}

    def test_healthy(self):
        self.log(self.yes, self.pay, {"ts": at(minutes=5), "type": "action", "action": "post", "target": "https://hooks.slack.com/a"})
        self.assertEqual(self.rules(), set())

    def test_every_bad_approval_is_critical(self):
        cases = {"none": [{**self.pay, "approval": None}], "unknown": [self.pay], "rejected": [{**self.yes, "type": "rejected"}, self.pay],
                 "wrong person": [{**self.yes, "by": "U9"}, self.pay], "other action": [{**self.yes, "action": "post"}, self.pay],
                 "other place": [{**self.yes, "target": "y"}, self.pay], "no place": [{**self.yes, "target": None}, self.pay],
                 "after": [{**self.yes, "ts": at(minutes=30)}, self.pay], "expired": [{**self.yes, "ts": at(hours=30)}, self.pay],
                 "reused": [self.yes, self.pay, {**self.pay, "ts": at(minutes=9)}]}
        for name, rows in cases.items():
            with self.subTest(name):
                self.forget()
                self.log(*rows, self.alive)
                self.assertEqual(self.rules(), {("approval_bypass", "critical")})

    def test_unlisted_action_and_destination(self):
        self.log({**self.pay, "action": "delete"}, {"ts": at(hours=1), "type": "action", "action": "post", "target": "https://hooks.slack.com.evil.example/"})
        self.assertEqual(self.rules(), {("unlisted_action", "high"), ("unlisted_destination", "high")})
        self.bot["sensitive"] = True
        self.assertEqual(self.rules(), {("unlisted_action", "critical"), ("unlisted_destination", "critical")})

    def test_missed_check_in_rises_then_clears(self):
        self.log(self.alive)
        self.assertEqual(self.rules(now=NOW + dt.timedelta(hours=30)), {("missed_check_in", "medium")})
        self.assertEqual(self.rules(now=NOW + dt.timedelta(hours=80)), {("missed_check_in", "high")})
        self.assertEqual(self.rules(), set())

    def test_deleting_the_log_does_not_clear_the_alarm(self):
        self.log(self.alive)
        self.rules(now=NOW + dt.timedelta(hours=80))
        (self.home / "logs" / "b.jsonl").unlink()
        self.assertIn(("missed_check_in", "high"), self.rules(now=NOW + dt.timedelta(hours=81)))

    def test_log_edited(self):
        self.log(self.alive, {**self.alive, "type": "error"})
        self.rules()
        self.log(self.alive, self.alive, self.alive)
        self.assertEqual(self.rules(), {("log_edited", "high")})

    def test_code_change(self):
        self.log(self.alive)
        m = self.master()
        (self.home / "code" / "new.py").write_text("bad")
        self.assertEqual(self.rules(m), {("code_changed", "high")})
        m.approve_code(self.bot, "K")
        self.assertEqual(self.rules(m), set())

    def test_busy_blocked_unknown_and_broken_lines(self):
        self.bot["max_actions_per_hour"] = 2
        self.log(*({"ts": at(minutes=i), "type": "action", "action": "post"} for i in (10, 11, 12)),
                 *({"ts": at(minutes=i), "type": "blocked"} for i in (3, 4, 5)), {"nonsense": 1})
        (self.home / "logs" / "other.jsonl").write_text("")
        self.assertEqual(self.rules(), {("too_busy", "high"), ("blocked", "high"), ("unknown_bot", "high"), ("cannot_verify", "medium")})

    def test_closed_event_stays_closed_even_if_older_lines_arrive(self):
        self.log(self.pay, self.alive)
        m = self.master()
        self.rules(m)
        m.close(1, "K", "looked into it")
        self.assertEqual(self.rules(m), set())
        self.log(self.pay, self.alive, {"ts": at(hours=9), "type": "check_in"})
        self.assertEqual(self.rules(m), set())

    def test_pause(self):
        b = botlog.Bot("b", self.home)
        b.act("post", "hooks.slack.com")
        (self.home / "paused").mkdir()
        flag = self.home / "paused" / "b"
        flag.write_text("")
        with self.assertRaises(botlog.Paused):
            b.act("post", "hooks.slack.com")
        os.utime(flag, (dt.datetime.now().timestamp() - 60,) * 2)
        b._write("action", action="post", target="hooks.slack.com")
        self.assertIn(("active_while_paused", "critical"), self.rules(now=dt.datetime.now()))


class MomOpsSheet(Base):
    def files(self, status="approved", payload='{"to":"secret@school.example"}', hashed=None, audit=True):
        hashed = hashed or hashlib.sha256(payload.encode()).hexdigest()
        rows = [["Time", "Action", "Detail"], ["12/28/2026 18:00:02", "digest", "sent"]]
        if audit:
            rows.append(["12/29/2026 9:00:00", "approval_executed", "email | ab12 | by K (555) | Email sent to secret@school.example"])
        for name, data in (("audit", rows), ("approvals", [["ID"] * 11, ["ab12", "12/29/2026 8:00:00", "12/30/2026 8:00:00", "email", "s",
                                                                      payload, hashed, status, "K (555)", "12/29/2026", "ok"]])):
            with open(self.home / f"{name}.csv", "w", newline="") as f:
                csv.writer(f).writerows(data)
        self.bot.update(needs_approval=["email"], allowed_actions=[], approvers=["555"], sensitive=True,
                        log={"kind": "sheet", "path": str(self.home / "audit.csv"), "approvals": str(self.home / "approvals.csv")})

    def test_good_approval(self):
        self.files()
        m = self.master()
        self.assertEqual(self.rules(m), set())
        self.assertEqual(m.check(NOW)[1]["b"]["verified"], 1)

    def test_tampered_or_rejected(self):
        for k in ({"hashed": "0" * 64}, {"status": "pending"}):
            self.files(**k)
            self.assertEqual(self.rules(), {("approval_bypass", "critical")})

    def test_old_approvals_file_is_a_gap_not_an_alarm(self):
        self.files()
        with open(self.home / "approvals.csv", "w") as f:
            f.write("ID\n")
        old = dt.datetime(2026, 12, 28).timestamp()
        os.utime(self.home / "approvals.csv", (old, old))
        self.assertEqual(self.rules(), {("cannot_verify", "medium")})

    def test_nothing_private_leaves(self):
        self.files(status="rejected")
        m = self.master()
        self.rules(m)
        sent = json.dumps([send.slack_message(m.open(), {}), send.siem_rows(m.open(), {})]) + report.page(*[[self.bot], m.check(NOW)[1]], m.open(), [], NOW)
        self.assertNotIn("secret", sent)


class Incidents(Base):
    def rows(self, *rows, unsent=(), beat=0, shares=()):
        path = self.home / "incidents.db"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path)
        # The IR Paperwork Bot's real tables
        db.executescript("""CREATE TABLE incidents(
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, severity TEXT, summary TEXT, lead TEXT, opener TEXT,
 channel TEXT UNIQUE, jira_key TEXT, state TEXT DEFAULT 'opening',
 created REAL, resolved REAL, last_activity REAL, last_sync REAL,
 last_status REAL, last_nudge REAL DEFAULT 0, nudges INTEGER DEFAULT 0, snooze_until REAL DEFAULT 0,
 jira_warned INTEGER DEFAULT 0, pm TEXT, pm_shared INTEGER DEFAULT 0, pm_dirty INTEGER DEFAULT 1);
CREATE TABLE notes(incident INTEGER, ts TEXT, author TEXT, text TEXT, kind TEXT DEFAULT 'note',
 key INTEGER DEFAULT 0, synced INTEGER DEFAULT 0, PRIMARY KEY(incident, ts, kind));
CREATE TABLE heartbeat(id INTEGER PRIMARY KEY CHECK(id = 1), since REAL, at REAL);
CREATE TABLE shares(id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER, kind TEXT, uid TEXT, at REAL);""")
        if beat is not None:
            db.execute("INSERT INTO heartbeat VALUES(1,?,?)", ((NOW - dt.timedelta(days=30)).timestamp(), (NOW - dt.timedelta(hours=beat)).timestamp()))
        for state, synced, resolved in rows:
            db.execute("INSERT INTO incidents(title,state,last_activity,last_sync,resolved) VALUES('secret',?,?,?,?)",
                       (state, *((NOW - dt.timedelta(hours=synced)).timestamp(),) * 2,
                        (NOW - dt.timedelta(days=resolved)).timestamp() if resolved else None))
        for i, uid in shares:
            db.execute("UPDATE incidents SET pm_shared=1")
            db.execute("INSERT INTO shares(incident,kind,uid) VALUES(?,'post-mortem',?)", (i, uid))
        for i in unsent:
            db.execute("INSERT INTO notes(incident,ts,text) VALUES(?,'1','secret')", (i,))
        db.commit()
        db.close()
        self.bot.pop("check_in_hours", None)
        self.bot.update(needs_approval=[], log={"kind": "incidents", "path": str(path)})

    def test_healthy(self):
        self.rows(("open", 0.1, None), ("review", 0.1, 2), ("archived", 900, 40))
        self.assertEqual(self.rules(), set())

    def test_problems_then_fixed(self):
        self.rows(("open", 5, None), ("archived", 9, None), ("review", 0.1, 9), unsent=[2])
        m = self.master()
        self.assertEqual(self.rules(m), {("notes_stuck", "high"), ("notes_lost", "high"), ("review_waiting", "medium")})
        self.assertNotIn("secret", json.dumps(m.state))
        self.rows(("open", 0.1, None), ("archived", 9, None), ("archived", 0.1, 9))
        self.assertEqual(self.rules(m), {("notes_lost", "high")})

    def test_it_reports_in_even_with_no_incident(self):
        self.rows()
        self.bot["check_in_hours"] = 24
        self.assertEqual(self.rules(), set())
        self.rows(beat=30)
        self.bot["check_in_hours"] = 24
        self.assertEqual(self.rules(), {("missed_check_in", "medium")})
        self.rows(beat=None)
        self.assertIn(("cannot_verify", "medium"), self.rules())

    def test_stopping_during_an_incident_is_loud(self):
        self.rows(("open", 0.5, None), beat=0.5)
        self.assertEqual(self.rules(), {("bot_stopped", "high")})

    def test_a_share_needs_a_name(self):
        self.rows(("archived", 1, 2), shares=[(1, "U1")])
        m = self.master()
        self.assertEqual(self.rules(m), set())
        self.assertEqual(m.check(NOW)[1]["b"]["shares"], 1)
        self.rows(("archived", 1, 2), shares=[(1, "")])
        self.assertEqual(self.rules(m), {("share_unrecorded", "high")})

    def test_missing_database_does_not_clear_the_alarm(self):
        self.rows(("open", 5, None))
        m = self.master()
        self.rules(m)
        (self.home / "incidents.db").unlink()
        self.assertEqual(self.rules(m), {("notes_stuck", "high"), ("cannot_verify", "medium")})


class Daily(Base):
    def ran(self, when, text="Posted to Slack."):
        path = self.home / "daily-log.txt"
        path.write_text(text)
        os.utime(path, (when.timestamp(),) * 2)
        self.bot.pop("check_in_hours", None)
        self.bot.update(needs_approval=[], log={"kind": "daily", "path": str(path)}, runs={"days": [0, 1, 2, 3, 4], "at": "07:30"})

    def test_on_time_and_over_a_weekend(self):
        self.ran(NOW.replace(hour=7, minute=33))
        self.assertEqual(self.rules(), set())
        self.ran(dt.datetime(2027, 1, 1, 7, 33))  # a Friday
        self.assertEqual(self.rules(now=dt.datetime(2027, 1, 4, 8, 0)), set())  # Monday, not an hour late yet

    def test_late_is_medium_until_a_second_check_then_loud_then_clears(self):
        self.ran(NOW - dt.timedelta(days=1))
        m = self.master()
        self.assertEqual(self.rules(m), {("missed_run", "medium")})
        self.assertEqual(self.rules(m, NOW + dt.timedelta(hours=1)), {("missed_run", "high")})
        self.assertFalse(next(iter(m.open()))["slack"])
        self.ran(NOW)
        self.assertEqual(self.rules(m, NOW + dt.timedelta(hours=1)), set())

    def test_ran_without_posting(self):
        self.ran(NOW - dt.timedelta(hours=2), "Slack didn't accept the alert for Secret Client")
        m = self.master()
        self.assertEqual(self.rules(m), {("failed_run", "high")})
        self.assertNotIn("Secret", json.dumps(m.state))
        self.ran(NOW - dt.timedelta(minutes=2), "")  # still working
        self.assertEqual(self.rules(), set())
        self.ran(NOW - dt.timedelta(hours=2), "INCOMPLETE. Some checks did not run:\nPosted to Slack.")
        self.assertEqual(self.rules(), {("partial_run", "medium")})

    def test_paused_is_quiet_unless_it_disobeys(self):
        self.ran(NOW - dt.timedelta(days=5))
        flag = self.home / "paused" / "b"
        flag.parent.mkdir()
        flag.write_text("")
        os.utime(flag, ((NOW - dt.timedelta(days=4)).timestamp(),) * 2)
        self.assertEqual(self.rules(), set())
        self.ran(NOW - dt.timedelta(hours=1))
        self.assertEqual(self.rules(), {("active_while_paused", "critical")})


class Cases(Base):
    def setUp(self):
        super().setUp()
        self.bot.pop("check_in_hours")
        self.bot.update(needs_approval=[], review_by="2999-01-01", log={"kind": "cases", "path": str(self.home / "cases")})
        self.case = self.home / "cases" / "SIR-12"
        (self.case / "evidence").mkdir(parents=True)
        (self.case / "evidence" / "a.csv").write_text("one")
        self.add(3)
        self.m = self.master()

    def rules(self, m=None, now=None):
        return super().rules(m, now or dt.datetime.now())

    def add(self, n):
        """Writes the record the way Evidence Bot does."""
        file, out, last = self.case / "evidence" / "a.csv", [], "0" * 64
        for i in range(n):
            r = {"when": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)).isoformat(timespec="seconds"), "by": "K", "action": "checked, no change" if i else "added",
                 "file": "a.csv", "sha256": hashlib.sha256(b"one").hexdigest(), "size": 3, "before": last}
            r["seal"] = last = hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()
            out.append(json.dumps(r))
        (self.case / "custody.jsonl").write_text("\n".join(out) + "\n")

    def test_healthy(self):
        self.assertEqual(self.rules(self.m), set())
        self.assertEqual(self.rules(self.m), set())

    def test_changed_evidence(self):
        file = self.case / "evidence" / "a.csv"
        file.write_text("two")
        os.utime(file, (dt.datetime.now().timestamp() + 60,) * 2)
        self.assertEqual(self.rules(self.m), {("evidence_changed", "high")})
        file.unlink()
        self.assertIn(("evidence_changed", "high"), self.rules(self.m))

    def test_edited_shortened_and_deleted_records(self):
        self.rules(self.m)
        record, good = self.case / "custody.jsonl", (self.case / "custody.jsonl").read_text()
        for bad in (good.replace('"by": "K"', '"by": "X"', 1), good.splitlines()[0] + "\n", "not json"):
            with self.subTest(bad[:20]):
                self.m.state["findings"].clear()
                record.write_text(bad)
                self.assertEqual(self.rules(self.m), {("custody_broken", "high")})
                record.write_text(good)
        self.m.state["findings"].clear()
        record.unlink()
        self.assertEqual(self.rules(self.m), {("custody_broken", "high")})

    def test_case_names_that_say_too_much_stay_here(self):
        self.case.rename(self.home / "cases" / "Jane Doe fired")
        self.case = self.home / "cases" / "Jane Doe fired"
        (self.case / "custody.jsonl").write_text("bad")
        self.rules(self.m)
        self.assertNotIn("Jane", json.dumps([send.siem_rows(self.m.open(), {}), send.slack_message(self.m.open(), {})]))


class MasterSecurity(Base):
    def setUp(self):
        super().setUp()
        self.log({"ts": at(minutes=1), "type": "check_in"})
        self.m = self.master()
        self.assertEqual(self.rules(self.m), set())
        self.state = self.home / ".puppetmaster" / "state.json"

    def test_editing_or_deleting_its_memory_is_critical(self):
        good = self.state.read_text()
        self.state.write_text(good.replace('"by": "K"', '"by": "X"'))
        self.assertIn(("master_tampered", "critical"), self.rules(engine.Master(self.home, online=False)))
        self.state.unlink()
        self.assertIn(("master_tampered", "critical"), self.rules(engine.Master(self.home, online=False)))

    def test_an_old_unsealed_copy_is_not_accepted_later(self):
        self.state.write_text(json.dumps({"findings": {}, "logs": {}, "code": {}}))
        self.assertIn(("master_tampered", "critical"), self.rules(engine.Master(self.home, online=False)))

    def test_editing_who_can_approve_is_critical(self):
        file = self.home / ".puppetmaster" / "local.json"
        data = json.loads(file.read_text())
        data["data"] = {"b": {"approvers": ["ATTACKER"]}}
        file.write_text(json.dumps(data))
        m = engine.Master(self.home, online=False)
        self.assertNotIn("ATTACKER", json.dumps(m.bots()))
        self.assertIn(("master_tampered", "critical"), self.rules(m))
        self.assertNotIn("ATTACKER", file.read_text())

    def test_loosening_the_rules_is_critical(self):
        self.bot["allowed_actions"].append("delete_everything")
        (self.home / "bots.json").write_text(json.dumps({"bots": [self.bot]}))
        found = self.rules(self.m)
        self.assertEqual(found, {("master_changed", "critical")})
        self.m.approve_code({"id": engine.MASTER}, "K")
        self.assertEqual(self.rules(self.m), set())

    def test_its_own_code_is_watched(self):
        self.assertIn("puppetmaster/rules.py", self.m.itself())
        with mock.patch.object(evidence, "fingerprint", side_effect=lambda f: {"puppetmaster/rules.py": "evil"} if Path(f) != self.home / "code" else self.m.state["code"]["b"]["files"]):
            self.assertIn(("master_changed", "critical"), self.rules(self.m))

    def test_digest_changes_when_anything_important_does(self):
        before = self.m.digest()
        self.assertEqual(before, self.m.digest())
        (self.home / "bots.json").write_text('{"bots": []}')
        self.assertNotEqual(before, self.m.digest())

    def test_passcode(self):
        s = {}
        with self.assertRaises(ValueError):
            guard.set_passcode(s, "short")
        guard.set_passcode(s, "correct horse")
        self.assertNotIn("correct", json.dumps(s))
        self.assertTrue(guard.check_passcode(s, "correct horse", 1000)[0])
        for _ in range(5):
            self.assertFalse(guard.check_passcode(s, "wrong", 1000)[0])
        self.assertFalse(guard.check_passcode(s, "correct horse", 1001)[0])  # locked, even with the right one
        self.assertTrue(guard.check_passcode(s, "correct horse", 1000 + 16 * 60)[0])
        self.m.state["lockouts"] = s["lockouts"]
        self.assertIn(("locked_out", "high"), self.rules(self.m))

    def test_changes_need_the_passcode(self):
        guard.set_passcode(self.m.state, "correct horse")
        self.m.save()
        here = os.getcwd()
        os.chdir(self.home)
        try:
            with mock.patch.object(guard, "key_folder", return_value=self.home / ".key"), mock.patch.object(cli.getpass, "getpass", return_value="guess"), \
                    mock.patch("builtins.input", side_effect=AssertionError("got past the passcode")), self.assertRaisesRegex(SystemExit, "isn't it"):
                cli.cmd_manage(None)
        finally:
            os.chdir(here)

    def test_keys_never_follow_a_redirect(self):
        self.assertIsNone(guard.NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example"))

    def test_page_cannot_load_or_send_anything(self):
        self.assertIn("default-src 'none'", report.page([], {}, [], [], NOW))


class Posture(Base):
    FAKE = "xoxb-" + "0EXAMPLE" * 4

    def setUp(self):
        super().setUp()
        self.log({"ts": at(minutes=1), "type": "check_in"})
        self.m = self.master()

    def test_key_in_the_wrong_place(self):
        (self.home / "code" / "output").mkdir()
        file = self.home / "code" / "output" / "Secret Client.txt"
        file.write_text(f"oops {self.FAKE}")
        self.assertEqual(self.rules(self.m), {("key_exposed", "critical")})
        sent = json.dumps([send.siem_rows(self.m.open(), {}), send.slack_message(self.m.open(), {})])
        self.assertNotIn("0EXAMPLE", sent + json.dumps(self.m.state))
        self.assertNotIn("Secret Client", sent)
        file.unlink()
        self.assertEqual(self.rules(self.m), set())

    def test_env_added_to_git(self):
        git = self.home / "code" / ".git"
        git.mkdir()
        (git / "index").write_bytes(b"DIRC\x00\x0c.env.example\x00\x00")
        self.assertEqual(self.rules(self.m), set())
        (git / "index").write_bytes(b"DIRC\x00\x04.env\x00\x00")
        self.assertEqual(self.rules(self.m), {("key_exposed", "critical")})

    def test_env_open_to_others_or_old(self):
        env = self.home / "code" / ".env"
        env.write_text(self.FAKE)  # this is where keys belong
        env.chmod(0o600)
        os.utime(env, (NOW.timestamp(),) * 2)
        self.assertEqual(self.rules(self.m), set())
        os.utime(env, ((NOW - dt.timedelta(days=120)).timestamp(),) * 2)
        self.assertEqual(self.rules(self.m), {("key_old", "low")})
        with mock.patch.object(posture, "others_can_read", return_value=True):
            self.assertIn(("key_unsafe", "high"), self.rules(self.m))

    def test_new_program_in_the_folder(self):
        for name in ("helper.exe", "requirements.txt"):
            file = self.home / "code" / name
            file.write_text("x")
            self.assertEqual(self.rules(self.m), {("code_changed", "high")}, name)
            file.unlink()

    def package(self, name="good", code="ok", needs=""):
        place = self.home / "code" / "venv" / "Lib" / "site-packages"
        (place / name).mkdir(parents=True, exist_ok=True)
        (place / name / "a.py").write_text(code)
        info = place / f"{name}-1.0.dist-info"
        info.mkdir(exist_ok=True)
        (info / "METADATA").write_text(f"Name: {name}\nVersion: 1.0\n{needs}\n")
        digest = base64.urlsafe_b64encode(hashlib.sha256(code.encode()).digest()).rstrip(b"=").decode()
        (info / "RECORD").write_text(f"{name}/a.py,sha256={digest},1\n")
        return place

    def look(self, state, hits=None):
        out = []
        with mock.patch.object(posture, "flaws", side_effect=hits if isinstance(hits, Exception) else None, return_value=hits or {}):
            posture.packages("b", self.home / "code", ["good"], state, NOW, lambda *a, **k: out.append(a[:2]))
        return set(out)

    def test_packages(self):
        place, state = self.package(needs="Requires-Dist: helper>=1"), {}
        self.package("helper")
        self.package("unrelated")
        self.assertEqual(self.look(state), set())
        self.assertEqual(self.look(state), set())
        self.assertNotIn("package unrelated", state["packages"]["b"])
        (place / "helper" / "a.py").write_text("stolen")  # edited in place
        self.assertEqual(self.look(state), {("package_altered", "critical")})
        self.package("helper", "new release")
        self.assertEqual(self.look(state), {("package_changed", "high")})
        self.package("helper")
        (place / "evil.pth").write_text("import os")  # would run every time Python starts
        self.assertEqual(self.look(state), {("package_changed", "high")})

    def test_known_flaws_and_malware(self):
        self.package()
        self.assertEqual(self.look({}, {"good": ["GHSA-1"]}), {("package_flaw", "medium")})
        self.assertEqual(self.look({}, {"good": ["MAL-2026-1"]}), {("package_malicious", "critical")})
        self.assertEqual(self.look({}, OSError()), {("cannot_verify", "low")})

    def test_hijacked_schedule(self):
        for ran, bad in (("C:\\bot\\daily.bat|", False), ("C:\\evil.exe|", True), ("C:\\bot\\daily.bat|/x evil", True), ("", False)):
            out = []
            with mock.patch.object(controls, "powershell", return_value=mock.Mock(stdout=ran)):
                posture.schedule(PureWindowsPath("C:\\bot"), "T", "daily.bat", lambda *a, **k: out.append(a[0]))
            self.assertEqual(out, ["task_hijacked"] if bad else [], ran)

    def test_the_demo_never_looks_at_the_real_schedule(self):
        bot = {"id": "threat-bot", "code": str(self.home / "code")}
        with mock.patch.object(controls, "on_windows", return_value=True), mock.patch.object(posture, "packages"), \
                mock.patch.object(controls, "powershell", return_value=mock.Mock(stdout="C:\\real\\daily.bat|")) as real:
            self.assertEqual(posture.check(bot, {}, NOW, online=False), [])
            real.assert_not_called()
            self.assertEqual([f["rule"] for f in posture.check(bot, {}, NOW)], ["task_hijacked"])

    def test_time_in_the_future(self):
        self.log({"ts": at(hours=-5), "type": "check_in"})
        self.assertEqual(self.rules(self.m), {("bad_clock", "high")})


class PrivateGaps(Base):
    def test_gaps_show_in_the_report_but_never_leave(self):
        self.log({"ts": at(minutes=1), "type": "check_in"})
        self.bot["risks"] = [{"risk": "R", "severity": "high", "control": "C", "person": "P", "fails_if": ["log_edited"]}]
        (self.home / "gaps.private.json").write_text(json.dumps({"b": {"R": "the way around it"}}))
        m = self.master()
        bots, stats = m.check(NOW)
        self.assertIn("the way around it", report.page(bots, stats, m.open(), [], NOW))
        self.assertNotIn("the way around it", json.dumps([send.siem_rows(m.open(), stats), m.state["findings"]]))

    def test_the_shared_file_holds_no_gaps(self):
        shared = json.loads((Path(__file__).parent.parent / "bots.json").read_text(encoding="utf-8"))
        self.assertFalse([r for b in shared["bots"] for r in b["risks"] if "left_over" in r])


class Controls(Base):
    def test_only_known_commands_run(self):
        done = mock.Mock(returncode=0, stderr="")
        with mock.patch.object(controls, "on_windows", return_value=True), mock.patch.object(controls.subprocess, "run", return_value=done) as run:
            self.assertTrue(controls.change(controls.PAUSE, "threat-bot")[0])
            self.assertIn("Disable-ScheduledTask", base64.b64decode(run.call_args[0][0][-1]).decode("utf-16-le"))
            controls.change(controls.PAUSE, "mom-ops-bot")
            controls.change(controls.PAUSE, "made-up; calc.exe")
            self.assertEqual(run.call_count, 1)
        self.assertFalse(controls.start({"id": "made-up", "code": str(self.home)})[0])

    def test_who_did_it_is_recorded_and_sent(self):
        m = self.master()
        m.note("b", "pause", "Kelly", True)
        row = next(r for r in send.siem_rows([], {}, m.state["controls"]) if r["event"] == "control")
        self.assertEqual((row["by"], row["action"], row["bot"]), ("Kelly", "pause", "b"))
        self.assertIn("Kelly", report.page([], {}, [], [], NOW, controls=m.state["controls"]))


class Delivery(Base):
    def setUp(self):
        super().setUp()
        self.got, self.down = [], set()
        test = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                bad = self.path in test.down
                if not bad:
                    test.got.append((self.path, body, self.headers.get("DD-API-KEY")))
                self.send_response(500 if bad else 202)
                self.end_headers()

            def log_message(self, *a):
                pass
        s = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        base, real = f"http://127.0.0.1:{s.server_port}", send.post
        opener = send.urllib.request.build_opener(send.urllib.request.ProxyHandler({}))
        for p in (mock.patch.object(send, "post", lambda u, b, h=None: real(base + ("/dd" if "datadog" in u else "/slack"), b, h)),
                  mock.patch.object(send.urllib.request, "urlopen", opener.open)):
            p.start()
            self.addCleanup(p.stop)
        self.log({"ts": at(hours=1), "type": "action", "action": "delete"}, {"ts": at(hours=1), "type": "blocked"})

    def go(self, m):
        self.got.clear()
        stats = m.check(NOW)[1]
        send.deliver(m, stats, {"DD_API_KEY": "k", "SLACK_WEBHOOK_URL": "x"}, {})
        return [p for p, *_ in self.got]

    def test_all_to_siem_only_loud_to_slack_and_once(self):
        m = self.master()
        self.assertEqual(self.go(m), ["/dd", "/slack"])
        dd, slack = self.got
        self.assertEqual(dd[2], "k")
        self.assertEqual([r.get("severity") for r in dd[1]], ["high", "medium", None])
        self.assertIn("isn't allowed", json.dumps(slack[1]))
        self.assertNotIn("Medium", json.dumps(slack[1]))
        self.assertEqual(self.go(m), ["/dd"])
        self.assertEqual([r["event"] for r in self.got[0][1]], ["heartbeat"])

    def test_failures_retry(self):
        m = self.master()
        self.down = {"/dd"}
        self.assertEqual(self.go(m), ["/slack"])
        self.assertIn("did not reach the SIEM", json.dumps(self.got[0][1]))
        self.down = set()
        self.assertEqual(self.go(m), ["/dd"])
        self.assertEqual(len(self.got[0][1]), 3)

    def test_slack_retries(self):
        m = self.master()
        self.down = {"/slack"}
        self.assertEqual(self.go(m), ["/dd"])
        self.down = set()
        self.assertEqual(self.go(m), ["/dd", "/slack"])


if __name__ == "__main__":
    unittest.main()
