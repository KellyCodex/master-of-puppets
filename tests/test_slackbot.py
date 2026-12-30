import json
import os
import unittest
from unittest import mock

import puppetmaster.__main__ as cli
from puppetmaster import controls, engine, guard, send, slackbot
from tests.test_puppetmaster import NOW, Base, at

KELLY, STRANGER = "U0KELLY00", "U0STRANGER"


class Web:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        return lambda **k: self.calls.append((name, k))

    def said(self, name):
        return json.dumps([k for n, k in self.calls if n == name], ensure_ascii=False)


class Slack(Base):
    def setUp(self):
        super().setUp()
        self.log({"ts": at(hours=1), "type": "action", "action": "delete"})
        self.m = self.master()
        self.m.check(NOW)
        self.m.save()
        self.web, self.clicks = Web(), slackbot.Clicks(self.home, [KELLY])
        self.msg = slackbot.message(self.m.open(), {"b": "Test Bot"}, slackbot.can_stop(self.m))
        real = engine.Master
        p = mock.patch.object(engine, "Master", lambda home: real(home, online=False))
        p.start()
        self.addCleanup(p.stop)

    def press(self, action, user=KELLY, msg=None):
        msg = msg or self.msg
        found = [e for b in msg["blocks"] for e in [b.get("accessory"), *b.get("elements", [])] if e and e.get("action_id") == action]
        body = {"user": {"id": user}, "channel": {"id": "C1"}, "actions": [found[0]], "message": {"ts": "1", "text": "x", "blocks": json.loads(json.dumps(msg["blocks"]))}}
        getattr(self.clicks, action)(self.web, body)

    def test_stop_really_stops_and_is_recorded(self):
        self.press("stop_bot")
        self.assertTrue((self.home / "paused" / "b").exists())
        self.assertTrue((self.home / "code" / "PAUSED").exists())
        update = self.web.said("chat_update")
        self.assertIn(f"Stopped by <@{KELLY}>", update)
        self.assertNotIn("stop_bot", update)
        self.assertIn("needs the passcode at the PC", self.web.said("chat_postMessage"))
        self.assertEqual((self.m.home / "paused" / "b").read_text(), "paused")
        last = engine.Master(self.home).state["controls"][-1]
        self.assertEqual((last["by"], last["what"], last["bot"]), (f"Slack {KELLY}", "pause", "b"))

    def test_second_stop_is_harmless(self):
        self.press("stop_bot")
        self.press("stop_bot")
        self.assertIn("already stopped", self.web.said("chat_postMessage"))

    def test_strangers_are_refused_and_reported(self):
        for action in ("stop_bot", "take_it", "show_bots"):
            self.press(action, STRANGER)
        self.assertFalse((self.home / "paused" / "b").exists())
        self.assertEqual({n for n, _ in self.web.calls}, {"chat_postEphemeral"})
        self.assertNotIn("Test Bot", self.web.said("chat_postEphemeral"))
        self.assertIn(("slack_denied", "high"), self.rules(engine.Master(self.home)))

    def test_an_empty_list_lets_nobody_in(self):
        self.assertEqual(slackbot.allowed({}), [])
        self.assertEqual(slackbot.allowed({"SLACK_ALLOWED": "everyone, U1, *"}), [])
        self.clicks.people = []
        self.press("stop_bot")
        self.assertFalse((self.home / "paused" / "b").exists())

    def test_only_registered_bots_can_be_stopped(self):
        with mock.patch.object(controls.subprocess, "run", side_effect=AssertionError):
            for name in ("made-up; calc.exe", "../../x", "master-of-puppets"):
                self.assertFalse(slackbot.stop(engine.Master(self.home), name, "x")[0])

    def test_nothing_in_slack_can_loosen_anything(self):
        """No button may start a bot, close a finding or approve code."""
        actions = {e["action_id"] for b in self.msg["blocks"] for e in [b.get("accessory"), *b.get("elements", [])] if e and "action_id" in e}
        self.assertEqual(actions, {"stop_bot", "take_it", "show_bots"})
        before = engine.Master(self.home)
        self.press("take_it")
        self.press("show_bots")
        after = engine.Master(self.home)
        self.assertEqual([f["status"] for f in before.open()], [f["status"] for f in after.open()])
        self.assertEqual(before.state["code"], after.state["code"])
        self.assertEqual(after.open()[0]["taken_by"], f"Slack {KELLY}")

    def test_demo_buttons_touch_nothing(self):
        before = engine.Master(self.home).state
        demo = slackbot.demo_message()
        for action in ("stop_bot", "take_it", "show_bots"):
            self.press(action, msg=demo)
        self.assertEqual(before, engine.Master(self.home).state)
        self.assertFalse((self.home / "paused").exists())
        self.assertIn("made up", json.dumps(demo))

    def test_a_running_check_is_not_overwritten(self):
        with guard.one_at_a_time(self.home):
            with self.assertRaises(guard.Busy), guard.one_at_a_time(self.home, wait=0):
                pass
        with guard.one_at_a_time(self.home, wait=0):
            pass
        file = self.home / ".puppetmaster" / "busy"
        file.write_text("")
        os.utime(file, (1, 1))  # left behind by a crash
        with guard.one_at_a_time(self.home, wait=0):
            pass

    def test_alerts_use_the_bot_and_retry(self):
        env = {"SLACK_BOT_TOKEN": "xoxb-1", "SLACK_CHANNEL": "C1"}
        with mock.patch.object(slackbot, "call", side_effect=RuntimeError("down")):
            self.assertIn("Will retry", str(send.deliver(self.m, {}, env, {})))
        with mock.patch.object(slackbot, "call") as call:
            send.deliver(self.m, {}, env, {"b": "Test Bot"})
            send.deliver(self.m, {}, env, {"b": "Test Bot"})
        self.assertEqual(call.call_count, 1)
        self.assertIn("Stop Test Bot", json.dumps(call.call_args[1]["blocks"]))

    def test_pasting_keys(self):
        typed = iter(["\x16", "xapp-wrong-one", "xoxb-right", "", ""])
        with mock.patch.object(cli.getpass, "getpass", lambda p: next(typed)), mock.patch("builtins.print") as said, \
                mock.patch.object(cli, "clipboard", return_value="xoxb-from-clipboard\r\n"):
            self.assertEqual(cli.ask_key("Bot token", "", "xoxb-"), "xoxb-from-clipboard")  # Ctrl+V
            self.assertEqual(cli.ask_key("Bot token", "", "xoxb-"), "xoxb-right")  # asks again after the wrong one
            self.assertEqual(cli.ask_key("Bot token", "old", "xoxb-"), "old")
            self.assertEqual(cli.ask_key("Bot token"), "")
        self.assertNotIn("clipboard", str(said.call_args_list))

    def test_the_form_is_read_and_deleted(self):
        here = os.getcwd()
        os.chdir(self.home)
        self.addCleanup(os.chdir, here)
        form = self.home / "slack-form.txt"

        def person(prompt):
            text = form.read_text()
            self.assertIn("SLACK_CHANNEL=C1OLD", text)
            form.write_text(text.replace("SLACK_BOT_TOKEN=", 'SLACK_BOT_TOKEN= "xoxb-1=2" ').replace("SLACK_ALLOWED=", "SLACK_ALLOWED=U1, U2"), encoding="utf-8-sig")
        with mock.patch("builtins.input", person), mock.patch("builtins.print"), mock.patch.object(controls, "on_windows", return_value=False):
            out = cli.fill_in({"SLACK_CHANNEL": "C1OLD"})
        self.assertEqual(out, {"SLACK_BOT_TOKEN": "xoxb-1=2", "SLACK_APP_TOKEN": "", "SLACK_CHANNEL": "C1OLD", "SLACK_ALLOWED": "U1, U2"})
        self.assertFalse(form.exists())

    def test_sites_in_alerts_are_not_clickable(self):
        self.assertTrue(all(b["text"]["verbatim"] for b in slackbot.demo_message()["blocks"] if b["type"] == "section"))

    def test_slack_limits(self):
        many = [{**self.m.open()[0], "number": n, "detail": "<x>" * 2000} for n in range(30)]
        msg = slackbot.message(many, {"b": "N" * 200}, ["b"])
        self.assertLessEqual(len(msg["blocks"]), 50)
        for b in msg["blocks"]:
            if b["type"] == "section":
                self.assertLessEqual(len(b["text"]["text"]), 3000)
                self.assertNotIn("<x>", b["text"]["text"])
        self.assertLessEqual(len(next(b for b in msg["blocks"] if "accessory" in b)["accessory"]["text"]["text"]), 75)


if __name__ == "__main__":
    unittest.main()
