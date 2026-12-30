"""Drop this file into any new Python bot so the Master of Puppets can watch it.

    from botlog import Bot
    bot = Bot("invoice-bot", r"C:\\path\\to\\master-of-puppets")

    bot.check_in()                                   # every run, even if there's nothing to do
    bot.act("post_slack", "hooks.slack.com")         # just before it does something
    bot.act("send_email", "a@b.com", approval="42")  # when a person had to approve
    bot.decision("42", "send_email", "a@b.com", by="U123", approved=True)
    bot.blocked("send_email")                        # a safety check stopped it
    bot.error("send_email")

check_in() and act() stop the bot with an error if you've paused it.
Never put message text, names or keys in the log.
"""
import datetime as dt
import json
from pathlib import Path


class Paused(RuntimeError):
    pass


class Bot:
    def __init__(self, bot_id, master_folder):
        self.id, self.home = bot_id, Path(master_folder)

    def _write(self, kind, **fields):
        path = self.home / "logs" / f"{self.id}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": dt.datetime.now().astimezone().isoformat(), "bot": self.id, "type": kind}
        row.update({k: v for k, v in fields.items() if v is not None})
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def _stop_if_paused(self):
        if (self.home / "paused" / self.id).exists():
            raise Paused(f"{self.id} is paused by the Master of Puppets")

    def check_in(self):
        self._stop_if_paused()
        self._write("check_in")

    def act(self, action, target=None, approval=None):
        self._stop_if_paused()
        self._write("action", action=action, target=target, approval=approval)

    def decision(self, approval, action, target=None, by="", approved=False):
        self._write("approved" if approved else "rejected", approval=approval, action=action, target=target, by=by)

    def blocked(self, action):
        self._write("blocked", action=action)

    def error(self, action):
        self._write("error", action=action)
