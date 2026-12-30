"""The Slack side: alerts with buttons.

From Slack, approved people can acknowledge an alert, see every bot, and stop one. Starting a
bot, closing a finding and approving code need the passcode at the PC, so a stolen Slack
account can only make things quieter, never riskier.

Checks and alerts use no packages. Only the button listener needs slack_bolt.
"""
import json
import re
import socket
import urllib.request
from pathlib import Path

from . import controls, engine, guard, rules
from .send import ICON, LOUD, SHOW, safe

PORT = 47654  # held while listening, so a second copy knows
MEMBER = re.compile(r"[UW][A-Z0-9]{6,}")


def call(token, method, **body):
    """One Slack API call. Slack reports most errors inside a normal reply."""
    req = urllib.request.Request(f"https://slack.com/api/{method}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {token}"})
    try:
        with guard.direct.open(req, timeout=20) as r:
            reply = json.loads(r.read(5 << 20))
    except (OSError, ValueError):
        raise RuntimeError("Slack couldn't be reached") from None
    if not reply.get("ok"):
        raise RuntimeError(f"Slack said {str(reply.get('error', 'no'))[:60]}")
    return reply


def allowed(settings):
    return [x for x in re.split(r"[,\s]+", settings.get("SLACK_ALLOWED", "")) if MEMBER.fullmatch(x)]


def button(text, action, value, style=None, confirm=None):
    b = {"type": "button", "text": {"type": "plain_text", "text": text}, "action_id": action, "value": json.dumps(value)}
    if style:
        b["style"] = style
    if confirm:
        b["confirm"] = {"title": {"type": "plain_text", "text": "Are you sure?"}, "text": {"type": "mrkdwn", "text": confirm},
                        "confirm": {"type": "plain_text", "text": "Stop it"}, "deny": {"type": "plain_text", "text": "Go back"}}
    return b


def note(text):
    return {"type": "context", "elements": [{"type": "mrkdwn", "text": text}]}


def message(findings, names, can_stop=(), siem_problem=None, demo=False):
    """The alert. can_stop lists the bots that a button can really stop."""
    worst = "Critical" if any(f["severity"] == "critical" for f in findings) else "High"
    title = f"{len(findings)} bot alerts, worst is {worst}" if len(findings) > 1 else f"Bot alert, {worst}"
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": f"{ICON[worst.lower()]} {title}"}}]
    if demo:
        blocks.append(note("*Demo.* These bots and problems are made up. The buttons work, but nothing real is stopped."))
    offered = set()
    for f in findings[:SHOW]:
        name = safe(names.get(f["bot"], f["bot"]))
        text = (f"{ICON[f['severity']]} *{f['severity'].title()} · {name}* (#{f['number']})\n*{safe(f['title'])}.* {safe(f['detail'])}\n"
                f"*Do now:* {safe(f['next_step'])}" + (f"\n_{safe(f['owasp'])}_" if f.get("owasp") else ""))
        block = {"type": "section", "block_id": f"finding-{f['number']}", "text": {"type": "mrkdwn", "text": text[:2900], "verbatim": True}}  # verbatim: never turn an attacker's site into a link
        if f["bot"] in can_stop and f["bot"] not in offered:
            offered.add(f["bot"])
            block["accessory"] = button(f"Stop {names.get(f['bot'], f['bot'])}"[:75], "stop_bot", {"bot": f["bot"], "demo": demo}, "danger",
                                        f"This stops *{name}* now. Starting it again needs the passcode at the PC.")
        blocks += [{"type": "divider"}, block]
    extra = [f"{len(findings) - SHOW} more are in the full report."] if len(findings) > SHOW else []
    extra += ["⚠️ These did not reach the SIEM. It will retry on the next check."] if siem_problem else []
    blocks += [note(" ".join(extra))] if extra else []
    blocks.append({"type": "actions", "elements": [
        button("I'm on it", "take_it", {"numbers": [f["number"] for f in findings], "demo": demo}, "primary"),
        button("Show all bots", "show_bots", {"demo": demo})]})
    return {"text": title, "blocks": blocks}


def can_stop(master):
    paused = {b["id"] for b in master.bots() if (master.home / "paused" / b["id"]).exists()}
    return [b["id"] for b in master.bots() if (b["id"] in controls.PAUSE or b["log"].get("kind") == "events") and b["id"] not in paused]


DEMO_BOTS = {"invoice-bot": "Invoice Bot", "helpdesk-bot": "Helpdesk Bot", "definitely-not-a-bot": "definitely-not-a-bot"}


def demo_message():
    found = [rules.finding("unlisted_destination", "invoice-bot", "critical", "'send_email' went to an address at example.com at 02:13."),
             rules.finding("package_altered", "helpdesk-bot", "critical", "The installed code of requests was edited after it was installed."),
             rules.finding("unknown_bot", "definitely-not-a-bot", "high", "It's writing logs but isn't in bots.json.")]
    return message([{**f, "number": n} for n, f in enumerate(found, 101)], DEMO_BOTS, ["invoice-bot", "helpdesk-bot"], demo=True)


def bots_text(master):
    worst = {}
    for f in master.open():
        worst.setdefault(f["bot"], f["severity"])  # already sorted, worst first
    lines = []
    for b in master.bots():
        level = worst.get(b["id"])
        icon = "⏸️" if (master.home / "paused" / b["id"]).exists() else ICON.get(level, "🟠" if level == "medium" else "🟢")
        state = "stopped" if icon == "⏸️" else f"worst finding is {level}" if level else "healthy"
        lines.append(f"{icon} *{safe(b['name'])}*: {state}")
    return "\n".join(lines)


def stop(master, bot_id, who):
    """Stops a bot for real. Returns (worked, what to say)."""
    b = next((b for b in master.bots() if b["id"] == bot_id), None)
    if not b or bot_id not in can_stop(master):
        return False, "That bot is already stopped, or it can't be stopped from here."
    worked, said = controls.pause(master.home, b, who)
    master.note(bot_id, "pause", who, worked)
    master.save()
    return worked, said


class Clicks:
    """What each button does. Kept apart from slack_bolt so it can be tested."""
    def __init__(self, home, people):
        self.home, self.people = home, people

    def ok(self, web, body):
        """Only people on the list get past here. Anyone else is refused and reported."""
        user, channel = body["user"]["id"], body["channel"]["id"]
        if user in self.people:
            return True
        web.chat_postEphemeral(channel=channel, user=user, text="You aren't on the list of people who can control the bots. This try was recorded.")
        try:
            with guard.one_at_a_time(self.home):
                m = engine.Master(self.home)
                m.state.setdefault("denied", []).append({"user": user, "at": engine.stamp(), "tried": body["actions"][0]["action_id"]})
                m.save()
        except guard.Busy:
            pass
        return False

    def reply(self, web, body, text):
        web.chat_postMessage(channel=body["channel"]["id"], thread_ts=body["message"]["ts"], text=text, unfurl_links=False)

    def redraw(self, web, body, blocks):
        web.chat_update(channel=body["channel"]["id"], ts=body["message"]["ts"], text=body["message"].get("text", "Bot alert"), blocks=blocks)

    def take_it(self, web, body):
        if not self.ok(web, body):
            return
        user, value = body["user"]["id"], json.loads(body["actions"][0]["value"])
        if not value["demo"]:
            with guard.one_at_a_time(self.home):
                m = engine.Master(self.home)
                for f in m.open():
                    if f["number"] in value["numbers"]:
                        f["taken_by"] = f"Slack {user}"
                m.note("master-of-puppets", "take alert " + ", ".join(f"#{n}" for n in value["numbers"]), f"Slack {user}", True)
                m.save()
        blocks = body["message"]["blocks"]
        for b in blocks:
            if b["type"] == "actions":
                b["elements"] = [e for e in b["elements"] if e["action_id"] != "take_it"]
        self.redraw(web, body, blocks[:-1] + [note(f"👀 <@{user}> is on it."), blocks[-1]])
        self.reply(web, body, f"<@{user}> is looking into this. Closing a finding needs the passcode and a reason at the PC.")

    def stop_bot(self, web, body):
        if not self.ok(web, body):
            return
        user, value = body["user"]["id"], json.loads(body["actions"][0]["value"])
        if value["demo"]:
            worked, said = True, "In a real alert, its schedule would be off and its process stopped by now."
            name = DEMO_BOTS.get(value["bot"], "That bot")
        else:
            with guard.one_at_a_time(self.home):
                m = engine.Master(self.home)
                name = next((b["name"] for b in m.bots() if b["id"] == value["bot"]), "That bot")
                worked, said = stop(m, value["bot"], f"Slack {user}")
        if worked:
            blocks = body["message"]["blocks"]
            for b in blocks:
                pressed = b.get("accessory") or {}
                if pressed.get("action_id") == "stop_bot" and json.loads(pressed["value"])["bot"] == value["bot"]:
                    del b["accessory"]
                    b["text"]["text"] = (b["text"]["text"] + f"\n🛑 *Stopped by <@{user}>*")[:3000]
            self.redraw(web, body, blocks)
        self.reply(web, body, (f"🛑 <@{user}> stopped *{safe(name)}*. " if worked else f"⚠️ *{safe(name)}* may still be running. ") + safe(said)
                   + (" Starting it again needs the passcode at the PC." if worked else ""))

    def show_bots(self, web, body):
        if not self.ok(web, body):
            return
        demo = json.loads(body["actions"][0]["value"])["demo"]
        text = ("🚨 *Invoice Bot*: worst finding is critical\n🚨 *Helpdesk Bot*: worst finding is critical\n🟢 *Calendar Bot*: healthy\n"
                "🟢 *Report Bot*: healthy\n_Demo. These bots are made up._") if demo else bots_text(engine.Master(self.home))
        web.chat_postEphemeral(channel=body["channel"]["id"], user=body["user"]["id"], text=text or "No bots are set up yet.")


def only_one():
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", PORT))
        return lock
    except OSError:
        lock.close()
        return None


def listen(home, settings):
    from slack_bolt import App
    from slack_bolt.adapter.socket_mode import SocketModeHandler
    app, clicks = App(token=settings["SLACK_BOT_TOKEN"]), Clicks(home, allowed(settings))

    def handle(act):
        def handler(ack, body, client):  # slack_bolt matches these names, so nothing can be added here
            ack()  # Slack needs an answer within three seconds, so this comes first
            channel, user = body["channel"]["id"], body["user"]["id"]
            try:
                act(client, body)
            except guard.Busy:
                client.chat_postEphemeral(channel=channel, user=user, text="A check is running. Try again in a minute.")
            except Exception as e:  # say something went wrong, without details that could hold a key
                print(f"A click failed: {type(e).__name__}")
                client.chat_postEphemeral(channel=channel, user=user, text="That didn't work. If a bot needs to stop now, use Manage bots at the PC.")
        return handler
    for name in ("take_it", "stop_bot", "show_bots"):
        app.action(name)(handle(getattr(clicks, name)))
    SocketModeHandler(app, settings["SLACK_APP_TOKEN"]).start()
