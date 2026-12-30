import argparse
import datetime as dt
import getpass
import re
import subprocess
import sys
import webbrowser
from pathlib import Path

from . import controls, demo, engine, guard, report, send, slackbot
from .engine import Master


def settings():
    path, out = Path(".env"), {}
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def run_check(master, now=None, is_demo=False):
    now = now or dt.datetime.now()
    bots, stats = master.check(now)
    master.save()
    out = master.home / "output" / "report.html"
    out.parent.mkdir(parents=True, exist_ok=True)

    closed = [f for f in master.state["findings"].values() if f["status"] != "open"]
    out.write_text(report.page(bots, stats, master.open(), closed, now, is_demo, master.state["controls"]), encoding="utf-8")
    print(f"Checked {len(bots)} bots.")
    for f in master.open():
        print(f"  #{f['number']} {f['severity'].upper():8} {f['bot']}: {f['title']}. {f['detail']}")
    return bots, stats, out


def show(path, a):
    print(f"Report: {path.resolve()}")
    if not a.quiet:
        webbrowser.open(path.resolve().as_uri())


def cmd_demo(a):
    demo.build("demo")
    m = Master("demo", online=False)
    m.approve_code({"id": engine.MASTER}, "Demo")
    for b in m.bots():
        if b.get("code"):
            m.approve_code(b, "Demo")
    demo.tamper("demo")
    bots, stats, out = run_check(m, is_demo=True)
    names = {engine.MASTER: "Master of Puppets", **{b["id"]: b["name"] for b in bots}}
    loud = [f for f in m.open() if f["severity"] in send.LOUD]
    engine.save(m.home / "output" / "slack-message.json", send.slack_message(loud, names))
    engine.save(m.home / "output" / "datadog-logs.json", send.siem_rows(m.open(), stats))
    print("Nothing was sent. The Slack and Datadog messages are in demo/output.")
    show(out, a)


def cmd_check(a):
    try:
        with guard.one_at_a_time(".", wait=60):
            check_and_send(a)
    except guard.Busy:
        sys.exit("Something else is using Master of Puppets. This check was skipped.")


def check_and_send(a):
    m, env = Master(), settings()
    m.slack = bool(env.get("SLACK_APP_TOKEN"))
    bots, stats, out = run_check(m)
    notes = send.deliver(m, stats, env, {engine.MASTER: "Master of Puppets", **{b["id"]: b["name"] for b in bots}})
    print("\n".join(notes))
    show(out, a)
    if any("failed" in n for n in notes):
        sys.exit(1)


def ask(label, old=""):
    value = input(f"{label}{' (Enter keeps what you have)' if old else ' (Enter to skip)'}: ").strip().strip('"')
    return value or old


def clipboard():
    done = controls.powershell("Get-Clipboard -Raw") if controls.on_windows() else None
    return done.stdout.strip() if done and not done.returncode else ""


def ask_key(label, old="", starts=""):
    """Keys stay off the screen, so a screenshot can't leak them. Says how much arrived, so a failed paste is obvious."""
    while True:
        value = getpass.getpass(f"{label}{' (Enter keeps what you have)' if old else ' (Enter to skip)'}: ")
        if "\x16" in value:  # a hidden prompt gets Ctrl+V as a character instead of a paste
            value = clipboard()
        value = value.strip().strip('"')
        if not value:
            print("  Keeping the one you have." if old else "  Nothing entered.")
            return old
        if value.startswith(starts):
            print(f"  Got it, {len(value)} characters.")
            return value
        print(f"  That didn't start with {starts}, so it wasn't used. Copy it again, then press Ctrl+V or right-click to paste.")


def unlock(m):
    """Every change needs the passcode, so an open laptop isn't enough."""
    if not m.state.get("passcode"):
        sys.exit("Run setup first, so this has a passcode.")
    ok, why = guard.check_passcode(m.state, getpass.getpass("Passcode: "))
    m.save()
    if not ok:
        sys.exit(why)


SIGNS = {"threat-bot": ("threatbot/__init__.py", ".env"), "evidence-bot": ("evidencebot/__init__.py",),
         "ir-paperwork-bot": ("store.py", "workflow.py", ".env")}


def guess(bot_id):
    """The newest folder that looks like this bot, in the usual places."""
    signs, found = SIGNS.get(bot_id), []
    for place in ("Downloads", "Desktop", "Documents", "OneDrive/Desktop", "OneDrive/Documents") if signs else ():
        for depth in ("*", "*/*"):
            try:
                found += [p for p in (Path.home() / place).glob(depth) if p.is_dir() and all((p / s).exists() for s in signs)]
            except OSError:
                pass
    return str(max(found, key=lambda p: (p / signs[0]).stat().st_mtime)) if found else ""


def ask_time(old):
    value = ask("What time does its morning alert post, such as 07:30", old) or "07:30"
    if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", value):
        sys.exit("Use 24-hour time, such as 07:30. Nothing was saved.")
    return value


def cmd_setup(_):
    print("Keys and the passcode stay hidden when you paste or type them. Nothing appears, and that's normal.\n")
    m, env = Master(), settings()
    local = m.local
    if m.state.get("passcode"):
        unlock(m)
    else:
        code = getpass.getpass("Choose a passcode, 8 characters or more. You'll need it to change anything: ")
        if code != getpass.getpass("Type it again: "):
            sys.exit("Those didn't match. Nothing was saved.")
        try:
            guard.set_passcode(m.state, code)
        except ValueError as e:
            sys.exit(str(e))
    for b in m.bots():
        mine = local.setdefault(b["id"], {})
        log, kind = mine.setdefault("log", {}), b["log"].get("kind")
        print(f"--- {b['name']} ---")
        if kind in ("daily", "cases", "incidents"):
            old = mine.get("code", "")
            if not old and (old := guess(b["id"])):
                print(f"I found it here: {old}")
            code = ask("Folder where this bot lives", old)
            if code and not Path(code).is_dir():
                sys.exit("That folder doesn't exist. Nothing was saved.")
            if code:
                mine["code"] = code
                log["path"] = str(Path(code) / {"daily": "output/daily-log.txt", "cases": "cases", "incidents": "incidents.db"}[kind])
                if kind == "daily":
                    mine["runs"] = {"days": [0, 1, 2, 3, 4], "at": ask_time(mine.get("runs", {}).get("at", ""))}
        elif kind == "sheet":
            folder = ask("Folder with audit.csv and approvals.csv", str(Path(log["path"]).parent) if log.get("path") else "")
            if folder:
                log["path"], log["approvals"] = str(Path(folder) / "audit.csv"), str(Path(folder) / "approvals.csv")
        else:
            log["path"] = str((m.home / "logs" / f"{b['id']}.jsonl").resolve())
            code = ask("Folder where its code lives", mine.get("code", ""))
            if code:
                mine["code"] = code
        if b.get("needs_approval"):
            ids = ask("IDs of the people allowed to approve, separated by commas", ",".join(mine.get("approvers", [])))
            mine["approvers"] = [x for x in re.split(r"[,\s]+", ids) if x]
    print("--- Alerts ---")
    env["DD_API_KEY"] = ask_key("Datadog API key", env.get("DD_API_KEY", ""))
    if env["DD_API_KEY"]:
        env["DD_SITE"] = ask("Datadog site, like us5.datadoghq.com", env.get("DD_SITE", "")) or "datadoghq.com"
        env["DD_SITE"] = re.sub(r"^https?://|/.*$", "", env["DD_SITE"]).removeprefix("app.")
        if not re.fullmatch(r"([a-z0-9]+\.)?(datadoghq\.(com|eu)|ddog-gov\.com)", env["DD_SITE"]):
            sys.exit("That isn't a Datadog site. Nothing was saved.")
    m.save()
    save_settings(env)
    print("\nSaved on this computer. Next, 7 - Set up Slack connects your alert channel.")
    m = Master()
    m.approve_code({"id": engine.MASTER}, "Setup")
    for b in m.bots():
        if b.get("code") and input(f"Approve {b['name']}'s code as it is now? (y/n): ").strip().lower() == "y":
            print(f"Approved {m.approve_code(b, input('Your name: ').strip())} files.")
    m.save()


def save_settings(env):
    Path(".env").touch()
    guard.private(".env")  # before the keys go in
    Path(".env").write_text("".join(f"{k}={v}\n" for k, v in env.items() if v), encoding="utf-8")


FORM = [("SLACK_BOT_TOKEN", "Bot token. Starts with xoxb-"), ("SLACK_APP_TOKEN", "App token. Starts with xapp-"),
        ("SLACK_CHANNEL", "Channel ID. Starts with C, at the bottom of the channel's About tab"),
        ("SLACK_ALLOWED", "Member IDs of people who can use the buttons. Start with U, separated by commas")]


def fill_in(env):
    """A form in Notepad, where pasting just works. The file is private, and deleted as soon as it's read."""
    form = Path("slack-form.txt")
    form.touch()
    guard.private(form)
    form.write_text("Paste each value after the = sign, press Ctrl+S, then close Notepad.\n\n"
                    + "\n\n".join(f"{hint}\n{name}={env.get(name, '')}" for name, hint in FORM) + "\n", encoding="utf-8")
    try:
        if controls.on_windows():
            subprocess.Popen(["notepad", str(form)])
        else:
            print(f"Fill in {form.resolve()}")
        input("A form opened in Notepad. Fill it in, press Ctrl+S, close it, then press Enter here. ")
        text = form.read_text(encoding="utf-8-sig", errors="replace")
    finally:
        form.unlink(missing_ok=True)
    out = {name: "" for name, _ in FORM}
    for line in text.splitlines():
        name, eq, value = line.partition("=")
        if eq and name.strip() in out:
            out[name.strip()] = value.strip().strip("\"'")
    return out


def cmd_connect(_):
    """Connects the Slack app. Nothing is saved unless Slack accepts every value."""
    m, env = Master(), settings()
    unlock(m)
    new = {**env, **fill_in(env)}
    if not new["SLACK_BOT_TOKEN"].startswith("xoxb-") or not new["SLACK_APP_TOKEN"].startswith("xapp-"):
        sys.exit("It needs both tokens. Nothing was saved.")
    if not re.fullmatch(r"[CG][A-Z0-9]{6,}", new["SLACK_CHANNEL"]):
        sys.exit("The channel ID starts with C. It's at the bottom of the channel's About tab. Nothing was saved.")
    if not slackbot.allowed(new):
        sys.exit("Add at least one member ID, such as yours. It starts with U. Nothing was saved.")
    try:
        slackbot.call(new["SLACK_APP_TOKEN"], "apps.connections.open")
        slackbot.call(new["SLACK_BOT_TOKEN"], "chat.postMessage", channel=new["SLACK_CHANNEL"],
                      text="Master of Puppets is connected. High and Critical alerts will show up here.")
    except RuntimeError as e:
        hint = " In the channel, type /invite and pick Master of Puppets, then try again." if "not_in_channel" in str(e) else ""
        sys.exit(f"{e}.{hint} Nothing was saved.")
    new.pop("SLACK_WEBHOOK_URL", None)
    save_settings(new)
    print("\nConnected. Check the channel for a message. Next, 8 - Turn on Slack buttons.")


def cmd_listen(_):
    env = settings()
    if not all(env.get(k) for k in ("SLACK_BOT_TOKEN", "SLACK_APP_TOKEN")) or not slackbot.allowed(env):
        sys.exit("Run 7 - Set up Slack first.")
    lock = slackbot.only_one()
    if not lock:
        sys.exit("The buttons are already on in another window.")
    print("The Slack buttons are on. Leave this window open. Press Ctrl+C to stop.")
    try:
        slackbot.listen(".", env)
    except KeyboardInterrupt:
        print("Stopped.")


def cmd_slack_demo(_):
    env = settings()
    if not env.get("SLACK_BOT_TOKEN"):
        sys.exit("Run 7 - Set up Slack first.")
    try:
        slackbot.call(env["SLACK_BOT_TOKEN"], "chat.postMessage", channel=env["SLACK_CHANNEL"], **slackbot.demo_message())
    except RuntimeError as e:
        sys.exit(f"{e}.")
    print("Posted. The bots in it are made up, and the buttons won't stop anything real.")


def cmd_test_alert(_):
    env = settings()
    fake = {"severity": "critical", "bot": "test", "number": 0, "title": "This is a test", "detail": "No bot did anything.",
            "next_step": "Nothing. Your alerts work.", "status": "open", "rule": "test", "first_seen": dt.datetime.now().isoformat()}
    for name, key, go in (("Datadog", "DD_API_KEY", lambda: send.to_datadog([fake], {}, env["DD_API_KEY"], env["DD_SITE"])),
                          ("Slack", "SLACK_BOT_TOKEN", lambda: slackbot.call(env["SLACK_BOT_TOKEN"], "chat.postMessage", channel=env["SLACK_CHANNEL"], **slackbot.message([fake], {})))):
        if not env.get(key):
            print(f"{name}: not connected.")
            continue
        try:
            go()
            print(f"{name}: sent.")
        except RuntimeError as e:
            print(f"{name}: failed, {e}.")


def find(m, bot_id):
    b = next((b for b in m.bots() if b["id"] == bot_id), None)
    if not b:
        sys.exit(f"No bot called {bot_id}. Choose from: {', '.join(b['id'] for b in m.bots())}")
    return b


def cmd_manage(a):
    try:
        with guard.one_at_a_time("."):
            manage()
    except guard.Busy:
        sys.exit("A check is running. Try again in a minute.")


def manage():
    m = Master()
    unlock(m)
    print("1  Close a finding\n2  Approve a bot's new code\n3  Pause a bot\n4  Resume a bot\n5  Start a bot")
    choice = input("Pick a number: ").strip()
    if choice == "1":
        for f in m.open():
            print(f"  #{f['number']} {f['severity']}: {f['bot']}, {f['title']}")
        number, who, why = input("Finding number: ").strip("# "), input("Your name: ").strip(), input("What did you find? ").strip()
        if not (number.isdigit() and who and why):
            sys.exit("It needs a number, a name and a reason. Nothing changed.")
        try:
            m.close(int(number), who, why)
        except ValueError as e:
            sys.exit(str(e))
        m.save()
        print("Closed. Datadog gets your name and reason on the next check.")
    elif choice in ("2", "3", "4", "5"):
        everyone = [x["id"] for x in m.bots()] + ([engine.MASTER] if choice == "2" else [])
        picked = input(f"Which bot ({', '.join(everyone)}): ").strip()
        b = {"id": engine.MASTER, "name": "Master of Puppets", "code": "."} if choice == "2" and picked == engine.MASTER else find(m, picked)
        flag = Path("paused") / b["id"]
        if choice == "2":
            if not b.get("code"):
                sys.exit("Run setup first, so I know where its code is.")
            who = input("Did you review the changes? Type your name to approve: ").strip()
            if not who:
                sys.exit("Nothing changed.")
            print(f"Approved {m.approve_code(b, who)} files.")
            m.save()
            return
        who = input("Your name, for the record: ").strip()
        if not who:
            sys.exit("It needs a name. Nothing changed.")
        if choice == "3":
            worked, said = controls.pause(m.home, b, who)
        elif choice == "4":
            worked, said = controls.change(controls.RESUME, b["id"])
            flag.unlink(missing_ok=True)
            if b.get("code"):
                (Path(b["code"]) / "PAUSED").unlink(missing_ok=True)
        elif flag.exists():
            sys.exit(f"{b['name']} is paused. Resume it first.")
        else:
            worked, said = controls.start(b)
        m.note(b["id"], {"3": "pause", "4": "resume", "5": "start"}[choice], who, worked)
        m.save()
        print(("Done. " if worked else "That didn't fully work. ") + said)


def cmd_schedule(_):
    if not controls.on_windows():
        sys.exit("This uses Windows Task Scheduler. On other systems, use cron to run: python -m puppetmaster check --quiet")
    done = controls.every_hour(Path.cwd())
    if done.returncode:
        sys.exit(f"Windows didn't accept the schedule:\n{done.stderr.strip()[:600]}")
    print("On. It checks every hour while this PC is on and you're signed in. A window opens briefly each time.")
    print("Don't move or rename this folder, or the schedule can't find it.")


def main():
    p = argparse.ArgumentParser(prog="puppetmaster")
    p.add_argument("command", choices=["demo", "setup", "test-alert", "check", "schedule", "manage", "connect", "listen", "slack-demo"])
    p.add_argument("--quiet", action="store_true", help="don't open the report")
    a = p.parse_args()
    {"demo": cmd_demo, "setup": cmd_setup, "test-alert": cmd_test_alert, "check": cmd_check, "schedule": cmd_schedule, "manage": cmd_manage,
     "connect": cmd_connect, "listen": cmd_listen, "slack-demo": cmd_slack_demo}[a.command](a)


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    main()
