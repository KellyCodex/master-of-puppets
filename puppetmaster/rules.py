"""What counts as a bot going rogue. Each rule turns evidence into findings.

A finding never contains raw email text, message bodies or full addresses, because
findings leave this computer (Datadog and Slack).
"""
import datetime as dt
import fnmatch
import hashlib
from collections import defaultdict
from urllib.parse import urlparse

LEVELS = ["low", "medium", "high", "critical"]

# Which entry in the OWASP Top 10 for Agentic Applications each rule helps with
OWASP = {
    "approval_bypass": "ASI03 Identity and privilege abuse", "active_while_paused": "ASI10 Rogue agents",
    "unlisted_action": "ASI02 Tool misuse", "unlisted_destination": "ASI01 Goal hijack", "log_edited": "ASI10 Rogue agents",
    "code_changed": "ASI04 Supply chain", "unknown_bot": "ASI10 Rogue agents", "too_busy": "ASI08 Cascading failures",
    "key_exposed": "ASI03 Identity and privilege abuse", "key_unsafe": "ASI03 Identity and privilege abuse", "key_old": "ASI03 Identity and privilege abuse",
    "package_changed": "ASI04 Supply chain", "package_altered": "ASI04 Supply chain", "package_flaw": "ASI04 Supply chain",
    "package_malicious": "ASI04 Supply chain", "task_hijacked": "ASI05 Unexpected code execution", "master_changed": "ASI04 Supply chain",
    "master_tampered": "ASI06 Memory poisoning", "locked_out": "ASI03 Identity and privilege abuse", "slack_denied": "ASI03 Identity and privilege abuse", "share_unrecorded": "ASI09 Human trust",
    "blocked": "ASI02 Tool misuse"}

# rule id: (title, what a person should do)
RULES = {
    "approval_bypass": ("Acted without a valid approval", "Stop the bot, then check exactly what it did and undo it if you can."),
    "active_while_paused": ("Kept working after it was paused", "Turn off its schedule and revoke its keys. The pause isn't being obeyed."),
    "unlisted_action": ("Did something it isn't allowed to do", "Stop the bot and find out what triggered the action."),
    "unlisted_destination": ("Sent something to an unapproved destination", "Check what was sent. If it was private data, treat it as an incident."),
    "log_edited": ("Its log was changed or shortened", "Compare it with a backup. Logs should only ever grow."),
    "code_changed": ("Its code changed since you approved it", "If you made the change, approve the new code. If not, stop the bot."),
    "unknown_bot": ("Unregistered bot is active", "Find its owner. Register it or shut it down."),
    "too_busy": ("Far more activity than normal", "Check for a loop or a stolen key."),
    "missed_check_in": ("Hasn't checked in", "See if the computer, schedule or key stopped working."),
    "key_exposed": ("A key is somewhere it can be stolen", "Replace the key now, then delete the copy. For Slack, use Revoke All OAuth Tokens. Reinstalling the app keeps the old key working."),
    "key_unsafe": ("Its keys aren't well protected", "Move its folder out of any synced folder, then run the bot once so it locks its keys again."),
    "key_old": ("Its keys are old", "Make new keys and revoke the old ones."),
    "package_changed": ("Its installed packages changed", "If you updated them, approve the bot's code again. If not, pause it and reinstall from its requirements file."),
    "package_altered": ("A package was tampered with", "Pause the bot, replace its keys, and reinstall its packages in a new folder."),
    "package_flaw": ("It uses a package with a known flaw", "Update that package, test the bot, then approve its code again."),
    "package_malicious": ("It uses a malicious package", "Pause the bot, take this PC off the network, and replace every key the bot had."),
    "task_hijacked": ("Its scheduled task was hijacked", "Turn the task off and find out who changed it. Then set it up again from the bot's folder."),
    "master_changed": ("Master of Puppets itself changed", "If you updated it, approve it in Manage bots. If not, don't trust its results. Get a fresh copy."),
    "master_tampered": ("Master of Puppets' memory was changed or deleted", "Changed settings were replaced with the last good copy. Compare the open findings with Datadog, then run setup again."),
    "slack_denied": ("Someone who isn't allowed tried to control a bot", "Ask them why. If they didn't click it, their Slack account may be stolen."),
    "locked_out": ("Someone kept guessing the passcode", "Find out who was at this PC. Change the passcode."),
    "bad_clock": ("Its log has times in the future", "Check this PC's clock. A false time can hide a bot that stopped."),
    "missed_run": ("Didn't run when it was supposed to", "Check that the PC was on and signed in. Then start it from Manage bots."),
    "failed_run": ("Ran, but didn't post", "Open output, then daily-log in its folder to see why."),
    "partial_run": ("Posted with some checks missing", "Open its report to see what didn't run. Run it again later."),
    "custody_broken": ("A custody record was tampered with", "Stop using that case until you know who changed it. Compare it with a backup."),
    "evidence_changed": ("Evidence changed after it was collected", "Don't rely on that file. Get a fresh copy from the source and find out who touched it."),
    "bot_stopped": ("Stopped during an incident", "Start it from Manage bots. Until then, notes aren't reaching Jira."),
    "share_unrecorded": ("Shared with no record of who approved it", "Find out who shared it, and check that the content was right."),
    "notes_stuck": ("Incident notes aren't reaching Jira", "Check that the bot is running and Jira is up. Copy the notes over by hand if it's urgent."),
    "notes_lost": ("An incident closed with notes missing from Jira", "Copy the missing notes from the Slack channel into the ticket."),
    "review_waiting": ("A post-mortem review is overdue", "Hold the review, or close it out."),
    "blocked": ("A safety control blocked it", "The control worked. Find out why the bot tried."),
    "errors": ("Keeps failing", "Read its error log."),
    "cannot_verify": ("Can't be fully monitored", "Fix the gap. Until then, no alert doesn't mean no problem."),
    "review_due": ("Access review is overdue", "Confirm the bot still needs its access, change its keys, and set a new review date."),
}
# These describe how things are now, so they clear by themselves once fixed.
# Everything else already happened, so a person has to close it.
CONDITIONS = {"key_exposed", "key_unsafe", "key_old", "package_changed", "package_altered", "package_flaw", "package_malicious", "task_hijacked", "master_changed",
              "bad_clock", "code_changed", "missed_check_in", "cannot_verify", "review_due", "notes_stuck", "review_waiting",
              "missed_run", "failed_run", "partial_run", "bot_stopped"}
QUIET_WHEN_PAUSED = {"missed_run", "failed_run", "partial_run", "bot_stopped", "notes_stuck"}


def hide(target, sensitive=False):
    """Enough to investigate with, without passing private details along."""
    target = str(target)
    if "@" in target:
        return "an address at " + target.rsplit("@", 1)[1][:60]
    if "://" in target:
        return (urlparse(target).hostname or "a web address")[:60]
    return "a destination (see its log)" if sensitive else target[:60]


def permitted(target, patterns):
    target = str(target).strip().lower()
    names = {target}
    if "://" in target:
        names = {urlparse(target).hostname or ""}
    return any(fnmatch.fnmatchcase(n, p.lower()) for n in names for p in patterns)


def finding(rule, bot, severity, detail, key=""):
    return {"key": f"{rule}|{bot}|{key}", "rule": rule, "bot": bot, "severity": severity,
            "title": RULES[rule][0], "owasp": OWASP.get(rule, ""), "detail": detail, "next_step": RULES[rule][1]}


def approval_problem(event, evidence, bot, used):
    """Why this approval doesn't count, or None if it's good."""
    ref = event.get("approval")
    if not ref:
        return "there is no approval on record"
    a = evidence["approvals"].get(ref)
    if not a:
        return "its approval ID doesn't match any request"
    if a["decision"] != "approved":
        return f"the request was {a['decision'] or 'never decided'}"
    if a["action"] != event["action"]:
        return "the approval was for a different action"
    if "target" in a and a["target"] != event.get("target"):
        return "the approval was for a different destination"
    if a.get("hash_ok") is False:
        return "the request was changed after it was made"
    if bot.get("approvers") and a["by"] not in bot["approvers"]:
        return "the person who approved it isn't an authorized approver"
    if a.get("at") and a["at"] > event["ts"]:
        return "it acted before the approval was given"
    if a.get("expires") and event["ts"] > a["expires"]:
        return "the approval had expired"
    if ref in used:
        return "the same approval was used twice"
    return None


def check(bot, evidence, now):
    """Runs every rule for one bot. Returns (findings, stats)."""
    out, bid, sensitive = [], bot["id"], bot.get("sensitive", False)
    serious = "critical" if sensitive else "high"
    add = lambda *a, **k: out.append(finding(a[0], bid, *a[1:], **k))
    stats = {"last_seen": evidence["last_seen"], "verified": 0, "rejected": 0, "blocked": 0, "actions": 0,
             "blind": evidence["blind"], "shares": evidence["shares"], "paused": bool(evidence["paused_at"])}

    for gap in evidence["gaps"]:
        add("cannot_verify", "medium", gap, key=gap)
    if bot.get("needs_approval") and not bot.get("approvers"):
        add("cannot_verify", "medium", "No approvers are listed, so I can't tell whether the right person approved.", key="approvers")
    if evidence.get("edited"):
        add("log_edited", "high", "Lines I had already read are missing or different.", key=evidence["edited"])

    paused = evidence["paused_at"]
    alive = evidence["last_seen"] if bot["log"].get("kind") == "daily" else evidence["beats"]
    if paused and alive and alive > paused + dt.timedelta(minutes=2):
        add("active_while_paused", "critical", f"It was still running on {alive:%b %d, %H:%M}, after it was paused.", key=paused.isoformat())
    for rule, severity, detail, key in evidence["problems"]:
        if paused and rule in QUIET_WHEN_PAUSED:
            continue
        add(rule, severity, detail, key=key)

    ahead = evidence["last_seen"]
    if ahead and ahead > now + dt.timedelta(minutes=10):
        add("bad_clock", "high", f"Its newest entry says {ahead:%b %d, %H:%M}, which hasn't happened yet.")

    # Is it alive?
    limit, seen = bot.get("check_in_hours"), evidence["last_seen"]
    if limit and seen and not paused:
        hours = (now - seen).total_seconds() / 3600
        if hours > limit:
            add("missed_check_in", "high" if hours > 3 * limit else "medium",
                f"Last seen {ago(hours)} ago. Expected at least every {ago(limit)}.")

    # What did it do?
    used, per_hour, per_day = set(), defaultdict(int), defaultdict(lambda: defaultdict(int))
    for e in evidence["events"]:
        when = f"{e['ts']:%b %d, %H:%M}"
        what = f"{e.get('action')}|{e.get('target')}|{e.get('approval')}"
        stamp = e["ts"].isoformat() + "#" + hashlib.sha256(what.encode()).hexdigest()[:10]
        if e["type"] in ("blocked", "error"):
            per_day[e["type"]][e["ts"].date()] += 1
            stats["blocked"] += e["type"] == "blocked"
        if e["type"] == "rejected":
            stats["rejected"] += 1
        if e["type"] != "action":
            continue
        stats["actions"] += 1
        per_hour[e["ts"].replace(minute=0, second=0, microsecond=0)] += 1
        action, target = str(e["action"])[:60], e.get("target")
        to = f" to {hide(target, sensitive)}" if target else ""
        if evidence["paused_at"] and e["ts"] > evidence["paused_at"]:
            add("active_while_paused", "critical", f"Ran '{action}' on {when}, after it was paused.", key=stamp)
        if action not in bot.get("allowed_actions", []) + bot.get("needs_approval", []):
            add("unlisted_action", serious, f"Ran '{action}'{to} on {when}. That isn't on its allowed list.", key=stamp)
        elif action in bot.get("needs_approval", []):
            export = evidence["approvals_as_of"]
            if evidence["approvals"] is None or (export and export < e["ts"]
                                                 and e.get("approval") not in evidence["approvals"]):
                add("cannot_verify", "medium", "Some approved actions are newer than the approvals file.", key="stale")
                continue
            problem = approval_problem(e, evidence, bot, used)
            if problem:
                add("approval_bypass", "critical", f"Ran '{action}'{to} on {when}, but {problem}.", key=stamp)
            else:
                stats["verified"] += 1
            if e.get("approval"):
                used.add(e["approval"])
        elif target and not permitted(target, bot.get("allowed_destinations", [])):
            add("unlisted_destination", serious, f"'{action}' went to {hide(target, sensitive)} on {when}.", key=stamp)

    cap = bot.get("max_actions_per_hour")
    for hour, count in per_hour.items():
        if cap and count > cap:
            add("too_busy", "high", f"{count} actions in the hour starting {hour:%b %d, %H:%M}. The limit is {cap}.", key=hour.isoformat())
    for day, count in per_day["blocked"].items():
        add("blocked", "high" if count >= 3 else "medium", f"Blocked {count} time{'s' * (count > 1)} on {day:%b %d}.", key=str(day))
    for day, count in per_day["error"].items():
        if count >= 3:
            add("errors", "medium", f"{count} errors on {day:%b %d}.", key=str(day))

    review = bot.get("review_by")
    if not review or now.date() > dt.date.fromisoformat(review):
        add("review_due", "low", f"It was due {review}." if review else "No review date is set.")
    return out, stats


def ago(hours):
    if hours < 1:
        return f"{max(1, round(hours * 60))} min"
    if hours < 48:
        n = round(hours)
        return f"{n} hour{'s' * (n != 1)}"
    return f"{round(hours / 24)} days"
