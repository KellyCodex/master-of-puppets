"""Everything goes to Datadog. Only High and Critical go to Slack."""
import json
import urllib.error
import urllib.request

from . import guard

LOUD = ("high", "critical")
STATUS = {"low": "info", "medium": "warn", "high": "error", "critical": "critical"}
ICON = {"critical": "🚨", "high": "🔴"}
SHOW = 8


def post(url, body, headers=None):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **(headers or {})})
    try:
        with guard.direct.open(req, timeout=20) as r:
            r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"it answered with error {e.code}") from None  # never show the URL, it can hold a key
    except (urllib.error.URLError, OSError):
        raise RuntimeError("it couldn't be reached") from None


def siem_rows(findings, stats, controls=(), digest="", still_open=None):
    rows = [{"event": "finding", "status": STATUS[f["severity"]] if f["status"] == "open" else "info",
             "message": f"{f['bot']}: {f['title']}. {f['detail']}",
             "severity": f["severity"], "rule": f["rule"], "owasp": f.get("owasp", ""), "bot": f["bot"], "finding": f["number"],
             "state": f["status"], "first_seen": f["first_seen"], "closed_by": f.get("closed_by", ""),
             "close_reason": f.get("reason", "")} for f in findings]
    rows += [{"event": "control", "status": "info", "message": f"{c['by']} chose {c['what']} for {c['bot']}", "bot": c["bot"],
              "action": c["what"], "by": c["by"], "worked": c["worked"], "at": c["at"]} for c in controls]
    rows.append({"event": "heartbeat", "status": "info", "message": "Master of Puppets finished a check", "bots": len(stats), "digest": digest, "open": still_open,
                 "approvals_verified": sum(s["verified"] for s in stats.values())})
    return [{"ddsource": "master-of-puppets", "service": "master-of-puppets", **r} for r in rows]


def to_datadog(findings, stats, key, site, controls=(), digest="", still_open=None):
    rows = siem_rows(findings, stats, controls, digest, still_open)
    for i in range(0, len(rows), 500):
        post(f"https://http-intake.logs.{site}/api/v2/logs", rows[i:i + 500], {"DD-API-KEY": key})


def safe(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_message(findings, names, siem_problem=None):
    worst = "Critical" if any(f["severity"] == "critical" for f in findings) else "High"
    many = f"{len(findings)} bot alerts" if len(findings) > 1 else "Bot alert"
    title = f"{many}, {'worst is ' if len(findings) > 1 else ''}{worst}"
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": f"{ICON[worst.lower()]} {title}"}}]
    for f in findings[:SHOW]:
        text = (f"{ICON[f['severity']]} *{f['severity'].title()} · {safe(names.get(f['bot'], f['bot']))}* (#{f['number']})\n"
                f"*{safe(f['title'])}.* {safe(f['detail'])}\n*Do now:* {safe(f['next_step'])}")
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
    notes = []
    if len(findings) > SHOW:
        notes.append(f"{len(findings) - SHOW} more are in the full report.")
    if siem_problem:
        notes.append("⚠️ These did not reach the SIEM. It will retry on the next check.")
    if notes:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": " ".join(notes)}]})
    return {"text": title, "blocks": blocks}


def deliver(master, stats, settings, names):
    """Datadog first, then Slack. Anything that fails is retried on the next check."""
    book, notes, siem_problem = master.state["findings"].values(), [], None
    waiting = [f for f in book if not f["siem"]]
    controls = [c for c in master.state["controls"] if not c["siem"]]
    if settings.get("DD_API_KEY"):
        try:
            to_datadog(waiting, stats, settings["DD_API_KEY"], settings.get("DD_SITE") or "datadoghq.com", controls,
                       master.digest(), len(master.open()))
            for f in waiting + controls:
                f["siem"] = True
            notes.append(f"Datadog: sent {len(waiting)} updates.")
        except RuntimeError as e:
            siem_problem = str(e)
            notes.append(f"Datadog: failed, {e}. Will retry.")
        master.save()  # before Slack, so a crash can't send these twice
    else:
        notes.append("Datadog: not connected.")
    loud = [f for f in master.open() if f["severity"] in LOUD and not f["slack"]]
    bot = settings.get("SLACK_BOT_TOKEN") and settings.get("SLACK_CHANNEL")
    if not settings.get("SLACK_WEBHOOK_URL") and not bot:
        notes.append(f"Slack: not connected. {len(loud)} High or Critical waiting.")
    elif loud:
        try:
            if bot:
                from . import slackbot
                slackbot.call(settings["SLACK_BOT_TOKEN"], "chat.postMessage", channel=settings["SLACK_CHANNEL"], unfurl_links=False,
                              **slackbot.message(loud, names, slackbot.can_stop(master), siem_problem))
            else:
                post(settings["SLACK_WEBHOOK_URL"], slack_message(loud, names, siem_problem))
            for f in loud:
                f["slack"] = True
            notes.append(f"Slack: sent {len(loud)} High or Critical.")
        except RuntimeError as e:
            notes.append(f"Slack: failed, {e}. Will retry.")
    else:
        notes.append("Slack: nothing new that's High or Critical.")
    master.save()
    return notes
