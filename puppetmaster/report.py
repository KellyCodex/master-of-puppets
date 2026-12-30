"""The dashboard and risk register, as one web page on this computer."""
import datetime as dt
from html import escape as h

from .rules import LEVELS, ago

CSS = """
:root{color-scheme:dark;--bg:#0a0a0c;--card:#141417;--ink:#f2f0ee;--soft:#a8a29e;--line:#2c2c32;--critical:#ff4d5e;--high:#ff9152;--medium:#e6bd55;--low:#a9b0bd;--good:#6fd09b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1120px;margin:auto;padding:32px 20px}h1{margin:0;font-size:30px;font-weight:800;border-left:6px solid #d3142a;padding-left:14px}h2{margin:36px 0 12px;font-size:20px}p{margin:4px 0}.soft{color:var(--soft)}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}table{border-collapse:collapse;width:100%;min-width:760px}
th,td{text-align:left;vertical-align:top;padding:12px 14px;border-bottom:1px solid var(--line)}tr:last-child td{border-bottom:0}th{font-size:14px;color:var(--soft)}
.critical,.high,.medium,.low,.good{font-weight:650;white-space:nowrap}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.good{color:var(--good)}
"""


def table(heads, rows):
    if not rows:
        return "<p class=soft>Nothing here.</p>"
    return ("<div class=wrap><table><tr>" + "".join(f"<th>{x}</th>" for x in heads) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table></div>")


def decisions(s):
    if s["shares"]:
        return f"{s['shares']} shared by a named person"
    return f"{s['verified']} approved, {s['rejected']} rejected" if s["verified"] or s["rejected"] else "None recorded"


def level(s, extra=""):
    return f"<span class={s}>{s.title()}</span>{extra}"


def control_status(risk, bot, findings, stats):
    """Honest about the difference between 'working' and 'nobody checked'."""
    mine = [f for f in findings if f["bot"] == bot["id"]]
    failed = [f for f in mine if f["rule"] in risk.get("fails_if", [])]
    if failed:
        return "<span class=critical>Failed</span><br>" + ", ".join(f"#{f['number']}" for f in failed)
    if not risk.get("fails_if"):
        return "<span class=low>Not monitored</span><br>Check by hand"
    gaps = [f for f in mine if f["rule"] == "cannot_verify" and (f["severity"] != "low" or "code_changed" in risk["fails_if"])]
    if gaps:
        return "<span class=medium>Can't verify</span><br>" + ", ".join(f"#{f['number']}" for f in gaps)
    if "share_unrecorded" in risk["fails_if"]:
        n = stats["shares"]
        return (f"<span class=good>Working</span><br>{n} share{'s' * (n != 1)} with a name on record" if n
                else "<span class=low>Untested</span><br>Nothing shared yet")
    if "approval_bypass" in risk["fails_if"]:
        n = stats["verified"]
        return (f"<span class=good>Working</span><br>{n} approval{'s' * (n != 1)} verified" if n
                else "<span class=low>Untested</span><br>No approvals used yet")
    return "<span class=good>No problems seen</span>"


def page(bots, stats, findings, closed, now, demo=False, controls=()):
    names = {"master-of-puppets": "Master of Puppets", **{b["id"]: b["name"] for b in bots}}
    counts = {s: sum(f["severity"] == s for f in findings) for s in LEVELS}
    fleet = []
    for b in bots:
        s = stats[b["id"]]
        worst = max((f["severity"] for f in findings if f["bot"] == b["id"]), key=LEVELS.index, default=None)
        seen = ago((now - s["last_seen"]).total_seconds() / 3600) + " ago" if s["last_seen"] else "Never"
        fleet.append([f"<b>{h(b['name'])}</b><br><span class=soft>{h(b['purpose'])}</span>", h(b["owner"]), seen,
                      decisions(s),
                      (level(worst) if worst else "<span class=good>Healthy</span>") + ("<br>Paused" if s.get("paused") else ""), h(b.get("review_by", "Not set"))])
    risks = [[f"<b>{h(b['name'])}</b>", h(r["risk"]), level(r["severity"]), h(r["control"]), h(r["person"]),
              control_status(r, b, findings, stats[b["id"]]), h(r["left_over"])] for b in bots for r in b.get("risks", [])]
    issues = [[f"#{f['number']}", level(f["severity"]), f"<b>{h(names.get(f['bot'], f['bot']))}</b>",
               f"<b>{h(f['title'])}</b><br>{h(f['detail'])}" + (f"<br><span class=soft>{h(f['owasp'])}</span>" if f.get("owasp") else ""), h(f["next_step"]) + (f"<br><span class=soft>{h(f['taken_by'])} is on it</span>" if f.get("taken_by") else "")] for f in findings]
    done = [[f"#{f['number']}", h(names.get(f["bot"], f["bot"])), h(f["title"]), h(f.get("closed_by", "Cleared by itself")),
             h(f.get("reason", "")), h(f.get("closed_at", "")[:10])] for f in closed]
    acts = [[h(c["at"].replace("T", " ")[:16]), h(names.get(c["bot"], c["bot"])), h(c["what"]), h(c["by"]), "Yes" if c["worked"] else "No"] for c in controls]
    summary = ", ".join(f"{counts[s]} {s.title()}" for s in reversed(LEVELS) if counts[s]) or "No open findings"
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><meta name=viewport content="width=device-width">
<title>Master of Puppets</title><style>{CSS}</style><main><h1>🎸 Master of Puppets</h1>
<p><b>{summary}</b></p><p class=soft>{'Made-up demo data. ' if demo else ''}Checked {now:%B %d, %Y at %H:%M}</p>
<h2>Bots</h2>{table(["Bot", "Owner", "Last seen", "Human decisions", "Worst finding", "Review due"], fleet)}
<h2>Open findings</h2>{table(["No.", "Severity", "Bot", "What happened", "What to do"], issues)}
<h2>Risk register</h2>{table(["Bot", "Risk", "Without controls", "Control", "What the human does", "Is it working?", "Risk that's left"], risks)}
<h2>Closed</h2>{table(["No.", "Bot", "Finding", "Closed by", "Reason", "Date"], done[-50:])}
<h2>Who controlled the bots</h2>{table(["When", "Bot", "Action", "By", "Worked"], acts[-30:])}</main></html>"""
