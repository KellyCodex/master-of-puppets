<img src="docs/banner.svg" alt="Master of Puppets. Someone has to watch the bots." width="100%">

[![Tests](https://github.com/KellyCodex/master-of-puppets/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/KellyCodex/master-of-puppets/actions/workflows/tests.yml)

One place to watch and control all your bots. It checks that each one is alive and only doing what it's allowed to do, and that a person really approved the risky things.

![Slack alert about three problem bots. One shows "Stopped by @Kelly", and another has a Stop button](docs/slack-alert.png)

<sub>A real alert from the demo. The bots in it are made up.</sub>

| Bot | What it does | What this watches for |
|---|---|---|
| [Threat Bot](https://github.com/KellyCodex/threat-intel-bot) | Says what to patch | The morning alert was late, failed or was missing checks |
| [Evidence Bot](https://github.com/KellyCodex/evidence-bot) | Works out whether anyone got in | Evidence or a custody record was changed |
| [IR Paperwork Bot](https://github.com/KellyCodex/ir-paperwork-bot) | Documents the incident | It stopped, notes aren't reaching Jira, or something was shared with no name on it |
| [mom-ops-bot](https://github.com/KellyCodex/mom-ops-bot) | Turns family email into calendar events and cards | It acted without a valid approval |

- **Everything** it finds goes to Datadog.
- **Only High and Critical** go to Slack.
- A **risk register** shows each risk, the control, what the human does, and whether the control is working.

It never stops, changes or runs a bot by itself. That's a person's decision, made in **6 - Manage bots**, and it records who made it.

## Start here (Windows, Python 3.11 or newer)

1. Double-click **1 - Try the demo**. The data is made up and nothing is sent.
2. Double-click **2 - Set up**. It looks for your bots in Downloads, Desktop and Documents, so you may only need to press Enter. Have these ready, and skip any you don't have:
   - the folders Threat Bot, Evidence Bot and the IR Paperwork Bot live in
   - the time Threat Bot's morning alert posts
   - a private folder for mom-ops-bot's two downloads (see below)
   - the Telegram ID numbers of the people allowed to approve for mom-ops-bot
   - a Datadog API key and your Datadog site
3. Double-click **7 - Set up Slack**. See [Slack](#slack) below.
4. Double-click **4 - Check now**.
5. When it looks right, double-click **5 - Check every hour**.

## Slack

High and Critical alerts have buttons:

| Button | What it does |
|---|---|
| **Stop** a bot | Stops it now, after asking you to confirm |
| **I'm on it** | Shows the team who is looking into it |
| **Show all bots** | Lists every bot's health, visible only to you |

![Slack thread: Kelly stopped Invoice Bot, and starting it again needs the passcode at the PC](docs/slack-thread.png)

![Private list of every bot, two critical and two healthy](docs/slack-bots.png)

**Slack can stop a bot, but never start one.** Starting a bot, closing a finding and approving code all need the passcode at the PC. So if someone steals a Slack account, the worst they can do is turn a bot off.

Only the people you list can use the buttons. Anyone else is refused, and the try sets off a High alert.

**To set it up**

1. Go to [api.slack.com/apps](https://api.slack.com/apps), choose **Create New App**, then **From a manifest**, and paste in `slack-app-manifest.json`. It asks for one permission: to post messages.
2. Collect these:

| Value | Where to find it |
|---|---|
| Bot token (`xoxb-`) | **Install App**, then install it to your workspace |
| App token (`xapp-`) | **Basic Information**, **App-Level Tokens**, **Generate**. Add the `connections:write` scope |
| Channel ID (`C...`) | Open a private channel's details. It's at the bottom of the About tab |
| Member IDs (`U...`) | A person's profile, the three dots, **Copy member ID** |

3. In the channel, type `/invite @Master of Puppets`.
4. Double-click **7 - Set up Slack**. A form opens in Notepad for these four values. Then **8 - Turn on Slack buttons**. The hourly check turns the buttons on by itself after that.

**9 - Post a demo to Slack** posts an alert about made-up bots. Its buttons work, but they don't stop anything real.

## Control your bots

Double-click **6 - Manage bots** to close a finding, approve new code, or pause, resume or start a bot. It asks for your name, and the record goes to Datadog.

| Bot | Pause | Start |
|---|---|---|
| Threat Bot | Turns off the morning alert and the Slack buttons | Posts today's alert now |
| Evidence Bot | Nothing to stop. It only runs when you open it | Opens a case |
| IR Paperwork Bot | Stops it | Turns it on in a new window |
| mom-ops-bot | Marks it paused. You also turn off its triggers in Google | From Google only |

Pausing also leaves a `PAUSED` file in the bot's folder. Threat Bot, Evidence Bot and the IR bot refuse to work while it's there, even if Windows didn't stop them.

A paused bot doesn't set off "didn't run" alerts. If it runs anyway, that's Critical.

### mom-ops-bot downloads
In its audit spreadsheet, open each tab and choose File > Download > CSV. Save them as `audit.csv` and `approvals.csv` in the folder you gave in setup. Download **Audit first, then Approvals**, at least once a week. The approvals file contains private messages and addresses. It's read on your computer and never sent anywhere.

## What sets off an alert

| Severity | What happened | Slack? |
|---|---|---|
| Critical | A key is outside `.env`, such as in a log, or `.env` was added to git | Yes |
| Critical | A package is known malware, or its code was edited after it was installed | Yes |
| Critical | A scheduled task was pointed at something else | Yes |
| Critical | Master of Puppets' own code, rules, settings or memory changed | Yes |
| Critical | Acted with no approval, or with one that was rejected, expired, reused, changed, or given by the wrong person | Yes |
| Critical | Kept working after it was paused | Yes |
| Critical, or High if it has no private data | Did something, or sent something somewhere, that isn't on its allowed list | Yes |
| High | Its installed packages changed, or a new file would run whenever Python starts | Yes |
| High | Other accounts on the PC can read its keys, or its log has times in the future | Yes |
| High | Someone entered the wrong passcode 5 times, or tried a Slack button without permission | Yes |
| High | Its code changed, its log was edited, it's unregistered, or it's far too busy | Yes |
| High | Threat Bot's weekday alert was over an hour late on two checks in a row, or it ran without posting | Yes |
| High | An evidence file changed or went missing, or a custody record was edited, shortened or deleted | Yes |
| High | The IR bot stopped for 15 minutes with an incident open, or shared a post-mortem with no name on record | Yes |
| High | An open incident hasn't synced to Jira for an hour, or one closed with unsent notes | Yes |
| High | Silent for more than 3 times its limit, or blocked 3 or more times in a day | Yes |
| Medium | It uses a package with a known flaw, or its keys are in a synced folder | No |
| Medium | Threat Bot posted, but some of its checks didn't run | No |
| Medium | A post-mortem review is over 7 days late, or a bot missed a check-in, was blocked once or twice, had 3 or more errors in a day, or can't be fully monitored | No |
| Low | Its keys are over 90 days old | No |
| Low | Access review is overdue, or its code isn't being watched | No |

Each problem is posted to Slack once, and again only if it gets worse. If Datadog or Slack is down, it retries on the next check.

Things that already happened stay open until a person closes them with a name and a reason. Datadog gets both.

Where it fits, each finding names the risk it matches in the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/2025-12-09/owasp-top-10-for-agentic-applications-for-2026).

## How it protects itself

- **A passcode for every change.** Closing a finding, approving code, and pausing or starting a bot all need it. Five wrong tries lock it for 15 minutes and set off an alert.
- **Sealed memory.** Its settings and findings are signed with a key kept outside this folder. If someone edits or deletes them, that's Critical, and changed settings are replaced with the last good copy.
- **It watches itself.** Any change to its code, or to what `bots.json` allows, is Critical until you approve it.
- **A copy nobody here can edit.** Every check sends Datadog a short code for its files and findings, and the number still open. If that code changes with no matching finding or approval, someone tampered with it.
- **Private keys.** Only your Windows account can open `.env`, keys are hidden as you paste them, and a request carrying a key never follows a redirect.
- **Little to poison.** Its checks and alerts use no packages and no AI. Only the Slack buttons need one, `slack_bolt`, which is locked to an exact version and watched like the other bots' packages. Its report can't load or send anything.

**The honest limit:** malware that's already running under your Windows account can do anything you can, including to this. That's why the Datadog copy matters. For anything serious, run it on a separate computer or account that the bots can't reach.

**Worth adding:** put a free [canary token](https://canarytokens.org) in each bot's folder, such as a fake AWS key. It emails you if someone steals it and tries it, which is something no check on this PC can see.

## Add a bot
Add it to `bots.json`, then run setup again. Never put keys in that file. For a new Python bot, copy in `botlog.py`. The instructions are at the top of that file.

## Who watches the master?
It sends Datadog a heartbeat on every check. In Datadog, create a log monitor for `service:master-of-puppets @event:heartbeat` that alerts when there are fewer than 1 in the last 4 hours. It will also alert whenever this PC is asleep, so use an always-on computer for real monitoring.

## Limits

- It's a prototype, and one layer of defense. Logs from the services your bots use, such as Slack, Google and GitHub, are the other half.
- It can't see a stolen key being used from another computer.
- It checks that a bot behaved, not that its advice was right.
- A person can approve something without reading it.

What each control misses is in `gaps.private.json`, which shows up in your own report and is never committed. Write yours down honestly, and keep that file off GitHub.

## Privacy
Once a day, it sends the names and versions of the packages your bots use to [OSV](https://osv.dev) to check for known flaws. Keys are in `.env`. Folder paths and approver IDs are in `.puppetmaster`. Don't upload either one, `gaps.private.json`, or the `output` and `logs` folders. Case names go to Datadog and Slack only if they look like a ticket number, such as `SIR-12`. `.gitignore` skips the private folders, but dragging files onto GitHub's website doesn't, so check before you commit.

## Development

```
python -m unittest discover -v
```

## License

[MIT](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).
