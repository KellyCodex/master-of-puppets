"""Starts and stops the bots on this computer, only when a person picks it from the menu.

The commands are written here and never read from bots.json, so editing that file can't
make this run something else.
"""
import base64
import os
import subprocess
from pathlib import Path

THREAT_TASK = "Threat Bot daily alert"
IR_PORT = 47613  # the IR Paperwork Bot holds this port while it runs
STOP_THREAT = (f"Get-ScheduledTask -TaskName '{THREAT_TASK}' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null;"
               "Get-CimInstance Win32_Process | Where-Object {$_.CommandLine -like '*-m threatbot *' -and $_.Name -like 'python*'} | "
               "ForEach-Object {Stop-Process -Id $_.ProcessId -Force}")
START_THREAT = f"Get-ScheduledTask -TaskName '{THREAT_TASK}' | Enable-ScheduledTask | Out-Null"
STOP_IR = (f"Get-NetTCPConnection -LocalPort {IR_PORT} -State Listen -ErrorAction SilentlyContinue | "
           "ForEach-Object {Stop-Process -Id $_.OwningProcess -Force}")
RUN_IR = ("Get-Content .env | Where-Object {$_ -match '^[A-Z]'} | ForEach-Object {$k,$v = $_ -split '=',2; "
          "[Environment]::SetEnvironmentVariable($k.Trim(), $v.Trim())}; "
          "if (Test-Path venv\\Scripts\\python.exe) {venv\\Scripts\\python app.py} else {python app.py}")

PAUSE = {"threat-bot": (STOP_THREAT, "Its morning alert is off and its Slack buttons are stopped."),
         "ir-paperwork-bot": (STOP_IR, "It's stopped. New incidents and Jira updates wait until you start it.")}
RESUME = {"threat-bot": (START_THREAT, "Its morning alert is back on. Its buttons turn on with the next alert."),
          "ir-paperwork-bot": (None, "Start it again from this menu.")}
BY_HAND = {"mom-ops-bot": "It runs at Google, so do this there too: open its Apps Script project, choose Triggers, and delete its triggers. "
                          "To bring it back, run its setup again.",
           "evidence-bot": "It only runs when you open it, so there's nothing to stop."}
# what Start does for each bot: (label, file or script)
START = {"threat-bot": ("Post today's alert now", "daily.bat"),
         "evidence-bot": ("Open a case", "2 - Check a case.bat"),
         "ir-paperwork-bot": ("Turn it on", None)}


def on_windows():
    return os.name == "nt"


def encoded(script):
    return base64.b64encode(("$ErrorActionPreference='Stop';" + script).encode("utf-16-le")).decode()


def powershell(script):
    return subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", encoded(script)], capture_output=True, text=True)


def change(table, bot_id):
    """Returns (did it work, what to tell the person)."""
    if bot_id not in table:
        return True, BY_HAND.get(bot_id, "It checks for a pause by itself before each action.")
    script, said = table[bot_id]
    if not script:
        return True, said
    if not on_windows():
        return False, "I can only do this on Windows. Turn it off by hand."
    done = powershell(script)
    return (True, said) if not done.returncode else (False, "Windows said no, so check it by hand. " + done.stderr.strip()[:200])


def pause(home, bot, who):
    """Stops a bot, then leaves notes so it stays stopped. Used by the menu and by Slack."""
    worked, said = change(PAUSE, bot["id"])
    flag = Path(home) / "paused" / bot["id"]
    flag.parent.mkdir(exist_ok=True)
    flag.write_text("paused")  # after stopping it, so its last moments don't look like disobeying
    if bot.get("code"):
        (Path(bot["code"]) / "PAUSED").write_text(f"Paused by {who}")  # the bot checks this itself
    return worked, said


def start(bot):
    """Opens the bot in its own window."""
    label, name = START.get(bot["id"], (None, None))
    if not label:
        return False, "I can't start this one from here."
    if not bot.get("code"):
        return False, "Run setup first, so I know where it lives."
    if not on_windows():
        return False, "I can only do this on Windows."
    folder = Path(bot["code"])
    if name:
        if not (folder / name).is_file():
            return False, f"I couldn't find {name} in its folder. Run its own setup first."
        subprocess.Popen(["cmd", "/c", name], cwd=folder, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
    else:
        subprocess.Popen(["powershell", "-NoProfile", "-NoExit", "-EncodedCommand", encoded(RUN_IR)], cwd=folder,
                         creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
    return True, f"{label}: started in a new window."


def every_hour(folder):
    """Checks every hour, on battery too, and catches up after the computer was off."""
    q = str(folder).replace("'", "''")
    return powershell(
        f"$a=New-ScheduledTaskAction -Execute '{q}\\hourly.bat' -WorkingDirectory '{q}';"
        "$t=New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Hours 1);"
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries;"
        "Register-ScheduledTask -TaskName 'Master of Puppets' -Action $a -Trigger $t -Settings $s -Force | Out-Null")
