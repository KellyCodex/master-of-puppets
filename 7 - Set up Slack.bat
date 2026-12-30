@echo off
chcp 65001 >nul
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Get Python 3 from the Microsoft Store, then try again.
  pause
  exit /b 1
)
echo Installing the Slack package. This can take a minute.
python -m pip install --quiet --disable-pip-version-check --require-hashes -r requirements-slack.txt
if errorlevel 1 (
  echo That did not install. Send a screenshot of this window.
  pause
  exit /b 1
)
python -m puppetmaster connect
echo.
pause
