@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist output mkdir output
if exist .env findstr /b "SLACK_APP_TOKEN=" .env >nul && start "Master of Puppets is listening" /min python -m puppetmaster listen
python -m puppetmaster check --quiet > output\last-check.txt 2>&1
