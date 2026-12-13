@echo off
python -B -X utf8 -u "%~dp0launcher.py" ssh
if errorlevel 1 pause
