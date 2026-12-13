@echo off
python -B -X utf8 -u "%~dp0launcher.py" open
if errorlevel 1 pause
