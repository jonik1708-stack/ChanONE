@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo CHANGAN CONNECT web panel
echo.
python serve.py --port 8080
pause
