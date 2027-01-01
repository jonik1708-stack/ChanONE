@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo CHANGAN CONNECT web panel (HTTPS, Web Bluetooth)
echo.
python serve.py --https --port 8443
pause
