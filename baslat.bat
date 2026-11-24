@echo off
chcp 65001 >nul
cd /d "%~dp0"

:: Yonetici izni kontrolu ve otomatik yukseltme
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [BILGI] Yonetici izinleri isteniyor...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ========================================================
echo   NetGuard SOC v5.0 - Sahte Wi-Fi, DPI & Ag Kontrol Merkezi
echo ========================================================
echo [1/2] Gerekli Python kutuphaneleri kontrol ediliyor...
python -m pip install -r requirements.txt

echo [2/2] Sistem baslatiliyor... (Tarayici: http://127.0.0.1:8080)
start "" "http://127.0.0.1:8080"
python net_monitor.py
pause
