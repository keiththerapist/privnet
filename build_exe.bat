@echo off
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller || goto :error
python -m PyInstaller --noconfirm --clean --windowed --name PrivNet main.py || goto :error
echo.
echo Готово: dist\PrivNet\PrivNet.exe
echo Не забудьте положить рядом папку bin с tor.exe, i2pd.exe и dnscrypt-proxy.exe
exit /b 0

:error
echo Сборка не удалась.
pause
exit /b 1
