@echo off
rem Ag Aynasi tek exe derlemesi. Calisan exe once kapatilmali.
set P=%~dp0
set T=%TEMP%\agaynasi_derle
python -m PyInstaller --noconfirm --noupx --onefile --windowed --name "Ag Aynasi" --add-data "%P%arayuz.html;." --distpath "%T%\dist" --workpath "%T%\build" --specpath "%T%" "%P%ag_aynasi.py" || (pause & exit /b 1)
copy /y "%T%\dist\Ag Aynasi.exe" "%P%Ag Aynasi.exe" >nul
echo Tamam: %P%Ag Aynasi.exe
pause
