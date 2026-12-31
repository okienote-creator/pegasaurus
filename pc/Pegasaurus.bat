@echo off
rem Pegasaurus for Windows: double-click this file.
cd /d "%~dp0"
if not exist "%~dp0Pegasaurus-App.pyw" (
  echo.
  echo  Windows only opened this one file from inside the ZIP.
  echo  Right-click the ZIP, choose "Extract All", then double-click Pegasaurus.bat in the new folder.
  echo.
  pause
  exit /b
)
where py >nul 2>nul
if %errorlevel%==0 (
  start "" pyw "%~dp0Pegasaurus-App.pyw"
  exit /b
)
if exist "%LocalAppData%\Programs\Python\Python312\pythonw.exe" (
  start "" "%LocalAppData%\Programs\Python\Python312\pythonw.exe" "%~dp0Pegasaurus-App.pyw"
  exit /b
)
echo.
echo  Pegasaurus needs Python (free, from python.org). Installing it now, one time only...
echo.
winget install -e --id Python.Python.3.12 --scope user --accept-source-agreements --accept-package-agreements
if exist "%LocalAppData%\Programs\Python\Python312\pythonw.exe" (
  start "" "%LocalAppData%\Programs\Python\Python312\pythonw.exe" "%~dp0Pegasaurus-App.pyw"
  exit /b
)
echo.
echo  Python couldn't be installed automatically.
echo  Get it from https://www.python.org/downloads/ (tick "Add python.exe to PATH"),
echo  then double-click Pegasaurus.bat again.
start "" https://www.python.org/downloads/
pause
