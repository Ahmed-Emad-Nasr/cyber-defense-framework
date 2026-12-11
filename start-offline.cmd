@echo off
setlocal
set "PORT=%~1"
if not defined PORT set "PORT=8765"
for /f "delims=0123456789" %%A in ("%PORT%") do (
  echo Port must contain digits only.
  pause
  exit /b 1
)

where node >nul 2>nul
if not errorlevel 1 (
  start "SOC Practice local server" cmd /k node "%~dp0offline-server.js" --port=%PORT%
) else (
  where py >nul 2>nul
  if not errorlevel 1 (
    start "SOC Practice local server" cmd /k py -3 -m http.server %PORT% --bind 127.0.0.1 --directory "%~dp0"
  ) else (
    where python >nul 2>nul
    if errorlevel 1 (
      echo Node.js or Python 3 is required for localhost mode. You can still open index.html directly.
      pause
      exit /b 1
    )
    start "SOC Practice local server" cmd /k python -m http.server %PORT% --bind 127.0.0.1 --directory "%~dp0"
  )
)

timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:%PORT%/"
