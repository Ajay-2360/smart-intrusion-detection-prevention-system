@echo off
title SIDS GUARD Launcher

echo Starting SIDS GUARD services...
echo.

REM 1. Start Python ML FastAPI server on port 8000
start "SIDS GUARD - Python ML (8000)" cmd /k "cd /d "%~dp0python-ml" && .\.venv\Scripts\python.exe app.py"

REM 2. Start Spring Boot backend on port 8081
start "SIDS GUARD - Spring Boot (8081)" cmd /k "cd /d "%~dp0" && set "JAVA_HOME=C:\Program Files\Java\jdk-23" && call mvnw.cmd spring-boot:run"

echo Waiting for Spring Boot to initialize...
timeout /t 10 /nobreak >nul

echo Opening http://localhost:8081 in your browser...
start "" "http://localhost:8081"

echo.
echo Both servers launched in separate windows.
echo Close those two terminal windows whenever you want to stop the project.
pause
