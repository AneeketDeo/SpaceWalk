@echo off
setlocal
cd /d "%~dp0"

if exist "%~dp0.venv\Scripts\pythonw.exe" (
    start "" /B "%~dp0.venv\Scripts\pythonw.exe" -m spacewalk.service %*
) else if exist "%~dp0.venv\Scripts\python.exe" (
    start "" /B "%~dp0.venv\Scripts\python.exe" -m spacewalk.service %*
) else (
    echo Spacewalk virtual environment not found. Run "uv sync" first.
    pause
)
endlocal
