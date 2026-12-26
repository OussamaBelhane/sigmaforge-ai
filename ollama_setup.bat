@echo off
setlocal
cd /d "%~dp0"
if not exist logs mkdir logs
set "OL=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
where ollama >nul 2>&1 && set "OL=ollama"
if "%OL%"=="ollama" goto modele
if exist "%OL%" goto modele
echo Installation d'Ollama...
winget install --id Ollama.Ollama -e --source winget --silent --accept-package-agreements --accept-source-agreements > logs\ollama.log 2>&1
if not exist "%OL%" (
  echo echec installation, voir https://ollama.com/download >> logs\ollama.log
  exit /b 1
)
:modele
"%OL%" list >nul 2>&1
if errorlevel 1 (
  start "Ollama serveur" /min "%OL%" serve
  timeout /t 6 /nobreak >nul
)
"%OL%" pull qwen2.5-coder:3b >> logs\ollama_pull.log 2>&1 && echo ok> logs\ollama.ok
rem Precharge le modele (GPU si disponible) et le garde 60 minutes en memoire
"%OL%" run qwen2.5-coder:3b "OK" --keepalive 60m >nul 2>&1
