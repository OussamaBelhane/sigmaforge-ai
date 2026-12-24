@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
if exist logs\index.ok set HF_HUB_OFFLINE=1
if not exist logs mkdir logs
title SigmaForge AI
echo ==== SigmaForge AI ====
start "SigmaForge - Ollama" /min cmd /c ollama_setup.bat

if not exist .venv\Scripts\python.exe (
  echo [1/4] Creation de l'environnement Python 3.11...
  py -3.11 -m venv .venv > logs\install.log 2>&1 || goto erreur
)
if not exist logs\deps.ok (
  echo [2/4] Installation des dependances, plusieurs minutes la
  .venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements-windows.txt >> logs\install.log 2>&1 || goto erreur
  echo ok> logs\deps.ok
)
if not exist logs\index.ok (
  echo [3/4] Construction de l'index des 3777 regles, quelques minutes...
  .venv\Scripts\python.exe scripts\build_index.py > logs\index.log 2>&1 || goto erreur
  echo ok> logs\index.ok
)
echo [4/4] Lancement de l'application : http://localhost:8501
echo Laissez cette fenetre ouverte pendant la demo.
start "" /b cmd /c "timeout /t 8 /nobreak >nul & start http://localhost:8501"
.venv\Scripts\python.exe -m streamlit run interface\app.py --server.address localhost --server.port 8501 --server.headless true --browser.gatherUsageStats false > logs\app.log 2>&1
goto fin
:erreur
echo ERREUR : voir le dossier logs.
echo erreur> logs\erreur.txt
:fin
pause
