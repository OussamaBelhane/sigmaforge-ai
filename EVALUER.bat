@echo off
cd /d "%~dp0"
if not exist logs mkdir logs
set PYTHONUTF8=1
if exist logs\index.ok set HF_HUB_OFFLINE=1
title SigmaForge - evaluation
echo Evaluation complete de SigmaForge, environ 15 minutes. Ne fermez pas cette fenetre.
del logs\eval.fin 2>nul
call ollama_setup.bat
set PY=.venv\Scripts\python.exe
echo [1/4] Donnees
%PY% scripts\build_dataset.py --check > logs\eval_donnees.log 2>&1
echo [2/4] IA locale : 5 scenarios, 3 passes
%PY% -m experiments.llm_eval 3 > logs\eval_ia.log 2>&1
echo [3/4] Tests automatiques
%PY% -m pytest -q > logs\eval_tests.log 2>&1
echo [4/4] Baseline et garde-fou, le plus long
if exist logs\leaky.ok goto baseline
%PY% scripts\build_index.py --leaky > logs\eval_index.log 2>&1 && echo ok> logs\leaky.ok
:baseline
%PY% -m experiments.leakage > logs\eval_baseline.log 2>&1
echo ok> logs\eval.fin
echo Termine. Resultats dans experiments\out et logs
pause
