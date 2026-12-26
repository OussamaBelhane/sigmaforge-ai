@echo off
cd /d "%~dp0"
if not exist logs mkdir logs
set PYTHONUTF8=1
if exist logs\index.ok set HF_HUB_OFFLINE=1
title SigmaForge - evaluation
echo Evaluation complete de SigmaForge (partition v3).
echo Duree indicative : 30 a 60 minutes sur CPU. Ne fermez pas cette fenetre.
del logs\eval.fin 2>nul
call ollama_setup.bat
set PY=.venv\Scripts\python.exe
echo [1/4] Donnees et partition dev/test
%PY% scripts\build_dataset.py --check > logs\eval_donnees.log 2>&1
%PY% scripts\build_splits.py --check >> logs\eval_donnees.log 2>&1
echo [2/4] Evaluation v3 sur le test separe (LLM local qwen2.5-coder:3b)
%PY% -m experiments.eval_v3 --evaluate-test > logs\eval_ia.log 2>&1
echo [3/4] Tests automatiques
%PY% -m pytest -q > logs\eval_tests.log 2>&1
echo [4/4] Retrieval (Recall@4)
if not exist logs\index.ok %PY% scripts\build_index.py > logs\eval_index.log 2>&1 && echo ok> logs\index.ok
%PY% -m experiments.retrieval_eval > logs\eval_retrieval.log 2>&1
echo ok> logs\eval.fin
echo Termine. Resultats dans experiments\out et logs
pause
