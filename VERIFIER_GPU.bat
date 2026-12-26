@echo off
setlocal
cd /d "%~dp0"
if not exist logs mkdir logs
set "OL=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
set "R=logs\gpu.txt"
echo Verification du GPU, patientez...
echo === carte === > %R%
nvidia-smi >> %R% 2>&1
echo === modele charge === >> %R%
"%OL%" run qwen2.5-coder:3b "Reponds juste OK" --verbose >> %R% 2>&1
"%OL%" ps >> %R% 2>&1
echo === journal ollama === >> %R%
findstr /i "inference cuda vram offload layers error" "%LOCALAPPDATA%\Ollama\server.log" >> %R% 2>&1
echo === variables === >> %R%
set | findstr /i "OLLAMA CUDA" >> %R%
echo fini >> %R%
type %R%
pause
