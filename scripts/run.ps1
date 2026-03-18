param(
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path $PSScriptRoot -Parent
$venvPath = Join-Path $projectRoot ".venv"

if (-not (Test-Path $venvPath)) {
    python -m venv $venvPath
}

$pythonExe = Join-Path $venvPath "Scripts\python.exe"

& $pythonExe -m pip install --upgrade pip
& $pythonExe -m pip install -r (Join-Path $projectRoot "requirements.txt")
& $pythonExe (Join-Path $projectRoot "scripts\generate_demo_data.py")
& $pythonExe -m uvicorn app.main:app --host 0.0.0.0 --port $Port --reload
