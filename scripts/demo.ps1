<#
    TRIAD demo launcher for Windows PowerShell (no bash needed).

    Usage:
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 up       # start NileCart + GRC (Docker)
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 live     # live Red->Blue->GRC demo
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 lab      # three lab scenarios
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 labup    # start full Docker lab
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 down     # stop everything

    'live' requires Docker running and NileCart + GRC up (run 'up' first). It runs the LLM planner
    (Groq if LLM_API_KEY is set in .env) then three oracle-verified chains (web, api, llm). Extra
    options are passed on, e.g. 'live --web-only'. 'lab' is pure Python and needs
    neither Docker nor bash. Requires Python 3.12 and the project deps:
        pip install -r red\requirements.txt -r blue\requirements.txt
#>
param([Parameter(Position = 0)][string]$Command = "help",
      [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Get-Python {
    $venv = Join-Path $Root ".venv\Scripts\python.exe"
    if (Test-Path $venv) { return $venv }
    foreach ($c in @("python", "python3", "py")) {
        if (Get-Command $c -ErrorAction SilentlyContinue) { return $c }
    }
    throw "Python not found on PATH. Install Python 3.12 and retry."
}
$Py = Get-Python

switch ($Command.ToLower()) {
    "up" {
        docker compose up -d --build nilecart grc-api
        Write-Host "NileCart (http://127.0.0.1:8020) and GRC (http://127.0.0.1:8019/dashboard) starting; give them a few seconds."
    }
    "live"  { & $Py scripts/demo_live.py @Rest }
    "lab"   { & $Py scripts/run_lab_scenarios.py }
    "labup" { docker compose --profile lab up --build }
    "down"  { docker compose --profile lab --profile glue --profile llm down }
    default {
        Write-Host "Commands: up | live | lab | labup | down"
        Write-Host "  up    - start NileCart and GRC (Docker)"
        Write-Host "  live  - run the live Red->Blue->GRC demo (LLM planner + web/api/llm chains)"
        Write-Host "  lab   - run the three lab scenarios (pure Python, no Docker)"
        Write-Host "  labup - bring up the full Docker lab (Samba AD + telemetry)"
        Write-Host "  down  - stop all containers"
    }
}
