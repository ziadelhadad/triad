<#
    Cyber Pulse demo launcher for Windows PowerShell (no bash needed).

    Usage:
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 up       # start NileCart + GRC (Docker)
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 live     # live Red->Blue->GRC demo
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 lab      # three lab scenarios
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 labup    # start full Docker lab
        powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 down     # stop everything

    'live' requires Docker running and NileCart + GRC up (run 'up' first). By default it first
    RESETS the demo state (restarts nilecart + grc-api and waits until healthy) so the GRC
    before/after risk change is clean on every run; pass -NoReset to skip that. It then runs the
    LLM planner (Groq if LLM_API_KEY is set in .env; this project's .env wins over any stale shell
    LLM_* variable) then the oracle-verified chains. Extra options are passed on, e.g.
    'live --web-only'. 'lab' is pure Python and needs neither Docker nor bash. Requires Python 3.12
    and the project deps:
        pip install -r red\requirements.txt -r blue\requirements.txt
#>
param([Parameter(Position = 0)][string]$Command = "help",
      [switch]$NoReset,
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

function Wait-Healthy($url, $name) {
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $url
            if ($r.StatusCode -eq 200) { return }
        } catch { }
        Start-Sleep -Seconds 2
    }
    Write-Host "   (warning: $name not healthy yet at $url; continuing anyway)"
}

switch ($Command.ToLower()) {
    "up" {
        docker compose up -d --build nilecart grc-api
        Write-Host "NileCart (http://127.0.0.1:8020) and GRC (http://127.0.0.1:8019/dashboard) starting; give them a few seconds."
    }
    "live"  {
        if (-not $NoReset) {
            Write-Host "Resetting demo state (restart nilecart + grc-api so the GRC before/after is clean; -NoReset to skip)..."
            docker compose restart nilecart grc-api | Out-Null
            Wait-Healthy "http://127.0.0.1:8020/health" "NileCart"
            Wait-Healthy "http://127.0.0.1:8019/health" "GRC"
        }
        & $Py scripts/demo_live.py @Rest
    }
    "lab"   { & $Py scripts/run_lab_scenarios.py }
    "labup" { docker compose --profile lab up --build }
    "down"  { docker compose --profile lab --profile glue --profile llm down }
    default {
        Write-Host "Commands: up | live | lab | labup | down"
        Write-Host "  up    - start NileCart and GRC (Docker)"
        Write-Host "  live  - run the live Red->Blue->GRC demo (resets state first; -NoReset to skip)"
        Write-Host "  lab   - run the three lab scenarios (pure Python, no Docker)"
        Write-Host "  labup - bring up the full Docker lab (Samba AD + telemetry)"
        Write-Host "  down  - stop all containers"
    }
}
