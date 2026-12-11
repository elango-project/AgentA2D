<#
.SYNOPSIS
    One-command local launcher for AgentA2D on Windows PowerShell 5.1 and 7+.
.DESCRIPTION
    Resolves repository root relative to $PSScriptRoot, stops any stale listener
    on the target port, optionally ensures local Ollama is responsive, starts
    Uvicorn cleanly on 127.0.0.1, waits for /health, and opens the UI.
#>
param(
    [int]$Port = 8085,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$OllamaBaseUrl = if ($env:OLLAMA_BASE_URL) { $env:OLLAMA_BASE_URL.TrimEnd("/") } else { "http://127.0.0.1:11434" }

Write-Host "=== AgentA2D Local Launcher ===" -ForegroundColor Cyan
Write-Host "Repo Root : $RepoRoot"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment Python not found at '$PythonExe'. Create it first: python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt; .\.venv\Scripts\pip install -e .[dev]"
    exit 1
}

function Get-ListeningPids {
    param([int]$TargetPort)
    $pids = @()
    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $conns = Get-NetTCPConnection -LocalPort $TargetPort -State Listen -ErrorAction SilentlyContinue
        foreach ($c in $conns) {
            if ($c.OwningProcess -gt 0 -and $c.OwningProcess -ne $PID -and ($pids -notcontains $c.OwningProcess)) {
                $pids += [int]$c.OwningProcess
            }
        }
    } else {
        $lines = netstat -ano 2>$null | Select-String -Pattern ":$TargetPort\s+.*LISTENING\s+(\d+)$"
        foreach ($m in $lines) {
            $parsed = 0
            if ([int]::TryParse($m.Matches[0].Groups[1].Value, [ref]$parsed)) {
                if ($parsed -gt 0 -and $parsed -ne $PID -and ($pids -notcontains $parsed)) {
                    $pids += $parsed
                }
            }
        }
    }
    return $pids
}

function Get-OllamaTags {
    param([string]$BaseUrl)
    try {
        return Invoke-RestMethod -Uri "$BaseUrl/api/tags" -Method Get -TimeoutSec 2 -ErrorAction Stop
    } catch {
        return $null
    }
}

# 1. Stop any stale listener on $Port
$stalePids = Get-ListeningPids -TargetPort $Port
if ($stalePids.Count -gt 0) {
    Write-Host "Stopping stale process(es) listening on port ${Port}: $($stalePids -join ', ')" -ForegroundColor Yellow
    foreach ($procId in $stalePids) {
        try {
            Stop-Process -Id $procId -Force -ErrorAction Stop
        } catch {
            Write-Warning "Could not stop PID ${procId}: $($_.Exception.Message)"
        }
    }
    Start-Sleep -Milliseconds 500
}

# 2. Probe local Ollama independently (never starts Ollama inside FastAPI/api.py)
Write-Host "Checking local Ollama at $OllamaBaseUrl/api/tags (2s timeout)..."
$tagsPayload = Get-OllamaTags -BaseUrl $OllamaBaseUrl
if ($null -eq $tagsPayload) {
    $ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($ollamaCmd) {
        Write-Host "Ollama found at '$($ollamaCmd.Source)' but not responding. Starting 'ollama serve' minimized..." -ForegroundColor Yellow
        try {
            Start-Process -FilePath $ollamaCmd.Source -ArgumentList "serve" -WindowStyle Minimized | Out-Null
            for ($attempt = 1; $attempt -le 15; $attempt++) {
                Start-Sleep -Seconds 1
                $tagsPayload = Get-OllamaTags -BaseUrl $OllamaBaseUrl
                if ($null -ne $tagsPayload) {
                    break
                }
            }
        } catch {
            Write-Warning "Failed to launch 'ollama serve': $($_.Exception.Message)"
        }
    }
}

if ($null -ne $tagsPayload) {
    $modelNames = @()
    if ($tagsPayload.models) {
        foreach ($m in $tagsPayload.models) {
            if ($m.name) { $modelNames += [string]$m.name }
        }
    }
    if ($modelNames.Count -gt 0) {
        Write-Host "Ollama status : ONLINE ($($modelNames.Count) model(s): $($modelNames -join ', '))" -ForegroundColor Green
        Write-Host "CPU model tip : llama3.2:3b is recommended for fast CPU demos (~20-35s) vs. slower thinking model qwen3:4b (~65-120s)." -ForegroundColor DarkCyan
    } else {
        Write-Host "Ollama status : ONLINE (0 models installed). Pull one via 'ollama pull llama3.2:3b' or use Research Mode." -ForegroundColor Yellow
    }
} else {
    Write-Warning "Ollama is not installed or did not respond at $OllamaBaseUrl. Local AI will show as unavailable, while Research Mode remains fully operational."
}

# 3. Configure local CORS origins if not already set
if (-not $env:AGENTA2D_ALLOWED_ORIGINS) {
    $env:AGENTA2D_ALLOWED_ORIGINS = "http://localhost:$Port,http://127.0.0.1:$Port"
}

$AppUrl = "http://127.0.0.1:$Port"
Write-Host "Starting AgentA2D server at $AppUrl (Press Ctrl+C to stop)..." -ForegroundColor Cyan

# Wait until /health returns 200 OK before opening the browser
if (-not $NoBrowser) {
    $pyBrowserCheck = @"
import time, urllib.request, webbrowser
url = 'http://127.0.0.1:$Port/health'
for _ in range(80):
    try:
        with urllib.request.urlopen(url, timeout=1.5) as resp:
            if resp.status == 200:
                webbrowser.open('http://127.0.0.1:$Port')
                break
    except Exception:
        time.sleep(0.25)
"@
    Start-Process -FilePath $PythonExe -ArgumentList "-c", $pyBrowserCheck -WindowStyle Hidden | Out-Null
}

Push-Location $RepoRoot
try {
    & $PythonExe -m uvicorn agent_a2d.prototype.api:app --host 127.0.0.1 --port $Port --workers 1
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
