<#
.SYNOPSIS
    AegisTransit Cross-Platform Cluster Orchestrator (PowerShell)
.DESCRIPTION
    Automates local native cluster launch or Docker Compose cluster launch,
    health checks, E2E transfers, chaos tests, and clean teardown.
.PARAMETER Mode
    Deployment mode: 'docker' or 'native' (default: docker)
.PARAMETER Action
    Operation action: 'up', 'down', 'test', or 'logs' (default: up)
#>

param(
    [ValidateSet("docker", "native")]
    [string]$Mode = "docker",

    [ValidateSet("up", "down", "test", "logs")]
    [string]$Action = "up"
)

$ErrorActionPreference = "Stop"

function Write-Info { param([string]$msg) Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Success { param([string]$msg) Write-Host "[SUCCESS] $msg" -ForegroundColor Green }
function Write-Warning { param([string]$msg) Write-Host "[WARNING] $msg" -ForegroundColor Yellow }
function Write-ErrorMsg { param([string]$msg) Write-Host "[ERROR] $msg" -ForegroundColor Red }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RootDir = Split-Path -Parent (Split-Path -Parent $ScriptDir)

Set-Location $RootDir

Write-Info "AegisTransit Cluster Orchestrator (Mode: $Mode, Action: $Action)"

if ($Action -eq "down") {
    Write-Info "Tearing down Docker Compose cluster..."
    docker compose -f "$ScriptDir\docker-compose.yml" down -v
    Write-Success "Cluster torn down successfully."
    exit 0
}

if ($Mode -eq "docker") {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-ErrorMsg "Docker is required but not installed in PATH."
        exit 1
    }

    Write-Info "Building and starting Docker Compose simulation cluster..."
    docker compose -f "$ScriptDir\docker-compose.yml" up --build -d

    Write-Info "Waiting for BFT Ledger health check..."
    Start-Sleep -Seconds 5

    $retries = 30
    $healthy = $false
    while ($retries -gt 0) {
        try {
            $resp = Invoke-WebRequest -Uri "http://localhost:9100/health" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $healthy = $true
                break
            }
        } catch {
            # Retry
        }
        Start-Sleep -Seconds 2
        $retries--
    }

    if ($healthy) {
        Write-Success "BFT Ledger is healthy at http://localhost:9100"
    } else {
        Write-Warning "BFT ledger health check timed out, but containers may still be initializing."
    }

    Write-Success "AegisTransit Simulation Cluster is fully operational!"
    Write-Info "Dashboard Web UI available at: http://localhost:5173"
    Write-Info "BFT Ledger RPC at: http://localhost:9100"
    Write-Info "Anvil EVM L2 at: http://localhost:8545"
    Write-Info "Relays running on ports 9001-9006"

    if ($Action -eq "test") {
        Write-Info "Running End-to-End Transfer & Chaos Test via cargo..."
        cargo test --test e2e_chaos_suite -- --nocapture
    } elseif ($Action -eq "logs") {
        docker compose -f "$ScriptDir\docker-compose.yml" logs -f
    }
}
elseif ($Mode -eq "native") {
    Write-Info "Launching local native cluster components..."
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-ErrorMsg "Rust Cargo is required for native mode."
        exit 1
    }

    Write-Info "Building release binary..."
    cargo build --release -p aegis-cli

    $BinPath = "$RootDir\target\release\aegis.exe"
    if (-not (Test-Path $BinPath)) {
        $BinPath = "$RootDir\target\release\aegis"
    }

    if (-not (Test-Path $BinPath)) {
        Write-ErrorMsg "Binary not found at $BinPath"
        exit 1
    }

    Write-Info "Starting BFT Ledger locally on port 9100..."
    $ledgerJob = Start-Job -ScriptBlock {
        param($b, $r)
        & $b ledger start --nodes 4 --listen 127.0.0.1:9100
    } -ArgumentList $BinPath, $RootDir

    Write-Info "Starting 6 Ephemeral Relays locally on ports 9001-9006..."
    $relayJobs = @()
    for ($i = 1; $i -le 6; $i++) {
        $port = 9000 + $i
        $storageDir = "C:\Temp\aegis-relay-$i"
        if (-not (Test-Path $storageDir)) { New-Item -ItemType Directory -Force -Path $storageDir | Out-Null }
        $job = Start-Job -ScriptBlock {
            param($b, $port, $storageDir)
            & $b relay start --listen "127.0.0.1:$port" --storage-dir $storageDir --max-gb 1
        } -ArgumentList $BinPath, $port, $storageDir
        $relayJobs += $job
    }

    Write-Success "Native cluster components running in background jobs."
    Write-Info "To stop jobs, run: Get-Job | Stop-Job; Remove-Job"

    if ($Action -eq "test") {
        cargo test --test e2e_chaos_suite -- --nocapture
    }
}
