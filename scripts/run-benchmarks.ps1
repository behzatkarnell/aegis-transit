<#
.SYNOPSIS
    Reproducible AegisTransit Benchmark Suite Runner (Windows PowerShell)
.DESCRIPTION
    Runs release Criterion cryptographic micro-benchmarks and end-to-end `aegis bench`
    throughput & RAM benchmarks, saving JSON and Markdown reports.
#>

[CmdletBinding()]
param(
    [string]$Sizes = $(if ($env:AEGIS_BENCH_SIZES) { $env:AEGIS_BENCH_SIZES } else { "10MB,100MB,1GB" }),
    [string]$Modes = $(if ($env:AEGIS_BENCH_MODES) { $env:AEGIS_BENCH_MODES } else { "ephemeral,fairswap" }),
    [string]$OutputJson = $(if ($env:AEGIS_BENCH_JSON) { $env:AEGIS_BENCH_JSON } else { "docs/benchmarks/e2e-results.json" }),
    [string]$OutputMd = $(if ($env:AEGIS_BENCH_MD) { $env:AEGIS_BENCH_MD } else { "docs/benchmarks/e2e-results.md" })
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot

try {
    Write-Host "=== [1/2] Running Criterion micro-benchmarks (release) ===" -ForegroundColor Cyan
    cargo bench --offline --bench aegis_benchmarks -- --warm-up-time 1 --measurement-time 2 --sample-size 10
    if ($LASTEXITCODE -ne 0) {
        throw "cargo bench failed with exit code $LASTEXITCODE"
    }

    Write-Host ""
    Write-Host "=== [2/2] Running end-to-end CLI benchmark suite ($Sizes | $Modes) ===" -ForegroundColor Cyan
    cargo run --release --offline --bin aegis -- bench `
        --sizes $Sizes `
        --mode $Modes `
        --output-json $OutputJson `
        --output-md $OutputMd
    if ($LASTEXITCODE -ne 0) {
        throw "aegis bench failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}
