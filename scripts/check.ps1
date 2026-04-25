$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot

function Invoke-Check {
    param(
        [string]$Name,
        [scriptblock]$Command
    )

    Write-Host "Running $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Push-Location $repoRoot
try {
    Invoke-Check "pytest" { python -m pytest }
    Invoke-Check "ruff" { python -m ruff check . }
    Invoke-Check "ruff format" { python -m ruff format --check . }
}
finally {
    Pop-Location
}
