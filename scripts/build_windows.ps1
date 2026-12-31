$ErrorActionPreference = "Stop"

$Version = "0.1-beta"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

Push-Location $Root
try {
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "Tests failed!" }

    # 1. Build GitEasy.exe first
    cargo build --release --bin giteasy
    if ($LASTEXITCODE -ne 0) { throw "GitEasy build failed!" }

    $ExeOut = Join-Path $Dist "GitEasy.exe"
    Copy-Item (Join-Path $Root "target\release\giteasy.exe") $ExeOut -Force

    # 2. Build self-contained GitEasy-Setup.exe (embeds dist\GitEasy.exe!)
    cargo build --release --bin giteasy-setup --features installer-bundle
    if ($LASTEXITCODE -ne 0) { throw "GitEasy-Setup build failed!" }

    $SetupOut = Join-Path $Dist "GitEasy-Setup.exe"
    Copy-Item (Join-Path $Root "target\release\giteasy-setup.exe") $SetupOut -Force
} finally {
    Pop-Location
}

$ZipOut = Join-Path $Dist "GitEasy-v$Version-windows-x86_64.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
Compress-Archive -Path $ExeOut, $SetupOut, (Join-Path $Root "README.md"), (Join-Path $Root "LICENSE") -DestinationPath $ZipOut -CompressionLevel Optimal

Write-Host "Built:" -ForegroundColor Green
Get-Item $SetupOut, $ExeOut, $ZipOut | Format-Table Name, Length, FullName -AutoSize
