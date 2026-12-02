# Build Windows release binary into dist/
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

New-Item -ItemType Directory -Force -Path dist | Out-Null
cargo build --release

$meta = cargo metadata --format-version 1 --no-deps | ConvertFrom-Json
$exe = Join-Path $meta.target_directory "release\security_tool.exe"
if (-not (Test-Path $exe)) {
    throw "Release binary not found at $exe"
}

Copy-Item -Force $exe "dist\security_tool-windows-x86_64.exe"
Copy-Item -Force "SecurityPlan.md" "dist\SecurityPlan.md"

Write-Host "Windows binary: dist\security_tool-windows-x86_64.exe"
Write-Host "Run: .\dist\security_tool-windows-x86_64.exe --plan .\dist\SecurityPlan.md"
