# Cross-build Linux (Ubuntu) release binary from Windows into dist/
# Requires: cargo-zigbuild + Zig on PATH
#   cargo install cargo-zigbuild
#
# Usage:
#   .\scripts\build-linux-cross.ps1              # x86_64 (default)
#   .\scripts\build-linux-cross.ps1 -Arch arm64  # aarch64 / Graviton
#   .\scripts\build-linux-cross.ps1 -Arch both
#
# On Ubuntu first check: uname -m
#   x86_64  -> use security_tool-linux-x86_64
#   aarch64 -> use security_tool-linux-aarch64
param(
    [ValidateSet("x86_64", "arm64", "both")]
    [string]$Arch = "x86_64"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Get-LinuxTarget([string]$arch) {
    switch ($arch) {
        "x86_64" { "x86_64-unknown-linux-musl" }
        "arm64"  { "aarch64-unknown-linux-musl" }
        default  { throw "unsupported arch: $arch" }
    }
}

function Get-DistName([string]$arch) {
    switch ($arch) {
        "x86_64" { "security_tool-linux-x86_64" }
        "arm64"  { "security_tool-linux-aarch64" }
        default  { throw "unsupported arch: $arch" }
    }
}

function Build-LinuxArch([string]$arch) {
    $target = Get-LinuxTarget $arch
    $distName = Get-DistName $arch

    $installed = @(rustup target list --installed)
    if ($installed -notcontains $target) {
        Write-Host "Adding Rust target $target ..."
        rustup target add $target
        if ($LASTEXITCODE -ne 0) { throw "rustup target add failed for $target" }
    }

    Write-Host "Cross-building $target (release) ..."
    cargo zigbuild --release --target $target
    if ($LASTEXITCODE -ne 0) {
        throw "cargo zigbuild failed for $target"
    }

    $meta = cargo metadata --format-version 1 --no-deps | ConvertFrom-Json
    $bin = Join-Path $meta.target_directory "$target\release\security_tool"
    if (-not (Test-Path $bin)) {
        throw "Linux binary not found at $bin"
    }

    $out = Join-Path "dist" $distName
    Copy-Item -Force $bin $out
    Write-Host "Linux binary: $out"
    Write-Host "On matching Ubuntu ($arch): chmod +x ./$distName && ./$distName collect --output ./security_report.txt"
}

$null = cargo zigbuild -h 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "cargo-zigbuild not installed. Run: cargo install cargo-zigbuild"
}

New-Item -ItemType Directory -Force -Path dist | Out-Null

$archs = if ($Arch -eq "both") { @("x86_64", "arm64") } else { @($Arch) }
foreach ($a in $archs) {
    Build-LinuxArch $a
}

Copy-Item -Force "SecurityPlan.md" "dist\SecurityPlan.md"
Copy-Item -Force "collect_spec.md" "dist\collect_spec.md" -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "If Ubuntu says 'Exec format error', check CPU arch:"
Write-Host "  uname -m"
Write-Host "  x86_64  -> security_tool-linux-x86_64"
Write-Host "  aarch64 -> security_tool-linux-aarch64"
