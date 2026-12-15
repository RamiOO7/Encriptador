# Script de compilación en release para Bóveda Cifrada
# Requiere: Rust toolchain estable con objetivo Windows
# Para Windows: ./build-release.ps1   (desde PowerShell)

$ErrorActionPreference = "Stop"

Write-Host "=== Verificaciones previas a la compilación (release) ===" -ForegroundColor Cyan

Write-Host "--> cargo fmt --check"
cargo fmt --check
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: cargo fmt --check falló. Ejecuta 'cargo fmt' y vuelve a intentar."
    exit 1
}

Write-Host "--> cargo clippy --all-targets -- -D warnings"
cargo clippy --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: cargo clippy --all-targets -- -D warnings falló. Corrige los warnings/lints antes de liberar."
    exit 1
}

Write-Host "--> cargo test"
cargo test
if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: cargo test falló. No se libera con tests en rojo."
    exit 1
}

Write-Host "=== Compilando Bóveda Cifrada (release) ===" -ForegroundColor Cyan

cargo build --release

if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: cargo build --release falló"
    exit 1
}

Write-Host "Build completado exitosamente" -ForegroundColor Green

$distDir = Join-Path $PSScriptRoot "dist"
if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir | Out-Null
}

$srcExe = Join-Path $PSScriptRoot "target/release/boveda.exe"
$dstExe = Join-Path $distDir "boveda.exe"

if (Test-Path $srcExe) {
    Copy-Item $srcExe $dstExe -Force
    Write-Host "Ejecutable copiado a: $dstExe" -ForegroundColor Green
} else {
    Write-Error "No se encontró el ejecutable en $srcExe"
    exit 1
}

Write-Host "=== Listo ===" -ForegroundColor Cyan
