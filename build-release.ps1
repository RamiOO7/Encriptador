<#
.SYNOPSIS
    Build script for Bóveda - Creates optimized portable release executable

.DESCRIPTION
    Compiles boveda with release optimizations (LTO, strip, single codegen unit),
    runs quality checks (fmt, clippy, tests), and copies the executable to dist/

.EXAMPLE
    .\build-release.ps1
#>

param()

# Configuración
$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$DistDir = Join-Path $ProjectRoot "dist"
$ExeName = "boveda.exe"
$TargetExe = Join-Path (Join-Path $ProjectRoot "target\release") $ExeName
$DistExe = Join-Path $DistDir $ExeName

Write-Host "=== Bóveda - Build Release ===" -ForegroundColor Cyan
Write-Host "Directorio del proyecto: $ProjectRoot" -ForegroundColor Gray

# Verificar que estamos en el directorio correcto
if (-not (Test-Path (Join-Path $ProjectRoot "Cargo.toml"))) {
    Write-Error "No se encontró Cargo.toml en $ProjectRoot"
    exit 1
}

# Verificar Rust
$rustVersion = rustc --version 2>$null
if (-not $?) {
    Write-Error "Rust no está instalado o no está en PATH"
    exit 1
}
Write-Host "Rust: $rustVersion" -ForegroundColor Gray

# 1. Verificar formato
Write-Host "`n[1/5] Verificando formato (cargo fmt)..." -ForegroundColor Yellow
cargo fmt -- --check
if (-not $?) {
    Write-Error "Formato incorrecto. Ejecuta 'cargo fmt' para corregir."
    exit 1
}
Write-Host "  OK - Formato correcto" -ForegroundColor Green

# 2. Clippy (sin warnings)
Write-Host "`n[2/5] Ejecutando clippy..." -ForegroundColor Yellow
cargo clippy --features serve -- -D warnings
if (-not $?) {
    Write-Error "Clippy encontró warnings/errors"
    exit 1
}
Write-Host "  OK - Clippy limpio" -ForegroundColor Green

# 3. Tests
Write-Host "`n[3/5] Ejecutando tests..." -ForegroundColor Yellow
cargo test --features serve
if (-not $?) {
    Write-Error "Tests fallaron"
    exit 1
}
Write-Host "  OK - Tests pasan" -ForegroundColor Green

# 4. Build release optimizado
Write-Host "`n[4/5] Compilando release optimizado..." -ForegroundColor Yellow
cargo build --release --features serve
if (-not $?) {
    Write-Error "Compilación falló"
    exit 1
}
Write-Host "  OK - Build completado" -ForegroundColor Green

# Verificar que el exe existe
if (-not (Test-Path $TargetExe)) {
    Write-Error "No se encontró el ejecutable en $TargetExe"
    exit 1
}

$size = (Get-Item $TargetExe).Length / 1MB
Write-Host "  Tamaño: $([math]::Round($size, 2)) MB" -ForegroundColor Gray

# 5. Copiar a dist/
Write-Host "`n[5/5] Copiando a dist/..." -ForegroundColor Yellow
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Copy-Item $TargetExe $DistExe -Force
Write-Host "  OK - Copiado a $DistExe" -ForegroundColor Green

# Resumen
Write-Host "`n=== Build completado con éxito ===" -ForegroundColor Cyan
Write-Host "Ejecutable portable: $DistExe" -ForegroundColor White
Write-Host "`nUso portable:" -ForegroundColor Yellow
Write-Host "  1. Copia '$ExeName' a cualquier carpeta" -ForegroundColor White
Write-Host "  2. Ejecútalo (doble clic o terminal)" -ForegroundColor White
Write-Host "  3. Se creará 'boveda_datos/' junto al exe" -ForegroundColor White
Write-Host "  4. Se abrirá el navegador en la interfaz web" -ForegroundColor White
Write-Host "`nOpciones:" -ForegroundColor Yellow
Write-Host "  .\boveda.exe app --port 8080 --no-browser --auto-lock 600" -ForegroundColor White