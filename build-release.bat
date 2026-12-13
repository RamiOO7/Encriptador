@echo off
REM Build script for Bóveda - Creates optimized portable release executable
REM Usage: build-release.bat

setlocal enabledelayedexpansion

echo === Bóveda - Build Release ===
echo Directorio del proyecto: %CD%

REM Verificar que estamos en el directorio correcto
if not exist "Cargo.toml" (
    echo Error: No se encontró Cargo.toml en %CD%
    exit /b 1
)

REM Verificar Rust
rustc --version >nul 2>&1
if errorlevel 1 (
    echo Error: Rust no está instalado o no está en PATH
    exit /b 1
)
for /f "tokens=*" %%i in ('rustc --version') do echo Rust: %%i

REM 1. Verificar formato
echo.
echo [1/5] Verificando formato (cargo fmt)...
cargo fmt -- --check
if errorlevel 1 (
    echo Error: Formato incorrecto. Ejecuta 'cargo fmt' para corregir.
    exit /b 1
)
echo   OK - Formato correcto

REM 2. Clippy (sin warnings)
echo.
echo [2/5] Ejecutando clippy...
cargo clippy --features serve -- -D warnings
if errorlevel 1 (
    echo Error: Clippy encontró warnings/errors
    exit /b 1
)
echo   OK - Clippy limpio

REM 3. Tests
echo.
echo [3/5] Ejecutando tests...
cargo test --features serve
if errorlevel 1 (
    echo Error: Tests fallaron
    exit /b 1
)
echo   OK - Tests pasan

REM 4. Build release optimizado
echo.
echo [4/5] Compilando release optimizado...
cargo build --release --features serve
if errorlevel 1 (
    echo Error: Compilación falló
    exit /b 1
)
echo   OK - Build completado

REM Verificar que el exe existe
if not exist "target\release\boveda.exe" (
    echo Error: No se encontró el ejecutable en target\release\boveda.exe
    exit /b 1
)

for %%f in ("target\release\boveda.exe") do set EXESIZE=%%~zf
set /a EXESIZE_MB=%EXESIZE% / 1048576
echo   Tamaño: %EXESIZE_MB% MB

REM 5. Copiar a dist/
echo.
echo [5/5] Copiando a dist\...
if not exist "dist" mkdir dist
copy /y "target\release\boveda.exe" "dist\boveda.exe" >nul
echo   OK - Copiado a dist\boveda.exe

REM Resumen
echo.
echo === Build completado con éxito ===
echo Ejecutable portable: dist\boveda.exe
echo.
echo Uso portable:
echo   1. Copia 'boveda.exe' a cualquier carpeta
echo   2. Ejecútalo (doble clic o terminal)
echo   3. Se creará 'boveda_datos\' junto al exe
echo   4. Se abrirá el navegador en la interfaz web
echo.
echo Opciones:
echo   .\boveda.exe app --port 8080 --no-browser --auto-lock 600