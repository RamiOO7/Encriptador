# copiar-a-limpio.ps1
#
# Copia el árbol actual de "Bóveda Cifrada" a un destino limpio, excluyendo
# artefactos de construcción, datos de la bóveda y herramientas de usuario
# (.claude), listo para revisión o para publicar como repositorio nuevo.
#
# NO se ejecuta en esta sesión. Para probar sin copiar, usar -WhatIf.
#
# Uso:
#   .\copiar-a-limpio.ps1 -Destino "C:\tmp\boveda-limpio" -WhatIf
#   .\copiar-a-limpio.ps1 -Destino "C:\tmp\boveda-limpio"
#
# Después de copiar (sin -WhatIf), el destino contiene solo el árbol fuente:
# se puede ejecutar `git init -b main` + `git add -A` + commit allí si se
# desea iniciar un repositorio nuevo (ver publicar-limpio.ps1).

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Destino,

    [switch] $WhatIf
)

$ErrorActionPreference = "Stop"

$raiz = Resolve-Path "."
$destinoCompleto = [System.IO.Path]::GetFullPath($Destino)

# Carpetas y patrones que NO se copian (árbol limpio para publicar).
$excluir = @(
    ".git",
    "target",
    "dist",
    "boveda_datos",
    "Descargas_Boveda",
    "src_backup",
    ".claude",
    "*.exe",
    "*.dll",
    "*.pdb",
    "*.lock",
    "*.bak",
    "panic.log",
    "*.tmp",
    "build-release.log",
    "serve_out.txt",
    "serve_err.txt",
    "research_findings.json"
)

function Excluido($nombre) {
    foreach ($patron in $excluir) {
        if ($nombre -like $patron) { return $true }
    }
    return $false
}

if ($WhatIf) {
    Write-Host "[WHATIF] Copiaría el árbol de '$raiz' a '$destinoCompleto'." -ForegroundColor Cyan
    Write-Host "[WHATIF] Excluiría: $($excluir -join ', ')" -ForegroundColor Cyan
    Write-Host "[WHATIF] Simulación terminada. No se copió nada." -ForegroundColor Green
    exit 0
}

if (-not (Test-Path $destinoCompleto)) {
    New-Item -ItemType Directory -Path $destinoCompleto | Out-Null
}
$destinoCompleto = Resolve-Path $destinoCompleto

Write-Host "Copiando árbol limpio a '$destinoCompleto'..." -ForegroundColor Cyan

Get-ChildItem -Path $raiz -Force | Where-Object { -not (Excluido $_.Name) } | ForEach-Object {
    $origen = $_.FullName
    $destinoItem = Join-Path $destinoCompleto $_.Name
    if ($_.PSIsContainer) {
        Copy-Item -Path $origen -Destination $destinoItem -Recurse -Force
    } else {
        Copy-Item -Path $origen -Destination $destinoItem -Force
    }
    Write-Host "  copiado: $($_.Name)"
}

Write-Host "`nÁrbol copiado:" -ForegroundColor Cyan
Get-ChildItem -Path $destinoCompleto -Recurse | Select-Object -ExpandProperty FullName

Write-Host "`nListo. Revisar el destino antes de publicar." -ForegroundColor Green
Write-Host "Nota: este script solo copia; no hace git init ni commit." -ForegroundColor Yellow
