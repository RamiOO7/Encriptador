# publicarlimpio.ps1
#
# Prepara una copia limpia del árbol actual para publicar como un repositorio
# Git nuevo (sin historial previo), listo para subir a GitHub.
#
# No se ejecuta aquí: solo se deja escrito. Para probar sin commitear,
# ejecutar con el switch -WhatIf (simula y sale antes del commit).
#
# Uso:
#   ./publicar-limpio.ps1 -Destino "C:\tmp\boveda-limpio" -WhatIf
#   ./publicar-limpio.ps1 -Destino "C:\tmp\boveda-limpio"

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Destino,

    [switch] $WhatIf
)

$ErrorActionPreference = "Stop"

$raiz = Resolve-Path "."
$destino = Resolve-Path $Destino -ErrorAction SilentlyContinue

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 1. Clonar el árbol actual a una carpeta nueva SIN .git
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
if ($WhatIf) {
    Write-Host "[WHATIF] Clonaría el árbol de '$raiz' a '$Destino' (sin .git)." -ForegroundColor Cyan
} else {
    if (-not $destino) {
        $destino = [System.IO.Path]::GetFullPath($Destino)
        if (-not (Test-Path $destino)) {
            New-Item -ItemType Directory -Path $destino | Out-Null
        }
        $destino = Resolve-Path $destino
    }

    Write-Host "Clonando árbol a '$destino'..." -ForegroundColor Cyan
    Get-ChildItem -Path $raiz -Exclude .git | Copy-Item -Destination $destino -Recurse -Force
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 2. git init -b main en la carpeta nueva
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
if ($WhatIf) {
    Write-Host "[WHATIF] Ejecutaría: cd '$destino' ; git init -b main" -ForegroundColor Cyan
} else {
    Push-Location $destino
    try {
        git init -b main | Out-Default
    } finally {
        Pop-Location
    }
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 3. Comprobar con git ls-files que no hay artefactos prohibidos
#    dist/, target/, boveda_datos/, .exe, .blob, .bak
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
$prohibidos = @("dist/", "target/", "boveda_datos/", ".exe", ".blob", ".bak")

if ($WhatIf) {
    Write-Host "[WHATIF] Ejecutaría git ls-files y rechazaría si coincide con: $($prohibidos -join ', ')" -ForegroundColor Cyan
} else {
    Push-Location $destino
    try {
        $listado = git ls-files
    } finally {
        Pop-Location
    }

    $hallazgos = @()
    foreach ($patron in $prohibidos) {
        $coincidencias = $listado | Where-Object { $_ -like "*$patron*" }
        foreach ($c in $coincidencias) {
            $hallazgos += "PROHIBIDO ($patron): $c"
        }
    }

    if ($hallazgos.Count -gt 0) {
        Write-Host "git ls-files:" -ForegroundColor Cyan
        $listado
        Write-Error "Se encontraron archivos prohibidos para publicar:`n$($hallazgos -join "`n")"
    } else {
        Write-Host "git ls-files limpio: no hay dist/, target/, boveda_datos/, .exe, .blob ni .bak." -ForegroundColor Green
    }
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 4. Mostrar git ls-files y pedir confirmación antes del único commit inicial
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
if ($WhatIf) {
    Write-Host "[WHATIF] Mostraría git ls-files y pediría confirmación antes de commitear 'Initial commit'." -ForegroundColor Cyan
    Write-Host "[WHATIF] Simulación terminada. No se crearon commits." -ForegroundColor Green
    exit 0
}

Write-Host "`n=== Contenido que se commitearía (git ls-files) ===" -ForegroundColor Cyan
Push-Location $destino
try {
    git ls-files | ForEach-Object { Write-Host "  $_" }
} finally {
    Pop-Location
}

Write-Host "`nEl commit se hará con el autor configurado en el entorno de git local." -ForegroundColor Cyan
$confirm = Read-Host "¿Confirma que desea crear el único commit inicial 'Initial commit' en '$destino'? (s/N)"
if ($confirm -ne "s" -and $confirm -ne "S") {
    Write-Host "Cancelado por el usuario." -ForegroundColor Yellow
    exit 0
}

Push-Location $destino
try {
    git add -A
    git commit -m "Initial commit" | Out-Default
    Write-Host "`nCommit inicial creado. Autor: $(git config user.name) <$(git config user.email)>" -ForegroundColor Green
} finally {
    Pop-Location
}

Write-Host "`nListo. El repositorio limpio queda en '$destino'." -ForegroundColor Green
