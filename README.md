# Bóveda - Gestor de archivos cifrados

Bóveda es una aplicación de escritorio portable para gestionar archivos cifrados con una única contraseña maestra. Incluye una interfaz web moderna que se ejecuta localmente.

## Características

- **Cifrado fuerte**: Argon2id + AES-256-GCM (streaming, 64 KiB chunks)
- **Clave de bóveda envolvente**: Cambio de contraseña sin recifrar archivos
- **Interfaz web local**: Se ejecuta en `127.0.0.1:puerto_aleatorio`, abre el navegador automáticamente
- **Modo portable**: La bóveda se guarda junto al ejecutable (`boveda_datos/`)
- **Auto-lock configurable**: Bloqueo automático por inactividad con cuenta regresiva visible
- **Seguridad**: CSP estricto, validación Host/Origin, cookies HttpOnly+SameSite=Strict, rate limiting
- **Cero dependencias externas**: HTML/CSS/JS incrustados, funciona offline
- **Zeroize**: Claves borradas de memoria al cerrar

## Uso rápido (portable)

1. Descarga `boveda.exe` (ver [Compilación](#compilación))
2. Colócalo en cualquier carpeta (ej. `C:\Herramientas\boveda.exe`)
3. Ejecútalo haciendo doble clic o desde terminal:
   ```powershell
   .\boveda.exe
   ```
4. Se creará automáticamente la carpeta `boveda_datos/` junto al exe
5. Se abrirá tu navegador en la pantalla de desbloqueo/creación de bóveda

### Opciones de línea de comandos

```powershell
# Iniciar app web (por defecto si no hay argumentos)
.\boveda.exe app

# Puerto específico (por defecto: aleatorio)
.\boveda.exe app --port 8080

# No abrir navegador automáticamente
.\boveda.exe app --no-browser

# Auto-lock personalizado (segundos, 0 = desactivado, por defecto: 300)
.\boveda.exe app --auto-lock 600
```

## Compilación

### Requisitos

- Rust 1.75+ (`rustup update stable`)
- Windows 10/11 (para build nativo)

### Build release optimizado

```powershell
# Clonar y compilar
git clone <repo>
cd boveda
cargo build --release --features serve
```

El ejecutable estará en `target/release/boveda.exe`.

### Script de build automatizado (Windows)

```powershell
# build-release.ps1
cargo build --release --features serve
$exe = "target/release/boveda.exe"
$dest = "dist/boveda.exe"
New-Item -ItemType Directory -Force -Path "dist" | Out-Null
Copy-Item $exe $dest -Force
Write-Host "Ejecutable portable listo en: $dest"
Write-Host "Copia boveda.exe a cualquier carpeta y ejecútalo."
```

### Verificaciones de calidad

```powershell
# Formato
cargo fmt -- --check

# Clippy (sin warnings)
cargo clippy --features serve -- -D warnings

# Tests
cargo test --features serve
```

## Arquitectura de seguridad

### Derivación de claves
```
Contraseña maestra
    │
    ▼
Argon2id (m=64MiB, t=3, p=1) ──▶ Clave de envoltura (32 bytes)
    │
    ▼
HKDF-SHA256 (salt: "boveda-vault-key") ──▶ Clave maestra de bóveda (32 bytes)
    │
    ├─▶ HKDF("file-key") ──▶ Clave por archivo
    └─▶ HKDF("index-key") ──▶ Clave del índice
```

### Formato de archivo
- Cada archivo → `<hash>.blob` (cifrado AES-256-GCM streaming)
- Índice cifrado → `index.enc` (mapa nombre → blob + metadatos)
- Metadatos → `vault.meta` (parámetros Argon2, salt)

### Sesión web
- Token de 32 bytes (hex) → cookie `boveda_session`
- HttpOnly + SameSite=Strict + Secure=false (localhost)
- TTL: 30 min | Auto-lock: configurable (por defecto 5 min)
- Validación Host/Origin en cada petición mutante
- Rate limiting exponencial en `/unlock` (2^intentos segundos)

## Estructura de archivos (modo portable)

```
C:\TuCarpeta\
├── boveda.exe           ← Ejecutable
└── boveda_datos/        ← Se crea automáticamente
    ├── vault.meta       ← Parámetros KDF + salt
    ├── index.enc        ← Índice cifrado (nombres → blobs)
    ├── a1b2c3d4.blob    ← Archivo cifrado
    └── ...
```

## Comandos CLI adicionales

```powershell
# Crear bóveda en ruta personalizada
.\boveda.exe init --path D:\MiBoveda

# Añadir archivos
.\boveda.exe add archivo.txt
.\boveda.exe add carpeta/ --recursive

# Listar
.\boveda.exe list

# Extraer
.\boveda.exe get archivo.txt --output .\salida\

# Eliminar
.\boveda.exe rm archivo.txt

# Cambiar contraseña (sin recifrar archivos)
.\boveda.exe passwd

# Verificar integridad
.\boveda.exe verify

# Generar autocompletado
.\boveda.exe completions powershell > _boveda.ps1
```

## Requisitos del sistema

- Windows 10/11 (x64)
- Navegador moderno (Edge, Chrome, Firefox)
- Puerto libre en 127.0.0.1 (se elige automáticamente)

## Licencia

MIT OR Apache-2.0