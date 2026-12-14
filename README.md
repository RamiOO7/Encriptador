# Bóveda - Gestor de archivos cifrados

Bóveda es una aplicación de escritorio portable y nativa para gestionar archivos cifrados con una única contraseña maestra. Funciona sin conexión, sin servidor y sin navegador: todo se ejecuta localmente con una interfaz gráfica construida con eframe + egui + rfd.

## Características

- **Cifrado fuerte**: Argon2id + AES-256-GCM (streaming, 64 KiB chunks)
- **Clave de bóveda envolvente**: Cambio de contraseña sin recifrar archivos
- **Interfaz de escritorio nativa**: Ventana nativa con eframe + egui, selector de archivos con rfd
- **Modo portable**: La bóveda se guarda junto al ejecutable (`boveda_datos/`), oculta en Windows
- **Descargas seguras**: Carpeta `Descargas_Boveda` y listado `ARCHIVOS_BLOQUEADOS.txt`
- **Operaciones en segundo plano**: Cifrado/descifrado en hilo aparte para no bloquear la interfaz
- **Seguridad**: Zeroize (claves borradas de memoria al cerrar), VaultLock con reintento y backoff, validación contra path traversal
- **CLI**: Operaciones por línea de comandos (init, add, list, get, rm, passwd, verify, config, completions)

## Uso rápido (portable)

1. Descarga `boveda.exe` (ver [Compilación](#compilación))
2. Colócalo en cualquier carpeta (ej. `C:\Herramientas\boveda.exe`)
3. Ejecútalo haciendo doble clic o desde terminal:
   ```powershell
   .\boveda.exe
   ```
4. Se creará automáticamente la carpeta `boveda_datos/` junto al exe
5. Se abrirá la ventana de la aplicación para crear o desbloquear la bóveda

Si se pasa `--gui` o no se indica ningún subcomando, se abre la interfaz gráfica. Con cualquier otro subcomando (`init`, `add`, `list`, …) se usa la CLI.

## Compilación

### Requisitos

- Rust 1.75+ (`rustup update stable`)
- Windows 10/11 (para build nativo)

### Build release optimizado

```powershell
# Clonar y compilar
git clone <repo>
cd boveda
cargo build --release
```

El ejecutable estará en `target/release/boveda.exe`.

### Script de build automatizado (Windows)

```powershell
# build-release.ps1
.\build-release.ps1
```

El script compila en release y copia el ejecutable a `dist/boveda.exe`.

### Verificaciones de calidad

```powershell
# Formato
cargo fmt -- --check

# Clippy (sin warnings)
cargo clippy --all-targets -- -D warnings

# Tests
cargo test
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
- Clave envuelta → `vault.meta` (wrapped_key)

### Sesión y bloqueo

- Clave de bóveda en memoria solo mientras está desbloqueada (`Zeroizing<[u8; 32]>`)
- VaultLock con archivo `.lock` y reintento con backoff exponencial
- Rate limiting: `lockout_delay_secs = 2^(fallos - 1)`, tope 60 s
- Validación de nombres de archivo contra path traversal

## Estructura de archivos (modo portable)

```
C:\TuCarpeta\
├── boveda.exe           ← Ejecutable
├── build-release.ps1    ← Script de compilación
└── boveda_datos/        ← Se crea automáticamente (oculta en Windows)
    ├── vault.meta       ← Parámetros KDF + salt + wrapped_key
    ├── index.enc        ← Índice cifrado (nombres → blobs)
    ├── a1b2c3d4.blob    ← Archivo cifrado
    └── ...
```

## Comandos CLI

```powershell
# Abrir interfaz gráfica (por defecto si no hay argumentos)
.\boveda.exe --gui

# Crear bóveda en ruta por defecto
.\boveda.exe init

# Crear bóveda en ruta personalizada
.\boveda.exe init -d D:\MiBoveda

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

# Gestión de configuración
.\boveda.exe config show
.\boveda.exe config set-vault D:\MiBoveda

# Generar autocompletado
.\boveda.exe completions powershell > _boveda.ps1
```

## Requisitos del sistema

- Windows 10/11 (x64)
- No requiere navegador ni conexión a internet

## Licencia

MIT OR Apache-2.0
