# Bóveda Cifrada

Aplicación de escritorio para cifrar archivos personales con una contraseña
maestra única. Construida con Rust, eframe 0.29 + egui 0.29 + rfd 0.13.

## Características

- Cifrado Argon2id (m=64 MiB, t=3, p=1) + AES-256-GCM por streaming en
  bloques de 64 KiB, con HKDF-SHA256.
- Sobrescritura atómica y copias `.bak` antes de reescribir `index.enc` y
  `vault.meta`.
- Cambio de contraseña sin recifrar los datos (re-envuelve la clave de bóveda).
- Contraseñas y claves en memoria con `Zeroizing`, nunca `String` plano
  persistente.
- Bloqueo centralizado: botón "Bloquear", auto-bloqueo por inactividad
  (10 min por defecto, 0 = desactivado) y hilo vigilante para ventanas
  minimizadas.
- Al bloquear o cerrar la app se vacía `Descargas_Boveda` para no dejar
  archivos descifrados sin cifrar, con aviso si quedan sobrantes.
- Apertura de archivos mediante `ShellExecuteW` con confirmación para
  extensiones potencialmente peligrosas (exe, bat, cmd, ps1, vbs, js, lnk,
  scr, msi, com).
- Modo portable: configuración y datos junto al ejecutable (no %APPDATA%).
- Copia de seguridad CLI: `backup <destino>` (con `--dry-run`).
- Autocompletado de shell: `completions <shell>`.
- Tema oscuro/claro, barra de herramientas, tabla con buscador y ordenación,
  tiempo de auto-bloqueo ajustable.
- Panic hook con diálogo genérico y log sin datos sensibles.

## Requisitos

- Rust toolchain estable (probado con Rust 1.100.1).
- En Windows: objetivo de compilación nativo.

## Compilación

```bash
cargo build --release
```

El ejecutable queda en `target/release/boveda.exe`.

## Ejecución

Interfaz gráfica (por defecto si no se pasa subcomando):

```bash
./target/release/boveda.exe --gui
```

O directamente sin argumentos. La carpeta de datos se crea junto al
ejecutable (`boveda_datos`).

## CLI

```bash
./target/release/boveda.exe init
./target/release/boveda.exe add <archivo> [--recursive]
./target/release/boveda.exe list
./target/release/boveda.exe get <nombre> [--out <carpeta>] [--all]
./target/release/boveda.exe rm <nombre>
./target/release/boveda.exe passwd
./target/release/boveda.exe verify
./target/release/boveda.exe config show
./target/release/boveda.exe backup <destino> [--dry-run]
./target/release/boveda.exe completions <bash|zsh|fish|powershell|elvish>
```

Opciones globales: `-d <carpeta>`, `--dry-run`, `-v`, `--quiet`,
`--no-progress`, `--no-interactive`, `--gui`.

## Seguridad

- No se modifica el formato de cifrado ni `vault.meta`/blobs.
- Las contraseñas y claves se manejan con `Zeroizing`.
- La interfaz muestra mensajes en español, sin filtrar rutas completas ni
  datos sensibles, y sin avisos duplicados ni falsos.

## Verificaciones

```bash
cargo fmt --check
cargo clippy --all-targets -- --deny warnings
cargo test
cargo tree
```

El script de publicación para Windows es `build-release.ps1`.

## Licencia

MIT OR Apache-2.0.
