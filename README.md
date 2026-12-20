# Bóveda Cifrada

> **Aviso importante:** este es un proyecto personal desarrollado sin auditoría
> externa de criptografía ni seguridad. **No lo utilices para proteger datos
> cuyo compromiso sea inaceptable sin una revisión independiente.**
> Si pierdes la contraseña maestra, no hay forma de recuperar los datos.

Aplicación de escritorio para cifrar archivos personales con una contraseña
maestra única. Construida con Rust, eframe 0.29 + egui 0.29 + rfd 0.13.

## Características

- Cifrado Argon2id (m=64 MiB, t=3, p=1) + AES-256-GCM por streaming en bloques
  de 64 KiB, con HKDF-SHA256 para derivar claves.
- Sobreescritura atómica y copias `.bak` antes de reescribir `index.enc` y
  `vault.meta`.
- Cambio de contraseña sin recifrar los datos (re-envuelve la clave de bóveda).
- Contraseñas y claves en memoria con `Zeroizing`, nunca `String` plano
  persistente (salvo el historial interno de edición de egui, que no podemos
  borrar; ver Límites conocidos).
- Bloqueo centralizado: botón "Bloquear", auto-bloqueo por inactividad
  (10 min por defecto, 0 = desactivado) y hilo vigilante para ventanas
  minimizadas.
- Al bloquear o cerrar la app se vacía `Descargas_Boveda` para no dejar
  archivos descifrados sin cifrar, con aviso si quedan sobrantes.
- Apertura de archivos mediante `ShellExecuteW` con confirmación para
  extensiones potencialmente peligrosas.
- Modo portable: configuración y datos junto al ejecutable (no %APPDATA%).
- Copia de seguridad CLI: `backup <destino>` (con `--dry-run`).
- Autocompletado de shell: `completions <shell>`.
- Tema oscuro/claro, barra de herramientas, tabla con buscador y ordenación,
  tiempo de auto-bloqueo ajustable.
- Panic hook con diálogo genérico y log sin datos sensibles.

## Formato y seguridad

- No se modifica el formato de cifrado ni `vault.meta`/blobs.
- Cada archivo se cifra con una clave distinta derivada con HKDF-SHA256, y
  esa clave se envuelve con la clave maestra de la bóveda.
- La contraseña maestra nunca se guarda en disco: solo se deriva la clave de
  bóveda en memoria al desbloquear.
- **Si pierdes la contraseña maestra, no hay forma de recuperar los datos.**
  No hay puerta trasera ni mecanismo de recuperación.

## Estructura portable y uso en pendrive

La aplicación es portable: el ejecutable, la configuración (`config.toml`),
la carpeta de datos (`boveda_datos`), la carpeta de descargas
(`Descargas_Boveda`) y el archivo `ARCHIVOS_BLOQUEADOS.txt` viven junto al
`.exe`, sin usar `%APPDATA%`. En Windows, `boveda_datos` se marca como oculta.
`Descargas_Boveda` se crea automáticamente al crear o desbloquear la bóveda.
Puedes copiar toda la carpeta a un pendrive y ejecutarla desde allí.

Consideraciones al usar un pendrive o SSD:

- El borrado seguro **no es fiable** en pendrives y SSD: el wear leveling, la
  sobreaprovisionamiento y el remaneo de bloques pueden dejar copias de los
  datos en celdas no accesibles por sobreescritura. No confíes en el borrado
  criptográfico de archivos sobre estos medios.
- Los archivos descifrados en `Descargas_Boveda` quedan en el medio hasta que
  se vacíen la carpeta. Vacía la carpeta antes de desconectar el pendrive.

## Requisitos

- Rust 1.89 o superior (se declara `rust-version = "1.89"` en Cargo.toml).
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

## Límites conocidos

- `cargo audit` no está instalado en el entorno de desarrollo y no se pudo
  ejecutar.
- La interfaz gráfica no se ha podido comprobar visualmente en este entorno
  (no hay display disponible); el contraste del tema oscuro no está verificado
  a nivel AA ni se ha sometido a una auditoría de accesibilidad.
- egui 0.29 mantiene su propio historial de deshogo/edición interno de cada
  `TextEdit`, por lo que la contraseña escrita puede permanecer en la memoria
  de egui aunque los buffers de la app se borren con `Zeroizing`.
- El auto-bloqueo por inactividad cuenta movimiento del ratón, scroll,
  teclado y clics.
- Esta aplicación **no ha sido auditada externamente** por especialistas en
  criptografía ni seguridad. Úsala con ese conocimiento y no para proteger
  datos cuyo compromiso sea inaceptable sin una auditoría independiente.

## Verificaciones

```bash
cargo fmt --check
cargo clippy --all-targets -- --deny warnings
cargo test
cargo tree
```

El script de publicación para Windows es `build-release.ps1`.

## Licencia

MIT. Véase `LICENSE`.
