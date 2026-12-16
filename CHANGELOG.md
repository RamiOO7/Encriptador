# CHANGELOG

## 0.2.0 — Pendiente de publicación en GitHub

- Icono de ventana propio embebido (`resources/icon.png`) vía
  `ViewportBuilder::with_icon(egui::IconData)`.
- Auto-bloqueo por inactividad que cuenta movimiento del ratón, scroll,
  teclado, clics y operaciones en curso como actividad.
- Opción en Ajustes "Vaciar Descargas_Boveda al bloquear por inactividad"
  (defecto: avisar y preguntar al volver a desbloquear).
- `validate_safe_name` rechaza nombres reservados de Windows (CON, PRN, AUX,
  NUL, COM1-9, LPT1-9 con o sin extensión), `:` y punto o espacio final,
  con tests.
- `Cargo.toml` declara `clap_complete` e `indicatif` en `[dependencies]`,
  `rust-version = "1.89"`, `windows-sys` con features explícitos; sin
  `libc` ni `mlock`; licencia MIT.
- `.gitignore` cubre `target/`, `dist/`, `boveda_datos/`, `Descargas_Boveda/`,
  `*.log`, `panic.log`, `*.bak`.
- `build-release.ps1` genera `dist/boveda.exe` y su hash SHA-256 en
  `dist/boveda.exe.sha256` (listo para adjuntar a un GitHub Release).
- Script `publicar-limpio.ps1` para inicializar un repositorio limpio a partir
  del árbol actual (no se ejecuta aquí).
- CI en `windows-latest`: `cargo fmt --check`, `clippy --all-targets -D
  warnings`, `cargo test`, `cargo tree -d`, `cargo build --release`.
- README completo (aviso de proyecto personal sin auditoría externa, requisitos,
  compilación, uso GUI y CLI, estructura portable, diseño criptográfico,
  "si pierdes la contraseña no hay recuperación", límites conocidos).
- LICENSE (MIT) y SECURITY.md con cómo reportar vulnerabilidades.

Nota: esta aplicación no ha sido auditada externamente por especialistas en
criptografía ni seguridad.
