# CHANGELOG

## 0.4.0 — Pendiente de publicación en GitHub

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

### Esta pre-publicación (pasted 67ca, puntos 1-7)

- Punto 1: `vault.meta` alterado falla con mensaje claro en español (commit
  `6ef90bc`, tests).
- Punto 2: `index.enc` alterado/truncado/borrado falla; `index.bak` no se usa
  con datos viejos (commit `e4931d5`, tests).
- Punto 3: rate limiting con reloj inyectable sin tiempo real en la GUI
  (commit `dbc6463`, test de GUI).
- Punto 4: cierre brusco tolera residuos `.blob.tmp`; `passwd` nunca falla con
  ambas contraseñas (commit `9a33687`, 2 tests).
- Punto 5: auto-bloqueo GUI con reloj inyectable: 59 s no bloquea / 60 s sí
  (commit `47fddfc`, test de GUI).
- Punto 6: portabilidad con base inyectada, nada bajo `%APPDATA%`
  (commit `6d62234`, test de árbol add/get/rm/list).
- Punto 7: extracción fallida no deja `.part` ni carpeta de destino vacía
  (commit `78221ca`, test `test_extraccion_falla_blob_alterado...`).
- Punto 8: doble anidamiento `Descargas_Boveda\<archivo>\<archivo>` corregido
  al extraer desde la GUI; `do_extract_a` pasa la carpeta base como destino a
  `get_with_key` (gui.rs) con 2 tests nuevos en core.rs (commit de esta
  sesión).

Nota: esta aplicación no ha sido auditada externamente por especialistas en
criptografía ni seguridad.
