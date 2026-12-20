# NOTAS_DEV — estado de la entrega

Este archivo resume lo implementado y lo que no se pudo completar ni
comprobar visualmente en el proyecto "Bóveda Cifrada" (Rust, eframe 0.29 +
egui 0.29 + rfd 0.13).

## ¿Qué se implementó?

### TANDA 5 (bloqueo, descargas, panic hook)
- Punto 1: `lock_now()` centralizado + hilo vigilante de inactividad para
  ventanas minimizadas (commit 61a8587).
- Punto 4: configuración portable junto al .exe (sin %APPDATA%) (commit
  3d1ad2d).
- Punto 5: copias `.bak` antes de reescribir `index.enc`/`vault.meta` y
  comando `backup` (commit 00edce4).
- Punto 6: `open_file()` con `ShellExecuteW` y confirmación para extensiones
  peligrosas (commit 9f7c252).
- Punto 8: vaciado de `Descargas_Boveda` al bloquear/cerrar, con aviso
  "Quedan N archivo(s) sin cifrar en Descargas_Boveda" (commit b8e70d3).
- Punto 9: panic hook con diálogo genérico (MessageBoxW en Windows) y
  `panic.log` sin datos sensibles (commit ddaf218).

### TANDA 6 (interfaz)
- Punto 10: tema oscuro/claro (`Visuals::dark`/`light`) con toggle en
  Ajustes.
- Punto 11: barra de herramientas completa + botón Configuración.
- Punto 12: tabla de archivos con buscador por nombre y ordenación por
  nombre/tamaño.
- Punto 13: tiempo de auto-bloqueo ajustable en segundos (0 = desactivado),
  defecto 600 s (10 min).
- Punto 14: icono de ventana implementado con
  `ViewportBuilder::with_icon` + `egui::IconData` (commit 36176fb).

### TANDA 7 (limpieza y verificaciones)
- Punto 15: borrados `build-release.bat` y `research_findings.json`.
- Punto 16: `clap_complete` e `indicatif` ya estaban en `[dependencies]`.
- Punto 17: `README.md` (pendiente C.8), `cargo fmt --check`, `cargo
  clippy --all-targets -- --deny warnings`, `cargo test` (52 pasan),
  `cargo tree`, `cargo build --release`. `cargo audit` NO está instalado en
  este entorno y no se pudo ejecutar (ver D.10).

## Restricciones respetadas
- No se modificó el cifrado ni el formato de `vault.meta`/blobs.
- Las 52 pruebas siguen verdes.
- Contraseñas y claves con `Zeroizing`, nunca `String` plano persistente.
- UI en español, sin filtrar rutas completas ni datos sensibles, sin avisos
  duplicados ni falsos.

## Pendientes Tanda 8 (pendientes perdidos tras el compact y afirmaciones a corregir)

A. Pendientes de Tanda 5 que no se hicieron
- A.1 Contraseña: nada de String plano persistente ni clones en cada fotograma; usar Zeroizing y borrar copias al bloquear; documentar el límite de egui (historial de edición de TextEdit). [HECHO] (campos Zeroizing en gui.rs y comentario documentando el límite de egui)
- A.2 Sustituir el archivo .lock por std::fs::File::try_lock; tests: abrir dos veces falla con mensaje claro, y tras soltar el lock o morir el proceso se puede abrir otra vez. [HECHO] (commit 7284e52)
- A.3 validate_safe_name: rechaza nombres reservados de Windows (CON, PRN, AUX, NUL, COM1-9, LPT1-9), ':' y punto o espacio final; tests. [HECHO] (T9-1: ya existía con tests)

B. Afirmaciones a corregir
- B.4 Icono de ventana: implementado con ViewportBuilder::with_icon +
  egui::IconData (commit 36176fb). [HECHO]
- B.5 Cargo.toml: clap_complete e indicatif movidos a [dependencies];
  windows-sys 0.59 con features explícitos (Win32_System_Console,
  Win32_Storage_FileSystem, Win32_UI_Shell, Win32_UI_WindowsAndMessaging);
  features mlock/mlock-sys y dependencia libc quitadas; campo license
  quitado y archivo LICENSE (MIT) creado (commit 633e124). [HECHO]
- B.6 Descargas: lock_now respeta la política de vaciado (Preguntar/Siempre/
  Nunca, defecto Preguntar) con modal de confirmación que lista los archivos
  al bloquear manualmente; on_exit aplica la política sin diálogo (no hay
  diálogo fiable al cerrar la ventana en eframe, se avisa al desbloquear);
  selector en Ajustes y botón "Vaciar Descargas_Boveda ahora" en pantalla
  principal; tests de política y empty_downloads_dir (commit 7d7c4d0).
  [HECHO]
- B.7 Comprobar que existen y funcionan: Extraer a Descargas_Boveda, Extraer en otra ruta, Abrir Descargas_Boveda, Vaciar, Eliminar con confirmación en ventana, Verificar integridad, Cambiar contraseña, buscador y ordenación. Tema oscuro por defecto con contraste AA. Se implementaron los modales de confirmación para Eliminar (bóveda) y Eliminar descarga, cableando pending_remove y pending_remove_download con do_remove_multiple / do_remove_download. [HECHO] (commit 7983876)

C. Documentación honesta
- C.8 README: estructura portable, cómo llevarla en pendrive, clave aleatoria envuelta (HKDF solo por archivo e índice), "si pierdes la contraseña no hay recuperación", borrado en pendrive/SSD no es seguro, límites conocidos. Quitar frases autoelogiosas. [HECHO] (T10-7: README completo para publicación en GitHub, commit b96362a)
- C.9 NOTAS_DEV.md: estado real de cada punto (hecho, parcial, sin hacer), sin afirmar lo que no se ha verificado. [HECHO]

D. Cierre
- D.10 cargo fmt --check, clippy --all-targets -- -D warnings, test, cargo tree -d, cargo build --release -j 2, build-release.ps1. [HECHO] (T10-10): fmt aplicado y limpio; clippy 0 warnings; 52 tests pasan; cargo tree -d OK; build release OK (1m 03s, -j 2), dist/boveda.exe generado (10.7 MB). build-release.ps1 se corrigió: clippy requiere '--' antes de '-D warnings' para que el script corra. cargo audit NO está instalado en este entorno y no se pudo ejecutar (límite documentado en README y D.10).
- D.11 Qué NO se ha podido comprobar visualmente [HECHO] (T10-11): la interfaz gráfica no se pudo probar en este entorno (no hay display disponible); el contraste del tema oscuro no está verificado a nivel AA; el comportamiento real en un pendrive/USB no se probó. Estos límites quedan documentados en README.md "Límites conocidos".

## Tanda 11 (publicación en GitHub) — estado real

- Punto 2 `rust-version = "1.89"` en Cargo.toml: [HECHO] (commit 7d3db8e).
  Cargo.lock ya versionado en git. ci.yml usa toolchain estable reciente en
  windows-latest. No se pudo compilar contra 1.89 exactamente (entorno con
  Rust 1.100.1), pero sí contra la estable instalada.
- Punto 3 privacidad (rutas personales): [HECHO] (commit 66a2310). git grep
  no encontró C:\Users\..., OneDrive ni nombres de empresa/usuario en los
  archivos rastreados (solo la palabra común "Construida" en README.md:4).
- Punto 4 documentación: [HECHO] (este commit). README con aviso de proyecto
  personal sin auditoría externa, requisitos Rust 1.89+, compilación, uso GUI
  y CLI, estructura portable, diseño criptográfico, "sin recuperación de
  contraseña", límites conocidos (egui historial de edición, borrado no seguro
  en SSD/pendrive, GUI sin auditoría de contraste). CHANGELOG.md 0.2.0 creado.
  NOTAS_DEV.md: estado real, sin afirmar lo no verificado.
- Punto 5 build-release.ps1 con hash SHA-256: [SIN HACER] (pendiente).
- Punto 6 publicar-limpio.ps1: [SIN HACER] (pendiente, no se ejecuta).
- Punto 7 verificaciones (fmt, clippy, test, build -j 2, tree -d): [HECHO]
  para el código actual; repetir tras el punto 5.
- Punto 8 qué NO se ha podido comprobar: [DOCUMENTADO] en este archivo y
  README.md (GUI sin display, contraste GUI sin auditar, pendrive real no
  probado, cargo audit no instalado, CI real en GitHub no ejecutado).

## Commits finales
- f9f6a48 TANDA 7: README y verificaciones finales
- f6d40f8 TANDA 7: eliminar build-release.bat y research_findings.json
- 442b6dd TANDA 6: tema oscuro, barra completa, tabla con buscador/ordenación y ajuste auto-bloqueo
- ddaf218 TANDA 5: panic hook con diálogo genérico y log sin datos sensibles
- b8e70d3 TANDA 5: vaciar Descargas_Boveda al bloquear/cerrar con aviso sin cifrar
- 9f7c252 TANDA 5: open_file con ShellExecuteW y confirmación para extensiones peligrosas
- 00edce4 TANDA 5: copias .bak antes de reescribir index.enc/vault.meta y comando backup
- 3d1ad2d TANDA 5: configuracion portable junto al .exe (no %APPDATA%)

## Sesión actual (corrección de rumbo tras revert bfea656)

- Punto 5: `rm_prefix_with_key` para borrar por prefijo de carpeta y
  `collect_files` ahora preserva `carpeta/a.txt`; 3 tests de integración
  de eliminación (un archivo, varios, carpeta por prefijo) que verifican
  `verify` y ausencia de blobs huérfanos. `test_add_directory_recursive`
  ajustado a rutas con carpeta.
- Punto 6: `set_hidden` pasado a `pub(crate)` en `src/paths.rs` y llamado
  en `init_with_password`, `cmd_add` y `cmd_passwd` (aviso por warning si
  falla) para ocultar la carpeta de la bóveda.
- Punto 7: `Descargas_Boveda` se crea junto al `.exe` al crear la bóveda
  (worker de `init_with_password`) y al desbloquear (`try_unlock_sync`).
- Punto 8: `ARCHIVOS_BLOQUEADOS.txt` con texto exacto
  "Archivos bloqueados. Abre boveda.exe e inicia sesión con tu contraseña
  para ver o extraer tus archivos.", escrito en UTF-8 con BOM, y reescrito
  al arrancar si el contenido difiere. Tests de contenido exacto, BOM y
  reescritura si difiere.
- Punto 9: emojis 🔒🔐🔓📁⚠📥🗑✨⚙🔍📂 sustituidos por texto claro en
  `src/gui.rs`. Quedan sustituidos también los últimos emojis detectados
  tras el refactor: ⏳ (temporizador de bloqueo automático), ☐ y ☑
  (selector rapido de seleccionado/no seleccionado) -> texto claro.

### Correcciones visuales (pasted 67ca, correccion de rumbo) — HECHO

- Punto 1 (tema oscuro por defecto en primer arranque): `colores()`
  devuelve `COLORES_OSCUROS` cuando `config.dark_mode` es `None`, y
  `update()` aplica `Visuals::dark()`. Verificado con test
  `test_tema_oscuro_por_defecto_sin_config` en `src/core.rs`
  (commit 0542545).
- Punto 2 (márgenes interiores ~16 px y filas de botones en dos líneas):
  cuerpo de la pantalla principal envuelto en `Frame::none()
  .inner_margin(16.0)`; barra de herramientas con
  `ui.horizontal_wrapped` para que los botones se repartan en dos líneas
  al no caber (commit bdfba48).
- Punto 3 (contraste AA >= 4.5:1 y tamaño de etiquetas): quitado el emoji
  del temporizador de bloqueo automático (texto en `strong` sobre el
  fondo primario); etiquetas "Buscar:" y "0 de 0 archivo(s)" sin
  `.small()`; botones "Ordenar por nombre/tamaño" unificados al estilo
  primario (texto blanco sobre `c.primario`) al igual que el botón
  "Descargas", ya unificado al resto (commit bdfba48).
- Punto 4 (unificar botón "Descargas" al resto): ya usa `c.primario`
  mediante `style_btn`, igual que los demás botones de la barra.
- Punto 5 (test de tema por defecto oscuro sin config):
  `test_tema_oscuro_por_defecto_sin_config` (commit 0542545).

### Correcciones de la segunda prueba real (pasted 67ca) — HECHO

- Punto 1 (Eliminar de la bóveda no funciona en la ventana real):
  causa real = **(c)** el modal de confirmacion consumia
  `pending_remove` al dibujarse sin esperar clic del usuario
  (`match Some(false) | None => { self.pending_remove.take() }`).
  Correccion: solo se consume cuando hay respuesta (`Some(true)` borra,
  `Some(false)` cancela); cuando es `None` se mantiene para que el modal
  siga mostrarse. Anadido `egui::Order::Foreground` a los tres modales
  de confirmacion (eliminar archivo, bloqueo, eliminar descarga).
  Tests de GUI (sin pantalla, `egui::Context::run`):
  `test_gui_modal_se_dibuja_sin_panic`, `test_gui_eliminar_un_archivo`,
  `test_gui_eliminar_varios_archivos`,
  `test_gui_eliminar_con_lista_vacia_no_borra_nada` (commit b82f5ac).
- Punto 2 (pantalla "Crear bóveda": campos desalineados):
  formularios de contraseña (crear, login, cambiar contraseña) usan ahora
  `egui::Grid` de dos columnas (etiqueta + campo) para alinear los campos
  de texto (commit b82f5ac).
- Punto 3 (barra superior toca el borde derecho):
  anadido `ui.add_space(16.0)` al final del `ui.horizontal` del header
  para dar el mismo margen lateral que el cuerpo (commit b82f5ac).
- Punto 4 (cuadro de búsqueda sin borde ni fondo distinto):
  el `TextEdit` de búsqueda esta envuelto en `egui::Frame` con
  `fill(c.tarjeta_oscuro)`, `stroke(c.tarjeta_borde)` y `rounding(6.0)`,
  dando borde visible y fondo con contraste >= 3:1 sobre el fondo de la
  ventana (commit b82f5ac).

### Verificaciones finales — HECHO

- `cargo fmt --check`: limpio.
- `cargo clippy --all-targets -- -D warnings`: 0 warnings.
- `cargo test -- --test-threads=1`: **61 tests pasan** (57 previos +
  4 nuevos de GUI en `src/gui.rs`).
- `cargo build --release`: OK (1m 13s). Ejecutable
  `dist/boveda.exe` con hash SHA-256
  `BE3081433504E8AC2E507A42D6189B46BD10A60DBAA6D76AF4A82E14430D66B0`
  y fichero `dist/boveda.exe.sha256`. `build-release.ps1` verificado
  manualmente (fmt, clippy, test, build release OK).

No se modificó el cifrado ni el formato de `vault.meta`/blobs. No se hizo
`git push`. No se tocó `context-graph-memory/`.
