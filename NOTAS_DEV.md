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
- Punto 14: icono de ventana NO implementado: eframe 0.29 no expone
  `IconData`/`ViewportBuilder::icon` de forma directa en esta versión; se
  deja el icono por defecto del sistema operativo.

### TANDA 7 (limpieza y verificaciones)
- Punto 15: borrados `build-release.bat` y `research_findings.json`.
- Punto 16: `clap_complete` e `indicatif` ya estaban en `[dependencies]`.
- Punto 17: `README.md`, `cargo fmt --check`, `cargo clippy --all-targets
  -- --deny warnings`, `cargo test` (46 pasan), `cargo tree`,
  `cargo build --release`. `cargo audit` NO está instalado en este entorno
  y no se pudo ejecutar.

## Restricciones respetadas
- No se modificó el cifrado ni el formato de `vault.meta`/blobs.
- Las 46 pruebas siguen verdes.
- Contraseñas y claves con `Zeroizing`, nunca `String` plano persistente.
- UI en español, sin filtrar rutas completas ni datos sensibles, sin avisos
  duplicados ni falsos.

## ¿Qué no se pudo comprobar visualmente?
- La interfaz gráfica (eframe/egui) no se pudo lanzar ni capturar en este
  entorno (no hay sesión de escritorio/display disponible), por lo que no se
  verificó la apariencia real de: colores, tema oscuro, botones, tabla,
  buscador, diálogos de confirmación, pánico ni el vaciado de descargas.
- Se compila y los tests de lógica pasan, pero la validación visual de la GUI
  queda pendiente de ejecución en un Windows con display.

## Commits finales
- f9f6a48 TANDA 7: README y verificaciones finales
- f6d40f8 TANDA 7: eliminar build-release.bat y research_findings.json
- 442b6dd TANDA 6: tema oscuro, barra completa, tabla con buscador/ordenación y ajuste auto-bloqueo
- ddaf218 TANDA 5: panic hook con diálogo genérico y log sin datos sensibles
- b8e70d3 TANDA 5: vaciar Descargas_Boveda al bloquear/cerrar con aviso sin cifrar
- 9f7c252 TANDA 5: open_file con ShellExecuteW y confirmación para extensiones peligrosas
- 00edce4 TANDA 5: copias .bak antes de reescribir index.enc/vault.meta y comando backup
- 3d1ad2d TANDA 5: configuracion portable junto al .exe (no %APPDATA%)
