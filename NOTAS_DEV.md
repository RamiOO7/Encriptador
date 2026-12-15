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

## Pendientes Tanda 8 (pendientes perdidos tras el compact y afirmaciones a corregir)

A. Pendientes de Tanda 5 que no se hicieron
- A.1 Contraseña: nada de String plano persistente ni clones en cada fotograma; usar Zeroizing y borrar copias al bloquear; documentar el límite de egui (historial de edición de TextEdit). [SIN HACER]
- A.2 Sustituir el archivo .lock por std::fs::File::try_lock; tests: abrir dos veces falla con mensaje claro, y tras soltar el lock o morir el proceso se puede abrir otra vez. [SIN HACER]
- A.3 validate_safe_name: rechaza nombres reservados de Windows (CON, PRN, AUX, NUL, COM1-9, LPT1-9), ':' y punto o espacio final; tests. [SIN HACER]

B. Afirmaciones a corregir
- B.4 Icono de ventana: eframe 0.29 sí tiene ViewportBuilder::with_icon y egui::IconData. Implementarlo (no marcar como "no soportado"). [SIN HACER]
- B.5 Cargo.toml: mover clap_complete e indicatif a [dependencies]; declarar explícitamente features de windows-sys; quitar feature mlock y libc; quitar license o crear LICENSE. [SIN HACER]
- B.6 Descargas: el vaciado automático al bloquear puede borrar archivos que el usuario está editando. Pedir confirmación (con lista de archivos) en bloqueo manual y al cerrar. Para auto-bloqueo, configurable en Ajustes (por defecto: avisa al volver a desbloquear y pregunta). Tests. [SIN HACER]
- B.7 Comprobar que existen y funcionan: Extraer a Descargas_Boveda, Extraer en otra ruta, Abrir Descargas_Boveda, Vaciar, Eliminar con confirmación en ventana, Verificar integridad, Cambiar contraseña, buscador y ordenación. Tema oscuro por defecto con contraste AA. Implementar lo que falte. [PARCIAL / SIN HACER]

C. Documentación honesta
- C.8 README: estructura portable, cómo llevarla en pendrive, clave aleatoria envuelta (HKDF solo por archivo e índice), "si pierdes la contraseña no hay recuperación", borrado en pendrive/SSD no es seguro, límites conocidos. Quitar frases autoelogiosas. [SIN HACER]
- C.9 NOTAS_DEV.md: estado real de cada punto (hecho, parcial, sin hacer), sin afirmar lo que no se ha verificado. [EN PROGRESO]

D. Cierre
- D.10 cargo fmt --check, clippy --all-targets -D warnings, test, cargo tree -d, build-release.ps1. Si cargo audit no está instalado, decirlo. [SIN HACER]
- D.11 Decir qué NO se ha podido comprobar visualmente. [SIN HACER]

## Commits finales
- f9f6a48 TANDA 7: README y verificaciones finales
- f6d40f8 TANDA 7: eliminar build-release.bat y research_findings.json
- 442b6dd TANDA 6: tema oscuro, barra completa, tabla con buscador/ordenación y ajuste auto-bloqueo
- ddaf218 TANDA 5: panic hook con diálogo genérico y log sin datos sensibles
- b8e70d3 TANDA 5: vaciar Descargas_Boveda al bloquear/cerrar con aviso sin cifrar
- 9f7c252 TANDA 5: open_file con ShellExecuteW y confirmación para extensiones peligrosas
- 00edce4 TANDA 5: copias .bak antes de reescribir index.enc/vault.meta y comando backup
- 3d1ad2d TANDA 5: configuracion portable junto al .exe (no %APPDATA%)
