# NOTAS_DEV — estado de la entrega

Este archivo resume lo implementado y lo que no se pudo completar ni
comprobar visualmente en el proyecto "Bóveda Cifrada" (Rust, eframe 0.29 +
egui 0.29 + rfd 0.13).

## ¿Qué se implementó?

### TANDA 5 (bloqueo, descargas, panic hook) — ya preexistente
- `lock_now()` centralizado + hilo vigilante de inactividad para ventanas
  minimizadas.
- Configuración portable junto al .exe (sin %APPDATA%).
- Copias `.bak` antes de reescribir `index.enc`/`vault.meta`.
- `open_file()` con `ShellExecuteW` y confirmación para extensiones
  peligrosas.
- Vaciado de `Descargas_Boveda` al bloquear/cerrar, con aviso de archivos
  sin cifrar.
- Panic hook con diálogo genérico y `panic.log` sin datos sensibles.
- Tema oscuro/claro, barra de herramientas, tabla con buscador y ordenación,
  auto-bloqueo ajustable.

### Corrección de rumbo (pasted 67ca) — esta sesión

- Punto 1 (commit 268be74): "Cambiar contraseña" en la GUI. Causa real =
  (a): `submit_change_password` leía campos Zeroizing siempre vacíos en
  lugar de los buffers de edición. Fix: leer de
  `change_old_buffer`/`change_new_buffer`/`change_new_confirm_buffer` y
  re-derivar `vault_key` tras el éxito (`password_change_pending` +
  `poll_worker`). 4 tests de GUI.
- Punto 2 (commit a758357): botones "Ordenar por nombre/tamaño" con toggle
  A-Z/Z-A al pulsar dos veces, resaltado del activo y texto sin símbolos.
  Método `BovedaApp::ordenar_indices()`. 4 tests de GUI.
- Punto 3 (commit 936d513): rate limiting. Los intentos durante un bloqueo
  cuentan como fallos y extienden el bloqueo (7-8 fallos alcanzan el tope
  de 60 s); contador a 0 tras acierto; botón Desbloquear deshabilitado con
  cuenta atrás. Test de GUI.
- Punto 4 (commit c16a372): integridad. `verify`/`get` fallan al alterar un
  byte de `.blob`, `index.enc` o `vault.meta`, y al truncar un blob; sin
  panic. 5 tests.
- Punto 5 (commit 7782906): cierre brusco. Proceso hijo con `try_lock`; al
  morir el proceso se puede abrir la bóveda de nuevo. `verify` avisa sobre
  residuos `.part` de escritura interrumpida; la bóveda sigue abriéndose con
  `.part` y `.bak` huérfanos.
- Punto 6 (commit 35e894b): auto-bloqueo GUI con reloj inyectable
  (`AutoLock::with_clock`). 59 s no bloquea / 60 s sí (umbral 60 s); el
  ratón reinicia el contador; tras bloquear no queda clave, contraseña ni
  lista de archivos.
- Punto 7 (ya cubierto): `validate_safe_name` rechaza path traversal `../`,
  nombres reservados de Windows, `:`, punto/espacio final y rutas absolutas;
  la extracción no sobrescribe (`get_with_key` revisa `dst.exists()`).
- Punto 8 (ya cubierto): rutas a partir de `current_exe().parent()`,
  portable (nada fuera de la carpeta del exe).
- Punto 9 (commit 4ba98d6): archivos grandes. Round-trip de 100 MB con
  SHA-256, archivo vacío, 64 KiB exacto y tiempo medido.
- Punto 10 (ya cubierto): extraer deja en `Descargas_Boveda`, vaciado con
  confirmación, traversal bloqueado y aviso de archivos sin cifrar.

### Verificaciones finales (cierre 11)
- `cargo fmt --check`: limpio.
- `cargo clippy --all-targets -- -D warnings`: 0 warnings.
- `cargo test -- --test-threads=1`: **78 tests pasan**.
- `cargo build --release`: OK.
- `build-release.ps1`: OK. Ejecutable `dist/boveda.exe` generado con hash
  SHA-256 `08261A663779BA5115D2D6DB32F065C880A29CA27D2AC33D43F5E4F20005C7EA`
  y fichero `dist/boveda.exe.sha256`.

## Restricciones respetadas
- No se modificó el cifrado ni el formato de `vault.meta`/blobs.
- Contraseñas y claves con `Zeroizing`, nunca `String` plano persistente
  (salvo el historial interno de edición de egui).
- No se hizo `git push`. No se tocó `context-graph-memory/`.

## Qué NO se ha podido comprobar visualmente
- La interfaz gráfica no se pudo probar en este entorno (no hay display
  disponible); el contraste del tema oscuro no está verificado a nivel AA ni
  se ha sometido a una auditoría de accesibilidad.
- El comportamiento real en un pendrive/USB no se probó.
- `cargo audit` no está instalado en este entorno y no se pudo ejecutar.
- CI real en GitHub no ejecutado.
