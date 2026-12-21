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
- Punto 7 (commit 4abf943): `validate_safe_name` rechaza path traversal `../`,
  rutas absolutas, nombres reservados de Windows, `:`, punto/espacio final,
  componente `.` y bytes NUL/caracteres de control; `cmd_add` rechaza path
  inexistente y nombres peligrosos sin tocar disco; `get_with_key` rechaza
  índice con entrada maliciosa y no escribe fuera del destino; `get` no
  sobrescribe archivo existente; `cmd_rm` valida temprano antes de buscar en
  el índice.
  Tests: `test_validate_safe_name_todos_los_casos_peligrosos`,
  `test_add_rechaza_path_inexistente_no_toca_disco`,
  `test_add_nombres_peligrosos_rechazados_por_validate_safe_name`,
  `test_get_rechaza_indice_con_entrada_maliciosa_no_sale_del_destino`,
  `test_get_no_sobrescribe_archivo_existente`,
  `test_rm_rechaza_nombre_peligroso_no_borra_nada`.
- Punto 8 (commit ce6cf2d): rutas a partir de un directorio base inyectado
  (portable, nada bajo %APPDATA%); crear/add/get/rm/list con recorrido de
  árbol (subcarpetas preservadas) y todo bajo el base inyectado.
  Test: `test_portabilidad_base_inyectada_arbol_add_get_rm_list`.
- Punto 9 (commit 4ba98d6): archivos grandes. Round-trip de 100 MB con
  SHA-256, archivo vacío, 64 KiB exacto y tiempo medido.
- Punto 10 (commit 7300ed2): extraer deja en carpeta de descargas
  (análogo a Descargas_Boveda); `empty_downloads_dir` borra archivos Y
  subcarpetas y nunca sigue enlaces simbólicos/puntos de unión; `remove_download`
  bloquea traversal y enlaces que apunten fuera; política de vaciado.
  Tests: `test_descargas_vaciar_borra_archivos_y_subcarpetas`,
  `test_descargas_remove_download_bloquea_symlink_externo`,
  `test_descargas_extraer_deja_en_carpeta_descargas`, más los preexistentes
  `test_empty_downloads_dir_borra_archivos_y_devuelve_cero_restantes`,
  `test_list_downloads_lista_archivos_directos`,
  `test_remove_download_bloquea_traversal`,
  `test_remove_download_borra_dentro_de_la_carpeta`,
  `test_politica_vaciar_descargas_*`.

- Corrección de ordenación de la tabla de archivos (fallo real en boveda.exe
  hash FAEFE3A9: al pulsar "Ordenar por nombre/tamaño" el botón cambiaba de
  texto pero las filas no se reordenaban):
  - Causa real: en `draw_main_screen`, `let indices = self.ordenar_indices()`
    se calculaba ANTES de procesar los botones de ordenación (línea 1333), y
    el pintado de filas (línea 1472) usaba ese `indices` ya viejo. Al pulsar
    el botón, `sort_by_size`/`sort_reverse` cambiaban (cambiaba el texto del
    botón) pero `indices` no se recalculaba hasta el siguiente repintado.
  - Fix: mover `let indices = self.ordenar_indices()` DESPUÉS de procesar los
    botones, justo antes de pintar las filas, de modo que el clic se refleje
    en el mismo fotograma. `ordenar_indices()` es la única función que devuelve
    la lista visible (filtrada+ordenada), usada por pintado, "Seleccionar todo",
    extraer y eliminar. Selección por ruta (nombre), no por índice.
  - Tests con DATOS REALES (vacio.txt 0 B, pequeno.txt 29 B, grande.bin 100 MB
    simulado, carpeta-prueba/{uno.txt,dos.txt,subcarpeta/tres.txt}) añadidos
    con `add_with_key` (mismo flujo que la GUI), clics simulados con
    `egui::test::RawInput` (Event::PointerButton sobre el botón), y comparación
    del orden de filas DIBUJADAS (TextShape del output).
  - Etiquetas del botón de tamaño corregidas: "(menor primero)" /
    "(mayor primero)" en lugar de "(A-Z)" / "(Z-A)". El botón de nombre usa
    "(A-Z)" / "(Z-A)". Se resalta el criterio activo con color.
  - Tests: `test_gui_orden_dibujado_cambia_al_pulsar_boton`,
    `test_gui_orden_dibujado_nombre_a_z`, `test_gui_orden_dibujado_nombre_z_a`,
    `test_gui_orden_dibujado_tamaño_ascendente`,
    `test_gui_orden_dibujado_tamaño_descendente`,
    `test_gui_orden_dibujado_conservado_tras_add_y_rm`,
    `test_gui_seleccion_conservada_al_reordenar`,
    `test_gui_etiquetas_boton_orden`.

### Verificaciones finales (cierre 11)
- `cargo fmt --check`: limpio.
- `cargo clippy --all-targets -- -D warnings`: 0 warnings.
- `cargo test -- --test-threads=1`: **97 tests pasan (66 core + 8 paths + 23 gui_tests); 0 fallados**.
- `cargo build --release`: OK.
- `build-release.ps1`: pasos equivalentes ejecutados manualmente (cargo fmt,
  clippy, test, build). Ejecutable `dist/boveda.exe` generado con hash
  SHA-256 `9f7fbacda6a129f8d60592e66a5affadecd84a75377a72f6d187684aaea45b62`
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
