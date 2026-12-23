# NOTAS_DEV — estado de la entrega

Versión: **0.4.0** (pendiente de publicación en GitHub)
Rama: `main` — git user: `RamiOO7`
Último commit: `78221ca Punto 7: extracción fallida no deja .part ni carpeta destino vacía (evidencia)`

Este archivo resume lo implementado y lo que no se ha podido comprobar en el
proyecto "Bóveda Cifrada" (Rust, eframe 0.29 + egui 0.29 + rfd 0.13, CLI con
clap). Nunca se modificó el cifrado ni el formato de `vault.meta`/blobs.
No se ha hecho `git push`. No se ha tocado `context-graph-memory/`.

---

## Historial real de esta rama (git log, antiguo → reciente)

Preexistente antes de esta sesión: `Subir proyecto` y Tandas 1-8 (core,
gui, paths, rate limiting, auto-bloqueo, panel Descargas_Boveda, validación
de nombres, icono, dependencias, licencia, README, CI, build-release.ps1).

Esta sesión (pasted 67ca, puntos 1-7, un commit por punto con evidencia):

| Commit | Punto | Qué |
|--------|-------|-----|
| `6ef90bc` | 1 | `vault.meta` alterado falla con mensaje claro en español (tests) |
| `e4931d5` | 2 | `index.enc` alterado/truncado/borrado falla; `index.bak` no se usa con datos viejos |
| `dbc6463` | 3 | Rate limiting con reloj inyectable sin tiempo real (GUI) |
| `9a33687` | 4 | Cierre brusco tolera residuos `.blob.tmp`; `passwd` nunca falla con ambas contraseñas |
| `47fddfc` | 5 | Auto-bloqueo GUI con reloj inyectable: 59 s no bloquea / 60 s sí |
| `6d62234` | 6 | Portabilidad con base inyectada (ya implementada; commit de evidencia) |
| `78221ca` | 7 | Extracción fallida no deja `.part` ni carpeta destino vacía |

## Qué se implementó (estado real)

Cifrado inmutable: Argon2id (m=64 MiB, t=3, p=1) + AES-256-GCM streaming en
bloques de 64 KiB; HKDF-SHA256 deriva una clave por archivo, envuelta con la
clave maestra de la bóveda. Formato sin cambios: `vault.meta`, `index.enc`,
`.blob`.

CLI (clap): `init`, `add [--recursive]`, `list`, `get [--out] [--all]`,
`rm`, `passwd`, `verify`, `config`, `backup [--dry-run]`,
`completions <shell>`.

GUI (eframe + egui): tema oscuro/claro, tabla con buscador y ordenación
(nombre/tamaño, toggle A-Z/Z-A), auto-bloqueo por inactividad con ratón/
scroll/teclado/clics como actividad, cambio de contraseña, verificación de
integridad, panel Descargas_Boveda, abrir archivo con ShellExecuteW y
confirmación de extensiones peligrosas, panic hook con diálogo genérico y
`panic.log` sin datos sensibles.

Portable: datos y configuración junto al `.exe` (nada bajo `%APPDATA%`);
`exe_dir_from_system()` usa `std::env::current_exe().parent()`.
`VaultLock` con `try_lock`; `Drop` borra `.lock` al morir.
`AutoLock::with_clock(delay_secs, now_fn)` con reloj inyectable.
Rate limiting: `lockout_delay_secs(failed)` exponencial, tope 60 s.

## Verificaciones de esta sesión (puntos 12 y 13)

- `cargo test -- --list`: 107 tests.
- `cargo test`: **107 passed, 0 failed** (105 iniciales + 2 nuevos del punto 8).
- `cargo fmt --check`: limpio.
- `cargo clippy --all-targets -- -D warnings`: 0 warnings.
- `cargo build --release`: OK (ejecutado vía `build-release.ps1`; véase punto 12).
- `cargo audit`: instalado. Resultado: **2 vulnerabilidades** y **9 advertencias** (exit code 1). Ninguna en dependencia directa de boveda; todas transitivas del árbol de egui/eframe (véase detalle más abajo).

## Puntos 8-17 (post-código)

**Punto 8 — Doble anidamiento al extraer a `Descargas_Boveda` desde la GUI.**
En `gui.rs` (`do_extract_a`), se pasa `extract_dir.join(&name)` (p. ej.
`Descargas_Boveda/f.txt`) como parámetro `out` de `get_with_key`, y dentro de
`get_with_key` el destino final se vuelve a calcular como
`out.join(&e.name)`, dando `Descargas_Boveda\f.txt\f.txt`. Causa: `out` ya
incluye el nombre del archivo antes de entrar a `get_with_key`. **Documentado
como límite conocido en README.md ("Límites conocidos").** Propuesta de fix
(aplicado en esta sesión): `do_extract_a` pasa la carpeta base `extract_dir`
como `out` a `get_with_key` y construye `extract_dir.join(&name)` solo para
el mensaje de resultado. Se eliminó la nota de "Límites conocidos" de
README.md y se añadieron 2 tests en core.rs que verifican la ruta plana
`Descargas_Boveda\<archivo>` y `Descargas_Boveda\carpeta\sub\tres.txt`.

**Punto 9 — CLI usable desde PowerShell.** Documentado en README.md ("CLI"):
`boveda.exe init|add|list|get|rm|passwd|verify|backup|completons` se ejecuta
directamente en una consola de PowerShell. Aunque el release usa
`windows_subsystem = "windows"`, `attach_parent_console()` adjunta la salida a
la consola padre cuando se invoca un subcomando, por ejemplo:

```powershell
.\boveda.exe init
.\boveda.exe add .\foto.jpg
.\boveda.exe get foto.jpg --out .\Descargas_Boveda
```

Alternativa con ventana visible:

```powershell
Start-Process -Wait -NoNewWindow -FilePath .\boveda.exe -ArgumentList 'init'
```

Autocompletado PowerShell: `.\boveda.exe completions powershell`.

**Punto 10 — README.md:** completo (qué es, aviso sin auditoría, requisitos,
compilación, uso GUI y CLI, estructura portable, diseño criptográfico, sin
recuperación de contraseña, borrado no seguro en SSD/pendrive, límites
conocidos, cargo audit, verificaciones).

**Punto 11 — NOTAS_DEV.md y CHANGELOG.md:** este archivo reescrito con el
estado real de la rama y versión 0.4.0; `CHANGELOG.md` actualizado con los
puntos 1-7 de esta sesión.

**Punto 12 — Release:** `build-release.ps1` ejecuta `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test`,
`cargo build --release`, copia `target/release/boveda.exe` a
`dist/boveda.exe` y genera `dist/boveda.exe.sha256` con `Get-FileHash
SHA256`. `dist/` está en `.gitignore` (no se rastrea). Hash SHA-256 del nuevo
ejecutable `dist/boveda.exe`:
`DDD903E81549C3736934B7222A6AE180E22FC2ECED42EE92FCF5EA72D84EEE53`
(archivo `dist/boveda.exe.sha256`).

**Punto 13 — `cargo audit`:** instalado y ejecutado. Resultado:

```
error: 2 vulnerabilities found!
warning: 9 allowed warnings found
```

Las 2 vulnerabilidades (error) están en `quick-xml` 0.30.0 (dependencia
transitiva, probablemente vía `image`):
- RUSTSEC-2026-0194: tiempo de ejecución cuadrático al comprobar atributos duplicados (severidad 7.5/high). Fix: `quick-xml >= 0.41.0`.
- RUSTSEC-2026-0195: asignación ilimitada de declaraciones de espacio de nombres en `NsReader` → denegación de servicio (severidad 7.5/high). Fix: `quick-xml >= 0.41.0`.

Las 9 advertencias son crates no mantenidos o yaqueteados sin fix disponible
(`number_prefix`, `paste`, `ttf-parser`, `zbus_names`, `zvariant`,
`zvariant_derive` — unmaintained; `serde`, `serde_core`, `serde_derive` 1.0.229
— yanked). Ninguna es dependencia directa declarada en `Cargo.toml` de
boveda. No se modifica el árbol de dependencias sin consenso, por riesgo de
romper la compilación de eframe/egui.

**Punto 14 — Limpieza del repositorio antes de publicar:**
- `git status`: únicamente `context-graph-memory/` sin rastrear (no se toca).
- `dist/` no rastreado (está en `.gitignore`).
- `git grep 'hegarcia|OneDrive|CONSTRU'`: vacío (no hay rutas ni nombres de
  usuario personales en el código).

**Punto 15 — Script de copia a limpio:** `copiar-a-limpio.ps1` escrito
(ver más abajo), no ejecutado. `publicar-limpio.ps1` ya existía y cubre el
flujo de publicar como repositorio nuevo.

---

## Tabla final de los 17 puntos (punto 16)

| Punto | Título | Estado | Evidencia |
|-------|--------|--------|-----------|
| 1 | `vault.meta` alterado falla con mensaje claro | Hecho | commit `6ef90bc`, tests pasando |
| 2 | `index.enc`/`index.bak` alterado/borrado falla sin datos viejos | Hecho | commit `e4931d5`, tests pasando |
| 3 | Rate limiting con reloj inyectable sin tiempo real | Hecho | commit `dbc6463`, test de GUI |
| 4 | Cierre brusco tolera residuos; `passwd` nunca falla con ambas | Hecho | commit `9a33687`, 2 tests |
| 5 | Auto-bloqueo GUI con reloj inyectable (59/60 s) | Hecho | commit `47fddfc`, test de GUI |
| 6 | Portabilidad con base inyectada | Hecho | commit `6d62234`, test pasa |
| 7 | Extracción fallida no deja `.part` ni carpeta destino vacía | Hecho | commit `78221ca`, test pasando |
| 8 | Doble anidamiento `Descargas_Boveda\<archivo>\<archivo>` | Hecho | fix aplicado: `do_extract_a` pasa carpeta base a `get_with_key` (gui.rs) + 2 tests core.rs; 107 tests OK; hash exe `DDD903E8...0EEE53` |
| 9 | CLI usable desde PowerShell | Documentado | README sección CLI (Start-Process, completions powershell) |
| 10 | README.md completo | Hecho | README.md en la raíz |
| 11 | NOTAS_DEV.md + CHANGELOG.md v0.4.0 | Hecho | este archivo + CHANGELOG.md |
| 12 | fmt/clippy/test/release/build-release.ps1 + hash exe | Hecho | `build-release.ps1`: 107 tests OK, fmt y clippy limpios, release OK; hash `DDD903E8...0EEE53` en `dist/boveda.exe.sha256` (dist/ no rastreado) |
| 13 | `cargo audit` | Hecho | ejecutado: 2 vulnerabilidades (quick-xml), 9 advertencias |
| 14 | Repositorio limpio para publicar | Hecho | `git status`, `.gitignore`, `git grep` vacío |
| 15 | Script copiar-a-limpio.ps1 (no ejecutar) | Hecho | `copiar-a-limpio.ps1` en la raíz |
| 16 | Tabla final | Hecho | esta sección |
| 17 | LO QUE NO PUEDO COMPROBAR | Hecho | sección siguiente |

---

## LO QUE NO PUEDO COMPROBAR (punto 17)

- La interfaz gráfica no se pudo probar visualmente (no hay display
  disponible en este entorno); el contraste del tema oscuro no está verificado
  a nivel AA ni hay auditoría de accesibilidad.
- El comportamiento real en un pendrive/USB no se probó.
- `cargo build --release` en CI de GitHub (`windows-latest`) no se ejecutó;
  solo localmente.
- El borrado seguro de archivos descifrados sobre SSD/pendrive no es fiable
  (wear leveling, sobreaprovisionamiento); se advierte en README.md.
- `quick-xml` 0.30.0 (transitivo) tiene 2 vulnerabilidades con parche en
  >=0.41.0; no se actualizó para no arriesgar la compilación de eframe/egui
  sin consenso del mantenedor.

---

## Restricciones respetadas

- No se modificó el cifrado ni el formato de `vault.meta`/blobs.
- Contraseñas y claves con `Zeroizing`, nunca `String` plano persistente
  (salvo el historial interno de edición de egui).
- No se hizo `git push`. No se tocó `context-graph-memory/`.
- No se borraron ni reescribieron tests existentes; el recuento de tests es
  107 (era 101 al inicio de esta sesión).
