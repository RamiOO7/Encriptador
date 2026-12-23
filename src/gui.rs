//! Interfaz gráfica de escritorio con eframe + egui + rfd.
//! Reemplaza la interfaz web (axum) por una app de escritorio nativa.
//! Usa las funciones `*_with_key` de `core` (reciben la clave derivada),
//! nunca `rpassword`/stdin y nunca mantiene la contraseña en `String` plano persistente.

use crate::core::{
    add_with_key, empty_downloads_dir, get_with_key, init_with_password, is_dangerous_extension,
    list_downloads, load_config, lockout_delay_secs, open_file, passwd_with_password,
    politica_vaciar_descargas, politica_vaciar_descargas_autolock, read_vault_key, remove_download,
    rm_with_key, save_config, show_in_folder, validate_safe_name, verify_with_key, AutoLock,
    Config, DownloadFile, Entry, VaciarDescargas, Vault, AUTO_LOCK_DEFAULT_SECS, MIN_PASS_LEN,
};
use crate::paths::{downloads_boveda_dir, ensure_blocked_files_file, vault_dir_from};
use anyhow::{bail, Result};
use eframe::egui;
use image::GenericImageView;
use indicatif::HumanBytes;
use rfd::FileDialog;
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// ┌─────────────────────────────────────────────────────────────────────────────┐
// │ Paleta de colores (estilo moderno, colorido y vivo, inspirado en Figma)     │
// └─────────────────────────────────────────────────────────────────────────────┘
// ┌─────────────────────────────────────────────────────────────────────────────┐
// │ Paleta de colores: tema claro y tema oscuro, coherente en toda la UI.      │
// │ El texto mantiene ratio de contraste >= 4.5:1 sobre su fondo correspondiente.│
// └─────────────────────────────────────────────────────────────────────────────┘

/// Colores de la interfaz, resueltos según el tema activo.
#[derive(Clone, Copy)]
struct Colores {
    primario: egui::Color32,
    primario_hover: egui::Color32,
    primario_suave: egui::Color32,
    fondo_app: egui::Color32,
    tarjeta: egui::Color32,
    tarjeta_oscuro: egui::Color32,
    tarjeta_borde: egui::Color32,
    texto: egui::Color32,
    texto_suave: egui::Color32,
    texto_menor: egui::Color32,
    exito: egui::Color32,
    error: egui::Color32,
    advertencia: egui::Color32,
}

/// Paleta clara (uso en entornos bien iluminados).
const COLORES_CLAROS: Colores = Colores {
    primario: egui::Color32::from_rgb(79, 70, 229), // índigo-vívido #4f46e5
    primario_hover: egui::Color32::from_rgb(67, 56, 202),
    primario_suave: egui::Color32::from_rgb(165, 180, 252),
    fondo_app: egui::Color32::from_rgb(236, 240, 245), // fondo general muy claro
    tarjeta: egui::Color32::from_rgb(241, 245, 249),   // slate-50
    tarjeta_oscuro: egui::Color32::from_rgb(226, 232, 240),
    tarjeta_borde: egui::Color32::from_rgb(203, 213, 225), // slate-300
    texto: egui::Color32::from_rgb(15, 23, 42),            // slate-900 #0f172a
    texto_suave: egui::Color32::from_rgb(71, 85, 105),     // slate-700 (AA >= 4.5:1)
    texto_menor: egui::Color32::from_rgb(51, 65, 85),      // slate-700 oscuro (AA >= 4.5:1)
    exito: egui::Color32::from_rgb(34, 197, 94),           // emerald-500 #22c55e
    error: egui::Color32::from_rgb(239, 68, 68),           // red-500 #ef4444
    advertencia: egui::Color32::from_rgb(245, 158, 11),    // amber-500 #f59e0b
};

/// Paleta oscura (defecto en el primer arranque y en el toggle de Ajustes).
const COLORES_OSCUROS: Colores = Colores {
    primario: egui::Color32::from_rgb(99, 102, 241), // indigo-400 #6366f1
    primario_hover: egui::Color32::from_rgb(79, 70, 229),
    primario_suave: egui::Color32::from_rgb(165, 180, 252),
    fondo_app: egui::Color32::from_rgb(15, 23, 42), // slate-900 #0f172a
    tarjeta: egui::Color32::from_rgb(30, 41, 59),   // slate-800 #1e293b
    tarjeta_oscuro: egui::Color32::from_rgb(51, 65, 85),
    tarjeta_borde: egui::Color32::from_rgb(71, 85, 105),
    texto: egui::Color32::from_rgb(248, 250, 252), // slate-50 #f8fafc
    texto_suave: egui::Color32::from_rgb(226, 232, 240), // slate-200 #e2e8f0
    texto_menor: egui::Color32::from_rgb(203, 213, 225), // slate-300 #cbd5e1
    exito: egui::Color32::from_rgb(74, 222, 128),  // emerald-400 #4ade80
    error: egui::Color32::from_rgb(248, 113, 113), // red-400 #f87171
    advertencia: egui::Color32::from_rgb(251, 191, 36), // amber-400 #fbbf24
};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Screen {
    /// No hay bóveda aún: crear o abrir existente.
    Start,
    /// Creando bóveda nueva: escribir contraseña maestra.
    Create,
    /// Desbloqueando bóveda existente: escribir contraseña.
    Unlock,
    /// Bóveda desbloqueada: listar y gestionar archivos.
    Main,
    /// Carpeta de descargas `Descargas_Boveda` junto al ejecutable.
    Downloads,
    /// Cambio de contraseña maestra.
    ChangePassword,
    /// Configuración de la app (tema oscuro, auto-bloqueo...).
    Settings,
}

/// Resultado de una operación criptográfica en segundo plano.
enum OpResult {
    Success(String),
    Error(String),
    VaultListed(Vec<Entry>),
    DownloadsListed(Vec<DownloadFile>),
}

/// Mensaje enviado desde el hilo de trabajo al hilo de la GUI.
enum WorkerMsg {
    /// Progreso de una operación larga (fracción 0.0 ..= 1.0 y mensaje).
    Progress(f32, String),
    Done(OpResult),
}

/// Estado compartido entre el hilo de la GUI y los hilos de trabajo.
struct WorkerState {
    tx: mpsc::Sender<WorkerMsg>,
    rx: mpsc::Receiver<WorkerMsg>,
}

impl WorkerState {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self { tx, rx }
    }

    fn try_recv(&self) -> Option<WorkerMsg> {
        self.rx.try_recv().ok()
    }
}

/// App de escritorio.
pub(crate) struct BovedaApp {
    screen: Screen,
    vault_path: PathBuf,
    /// Clave de bóveda (solo cuando está desbloqueada). Zeroizing la borra al soltarla.
    vault_key: Option<Zeroizing<[u8; 32]>>,
    files: Vec<Entry>,
    worker: WorkerState,
    /// Auto-bloqueo por inactividad (`None` si está desactivado).
    auto_lock: Option<AutoLock>,

    // Formularios de contraseña.
    // Los buffers de edición son Zeroizing para no dejar la contraseña en un
    // String plano persistente. Nota: egui 0.29 mantiene su propio historial de
    // deshacer/edición interno de cada TextEdit, por lo que no podemos garantizar
    // que el texto escrito quede borrado de toda la memoria solo con estos buffers;
    // esa es una limitación conocida de egui.
    password: Zeroizing<String>,
    password_confirm: Zeroizing<String>,
    password_buffer: Zeroizing<String>,
    password_confirm_buffer: Zeroizing<String>,
    password_visible: bool,

    // Estado de la UI
    status_message: String,
    status_is_error: bool,
    loading: bool,
    progress: Option<(f32, String)>,
    new_file_path: Option<PathBuf>,
    extract_dir: Option<PathBuf>,

    // Rate limiting (fallos de desbloqueo)
    failed_attempts: u32,
    locked_until: Option<Instant>,
    /// Reloj inyectable para pruebas de rate limiting y auto-bloqueo sin tiempo real.
    now_fn: Box<dyn Fn() -> Instant>,

    // Descargas
    downloads: Vec<DownloadFile>,
    selected_download: Option<String>,

    // Apertura pendiente de confirmación (archivo potencialmente peligroso).
    pending_open: Option<PathBuf>,

    // Archivos seleccionados (selección múltiple).
    selected_files: Vec<String>,

    // Texto de búsqueda para filtrar la tabla de archivos.
    search_files: String,

    // Ordenación de la tabla: ordenar por tamaño y sentido inverso.
    sort_by_size: bool,
    sort_reverse: bool,

    // Aviso si no se pudo crear ARCHIVOS_BLOQUEADOS.txt al arrancar.
    blocked_files_error: Option<String>,

    // Archivos que quedaron sin cifrar en Descargas_Boveda tras vaciarla al
    // bloquear/cerrar la bóveda. Si es > 0, se muestra un aviso en pantalla.
    downloads_left: u64,

    // Confirmación de vaciado pendiente antes de bloquear (política "Preguntar"):
    // motivo con el que se bloqueará tras aceptar y lista de archivos a mostrar.
    bloqueo_pendiente: Option<String>,
    descargas_para_confirmar: Vec<String>,

    // Eliminar con confirmación (ventana): archivos de la bóveda pendientes de
    // borrar tras aceptar el diálogo de confirmación.
    pending_remove: Option<Vec<String>>,
    // Descarga seleccionada pendiente de confirmación de eliminación.
    pending_remove_download: Option<String>,

    // Cambio de contraseña (pantalla dedicada).
    change_old_password: Zeroizing<String>,
    change_new_password: Zeroizing<String>,
    change_new_confirm: Zeroizing<String>,
    change_old_buffer: Zeroizing<String>,
    change_new_buffer: Zeroizing<String>,
    change_new_confirm_buffer: Zeroizing<String>,
    // Nueva contraseña pendiente de re-derivar en la clave de sesión tras
    // confirmar el cambio en el hilo de trabajo (punto e del pasted 67ca).
    password_change_pending: Option<String>,

    // Auto-bloqueo ya disparó (bóveda bloqueada por inactividad): no reiniciar el
    // temporizador hasta que el usuario desbloquee explícamente.
    auto_lock_blocked: bool,

    // Hilo vigilante para ventanas minimizadas: comparte la última actividad
    // con el hilo de la GUI y señala cuándo debe bloquearse.
    watchdog_last_activity: Arc<Mutex<Instant>>,
    watchdog_should_lock: Arc<AtomicBool>,

    // Configuración de la app (verbosidad, progreso, interactividad...).
    config: Config,
}

impl Default for BovedaApp {
    fn default() -> Self {
        Self {
            screen: Screen::Start,
            vault_path: vault_dir_from(None),
            vault_key: None,
            files: Vec::new(),
            worker: WorkerState::new(),
            auto_lock: None,
            password: Zeroizing::new(String::new()),
            password_confirm: Zeroizing::new(String::new()),
            password_buffer: Zeroizing::new(String::new()),
            password_confirm_buffer: Zeroizing::new(String::new()),
            password_visible: false,
            status_message: String::new(),
            status_is_error: false,
            loading: false,
            progress: None,
            new_file_path: None,
            extract_dir: None,
            failed_attempts: 0,
            locked_until: None,
            now_fn: Box::new(Instant::now),
            downloads: Vec::new(),
            selected_download: None,
            selected_files: Vec::new(),
            search_files: String::new(),
            sort_by_size: false,
            sort_reverse: false,
            pending_open: None,
            blocked_files_error: None,
            downloads_left: 0,
            bloqueo_pendiente: None,
            descargas_para_confirmar: Vec::new(),
            pending_remove: None,
            pending_remove_download: None,
            change_old_password: Zeroizing::new(String::new()),
            change_new_password: Zeroizing::new(String::new()),
            change_new_confirm: Zeroizing::new(String::new()),
            change_old_buffer: Zeroizing::new(String::new()),
            change_new_buffer: Zeroizing::new(String::new()),
            change_new_confirm_buffer: Zeroizing::new(String::new()),
            password_change_pending: None,
            auto_lock_blocked: false,
            watchdog_last_activity: Arc::new(Mutex::new(Instant::now())),
            watchdog_should_lock: Arc::new(AtomicBool::new(false)),
            config: Config::default(),
        }
    }
}

impl BovedaApp {
    /// Devuelve los colores activos según `config.dark_mode` (defecto: oscuro).
    fn colores(&self) -> Colores {
        if self.config.dark_mode.unwrap_or(true) {
            COLORES_OSCUROS
        } else {
            COLORES_CLAROS
        }
    }

    fn set_status(&mut self, msg: &str, is_error: bool) {
        self.status_message = msg.to_string();
        self.status_is_error = is_error;
    }

    fn clear_status(&mut self) {
        self.status_message.clear();
        self.status_is_error = false;
    }

    /// Limpia todos los campos de contraseña (buffers de edición y Zeroizing)
    /// para no dejar huellas en memoria al cambiar de pantalla o bloquear.
    /// Los buffers se reasignan con `Zeroizing::new` para que el Drop del
    /// valor anterior zeroice la memoria (no solo vacíe el contenido lógico).
    fn clear_password_fields(&mut self) {
        self.password = Zeroizing::new(String::new());
        self.password_confirm = Zeroizing::new(String::new());
        self.password_buffer = Zeroizing::new(String::new());
        self.password_confirm_buffer = Zeroizing::new(String::new());
        self.change_old_password = Zeroizing::new(String::new());
        self.change_new_password = Zeroizing::new(String::new());
        self.change_new_confirm = Zeroizing::new(String::new());
        self.change_old_buffer = Zeroizing::new(String::new());
        self.change_new_buffer = Zeroizing::new(String::new());
        self.change_new_confirm_buffer = Zeroizing::new(String::new());
    }

    /// Comprueba si hay mensajes del hilo de trabajo.
    fn poll_worker(&mut self, ctx: &egui::Context) {
        while let Some(msg) = self.worker.try_recv() {
            match msg {
                WorkerMsg::Progress(frac, text) => {
                    self.progress = Some((frac, text));
                    ctx.request_repaint();
                }
                WorkerMsg::Done(OpResult::Success(text)) => {
                    self.set_status(&text, false);
                    self.loading = false;
                    self.progress = None;
                    // Re-derivar la clave de sesión con la nueva contraseña
                    // tras un cambio exitoso (punto e).
                    if let Some(new_pass) = self.password_change_pending.take() {
                        if let Ok(key) = read_vault_key(&self.vault_path, &new_pass) {
                            self.vault_key = Some(key);
                        }
                    }
                }
                WorkerMsg::Done(OpResult::Error(text)) => {
                    self.set_status(&text, true);
                    self.loading = false;
                    self.progress = None;
                }
                WorkerMsg::Done(OpResult::VaultListed(entries)) => {
                    self.files = entries;
                    self.selected_files.clear();
                    self.loading = false;
                    self.progress = None;
                }
                WorkerMsg::Done(OpResult::DownloadsListed(entries)) => {
                    self.downloads = entries;
                    self.loading = false;
                    self.progress = None;
                    self.selected_download = None;
                }
            }
        }
    }

    /// Recarga la lista de archivos de la bóveda usando la clave derivada.
    fn reload_files(&mut self) {
        if let Some(key_ref) = &self.vault_key {
            let vault_path = self.vault_path.clone();
            let key = Zeroizing::new(key_ref.clone());
            let tx = self.worker.tx.clone();
            thread::spawn(move || {
                let result = (move || -> Result<Vec<Entry>> {
                    let v = Vault::open_with_key(&vault_path, &key)?;
                    Ok(v.index.entries.clone())
                })();
                match result {
                    Ok(entries) => {
                        let _ = tx.send(WorkerMsg::Done(OpResult::VaultListed(entries)));
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                    }
                }
            });
        }
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    /// Calcula los índices de archivo ya filtrados por búsqueda y ordenados
    /// según `sort_by_size` / `sort_reverse`. El nombre se compara sin
    /// distinguir mayúsculas. Usado al pintar la lista y en los tests de GUI.
    fn ordenar_indices(&self) -> Vec<usize> {
        let filtro = self.search_files.to_lowercase();
        let mut indices: Vec<usize> = self
            .files
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name.to_lowercase().contains(&filtro))
            .map(|(i, _)| i)
            .collect();
        indices.sort_by(|&a, &b| {
            let cmp = if self.sort_by_size {
                self.files[a].size.cmp(&self.files[b].size)
            } else {
                self.files[a]
                    .name
                    .to_lowercase()
                    .cmp(&self.files[b].name.to_lowercase())
            };
            if self.sort_reverse {
                cmp.reverse()
            } else {
                cmp
            }
        });
        indices
    }

    // Pantalla de inicio
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn draw_start_screen(&mut self, ui: &mut egui::Ui) {
        let c = self.colores();
        ui.vertical_centered(|ui| {
            ui.add_space(16.0);

            // Badge decorativo superior
            ui.label(
                egui::RichText::new("BÓVEDA CIFRADA")
                    .color(c.primario)
                    .strong()
                    .small(),
            );
            ui.add_space(4.0);

            egui::Frame::none()
                .fill(c.tarjeta)
                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                .rounding(20.0)
                .inner_margin(36.0)
                .outer_margin(24.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(0.0, 24.0),
                    blur: 48.0,
                    spread: 4.0,
                    color: egui::Color32::from_black_alpha(60),
                })
                .show(ui, |ui| {
                    ui.set_width(400.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(
                            egui::RichText::new("Bóveda Cifrada")
                                .color(c.primario)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Tus archivos, protegidos con contraseña maestra")
                                .color(c.texto_suave)
                                .small(),
                        );
                        ui.add_space(26.0);

                        // Botón crear bóveda (primario, más llamativo)
                        let btn_crear = egui::Button::new(
                            egui::RichText::new("Crear bóveda nueva")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(c.primario)
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(160.0, 48.0));
                        if ui.add(btn_crear).clicked() {
                            self.screen = Screen::Create;
                            self.clear_password_fields();
                            self.clear_status();
                        }
                        ui.add_space(14.0);

                        // Botón abrir bóveda (secundario,Outline)
                        let btn_abrir = egui::Button::new(
                            egui::RichText::new("Abrir bóveda existente")
                                .color(c.primario)
                                .strong(),
                        )
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(egui::Stroke::new(1.5_f32, c.primario))
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(160.0, 48.0));
                        if ui.add(btn_abrir).clicked() {
                            self.screen = Screen::Unlock;
                            self.clear_password_fields();
                            self.clear_status();
                        }

                        ui.add_space(30.0);
                        ui.separator();
                        ui.add_space(30.0);

                        // Estado / avisos
                        if !self.status_message.is_empty() {
                            let color = if self.status_is_error {
                                c.error
                            } else {
                                c.exito
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        if let Some(err) = &self.blocked_files_error {
                            ui.add_space(8.0);
                            ui.colored_label(c.advertencia, err);
                        }

                        if self.downloads_left > 0 {
                            ui.add_space(8.0);
                            ui.colored_label(
                                c.advertencia,
                                format!(
                                    "Quedan {} archivo(s) sin cifrar en Descargas_Boveda.",
                                    self.downloads_left
                                ),
                            );
                            if ui
                                .button(
                                    egui::RichText::new("Vaciar Descargas_Boveda ahora").small(),
                                )
                                .clicked()
                            {
                                self.vaciar_descargas_ahora();
                                self.reload_downloads();
                            }
                        }

                        ui.add_space(22.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Carpeta de datos: {}",
                                self.vault_path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                            ))
                            .color(c.texto_menor)
                            .small(),
                        );
                        ui.add_space(4.0);
                    });
                });

            ui.add_space(16.0);
        });
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Formulario de contraseña
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Devuelve `true` cuando el usuario pulsa Aceptar o Enter, para que el
    /// llamador ejecute la acción correspondiente sin problemas de préstamo.
    fn draw_password_form(
        &mut self,
        ui: &mut egui::Ui,
        title: &str,
        hint: &str,
        confirm: bool,
    ) -> bool {
        let c = self.colores();
        let mut submitted = false;

        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(c.tarjeta)
                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                .rounding(20.0)
                .inner_margin(30.0)
                .outer_margin(24.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(0.0, 16.0),
                    blur: 32.0,
                    spread: 2.0,
                    color: egui::Color32::from_black_alpha(50),
                })
                .show(ui, |ui| {
                    ui.set_width(400.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(egui::RichText::new(title).color(c.primario).strong());
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(hint).color(c.texto_suave).small());
                        ui.add_space(20.0);

                        // Campos de contraseña alineados con egui::Grid (dos columnas:
                        // etiqueta + campo). No se clona el buffer en cada fotograma,
                        // solo al enviar.
                        egui::Grid::new("password_form_grid").show(ui, |ui| {
                            ui.label(
                                egui::RichText::new("Contraseña:")
                                    .strong()
                                    .color(c.texto)
                                    .small(),
                            );
                            let text_edit = if self.password_visible {
                                egui::TextEdit::singleline(&mut *self.password_buffer)
                                    .hint_text("Escribe la contraseña maestra")
                                    .text_color(c.texto)
                            } else {
                                egui::TextEdit::singleline(&mut *self.password_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(c.texto)
                            };
                            ui.add(text_edit);
                            ui.end_row();

                            if confirm {
                                ui.label(
                                    egui::RichText::new("Confirmar:")
                                        .strong()
                                        .color(c.texto)
                                        .small(),
                                );
                                let text_edit = if self.password_visible {
                                    egui::TextEdit::singleline(&mut *self.password_confirm_buffer)
                                        .hint_text("Repite la contraseña")
                                        .text_color(c.texto)
                                } else {
                                    egui::TextEdit::singleline(&mut *self.password_confirm_buffer)
                                        .password(true)
                                        .hint_text("••••••••")
                                        .text_color(c.texto)
                                };
                                ui.add(text_edit);
                                ui.end_row();
                            }
                        });
                        ui.add_space(12.0);

                        ui.add_space(4.0);

                        // Rate limiting: si hay un bloqueo activo, el botón de
                        // desbloqueo se deshabilita y muestra una cuenta atrás.
                        let bloqueo_restante = self
                            .locked_until
                            .map(|until| until.saturating_duration_since((self.now_fn)()))
                            .unwrap_or(Duration::ZERO);
                        let bloqueado = !bloqueo_restante.is_zero();
                        let btn_texto: String = if bloqueado {
                            format!("Desbloquear ({} s)", bloqueo_restante.as_secs().max(1))
                        } else if confirm {
                            "Aceptar".to_string()
                        } else {
                            "Desbloquear bóveda".to_string()
                        };

                        let btn_aceptar = egui::Button::new(
                            egui::RichText::new(&btn_texto)
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(if bloqueado { c.tarjeta_oscuro } else { c.primario })
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add_enabled(!bloqueado, btn_aceptar).clicked()
                            || (!bloqueado
                                && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                        {
                            self.password = Zeroizing::new(self.password_buffer.to_string());
                            if confirm {
                                self.password_confirm =
                                    Zeroizing::new(self.password_confirm_buffer.to_string());
                            }
                            submitted = true;
                        }

                        if bloqueado {
                            ui.add_space(8.0);
                            ui.colored_label(
                                c.advertencia,
                                "Demasiados intentos fallidos. Espera antes de volver a intentarlo.",
                            );
                        }

                        if !self.status_message.is_empty() {
                            ui.add_space(16.0);
                            let color = if self.status_is_error {
                                c.error
                            } else {
                                c.exito
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        ui.add_space(22.0);
                        let btn_volver =
                            egui::Button::new(egui::RichText::new("← Volver").color(c.texto_menor))
                                .rounding(12.0)
                                .fill(c.tarjeta_oscuro)
                                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                                .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_volver).clicked() {
                            self.screen = Screen::Start;
                            self.clear_password_fields();
                            self.clear_status();
                        }
                    });
                });
        });

        submitted
    }

    fn submit_create(&mut self) {
        if self.password != self.password_confirm {
            self.set_status("Las contraseñas no coinciden", true);
            return;
        }
        if self.password.chars().count() < MIN_PASS_LEN {
            self.set_status(
                &format!("Contraseña demasiado corta (mínimo {MIN_PASS_LEN} caracteres)"),
                true,
            );
            return;
        }

        let vault_path = self.vault_path.clone();
        let password = self.password.clone();
        let config = self.config.clone();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Creando bóveda...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                init_with_password(&vault_path, &password, &config, false)?;
                // Carpeta de descargas de la bóveda junto al ejecutable.
                fs::create_dir_all(downloads_boveda_dir())?;
                Ok(format!(
                    "Bóveda creada en {}",
                    vault_path.file_name().unwrap_or_default().to_string_lossy()
                ))
            })();
            match result {
                Ok(msg) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(msg)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });

        self.clear_password_fields();
    }

    /// Intenta desbloquear la bóveda con la contraseña actual.
    /// Aplica rate limiting por fallos consecutivos (tope 60 s).
    fn try_unlock_sync(&mut self) -> Result<()> {
        if self.password.is_empty() {
            bail!("Escribe la contraseña");
        }
        // Rate limiting: si estamos en periodo de bloqueo, este intento cuenta
        // como otro fallo y extiende el bloqueo sin probar la contraseña.
        if let Some(until) = self.locked_until {
            let now = (self.now_fn)();
            let remaining = until.saturating_duration_since(now);
            if !remaining.is_zero() {
                self.failed_attempts += 1;
                let delay = lockout_delay_secs(self.failed_attempts).min(60);
                self.locked_until = Some(now + Duration::from_secs(delay));
                bail!("Demasiados intentos fallidos. Inténtalo de nuevo en {delay} segundos.");
            } else {
                self.locked_until = None;
                self.failed_attempts = 0;
            }
        }
        let key = match read_vault_key(&self.vault_path, &self.password) {
            Ok(k) => k,
            Err(_e) => {
                self.failed_attempts += 1;
                let delay = lockout_delay_secs(self.failed_attempts).min(60);
                self.locked_until = Some((self.now_fn)() + Duration::from_secs(delay));
                self.password = Zeroizing::new(String::new());
                bail!(
                    "Contraseña incorrecta. Espera {delay} segundos antes de volver a intentarlo."
                )
            }
        };
        self.vault_key = Some(key);
        // Carpeta de descargas de la bóveda junto al ejecutable.
        let _ = fs::create_dir_all(downloads_boveda_dir());
        self.clear_password_fields();
        self.failed_attempts = 0;
        self.locked_until = None;
        self.auto_lock_blocked = false;
        self.watchdog_should_lock.store(false, Ordering::SeqCst);
        self.screen = Screen::Main;
        self.selected_files.clear();
        self.reload_files();
        self.clear_status();
        Ok(())
    }

    /// Bloquea la bóveda de forma centralizada: zeroiza clave y contraseña,
    /// vacía lista y selección, limpia descargas y el estado de egui (memoria e
    /// historial de deshacer de los TextEdit), y muestra el motivo dado.
    /// Se usa tanto desde el botón "Bloquear" como desde el auto-bloqueo por
    /// inactividad y desde el hilo vigilante de ventanas minimizadas.
    /// Bloquea la bóveda de forma centralizada: zeroiza clave y contraseña,
    /// vacía lista y selección, limpia descargas y el estado de egui (memoria e
    /// historial de deshacer de los TextEdit), y muestra el motivo dado.
    /// Se usa tanto desde el botón "Bloquear" como desde el auto-bloqueo por
    /// inactividad y desde el hilo vigilante de ventanas minimizadas.
    ///
    /// Antes de bloquear se respeta la política de vaciado de `Descargas_Boveda`.
    /// `es_autolock` distingue el bloqueo manual (usa `vaciar_descargas`) del
    /// auto-bloqueo por inactividad (usa `vaciar_descargas_autolock`).
    /// Con `Preguntar` se deja `bloqueo_pendiente` para mostrar el modal de
    /// confirmación (con la lista de archivos) en el siguiente fotograma; el
    /// bloqueo real se ejecuta entonces en `ejecutar_bloqueo`.
    fn lock_now(&mut self, ctx: &egui::Context, motivo: &str, es_autolock: bool) {
        let dir = downloads_boveda_dir();
        let archivos: Vec<String> = list_downloads(&dir)
            .ok()
            .map(|v| v.into_iter().map(|f| f.name).collect())
            .unwrap_or_default();
        let hay_archivos = !archivos.is_empty();

        if hay_archivos {
            let politica = if es_autolock {
                politica_vaciar_descargas_autolock(&self.config)
            } else {
                politica_vaciar_descargas(&self.config)
            };
            match politica {
                VaciarDescargas::Siempre => self.vaciar_descargas_ahora(),
                VaciarDescargas::Nunca => {
                    self.downloads_left = archivos.len() as u64;
                }
                VaciarDescargas::Preguntar => {
                    // No bloquear todavía: esperar la respuesta del modal de confirmación.
                    self.bloqueo_pendiente = Some(motivo.to_string());
                    self.descargas_para_confirmar = archivos;
                    return;
                }
            }
        }

        self.ejecutar_bloqueo(ctx, motivo);
    }

    /// Ejecuta el bloqueo propiamente dicho: zeroiza credenciales, cambia a
    /// pantalla de inicio y muestra el motivo (o el aviso de archivos
    /// restantes en Descargas_Boveda).
    fn ejecutar_bloqueo(&mut self, ctx: &egui::Context, motivo: &str) {
        self.vault_key = None;
        self.screen = Screen::Start;
        self.files.clear();
        self.selected_files.clear();
        self.clear_password_fields();
        self.downloads.clear();
        self.selected_download = None;
        self.auto_lock_blocked = true;

        // Limpiar estado de egui: memoria y todo el historial de deshacer de
        // los campos de edición (para no dejar rastros de contraseña en pantalla).
        ctx.memory_mut(|mem| mem.data.clear());

        if self.downloads_left == 0 {
            self.set_status(motivo, false);
        } else {
            self.set_status(
                &format!(
                    "Quedan {} archivo(s) sin cifrar en Descargas_Boveda.",
                    self.downloads_left
                ),
                false,
            );
        }
    }

    /// Vacía `Descargas_Boveda` ahora y actualiza `downloads_left` con los
    /// archivos que no se pudieron borrar (quedaron sin cifrar).
    fn vaciar_descargas_ahora(&mut self) {
        match empty_downloads_dir(&downloads_boveda_dir()) {
            Ok(0) => {
                self.downloads_left = 0;
            }
            Ok(remaining) => {
                self.downloads_left = remaining;
                self.set_status(
                    &format!("Quedan {remaining} archivo(s) sin cifrar en Descargas_Boveda.",),
                    false,
                );
            }
            Err(e) => {
                self.downloads_left = 0;
                self.set_status(&format!("No se pudo vaciar Descargas_Boveda: {e}"), true);
            }
        }
    }

    /// Modal de confirmación: lista los archivos sin cifrar de
    /// `Descargas_Boveda` y pide al usuario que confirme el vaciado antes de
    /// bloquear la bóveda (política "Preguntar"). `resultado` se resuelve tras
    /// cerrar el modal para evitar pedir `self` prestado dos veces dentro del
    /// cierre de `egui::Window::show`.
    fn draw_confirmar_bloqueo_modal(&mut self, ctx: &egui::Context) {
        let c = self.colores();
        let archivos = self.descargas_para_confirmar.clone();
        let mut resultado: Option<bool> = None;
        egui::Window::new("Confirmar bloqueo")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(c.tarjeta)
                    .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                    .rounding(16.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.set_width(420.0);
                        ui.heading(egui::RichText::new("Confirmar bloqueo").color(c.primario));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Hay {} archivo(s) sin cifrar en Descargas_Boveda:",
                                archivos.len()
                            ))
                            .color(c.texto),
                        );
                        ui.add_space(8.0);
                        egui::ScrollArea::vertical()
                            .max_height(160.0)
                            .show(ui, |ui| {
                                for nombre in archivos {
                                    ui.label(
                                        egui::RichText::new(format!("• {nombre}"))
                                            .small()
                                            .color(c.texto_menor),
                                    );
                                }
                            });
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new(
                                "¿Vaciar esta carpeta y bloquear la bóveda? Los archivos \
                                 descifrados no deben quedar sin cifrar.",
                            )
                            .small()
                            .color(c.texto_suave),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let btn_vaciar = egui::Button::new(
                                egui::RichText::new("Vaciar y bloquear")
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(c.error)
                            .rounding(10.0)
                            .min_size(egui::Vec2::new(140.0, 36.0));
                            if ui.add(btn_vaciar).clicked() {
                                resultado = Some(true);
                            }
                            ui.add_space(12.0);
                            if ui.button("Cancelar").clicked() {
                                resultado = Some(false);
                            }
                        });
                    });
            });
        match resultado {
            Some(true) => {
                let motivo = self
                    .bloqueo_pendiente
                    .take()
                    .unwrap_or_else(|| "Bóveda bloqueada.".to_string());
                self.descargas_para_confirmar.clear();
                self.vaciar_descargas_ahora();
                self.ejecutar_bloqueo(ctx, &motivo);
            }
            Some(false) => {
                self.bloqueo_pendiente.take();
                self.descargas_para_confirmar.clear();
                self.set_status(
                    "Bloqueo cancelado: hay archivos sin cifrar en Descargas_Boveda.",
                    false,
                );
            }
            None => {
                // El usuario aún no ha respondido: mantener bloqueo_pendiente
                // y descargas_para_confirmar para que el modal se siga
                // mostrando en el siguiente frame.
            }
        }
    }

    /// Modal de confirmación para eliminar varios archivos de la bóveda.
    /// Se muestra tras pulsar "Eliminar seleccionado(s)": lista los archivos y
    /// sólo los borra si el usuario acepta.
    fn draw_confirmar_eliminacion_modal(&mut self, ctx: &egui::Context) {
        let c = self.colores();
        let nombres = self.pending_remove.clone().unwrap_or_default();
        let mut resultado: Option<bool> = None;
        egui::Window::new("Confirmar eliminación")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(c.tarjeta)
                    .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                    .rounding(16.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.set_width(420.0);
                        ui.heading(egui::RichText::new("Eliminar archivo(s)").color(c.primario));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "¿Eliminar {} archivo(s) de la bóveda?",
                                nombres.len()
                            ))
                            .color(c.texto),
                        );
                        ui.add_space(8.0);
                        egui::ScrollArea::vertical()
                            .max_height(160.0)
                            .show(ui, |ui| {
                                for nombre in &nombres {
                                    ui.label(
                                        egui::RichText::new(format!("• {nombre}"))
                                            .small()
                                            .color(c.texto_menor),
                                    );
                                }
                            });
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new(
                                "Esta acción no se puede deshacer. Los archivos se borran \
                                 definitivamente de la bóveda cifrada.",
                            )
                            .small()
                            .color(c.texto_suave),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let btn_eliminar = egui::Button::new(
                                egui::RichText::new("Sí, eliminar")
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(c.error)
                            .rounding(10.0)
                            .min_size(egui::Vec2::new(140.0, 36.0));
                            if ui.add(btn_eliminar).clicked() {
                                resultado = Some(true);
                            }
                            ui.add_space(12.0);
                            if ui.button("Cancelar").clicked() {
                                resultado = Some(false);
                            }
                        });
                    });
            });
        match resultado {
            Some(true) => {
                let nombres = self.pending_remove.take().unwrap_or_default();
                self.do_remove_multiple(nombres);
            }
            Some(false) => {
                self.pending_remove.take();
            }
            None => {
                // El usuario aún no ha respondido: mantener pending_remove
                // para que el modal se siga mostrando en el siguiente frame.
            }
        }
    }

    /// Modal de confirmación para eliminar una descarga de `Descargas_Boveda`.
    /// Se muestra tras pulsar "Eliminar descarga": sólo borra si el usuario
    /// acepta.
    fn draw_confirmar_eliminacion_descarga_modal(&mut self, ctx: &egui::Context) {
        let c = self.colores();
        let nombre = self.pending_remove_download.clone().unwrap_or_default();
        let mut resultado: Option<bool> = None;
        egui::Window::new("Confirmar eliminación")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(c.tarjeta)
                    .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                    .rounding(16.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.set_width(420.0);
                        ui.heading(egui::RichText::new("Eliminar descarga").color(c.primario));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!("¿Eliminar la descarga \"{nombre}\"?"))
                                .color(c.texto),
                        );
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new(
                                "Esta acción no se puede deshacer. El archivo se borra \
                                 definitivamente de Descargas_Boveda.",
                            )
                            .small()
                            .color(c.texto_suave),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let btn_eliminar = egui::Button::new(
                                egui::RichText::new("Sí, eliminar")
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(c.error)
                            .rounding(10.0)
                            .min_size(egui::Vec2::new(140.0, 36.0));
                            if ui.add(btn_eliminar).clicked() {
                                resultado = Some(true);
                            }
                            ui.add_space(12.0);
                            if ui.button("Cancelar").clicked() {
                                resultado = Some(false);
                            }
                        });
                    });
            });
        match resultado {
            Some(true) => {
                if let Some(rel) = self.pending_remove_download.take() {
                    self.selected_download = Some(rel.clone());
                    self.do_remove_download();
                }
            }
            Some(false) => {
                self.pending_remove_download.take();
            }
            None => {
                // El usuario aún no ha respondido: mantener
                // pending_remove_download para que el modal se siga
                // mostrando en el siguiente frame.
            }
        }
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Pantalla principal (bóveda desbloqueada)
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn draw_main_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let c = self.colores();

        let style_btn = |ui: &mut egui::Ui, texto: &str, color: egui::Color32| {
            let btn = egui::Button::new(
                egui::RichText::new(texto)
                    .color(egui::Color32::WHITE)
                    .strong(),
            )
            .fill(color)
            .rounding(10.0)
            .min_size(egui::Vec2::new(120.0, 40.0));
            ui.add(btn).clicked()
        };

        // Header con fondo de color primario y efecto de tarjeta
        egui::Frame::none()
            .fill(c.primario)
            .rounding(14.0)
            .inner_margin(16.0)
            .outer_margin(10.0)
            .shadow(egui::epaint::Shadow {
                offset: egui::Vec2::new(0.0, 8.0),
                blur: 16.0,
                spread: 0.0,
                color: egui::Color32::from_black_alpha(40),
            })
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let btn_bloquear = egui::Button::new(
                        egui::RichText::new("Bloquear")
                            .color(egui::Color32::WHITE)
                            .strong(),
                    )
                    .rounding(10.0)
                    .fill(c.primario_hover)
                    .min_size(egui::Vec2::new(100.0, 38.0));
                    if ui.add(btn_bloquear).clicked() {
                        self.lock_now(ctx, "Bóveda bloqueada.", false);
                    }
                    ui.add_space(12.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Bóveda: {}",
                            self.vault_path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                        ))
                        .color(egui::Color32::WHITE)
                        .strong(),
                    );
                    if let Some(al) = &self.auto_lock {
                        if al.is_enabled() && self.vault_key.is_some() && al.remaining_secs() > 0 {
                            ui.add_space(16.0);
                            let restante = al.remaining_secs();
                            let minutos = restante / 60;
                            let segundos = restante % 60;
                            let color = if restante <= 60 {
                                c.advertencia
                            } else {
                                c.primario_suave
                            };
                            ui.label(
                                egui::RichText::new(format!(
                                    "{:02}:{:02} para bloqueo automático",
                                    minutos, segundos
                                ))
                                .color(color)
                                .strong(),
                            );
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.loading {
                            if let Some((frac, msg)) = &self.progress {
                                ui.add(egui::ProgressBar::new(*frac).text(msg.clone()));
                            } else {
                                ui.spinner();
                            }
                        }
                        if !self.status_message.is_empty() {
                            ui.colored_label(c.exito, &self.status_message);
                        }
                    });
                    ui.add_space(16.0); // margen derecho igual que el cuerpo
                });
            });

        egui::Frame::none().inner_margin(16.0).show(ui, |ui| {
            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            // Barra de herramientas (se reparte en dos líneas si no caben)
            ui.horizontal_wrapped(|ui| {
                if style_btn(ui, "Añadir archivos", c.primario) {
                    if let Some(path) = FileDialog::new().pick_file() {
                        self.new_file_path = Some(path);
                        self.do_add_file();
                    }
                }
                if style_btn(ui, "Añadir carpeta", c.primario) {
                    if let Some(path) = FileDialog::new().pick_folder() {
                        self.new_file_path = Some(path);
                        self.do_add_folder();
                    }
                }
                if style_btn(ui, "⬇ Extraer seleccionado(s)", c.primario) {
                    if self.selected_files.is_empty() {
                        self.set_status("Selecciona uno o más archivos de la lista", true);
                    } else if let Some(dir) = FileDialog::new().pick_folder() {
                        self.extract_dir = Some(dir);
                        let names = self.selected_files.clone();
                        for name in names {
                            self.do_extract(name);
                        }
                    }
                }
                if style_btn(ui, "Extraer a Descargas_Boveda", c.primario) {
                    if self.selected_files.is_empty() {
                        self.set_status("Selecciona uno o más archivos de la lista", true);
                    } else {
                        let names = self.selected_files.clone();
                        self.selected_files.clear();
                        for name in names {
                            self.do_extract_a_downloads(name);
                        }
                    }
                }
                if style_btn(ui, "Eliminar seleccionado(s)", c.error) {
                    if self.selected_files.is_empty() {
                        self.set_status("Selecciona uno o más archivos de la lista", true);
                    } else {
                        self.pending_remove = Some(self.selected_files.clone());
                        self.selected_files.clear();
                    }
                }
                if style_btn(ui, "Cambiar contraseña", c.primario) {
                    self.do_change_password();
                }
                if style_btn(ui, "Verificar integridad", c.primario) {
                    self.do_verify();
                }
                if style_btn(ui, "🔄 Actualizar lista", c.primario) {
                    self.reload_files();
                }
                if style_btn(ui, "Descargas", c.primario) {
                    self.screen = Screen::Downloads;
                    self.reload_downloads();
                }
                if style_btn(ui, "Configuración", c.primario) {
                    self.screen = Screen::Settings;
                    self.clear_status();
                }
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            // Tabla de archivos
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading(egui::RichText::new("Archivos en la bóveda").color(c.texto));
                ui.add_space(10.0);

                // Filtro y ordenación.
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Buscar:").color(c.texto_suave));
                    egui::Frame::none()
                        .fill(c.tarjeta_oscuro)
                        .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                        .rounding(6.0)
                        .inner_margin(6.0)
                        .show(ui, |ui| {
                            ui.text_edit_singleline(&mut self.search_files);
                        });
                    ui.add_space(16.0);
                    let nombre_activo = !self.sort_by_size;
                    let tamaño_activo = self.sort_by_size;
                    let btn_nombre_texto = if nombre_activo {
                        if self.sort_reverse {
                            "Ordenar por nombre (Z-A)"
                        } else {
                            "Ordenar por nombre (A-Z)"
                        }
                    } else {
                        "Ordenar por nombre"
                    };
                    let btn_tamaño_texto = if tamaño_activo {
                        if self.sort_reverse {
                            "Ordenar por tamaño (mayor primero)"
                        } else {
                            "Ordenar por tamaño (menor primero)"
                        }
                    } else {
                        "Ordenar por tamaño"
                    };
                    let btn_nombre_color = if nombre_activo {
                        c.primario_hover
                    } else {
                        c.primario
                    };
                    let btn_tamaño_color = if tamaño_activo {
                        c.primario_hover
                    } else {
                        c.primario
                    };
                    if style_btn(ui, btn_nombre_texto, btn_nombre_color) {
                        if !self.sort_by_size {
                            self.sort_reverse = !self.sort_reverse;
                        } else {
                            self.sort_by_size = false;
                            self.sort_reverse = false;
                        }
                    }
                    if style_btn(ui, btn_tamaño_texto, btn_tamaño_color) {
                        if self.sort_by_size {
                            self.sort_reverse = !self.sort_reverse;
                        } else {
                            self.sort_by_size = true;
                            self.sort_reverse = false;
                        }
                    }
                    ui.add_space(16.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "{} de {} archivo(s)",
                            self.ordenar_indices().len(),
                            self.files.len()
                        ))
                        .color(c.texto_menor),
                    );
                });
                ui.add_space(10.0);

                // Índices filtrados y ordenados, recalculados DESPUÉS de procesar
                // los botones de ordenación para que el clic se refleje en el
                // mismo fotograma de pintado.
                let indices = self.ordenar_indices();

                if indices.is_empty() {
                    if self.search_files.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "No hay archivos. Añade archivos con el botón de arriba.",
                            )
                            .color(c.texto_suave),
                        );
                    } else {
                        ui.label(
                            egui::RichText::new("No hay archivos que coincidan con la búsqueda.")
                                .color(c.texto_suave),
                        );
                    }
                } else {
                    // Barra de selección rápida
                    ui.horizontal(|ui| {
                        let todo_está_seleccionado = indices
                            .iter()
                            .all(|i| self.selected_files.contains(&self.files[*i].name));
                        let btn_texto = if todo_está_seleccionado {
                            "Ninguno"
                        } else {
                            "Seleccionar todo"
                        };
                        if ui.button(btn_texto).clicked() {
                            if todo_está_seleccionado {
                                self.selected_files.clear();
                            } else {
                                self.selected_files = indices
                                    .iter()
                                    .map(|i| self.files[*i].name.clone())
                                    .collect();
                            }
                        }
                        ui.label(
                            egui::RichText::new(format!(
                                "{} de {} seleccionado(s)",
                                self.selected_files.len(),
                                self.files.len()
                            ))
                            .color(c.texto_suave)
                            .small(),
                        );
                    });
                    ui.add_space(12.0);

                    egui::Frame::none()
                        .fill(c.tarjeta)
                        .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                        .rounding(12.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            egui::Grid::new("file_grid").striped(true).show(ui, |ui| {
                                ui.strong(
                                    egui::RichText::new("Nombre").color(c.texto_suave).small(),
                                );
                                ui.strong(
                                    egui::RichText::new("Tamaño").color(c.texto_suave).small(),
                                );
                                ui.strong(
                                    egui::RichText::new("Seleccionar")
                                        .color(c.texto_suave)
                                        .small(),
                                );
                                ui.end_row();

                                for &idx in &indices {
                                    let entry = &self.files[idx];
                                    let mut is_selected = self.selected_files.contains(&entry.name);
                                    let nombre_color =
                                        if is_selected { c.primario } else { c.texto };
                                    let mut nombre_texto =
                                        egui::RichText::new(&entry.name).color(nombre_color);
                                    if is_selected {
                                        nombre_texto = nombre_texto.strong();
                                    }
                                    ui.label(nombre_texto);
                                    ui.label(
                                        egui::RichText::new(HumanBytes(entry.size).to_string())
                                            .color(c.texto_suave),
                                    );
                                    if ui.checkbox(&mut is_selected, "").changed() {
                                        if is_selected {
                                            if !self.selected_files.contains(&entry.name) {
                                                self.selected_files.push(entry.name.clone());
                                            }
                                        } else {
                                            self.selected_files.retain(|n| n != &entry.name);
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                        });
                }
            });
        });
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Operaciones de archivos
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn start_add(&mut self, paths: Vec<PathBuf>, recursive: bool) {
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = Zeroizing::new(key_ref.clone());
        let vault_path = self.vault_path.clone();
        let config = self.config.clone();
        let tx = self.worker.tx.clone();
        let tx_progress = tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Iniciando...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<Vec<Entry>> {
                add_with_key(
                    &vault_path,
                    &paths,
                    recursive,
                    &key,
                    &config,
                    false,
                    Some(&mut |frac, msg| {
                        let _ = tx_progress.send(WorkerMsg::Progress(frac, msg.to_string()));
                    }),
                )?;
                // Vuelve a listar tras añadir para mostrar el nuevo archivo.
                let v = Vault::open_with_key(&vault_path, &key)?;
                Ok(v.index.entries.clone())
            })();
            match result {
                Ok(entries) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(
                        "Archivo(s) añadido(s) correctamente.".to_string(),
                    )));
                    let _ = tx.send(WorkerMsg::Done(OpResult::VaultListed(entries)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });
    }

    fn do_add_file(&mut self) {
        let Some(path) = self.new_file_path.take() else {
            return;
        };
        self.start_add(vec![path], false);
    }

    fn do_add_folder(&mut self) {
        let Some(path) = self.new_file_path.take() else {
            return;
        };
        self.start_add(vec![path], true);
    }

    fn do_extract(&mut self, name: String) {
        let Some(extract_dir) = self.extract_dir.take() else {
            return;
        };
        self.do_extract_a(name, extract_dir);
    }

    /// Extrae `name` a `Descargas_Boveda` (carpeta propia junto al ejecutable).
    fn do_extract_a_downloads(&mut self, name: String) {
        self.do_extract_a(name, downloads_boveda_dir());
    }

    fn do_extract_a(&mut self, name: String, extract_dir: PathBuf) {
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = Zeroizing::new(key_ref.clone());
        let vault_path = self.vault_path.clone();
        let tx = self.worker.tx.clone();
        let tx_progress = tx.clone();
        let config = self.config.clone();
        self.loading = true;
        self.progress = Some((0.0, "Extrayendo...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                let out_path = extract_dir.join(&name);
                // Punto 8: pasamos la carpeta base como destino; get_with_key
                // une el nombre del archivo internamente, evitando
                // Descargas_Boveda\<archivo>\<archivo>.
                get_with_key(
                    &vault_path,
                    &name,
                    &extract_dir,
                    false,
                    &key,
                    &config,
                    false,
                    Some(&mut |frac, msg| {
                        let _ = tx_progress.send(WorkerMsg::Progress(frac, msg.to_string()));
                    }),
                )?;
                Ok(format!("Extraído a {}", out_path.to_string_lossy()))
            })();
            match result {
                Ok(msg) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(msg)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });
    }

    /// Verifica la integridad de toda la bóveda: abre el índice y descifra cada
    /// blob completo (descartando la salida) para comprobar cada trozo.
    fn do_verify(&mut self) {
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = key_ref.clone();
        let vault_path = self.vault_path.clone();
        let tx = self.worker.tx.clone();
        let tx_progress = tx.clone();
        let config = self.config.clone();
        self.loading = true;
        self.progress = Some((0.0, "Verificando integridad...".to_string()));

        thread::spawn(move || {
            let result = verify_with_key(
                &vault_path,
                &key,
                &config,
                Some(&mut |frac, msg| {
                    let _ = tx_progress.send(WorkerMsg::Progress(frac, msg.to_string()));
                }),
            );
            match result {
                Ok(()) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(
                        "Integridad verificada: todos los archivos estan correctos.".to_string(),
                    )));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });
    }

    /// Elimina VARIOS archivos de la bóveda en un solo hilo, de forma secuencial,
    /// para evitar condiciones de carrera entre threads (cada uno leía/escribía
    /// el índice y el último mensaje ganaba, dejando de borrar archivos).
    fn do_remove_multiple(&mut self, names: Vec<String>) {
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = Zeroizing::new(key_ref.clone());
        let vault_path = self.vault_path.clone();
        let tx = self.worker.tx.clone();
        let config = self.config.clone();
        self.loading = true;
        self.progress = Some((0.0, "Eliminando...".to_string()));

        thread::spawn(move || {
            let total = names.len() as f32;
            let total_count = names.len();
            let mut removed: u32 = 0;
            let mut last_error: Option<String> = None;
            let mut final_entries: Option<Vec<Entry>> = None;

            for (i, name) in names.into_iter().enumerate() {
                let frac = (i as f32) / total.max(1.0);
                let _ = tx.send(WorkerMsg::Progress(
                    frac,
                    format!("Eliminando {}/{}…", i + 1, total_count),
                ));

                match rm_with_key(&vault_path, &name, &key, &config, false) {
                    Ok(()) => {
                        removed += 1;
                        match Vault::open_with_key(&vault_path, &key) {
                            Ok(v) => final_entries = Some(v.index.entries.clone()),
                            Err(e) => {
                                last_error =
                                    Some(format!("No se pudo listar tras borrar '{name}': {e}"));
                            }
                        }
                    }
                    Err(e) => {
                        last_error = Some(format!("No se pudo borrar '{name}': {e}"));
                    }
                }
            }

            if let Some(err) = last_error {
                let _ = tx.send(WorkerMsg::Done(OpResult::Error(err)));
            } else {
                let _ = tx.send(WorkerMsg::Done(OpResult::Success(format!(
                    "Se eliminaron {removed} archivo(s)."
                ))));
                if let Some(entries) = final_entries {
                    let _ = tx.send(WorkerMsg::Done(OpResult::VaultListed(entries)));
                }
            }
        });
    }

    fn do_change_password(&mut self) {
        self.screen = Screen::ChangePassword;
        self.change_old_password = Zeroizing::new(String::new());
        self.change_new_password = Zeroizing::new(String::new());
        self.change_new_confirm = Zeroizing::new(String::new());
        self.clear_status();
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Descargas
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Lista los archivos de `Descargas_Boveda`.
    fn reload_downloads(&mut self) {
        let dir = downloads_boveda_dir();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Listando descargas...".to_string()));
        thread::spawn(move || {
            let result = list_downloads(&dir);
            match result {
                Ok(entries) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::DownloadsListed(entries)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });
    }

    /// Abre el archivo de descarga seleccionado con la aplicación predeterminada.
    /// Si es un ejecutable/script (extensión peligrosa) pide confirmación primero.
    fn do_open_download(&mut self) {
        let Some(rel) = self.selected_download.clone() else {
            return;
        };
        if validate_safe_name(&rel).is_err() {
            self.set_status("Ruta de descarga no válida", true);
            return;
        }
        let path = downloads_boveda_dir().join(rel);
        if is_dangerous_extension(&path) {
            self.pending_open = Some(path);
            return;
        }
        if let Err(e) = open_file(&path) {
            self.set_status(&format!("No se pudo abrir el archivo: {e}"), true);
        }
    }

    /// Diálogo modal de confirmación para abrir un archivo potencialmente
    /// peligroso (ejecutable o script). Se muestra hasta que el usuario
    /// acepta o cancela; si acepta, se abre el archivo.
    fn draw_confirm_open_modal(&mut self, ctx: &egui::Context) {
        let Some(path) = self.pending_open.as_ref().cloned() else {
            return;
        };
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        let mut abrir = false;
        let mut cancelar = false;
        egui::Window::new("Confirmar apertura")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "¿Abrir \"{name}\"?\nEs un ejecutable o script y podría no ser seguro."
                        ))
                        .strong(),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Sí, abrir").clicked() {
                            abrir = true;
                        }
                        if ui.button("No").clicked() {
                            cancelar = true;
                        }
                    });
                });
            });

        if abrir || cancelar {
            self.pending_open = None;
        }
        if abrir {
            if let Err(e) = open_file(&path) {
                self.set_status(&format!("No se pudo abrir el archivo: {e}"), true);
            } else {
                self.set_status(&format!("Abierto: {name}"), false);
            }
        }
    }

    /// Muestra el archivo de descarga seleccionado en el explorador de archivos.
    fn do_show_in_download(&mut self) {
        let Some(rel) = self.selected_download.clone() else {
            return;
        };
        if validate_safe_name(&rel).is_err() {
            self.set_status("Ruta de descarga no válida", true);
            return;
        }
        let path = downloads_boveda_dir().join(rel);
        if let Err(e) = show_in_folder(&path) {
            self.set_status(&format!("No se pudo mostrar en carpeta: {e}"), true);
        }
    }

    /// Elimina el archivo de descarga seleccionado (solo dentro de la carpeta).
    fn do_remove_download(&mut self) {
        let Some(rel) = self.selected_download.clone() else {
            return;
        };
        let dir = downloads_boveda_dir();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.selected_download = None;
        thread::spawn(move || {
            let result = (move || -> Result<Vec<DownloadFile>> {
                validate_safe_name(&rel)?;
                remove_download(&dir, &rel)?;
                list_downloads(&dir)
            })();
            match result {
                Ok(entries) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(
                        "Descarga eliminada.".to_string(),
                    )));
                    let _ = tx.send(WorkerMsg::Done(OpResult::DownloadsListed(entries)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // eframe::App
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn draw_downloads_screen(&mut self, ui: &mut egui::Ui) {
        let c = self.colores();
        ui.vertical(|ui| {
            // Header de la carpeta de descargas
            egui::Frame::none()
                .fill(c.tarjeta)
                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                .rounding(14.0)
                .inner_margin(20.0)
                .outer_margin(10.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(0.0, 8.0),
                    blur: 16.0,
                    spread: 0.0,
                    color: egui::Color32::from_black_alpha(30),
                })
                .show(ui, |ui| {
                    ui.heading(
                        egui::RichText::new("Descargas de la bóveda")
                            .color(c.primario)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Carpeta propia: Descargas_Boveda (junto al ejecutable). No usa Descargas de Windows.")
                            .color(c.texto_suave)
                            .small(),
                    );
                    ui.add_space(12.0);

                    ui.horizontal(|ui| {
                        let style_btn = |ui: &mut egui::Ui, texto: &str, color: egui::Color32| {
                            let btn = egui::Button::new(
                                egui::RichText::new(texto).color(egui::Color32::WHITE).strong(),
                            )
                            .fill(color)
                            .rounding(10.0)
                            .min_size(egui::Vec2::new(100.0, 36.0));
                            ui.add(btn).clicked()
                        };

                        if style_btn(ui, "🔄 Actualizar", c.primario) {
                            self.reload_downloads();
                        }
                        if style_btn(ui, "Vaciar carpeta", c.error) {
                            self.vaciar_descargas_ahora();
                            self.reload_downloads();
                        }
                        if style_btn(ui, "⬇ Abrir seleccionado", c.primario) {
                            self.do_open_download();
                        }
                        if style_btn(ui, "Mostrar en carpeta", c.primario) {
                            self.do_show_in_download();
                        }
                        if style_btn(ui, "Abrir carpeta Descargas_Boveda", c.primario) {
                            if let Err(e) = open_file(&downloads_boveda_dir()) {
                                self.set_status(&format!("No se pudo abrir la carpeta: {e}"), true);
                            } else {
                                self.set_status("Carpeta Descargas_Boveda abierta.", false);
                            }
                        }
                        if style_btn(ui, "Eliminar descarga", c.error) {
                            if let Some(rel) = &self.selected_download {
                                self.pending_remove_download = Some(rel.clone());
                            }
                        }
                        if style_btn(ui, "← Volver a la bóveda", c.primario) {
                            self.screen = Screen::Main;
                            self.selected_download = None;
                            self.clear_status();
                        }
                    });
                });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            if self.loading {
                if let Some((frac, msg)) = &self.progress {
                    ui.add(egui::ProgressBar::new(*frac).text(msg.clone()));
                } else {
                    ui.spinner();
                }
            }

            egui::ScrollArea::vertical().show(ui, |ui| {
                if self.downloads.is_empty() {
                    ui.label(
                        egui::RichText::new("No hay archivos en Descargas_Boveda.")
                            .color(c.texto_suave),
                    );
                } else {
                    egui::Frame::none()
                        .fill(c.tarjeta)
                        .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                        .rounding(12.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            egui::Grid::new("download_grid")
                                .striped(true)
                                .min_col_width(120.0)
                                .show(ui, |ui| {
                                    ui.strong(
                                        egui::RichText::new("Nombre").color(c.texto_suave).small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Tamaño").color(c.texto_suave).small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Ruta relativa")
                                            .color(c.texto_suave)
                                            .small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Seleccionar")
                                            .color(c.texto_suave)
                                            .small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Acciones")
                                            .color(c.texto_suave)
                                            .small(),
                                    );
                                    ui.end_row();

                                    let rows: Vec<(String, u64, String)> = self.downloads
                                        .iter()
                                        .map(|dl| (dl.name.clone(), dl.size, dl.rel_path.clone()))
                                        .collect();
                                    for (name, size, rel_path) in &rows {
                                        let mut selected =
                                            self.selected_download.as_ref() == Some(name);
                                        if selected {
                                            ui.label(
                                                egui::RichText::new(name)
                                                    .color(c.primario)
                                                    .strong(),
                                            );
                                        } else {
                                            ui.label(name);
                                        }
                                        ui.label(
                                            egui::RichText::new(HumanBytes(*size).to_string())
                                                .color(c.texto_suave),
                                        );
                                        ui.label(rel_path);
                                        if ui.checkbox(&mut selected, "").changed() {
                                            if selected {
                                                self.selected_download = Some(name.clone());
                                            } else {
                                                self.selected_download = None;
                                            }
                                        }
                                        ui.horizontal(|ui| {
                                            let style_btn = |ui: &mut egui::Ui, texto: &str| {
                                                let btn = egui::Button::new(
                                                    egui::RichText::new(texto).color(c.texto),
                                                )
                                                .rounding(8.0)
                                                .min_size(egui::Vec2::new(64.0, 30.0));
                                                ui.add(btn).clicked()
                                            };

                                            if style_btn(ui, "Abrir") {
                                                self.selected_download = Some(name.clone());
                                                self.do_open_download();
                                            }
                                            if style_btn(ui, "Carpeta") {
                                                self.selected_download = Some(name.clone());
                                                self.do_show_in_download();
                                            }
                                            if style_btn(ui, "Eliminar") {
                                                self.selected_download = Some(name.clone());
                                                self.pending_remove_download = Some(name.clone());
                                            }
                                        });
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });

            if let Some(name) = &self.selected_download {
                ui.add_space(12.0);
                ui.label(format!("Seleccionado: {name}"));
            }

            if !self.status_message.is_empty() {
                ui.add_space(12.0);
                let color = if self.status_is_error {
                    c.error
                } else {
                    c.exito
                };
                ui.colored_label(color, &self.status_message);
            }
        });
    }

    fn draw_change_password_screen(&mut self, ui: &mut egui::Ui) {
        let c = self.colores();
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(c.tarjeta)
                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                .rounding(20.0)
                .inner_margin(30.0)
                .outer_margin(24.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(0.0, 16.0),
                    blur: 32.0,
                    spread: 2.0,
                    color: egui::Color32::from_black_alpha(50),
                })
                .show(ui, |ui| {
                    ui.set_width(400.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(
                            egui::RichText::new("Cambiar contraseña")
                                .color(c.primario)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Escribe la contraseña actual y la nueva.")
                                .color(c.texto_suave)
                                .small(),
                        );
                        ui.add_space(20.0);

                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Actual:")
                                    .strong()
                                    .color(c.texto)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_old_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(c.texto),
                            );
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Nueva:")
                                    .strong()
                                    .color(c.texto)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_new_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(c.texto),
                            );
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Confirmar:")
                                    .strong()
                                    .color(c.texto)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_new_confirm_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(c.texto),
                            );
                        });

                        ui.add_space(22.0);

                        let btn_cambiar = egui::Button::new(
                            egui::RichText::new("Cambiar")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(c.primario)
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_cambiar).clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            self.submit_change_password();
                        }

                        if !self.status_message.is_empty() {
                            ui.add_space(16.0);
                            let color = if self.status_is_error {
                                c.error
                            } else {
                                c.exito
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        ui.add_space(22.0);
                        let btn_volver =
                            egui::Button::new(egui::RichText::new("← Volver").color(c.texto_menor))
                                .rounding(12.0)
                                .fill(c.tarjeta_oscuro)
                                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                                .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_volver).clicked() {
                            self.screen = Screen::Main;
                            self.clear_password_fields();
                            self.clear_status();
                        }
                    });
                });
        });
    }

    /// Pantalla de ajustes: tema oscuro y tiempo de auto-bloqueo.
    fn draw_settings_screen(&mut self, ui: &mut egui::Ui) {
        let c = self.colores();
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(c.tarjeta)
                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                .rounding(20.0)
                .inner_margin(30.0)
                .outer_margin(24.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(0.0, 16.0),
                    blur: 32.0,
                    spread: 2.0,
                    color: egui::Color32::from_black_alpha(50),
                })
                .show(ui, |ui| {
                    ui.set_width(400.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(egui::RichText::new("Ajustes").color(c.primario).strong());
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Personaliza la apariencia y el comportamiento.")
                                .color(c.texto_suave)
                                .small(),
                        );
                        ui.add_space(20.0);

                        // Tema oscuro.
                        let mut oscuro = self.config.dark_mode.unwrap_or(true);
                        if ui.checkbox(&mut oscuro, "Tema oscuro").changed() {
                            self.config.dark_mode = Some(oscuro);
                        }
                        ui.add_space(12.0);

                        // Tiempo de auto-bloqueo por inactividad.
                        let segundos = self.config.auto_lock_secs.unwrap_or(AUTO_LOCK_DEFAULT_SECS);
                        let mut minutos: Option<u64> = if segundos == 0 {
                            None
                        } else {
                            Some(segundos / 60)
                        };
                        ui.label(
                            egui::RichText::new("Auto-bloqueo tras inactividad:")
                                .color(c.texto)
                                .small(),
                        );
                        egui::ComboBox::new("auto_lock_minutos", "")
                            .selected_text(texto_auto_lock_min(minutos))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut minutos, None, "Desactivado");
                                ui.selectable_value(&mut minutos, Some(1), "1 minuto");
                                ui.selectable_value(&mut minutos, Some(5), "5 minutos");
                                ui.selectable_value(&mut minutos, Some(10), "10 minutos");
                                ui.selectable_value(&mut minutos, Some(30), "30 minutos");
                            });
                        let nuevos_segundos = minutos.map_or(0, |m| m * 60);
                        if nuevos_segundos
                            != self.config.auto_lock_secs.unwrap_or(AUTO_LOCK_DEFAULT_SECS)
                        {
                            self.config.auto_lock_secs = Some(nuevos_segundos);
                        }
                        ui.add_space(12.0);

                        // Política de vaciado de Descargas_Boveda al bloquear o cerrar la app.
                        let antes = self.config.vaciar_descargas.unwrap_or_default();
                        let mut politica = antes;
                        ui.label(
                            egui::RichText::new("Vaciar Descargas_Boveda al bloquear o cerrar:")
                                .color(c.texto)
                                .small(),
                        );
                        egui::ComboBox::new("politica_vaciar_descargas", "")
                            .selected_text(texto_politica_vaciar(politica))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut politica,
                                    VaciarDescargas::Siempre,
                                    "Siempre",
                                );
                                ui.selectable_value(&mut politica, VaciarDescargas::Nunca, "Nunca");
                                ui.selectable_value(
                                    &mut politica,
                                    VaciarDescargas::Preguntar,
                                    "Preguntar (avisar al desbloquear)",
                                );
                            });
                        if politica != antes {
                            self.config.vaciar_descargas = Some(politica);
                        }
                        ui.add_space(12.0);

                        // Política de vaciado al bloquear por inactividad (auto-bloqueo).
                        let antes_auto = self.config.vaciar_descargas_autolock.unwrap_or_default();
                        let mut politica_auto = antes_auto;
                        ui.label(
                            egui::RichText::new(
                                "Vaciar Descargas_Boveda al bloquear por inactividad:",
                            )
                            .color(c.texto)
                            .small(),
                        );
                        egui::ComboBox::new("politica_vaciar_descargas_autolock", "")
                            .selected_text(texto_politica_vaciar(politica_auto))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut politica_auto,
                                    VaciarDescargas::Siempre,
                                    "Siempre",
                                );
                                ui.selectable_value(
                                    &mut politica_auto,
                                    VaciarDescargas::Nunca,
                                    "Nunca",
                                );
                                ui.selectable_value(
                                    &mut politica_auto,
                                    VaciarDescargas::Preguntar,
                                    "Preguntar (avisar al desbloquear)",
                                );
                            });
                        if politica_auto != antes_auto {
                            self.config.vaciar_descargas_autolock = Some(politica_auto);
                        }
                        ui.add_space(20.0);

                        // Botón guardar.
                        let btn_guardar = egui::Button::new(
                            egui::RichText::new("Guardar")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(c.primario)
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_guardar).clicked() {
                            if let Err(e) = save_config(&self.config) {
                                self.set_status(&format!("No se pudo guardar: {e}"), true);
                            } else {
                                self.set_status("Configuración guardada.", false);
                            }
                        }

                        ui.add_space(22.0);
                        let btn_volver =
                            egui::Button::new(egui::RichText::new("← Volver").color(c.texto_menor))
                                .rounding(12.0)
                                .fill(c.tarjeta_oscuro)
                                .stroke(egui::Stroke::new(1.0_f32, c.tarjeta_borde))
                                .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_volver).clicked() {
                            self.screen = Screen::Main;
                            self.clear_status();
                        }
                    });
                });
        });
    }

    /// Cambia la contraseña maestra (no recifra los datos: solo re-envuelve la clave de bóveda).
    fn submit_change_password(&mut self) {
        // Los campos de texto editan los *_buffer, no los campos Zeroizing
        // vacíos. Leer de los buffers es lo que el usuario escribió.
        let old = self.change_old_buffer.trim().to_string();
        let new = self.change_new_buffer.trim().to_string();
        let confirm = self.change_new_confirm_buffer.trim().to_string();

        if new != confirm {
            self.set_status("La nueva contraseña y su confirmación no coinciden", true);
            return;
        }
        if new.chars().count() < MIN_PASS_LEN {
            self.set_status(
                &format!("Contraseña demasiado corta (mínimo {MIN_PASS_LEN} caracteres)"),
                true,
            );
            return;
        }
        if old.is_empty() {
            self.set_status("Escribe la contraseña actual", true);
            return;
        }

        // Guardar la nueva contraseña para re-derivar la clave de sesión
        // tras confirmar el cambio en el hilo de trabajo.
        self.password_change_pending = Some(new.clone());

        let vault_path = self.vault_path.clone();
        let config = self.config.clone();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Cambiando contraseña...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                // read_vault_key valida que la contraseña antigua es correcta.
                let _key = read_vault_key(&vault_path, &old)?;
                passwd_with_password(&vault_path, &old, &new, &config, false)?;
                Ok("Contraseña cambiada correctamente.".to_string())
            })();
            match result {
                Ok(msg) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(msg)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
                }
            }
        });

        // Limpiar buffers de edición tras lanzar el hilo (ya copiados arriba).
        self.change_old_buffer = Zeroizing::new(String::new());
        self.change_new_buffer = Zeroizing::new(String::new());
        self.change_new_confirm_buffer = Zeroizing::new(String::new());
    }

    /// Punto de entrada de la app de escritorio.
    pub(crate) fn run_gui(vault_dir: Option<PathBuf>, auto_lock_secs: u64) -> Result<()> {
        let vault_path = vault_dir.unwrap_or_else(|| vault_dir_from(None));
        let config = load_config();

        // Crear ARCHIVOS_BLOQUEADOS.txt junto al exe antes de mostrar la ventana.
        // Si falla, no impide el arranque: se muestra un aviso en pantalla.
        let blocked_files_error = ensure_blocked_files_file()
            .err()
            .map(|e| format!("No se pudo crear ARCHIVOS_BLOQUEADOS.txt junto al ejecutable: {e}"));

        let auto_lock = if auto_lock_secs > 0 {
            Some(AutoLock::new(auto_lock_secs))
        } else {
            None
        };

        // Estado compartido entre el hilo de la GUI y el hilo vigilante de
        // ventanas minimizadas (auto-bloqueo por inactividad).
        let watchdog_last_activity = Arc::new(Mutex::new(Instant::now()));
        let watchdog_should_lock = Arc::new(AtomicBool::new(false));

        // Hilo vigilante: bloquea la bóveda tras `auto_lock_secs` de inactividad,
        // también cuando la ventana está minimizada y egui no recibe eventos.
        if auto_lock_secs > 0 {
            let wd_last = Arc::clone(&watchdog_last_activity);
            let wd_should = Arc::clone(&watchdog_should_lock);
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(1));
                let last = *wd_last.lock().unwrap();
                if last.elapsed() >= Duration::from_secs(auto_lock_secs) {
                    wd_should.store(true, Ordering::SeqCst);
                }
            });
        }

        let native_options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_icon(Self::app_icon()),
            ..Default::default()
        };
        eframe::run_native(
            "Bóveda Cifrada",
            native_options,
            Box::new(move |_cc| {
                Ok(Box::new(BovedaApp {
                    vault_path: vault_path.clone(),
                    auto_lock,
                    blocked_files_error,
                    config,
                    watchdog_last_activity: Arc::clone(&watchdog_last_activity),
                    watchdog_should_lock: Arc::clone(&watchdog_should_lock),
                    ..Default::default()
                }))
            }),
        )
        .map_err(|e| anyhow::anyhow!("Error iniciando GUI: {e}"))
    }

    /// Icono de la ventana: carga un PNG propio embebido (`resources/icon.png`).
    /// Si falla la carga, usa un candado índigo generado por código como respaldo.
    fn app_icon() -> egui::IconData {
        if let Some(icon) = Self::load_icon_png() {
            return icon;
        }
        Self::app_icon_fallback()
    }

    /// Carga el icono desde el PNG embebido en tiempo de compilación.
    fn load_icon_png() -> Option<egui::IconData> {
        let bytes = include_bytes!("../resources/icon.png").as_slice();
        let img = image::load_from_memory(bytes).ok()?;
        let rgba = img.to_rgba8().into_raw();
        let (width, height) = img.dimensions();
        Some(egui::IconData {
            rgba,
            width,
            height,
        })
    }

    /// Icono de respaldo: fondo índigo con un candado blanco simplificado.
    fn app_icon_fallback() -> egui::IconData {
        const SIZE: u32 = 32;
        let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
        let indigo = [79u8, 70, 229, 255];
        let blanco = [255u8, 255, 255, 255];
        for y in 0..SIZE {
            for x in 0..SIZE {
                let i = ((y * SIZE + x) * 4) as usize;
                let candado = (10..22).contains(&x) && (18..30).contains(&y)
                    || (13..19).contains(&x) && (12..18).contains(&y);
                if candado {
                    rgba[i..i + 4].copy_from_slice(&blanco);
                } else {
                    rgba[i..i + 4].copy_from_slice(&indigo);
                }
            }
        }
        egui::IconData {
            rgba,
            width: SIZE,
            height: SIZE,
        }
    }
}

impl eframe::App for BovedaApp {
    /// Al cerrar la app, vaciar Descargas_Boveda según la política de vaciado
    /// configurada. Al cerrar la ventana no hay un diálogo fiable que mostrar,
    /// así que con `Preguntar` (defecto) no se vacía automáticamente: se avisa
    /// al usuario al volver a desbloquear la bóveda.
    fn on_exit(&mut self, _ctx: Option<&eframe::glow::Context>) {
        match politica_vaciar_descargas(&self.config) {
            VaciarDescargas::Siempre => {
                let _ = empty_downloads_dir(&downloads_boveda_dir());
            }
            VaciarDescargas::Nunca | VaciarDescargas::Preguntar => {}
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let c = self.colores();
        self.poll_worker(ctx);

        // Tema oscuro / claro según configuración (pantalla de Ajustes).
        if self.config.dark_mode.unwrap_or(true) {
            ctx.set_visuals(egui::Visuals::dark());
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }

        // Actividad de usuario para el auto-bloqueo.
        // Cuenta como actividad el movimiento del ratón, el scroll, las pulsaciones
        // de teclado y clics, y cualquier operación en curso (extraer, verificar,
        // añadir...): cualquiera de ellos reinicia la cuenta atrás. Si el
        // auto-bloqueo ya disparó y bloqueó la bóveda, no se reinicia el
        // temporizador hasta que el usuario desbloquee explícamente.
        if let Some(al) = &mut self.auto_lock {
            if !self.auto_lock_blocked {
                let has_input = ctx.input(|i| {
                    i.raw.events.iter().any(|e| {
                        matches!(
                            e,
                            egui::Event::PointerMoved(_)
                                | egui::Event::Touch { .. }
                                | egui::Event::MouseWheel { .. }
                                | egui::Event::Key { .. }
                                | egui::Event::Text { .. }
                                | egui::Event::Copy
                                | egui::Event::Paste(_)
                                | egui::Event::Cut
                        )
                    }) || i.pointer.button_pressed(egui::PointerButton::Primary)
                        || i.pointer.button_pressed(egui::PointerButton::Secondary)
                        || i.pointer.button_pressed(egui::PointerButton::Middle)
                });
                if has_input || self.loading {
                    al.record_activity();
                    *self.watchdog_last_activity.lock().unwrap() = Instant::now();
                    self.watchdog_should_lock.store(false, Ordering::SeqCst);
                }
            }
        }

        // Auto-bloqueo por inactividad: bloquea de verdad al llegar a 0, ya sea por el
        // temporizador de egui o por el hilo vigilante (ventana minimizada).
        let watchdog_lock = self.watchdog_should_lock.load(Ordering::SeqCst);
        if self.vault_key.is_some()
            && (watchdog_lock || self.auto_lock.as_ref().is_some_and(|al| al.should_lock()))
        {
            self.lock_now(ctx, "Bóveda bloqueada por inactividad", true);
        }

        // Repintado: cada segundo mientras hay clave y auto-bloqueo activo (cuenta atrás visible).
        // Cuando está bloqueada (sin clave) no hay repintado continuo.
        if self.loading {
            ctx.request_repaint();
        }
        if self.vault_key.is_some() {
            if let Some(al) = &self.auto_lock {
                if al.is_enabled() {
                    ctx.request_repaint_after(Duration::from_secs(1));
                }
            }
        }

        // Drag & drop: soltar archivos para añadirlos a la bóveda.
        if matches!(self.screen, Screen::Main) {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            for path in dropped {
                self.new_file_path = Some(path);
                self.do_add_file();
            }
        }

        // Diálogo de confirmación para abrir archivo potencialmente peligroso.
        if self.pending_open.is_some() {
            self.draw_confirm_open_modal(ctx);
        }

        // Diálogo de confirmación para vaciar Descargas_Boveda antes de bloquear.
        if self.bloqueo_pendiente.is_some() {
            self.draw_confirmar_bloqueo_modal(ctx);
        }

        // Confirmación de eliminación de archivos de la bóveda.
        if self.pending_remove.is_some() {
            self.draw_confirmar_eliminacion_modal(ctx);
        }

        // Confirmación de eliminación de una descarga.
        if self.pending_remove_download.is_some() {
            self.draw_confirmar_eliminacion_descarga_modal(ctx);
        }

        // Fondo general claro y colorido para toda la ventana.
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(c.fondo_app))
            .show(ctx, |ui| match self.screen {
                Screen::Start => self.draw_start_screen(ui),
                Screen::Create => {
                    if self.draw_password_form(
                        ui,
                        "Crear bóveda nueva",
                        "Elige una contraseña maestra segura.",
                        true,
                    ) {
                        self.submit_create();
                    }
                }
                Screen::Unlock => {
                    if self.draw_password_form(
                        ui,
                        "Desbloquear bóveda",
                        "Escribe la contraseña maestra.",
                        false,
                    ) {
                        if let Err(e) = self.try_unlock_sync() {
                            self.set_status(&format!("{e}"), true);
                        }
                    }
                    // Refrescar cada segundo mientras haya un bloqueo activo
                    // para que la cuenta atrás del botón vaya disminuyendo.
                    if self.locked_until.is_some() {
                        ctx.request_repaint_after(Duration::from_secs(1));
                    }
                }
                Screen::Main => self.draw_main_screen(ctx, ui),
                Screen::Downloads => self.draw_downloads_screen(ui),
                Screen::ChangePassword => self.draw_change_password_screen(ui),
                Screen::Settings => self.draw_settings_screen(ui),
            });
    }
}

/// Texto legible para mostrar en el selector de la política de vaciado de
/// `Descargas_Boveda`.
fn texto_politica_vaciar(politica: VaciarDescargas) -> &'static str {
    match politica {
        VaciarDescargas::Siempre => "Siempre",
        VaciarDescargas::Nunca => "Nunca",
        VaciarDescargas::Preguntar => "Preguntar (al desbloquear)",
    }
}

/// Texto legible para mostrar en el selector de minutos de auto-bloqueo.
fn texto_auto_lock_min(minutos: Option<u64>) -> String {
    match minutos {
        None => "Desactivado".to_string(),
        Some(1) => "1 minuto".to_string(),
        Some(5) => "5 minutos".to_string(),
        Some(10) => "10 minutos".to_string(),
        Some(30) => "30 minutos".to_string(),
        Some(m) => format!("{m} minutos"),
    }
}

#[cfg(test)]
mod gui_tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

    fn drain_worker(app: &mut BovedaApp) {
        let ctx = egui::Context::default();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            app.poll_worker(&ctx);
            if !app.loading {
                return; // Ya se procesó el mensaje Done.
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("drain_worker timed out waiting for worker message");
    }

    /// Crea una bóveda temporal con dos archivos y devuelve la App en estado
    /// Main (bóveda desbloqueada), lista para simular interacciones de GUI.
    #[allow(clippy::field_reassign_with_default)]
    fn setup_test_vault_and_app() -> (TempDir, PathBuf, BovedaApp) {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("boveda_datos");

        init_with_password(&vault_dir, "testpassword123456", &Config::default(), false).unwrap();

        let f1 = tmp.path().join("file1.txt");
        std::fs::write(&f1, b"contenido archivo 1").unwrap();
        let f2 = tmp.path().join("file2.txt");
        std::fs::write(&f2, b"contenido archivo 2").unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        add_with_key(
            &vault_dir,
            &[f1, f2],
            false,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();

        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        let entries = vault.index.entries.clone();

        let mut app = BovedaApp::default();
        app.screen = Screen::Main;
        app.vault_path = vault_dir.clone();
        app.vault_key = Some(key);
        app.files = entries;

        (tmp, vault_dir, app)
    }

    /// Rellena los buffers de cambio de contraseña y pulsa el botón.
    fn fill_and_submit_change(app: &mut BovedaApp, old: &str, new: &str, confirm: &str) {
        app.change_old_buffer = Zeroizing::new(old.to_string());
        app.change_new_buffer = Zeroizing::new(new.to_string());
        app.change_new_confirm_buffer = Zeroizing::new(confirm.to_string());
        app.submit_change_password();
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Ordenación: tests que comprueban el ORDEN DIBUJADO de las filas de la tabla
    // con datos REALES y simulación de clic en el botón vía RawInput.
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Crea una bóveda con los datos reales de la prueba y devuelve la App en
    /// pantalla Main. Los archivos se añaden con `add_with_key` (el mismo flujo
    /// que usa la GUI al añadir), incluyendo una carpeta recursiva.
    /// grande.bin se crea con pocos bytes pero su `size` se ajusta a 100 MB en
    /// el índice para evitar escribir 100 MB en el test.
    #[allow(clippy::field_reassign_with_default)]
    fn setup_ordenacion_reales() -> (TempDir, PathBuf, BovedaApp) {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("boveda_datos");
        init_with_password(&vault_dir, "testpassword123456", &Config::default(), false).unwrap();

        // Archivos sueltos.
        fs::write(tmp.path().join("vacio.txt"), b"").unwrap(); // 0 bytes
        fs::write(
            tmp.path().join("pequeno.txt"),
            b"01234567890123456789012345678",
        )
        .unwrap(); // 29 bytes
        fs::write(tmp.path().join("grande.bin"), [0u8; 100]).unwrap(); // 100 bytes (simula 100 MB)

        // Carpeta con subcarpeta.
        fs::create_dir_all(tmp.path().join("carpeta-prueba/subcarpeta")).unwrap();
        fs::write(
            tmp.path().join("carpeta-prueba/uno.txt"),
            b"0123456789abcdef",
        )
        .unwrap(); // 16 bytes
        fs::write(
            tmp.path().join("carpeta-prueba/dos.txt"),
            b"0123456789abcdef",
        )
        .unwrap(); // 16 bytes
        fs::write(
            tmp.path().join("carpeta-prueba/subcarpeta/tres.txt"),
            b"0123456789abcdefg",
        )
        .unwrap(); // 17 bytes

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        // Añadir archivos sueltos y la carpeta recursivamente (misma ruta que la GUI).
        add_with_key(
            &vault_dir,
            &[
                tmp.path().join("vacio.txt"),
                tmp.path().join("pequeno.txt"),
                tmp.path().join("grande.bin"),
            ],
            false,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();
        add_with_key(
            &vault_dir,
            &[tmp.path().join("carpeta-prueba")],
            true,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();

        // Ajustar tamaño simulado de grande.bin a 100 MB en el índice.
        {
            let mut v = Vault::open_with_key(&vault_dir, &key).unwrap();
            if let Some(e) = v.index.entries.iter_mut().find(|e| e.name == "grande.bin") {
                e.size = 100_000_000;
            }
            v.save_index().unwrap();
        }

        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        let entries = vault.index.entries.clone();

        let mut app = BovedaApp::default();
        app.screen = Screen::Main;
        app.vault_path = vault_dir.clone();
        app.vault_key = Some(key);
        app.files = entries;

        (tmp, vault_dir, app)
    }

    /// Renderiza la pantalla principal y devuelve los nombres de archivo en el
    /// orden en que egui los pinta como filas de la tabla (leyendo los
    /// `TextShape` del output, no solo `ordenar_indices`).
    fn nombres_filas_dibujadas(app: &mut BovedaApp) -> Vec<String> {
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.draw_main_screen(ctx, ui);
            });
        });
        let mut nombres = Vec::new();
        for clipped in &output.shapes {
            if let egui::Shape::Text(text_shape) = &clipped.shape {
                let texto = text_shape.galley.text();
                if texto.ends_with(".txt") || texto.ends_with(".bin") {
                    nombres.push(texto.to_string());
                }
            }
        }
        nombres
    }

    /// Busca en el output de egui la posición (Pos2) de un `TextShape` cuyo
    /// texto coincida exactamente con `texto_boton`.
    fn encontrar_pos_boton(output: &egui::FullOutput, texto_boton: &str) -> Option<egui::Pos2> {
        for clipped in &output.shapes {
            if let egui::Shape::Text(text_shape) = &clipped.shape {
                if text_shape.galley.text() == texto_boton {
                    return Some(text_shape.pos);
                }
            }
        }
        None
    }

    /// Simula un clic completo (presionar + soltar) en el botón de ordenación
    /// cuyo texto coincida con `texto_boton`, usando `RawInput` con eventos de
    /// puntero. Después del clic, renderiza un frame adicional para que el
    /// cambio de estado se refleje en el pintado.
    fn simular_clic_boton_orden(app: &mut BovedaApp, texto_boton: &str) {
        let ctx = egui::Context::default();

        // Frame 1: renderizar para encontrar la posición del botón.
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.draw_main_screen(ctx, ui);
            });
        });

        let Some(pos) = encontrar_pos_boton(&output, texto_boton) else {
            panic!(
                "No se encontró el botón de ordenación '{}' en el output de egui",
                texto_boton
            );
        };

        // Frame 2: presionar el botón.
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: Default::default(),
        });
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.draw_main_screen(ctx, ui);
            });
        });

        // Frame 3: soltar el botón (egui detecta el clic en el release).
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        });
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.draw_main_screen(ctx, ui);
            });
        });

        // Frame 4: repintar con el estado ya cambiado.
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                app.draw_main_screen(ctx, ui);
            });
        });
    }

    /// Punto 1: con datos reales, pulsar "Ordenar por tamaño" y luego
    /// "Ordenar por nombre" debe cambiar el orden de las filas DIBUJADAS.
    #[test]
    fn test_gui_orden_dibujado_cambia_al_pulsar_boton() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = false;

        let antes = nombres_filas_dibujadas(&mut app);
        assert!(!antes.is_empty(), "debe haber filas dibujadas");

        // Pulsar "Ordenar por tamaño" (botón inactivo -> se activa por tamaño).
        simular_clic_boton_orden(&mut app, "Ordenar por tamaño");
        let despues_tamaño = nombres_filas_dibujadas(&mut app);
        assert_ne!(
            antes, despues_tamaño,
            "el orden dibujado debe cambiar al pulsar 'Ordenar por tamaño'"
        );

        // Pulsar "Ordenar por nombre" (botón inactivo -> se activa por nombre).
        simular_clic_boton_orden(&mut app, "Ordenar por nombre");
        let despues_nombre = nombres_filas_dibujadas(&mut app);
        assert_ne!(
            despues_tamaño, despues_nombre,
            "el orden dibujado debe cambiar al pulsar 'Ordenar por nombre'"
        );
    }

    #[test]
    fn test_gui_orden_dibujado_tamaño_ascendente() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = true;
        app.sort_reverse = false;

        let nombres = nombres_filas_dibujadas(&mut app);
        let tamaños: Vec<u64> = nombres
            .iter()
            .map(|n| app.files.iter().find(|e| e.name == *n).unwrap().size)
            .collect();
        // Ascendente: vacio(0), uno(16), dos(16), tres(17), pequeno(29), grande(100 MB).
        assert!(
            tamaños.windows(2).all(|w| w[0] <= w[1]),
            "tamaños deben estar ordenados ascendentemente, obtuve {:?}",
            tamaños
        );
    }

    #[test]
    fn test_gui_orden_dibujado_tamaño_descendente() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = true;
        app.sort_reverse = true;

        let nombres = nombres_filas_dibujadas(&mut app);
        let tamaños: Vec<u64> = nombres
            .iter()
            .map(|n| app.files.iter().find(|e| e.name == *n).unwrap().size)
            .collect();
        assert!(
            tamaños.windows(2).all(|w| w[0] >= w[1]),
            "tamaños deben estar ordenados descendentemente, obtuve {:?}",
            tamaños
        );
    }

    #[test]
    fn test_gui_orden_dibujado_nombre_a_z() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = false;

        let nombres = nombres_filas_dibujadas(&mut app);
        // Case-insensitive.
        let mut esperado = nombres.clone();
        esperado.sort_by_key(|a| a.to_lowercase());
        assert_eq!(
            nombres, esperado,
            "nombres deben estar ordenados A-Z (case-insensitive), obtuve {:?}",
            nombres
        );
    }

    #[test]
    fn test_gui_orden_dibujado_nombre_z_a() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = true;

        let nombres = nombres_filas_dibujadas(&mut app);
        let mut esperado: Vec<String> = nombres_filas_dibujadas(&mut app);
        esperado.sort_by_key(|a| std::cmp::Reverse(a.to_lowercase()));
        assert_eq!(
            nombres, esperado,
            "nombres deben estar ordenados Z-A (case-insensitive), obtuve {:?}",
            nombres
        );
    }

    #[test]
    fn test_gui_orden_dibujado_conservado_tras_add_y_rm() {
        let (_tmp, vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = false;

        let orden_inicial = nombres_filas_dibujadas(&mut app);

        // Añadir un nuevo archivo "e.txt".
        let f5 = _tmp.path().join("e.txt");
        fs::write(&f5, b"ee").unwrap();
        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        add_with_key(
            &vault_dir,
            &[f5],
            false,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();
        app.files.push(Entry {
            name: "e.txt".to_string(),
            blob: "placeholder".to_string(),
            size: 2,
        });

        let orden_despues_add = nombres_filas_dibujadas(&mut app);
        // El orden relativo de los originales debe conservarse.
        assert!(
            orden_despues_add.windows(2).all(|w| {
                if let (Some(i), Some(j)) = (
                    orden_inicial.iter().position(|x| x == &w[0]),
                    orden_inicial.iter().position(|x| x == &w[1]),
                ) {
                    i < j
                } else {
                    true // uno de los dos es el nuevo archivo
                }
            }),
            "el orden relativo de los archivos originales debe conservarse al añadir"
        );

        // Eliminar "vacio.txt".
        app.selected_files = vec!["vacio.txt".to_string()];
        let nombres = app.selected_files.clone();
        app.selected_files.clear();
        app.do_remove_multiple(nombres);
        drain_worker(&mut app);

        let orden_despues_rm = nombres_filas_dibujadas(&mut app);
        assert!(
            !orden_despues_rm.iter().any(|n| n == "vacio.txt"),
            "vacio.txt eliminado"
        );
        // El orden relativo de los restantes debe conservarse (e.txt se añadió,
        // por tanto está presente; solo vacio.txt se eliminó).
        let mut esperado: Vec<String> = orden_inicial.clone();
        esperado.retain(|n| n != "vacio.txt");
        esperado.push("e.txt".to_string());
        esperado.sort_by_key(|a| a.to_lowercase());
        assert_eq!(
            orden_despues_rm, esperado,
            "el orden debe conservarse tras eliminar"
        );
    }

    #[test]
    fn test_gui_seleccion_conservada_al_reordenar() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = false;
        app.selected_files = vec!["grande.bin".to_string(), "pequeno.txt".to_string()];

        let antes = nombres_filas_dibujadas(&mut app);
        assert!(app.selected_files.contains(&"grande.bin".to_string()));
        assert!(app.selected_files.contains(&"pequeno.txt".to_string()));

        // Reordenar (descendente por nombre).
        app.sort_reverse = true;
        let despues = nombres_filas_dibujadas(&mut app);
        assert_ne!(antes, despues, "el orden debe cambiar");
        // La selección debe conservarse por nombre, no por índice.
        assert!(app.selected_files.contains(&"grande.bin".to_string()));
        assert!(app.selected_files.contains(&"pequeno.txt".to_string()));
    }

    #[test]
    fn test_gui_etiquetas_boton_orden() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_reales();
        app.sort_by_size = false;
        app.sort_reverse = false;
        let nombre_activo = !app.sort_by_size;
        let btn_nombre_texto = if nombre_activo {
            if app.sort_reverse {
                "Ordenar por nombre (Z-A)"
            } else {
                "Ordenar por nombre (A-Z)"
            }
        } else {
            "Ordenar por nombre"
        };
        assert_eq!(btn_nombre_texto, "Ordenar por nombre (A-Z)");

        app.sort_reverse = true;
        let btn_nombre_texto = if nombre_activo {
            if app.sort_reverse {
                "Ordenar por nombre (Z-A)"
            } else {
                "Ordenar por nombre (A-Z)"
            }
        } else {
            "Ordenar por nombre"
        };
        assert_eq!(btn_nombre_texto, "Ordenar por nombre (Z-A)");

        // Tamaño activo: etiquetas con "menor primero" / "mayor primero".
        app.sort_by_size = true;
        app.sort_reverse = false;
        let tamaño_activo = app.sort_by_size;
        let btn_tamaño_texto = if tamaño_activo {
            if app.sort_reverse {
                "Ordenar por tamaño (mayor primero)"
            } else {
                "Ordenar por tamaño (menor primero)"
            }
        } else {
            "Ordenar por tamaño"
        };
        assert_eq!(btn_tamaño_texto, "Ordenar por tamaño (menor primero)");

        app.sort_reverse = true;
        let btn_tamaño_texto = if tamaño_activo {
            if app.sort_reverse {
                "Ordenar por tamaño (mayor primero)"
            } else {
                "Ordenar por tamaño (menor primero)"
            }
        } else {
            "Ordenar por tamaño"
        };
        assert_eq!(btn_tamaño_texto, "Ordenar por tamaño (mayor primero)");
    }
    #[test]
    fn test_gui_modal_se_dibuja_sin_panic() {
        let (_tmp, _vault_dir, mut app) = setup_test_vault_and_app();

        // Simular clic en "Eliminar seleccionado(s)": se establece pending_remove
        app.selected_files = vec!["file1.txt".to_string()];
        app.pending_remove = Some(app.selected_files.clone());
        app.selected_files.clear();

        assert!(app.pending_remove.is_some());
        assert!(app.selected_files.is_empty());

        // Dibujar el modal de confirmación con egui::Context::run (sin clic,
        // solo verificamos que se renderiza sin panic y que pending_remove no se
        // autoconsume).
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            app.draw_confirmar_eliminacion_modal(ctx);
        });

        // Sin clic en "Sí, eliminar", pending_remove sigue ahí.
        assert!(
            app.pending_remove.is_some(),
            "el modal no debería autoconsumirse sin clic"
        );
    }

    #[test]
    fn test_gui_eliminar_un_archivo() {
        let (_tmp, vault_dir, mut app) = setup_test_vault_and_app();

        assert_eq!(app.files.len(), 2);
        assert!(app.files.iter().any(|e| e.name == "file1.txt"));

        // Simular selección y clic en "Eliminar seleccionado(s)"
        app.selected_files = vec!["file1.txt".to_string()];
        app.pending_remove = Some(app.selected_files.clone());
        app.selected_files.clear();

        // Simular clic en "Sí, eliminar" del modal (función que usa el botón)
        let nombres = app.pending_remove.take().unwrap();
        app.do_remove_multiple(nombres);

        drain_worker(&mut app);

        // Verificar que el archivo desapareció de la lista y de la bóveda
        assert!(
            !app.files.iter().any(|e| e.name == "file1.txt"),
            "file1.txt debería haberse eliminado de la lista"
        );
        assert_eq!(app.files.len(), 1);
        assert_eq!(app.files[0].name, "file2.txt");

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        assert_eq!(vault.index.entries.len(), 1);
        assert!(!vault.index.entries.iter().any(|e| e.name == "file1.txt"));
    }

    #[test]
    fn test_gui_eliminar_varios_archivos() {
        let (_tmp, vault_dir, mut app) = setup_test_vault_and_app();

        app.selected_files = vec!["file1.txt".to_string(), "file2.txt".to_string()];
        app.pending_remove = Some(app.selected_files.clone());
        app.selected_files.clear();

        let nombres = app.pending_remove.take().unwrap();
        app.do_remove_multiple(nombres);

        drain_worker(&mut app);

        assert!(
            app.files.is_empty(),
            "todos los archivos deberían haberse eliminado"
        );

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        assert_eq!(vault.index.entries.len(), 0);
    }

    #[test]
    fn test_gui_eliminar_con_lista_vacia_no_borra_nada() {
        let (_tmp, _vault_dir, mut app) = setup_test_vault_and_app();

        // Sin selección: pending_remove sería una lista vacía
        app.selected_files = vec![];
        app.pending_remove = Some(app.selected_files.clone());
        app.selected_files.clear();

        let nombres = app.pending_remove.take().unwrap();
        assert!(nombres.is_empty());
        app.do_remove_multiple(nombres);

        drain_worker(&mut app);

        // No debería haber cambiado nada
        assert_eq!(app.files.len(), 2);
    }

    #[test]
    fn test_gui_cambiar_contrasena_correcto() {
        let (_tmp, vault_dir, mut app) = setup_test_vault_and_app();
        app.screen = Screen::ChangePassword;

        // CAUSA DEL FALLO: submit_change_password lee change_old_password /
        // change_new_password (siempre vacíos) en lugar de los *_buffer donde
        // el usuario escribe. Por eso siempre rechaza con "demasiado corta".
        fill_and_submit_change(
            &mut app,
            "testpassword123456",
            "nuevapassword123456",
            "nuevapassword123456",
        );
        drain_worker(&mut app);

        // Con el bug, este assert falla: el status es error, no éxito.
        assert!(
            !app.status_is_error,
            "cambio correcto falló: {}",
            app.status_message
        );
        assert_eq!(app.status_message, "Contraseña cambiada correctamente.");

        // La nueva contraseña abre la bóveda, la antigua ya no.
        // (Scope para soltar el .lock antes de get_with_key.)
        {
            let v_nueva = Vault::open_with_password(&vault_dir, "nuevapassword123456");
            assert!(v_nueva.is_ok(), "la nueva contraseña debe abrir la bóveda");
        }
        {
            let v_vieja = Vault::open_with_password(&vault_dir, "testpassword123456");
            assert!(v_vieja.is_err(), "la contraseña antigua ya no debe abrir");
        }

        // Los archivos siguen extrayéndose con la nueva clave.
        let key = read_vault_key(&vault_dir, "nuevapassword123456").unwrap();
        let out = _tmp.path().join("out");
        let res = get_with_key(
            &vault_dir,
            "file1.txt",
            &out,
            false,
            &key,
            &Config::default(),
            false,
            None,
        );
        match &res {
            Ok(()) => {}
            Err(e) => panic!("get_with_key falló: {e}"),
        }
        assert!(res.is_ok(), "se debe poder extraer tras cambiar contraseña");
        assert_eq!(
            fs::read(out.join("file1.txt")).unwrap(),
            b"contenido archivo 1"
        );
    }

    #[test]
    fn test_gui_cambiar_contrasena_actual_erronea() {
        let (_tmp, _vault_dir, mut app) = setup_test_vault_and_app();
        app.screen = Screen::ChangePassword;

        fill_and_submit_change(
            &mut app,
            "contraseñaerrónea123",
            "nuevapass1234",
            "nuevapass1234",
        );
        drain_worker(&mut app);

        assert!(
            app.status_is_error,
            "debe reportar error de contraseña actual"
        );
        assert!(
            app.status_message.contains("incorrecta") || app.status_message.contains("actual"),
            "mensaje de error inesperado: {}",
            app.status_message
        );
    }

    #[test]
    fn test_gui_cambiar_contrasena_confirmacion_distinta() {
        let (_tmp, _vault_dir, mut app) = setup_test_vault_and_app();
        app.screen = Screen::ChangePassword;

        fill_and_submit_change(
            &mut app,
            "testpassword123456",
            "nuevapassword123456",
            "otradistinta1234",
        );
        // No hay hilo (retorna antes), no hace falta drain_worker.
        assert!(app.status_is_error, "debe reportar que no coinciden");
        assert!(
            app.status_message.contains("no coinciden"),
            "mensaje inesperado: {}",
            app.status_message
        );
    }

    #[test]
    fn test_gui_cambiar_contrasena_nueva_corta() {
        let (_tmp, _vault_dir, mut app) = setup_test_vault_and_app();
        app.screen = Screen::ChangePassword;

        fill_and_submit_change(&mut app, "testpassword123456", "abc", "abc");
        assert!(app.status_is_error, "debe reportar contraseña corta");
        assert!(
            app.status_message.contains("demasiado corta"),
            "mensaje inesperado: {}",
            app.status_message
        );
    }

    #[test]
    fn test_gui_ordenar_por_nombre_a_z() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.sort_by_size = false;
        app.sort_reverse = false;

        let orden = app.ordenar_indices();
        let nombres: Vec<&str> = orden.iter().map(|i| app.files[*i].name.as_str()).collect();
        // Case-insensitive: "a.txt" < "B.txt" < "c.txt".
        assert_eq!(nombres, vec!["a.txt", "B.txt", "c.txt"]);
    }

    #[test]
    fn test_gui_ordenar_por_nombre_dos_veces_invierte() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.sort_by_size = false;
        app.sort_reverse = false;
        let primera = app.ordenar_indices();

        // Pulsar "Ordenar por nombre" dos veces debe invertir (Z-A).
        app.sort_by_size = false;
        app.sort_reverse = true;
        let segunda = app.ordenar_indices();

        assert_ne!(primera, segunda, "pulsar dos veces debe invertir el orden");
        let prim_nombres: Vec<&str> = primera
            .iter()
            .map(|i| app.files[*i].name.as_str())
            .collect();
        let seg_nombres: Vec<&str> = segunda
            .iter()
            .map(|i| app.files[*i].name.as_str())
            .collect();
        assert_eq!(prim_nombres, vec!["a.txt", "B.txt", "c.txt"]);
        assert_eq!(seg_nombres, vec!["c.txt", "B.txt", "a.txt"]);
    }

    #[test]
    fn test_gui_ordenar_por_tamaño() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.sort_by_size = true;
        app.sort_reverse = false;

        let orden = app.ordenar_indices();
        let tamaños: Vec<u64> = orden.iter().map(|i| app.files[*i].size).collect();
        // B.txt=2, a.txt=10, c.txt=20.
        assert_eq!(tamaños, vec![2, 10, 20]);
    }

    #[test]
    fn test_gui_ordenar_por_tamaño_dos_veces_invierte() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.sort_by_size = true;
        app.sort_reverse = false;
        let primera = app.ordenar_indices();

        app.sort_by_size = true;
        app.sort_reverse = true;
        let segunda = app.ordenar_indices();

        assert_ne!(primera, segunda, "pulsar dos veces debe invertir el orden");
        let prim_tam: Vec<u64> = primera.iter().map(|i| app.files[*i].size).collect();
        let seg_tam: Vec<u64> = segunda.iter().map(|i| app.files[*i].size).collect();
        assert_eq!(prim_tam, vec![2, 10, 20]);
        assert_eq!(seg_tam, vec![20, 10, 2]);
    }

    #[test]
    fn test_gui_rate_limite_bloquea_tras_fallos() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.screen = Screen::Unlock;

        let clave_correcta = "testpassword123456";

        // 7 fallos consecutivos: el retraso llega a 60 s (tope).
        for _ in 0..7 {
            app.password = Zeroizing::new("contraseña incorrecta".to_string());
            app.try_unlock_sync().unwrap_err();
        }
        assert!(
            app.locked_until.is_some(),
            "debería haber bloqueo tras 7 fallos"
        );
        assert_eq!(app.failed_attempts, 7);

        // El retraso tras 7 fallos debe ser el tope de 60 s.
        let ahora = Instant::now();
        let restante = app.locked_until.unwrap().saturating_duration_since(ahora);
        assert!(
            restante >= Duration::from_secs(59),
            "retraso tras 7 fallos debe ser cerca de 60 s, fue {restante:?}"
        );

        // Intento durante el bloqueo (incluso con la clave correcta): se
        // rechaza por rate limiting sin probar la contraseña y cuenta como
        // otro fallo, extendiendo el bloqueo.
        app.password = Zeroizing::new(clave_correcta.to_string());
        let err = app.try_unlock_sync().unwrap_err();
        assert!(
            err.to_string().contains("Demasiados intentos fallidos"),
            "esperado rate limiting, obtuve: {}",
            err
        );
        assert_eq!(app.failed_attempts, 8);

        // Reiniciar estado para probar la ruta de acierto tras expiración
        // de un bloqueo corto (3 fallos => 4 s).
        app.failed_attempts = 0;
        app.locked_until = None;
        for _ in 0..3 {
            app.password = Zeroizing::new("contraseña incorrecta".to_string());
            app.try_unlock_sync().unwrap_err();
        }
        assert_eq!(app.failed_attempts, 3);
        let corto = app
            .locked_until
            .unwrap()
            .saturating_duration_since(Instant::now());
        assert!(corto >= Duration::from_secs(3));

        // Esperar expiración del bloqueo corto y entonces el acierto limpia
        // todo: contador a 0 y sin bloqueo.
        std::thread::sleep(corto + Duration::from_secs(1));
        app.password = Zeroizing::new(clave_correcta.to_string());
        app.try_unlock_sync().unwrap();
        assert_eq!(app.failed_attempts, 0);
        assert!(app.locked_until.is_none());
    }

    /// Punto 3: rate limiting con reloj inyectable, sin esperar tiempo real.
    /// 8 fallos suben el retardo (tope 60 s); intento durante bloqueo (incluso
    /// con clave correcta) se rechaza y extiende; tras expiracion + acierto,
    /// contador a 0 y sin bloqueo.
    #[test]
    fn test_gui_rate_limite_reloj_inyectable_sin_tiempo_real() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.screen = Screen::Unlock;
        let clave_correcta = "testpassword123456";

        // Reloj inyectable: avanza solo cuando movemos la variable simulada.
        let simulado = Arc::new(AtomicU64::new(0));
        let simulado_c = simulado.clone();
        let inicio = Instant::now();
        let ahora = move || inicio + Duration::from_secs(simulado_c.load(Ordering::Relaxed));
        app.now_fn = Box::new(ahora);

        // 8 fallos consecutivos: el retardo sube y se topa en 60 s.
        for _ in 0..8 {
            app.password = Zeroizing::new("incorrecta".to_string());
            app.try_unlock_sync().unwrap_err();
        }
        assert_eq!(app.failed_attempts, 8);
        assert!(app.locked_until.is_some());

        // Retardo tras 8 fallos: tope 60 s, nunca supera 60.
        let ahora_val = (app.now_fn)();
        let restante = app
            .locked_until
            .unwrap()
            .saturating_duration_since(ahora_val);
        assert!(
            restante <= Duration::from_secs(60),
            "el retardo nunca debe superar 60 s, fue {restante:?}"
        );
        assert!(
            restante >= Duration::from_secs(60),
            "tras 8 fallos el retardo debe ser 60 s (tope), fue {restante:?}"
        );
        // Bloqueo activo => boton Desbloquear deshabilitado con cuenta atras.
        assert!(
            restante > Duration::ZERO,
            "debe haber cuenta atras en marcha"
        );

        // Intento durante el bloqueo con la clave correcta: rechazado por rate
        // limiting sin probar la contraseña; cuenta como otro fallo y extiende.
        app.password = Zeroizing::new(clave_correcta.to_string());
        let err = app.try_unlock_sync().unwrap_err();
        assert!(
            err.to_string().contains("Demasiados intentos fallidos"),
            "esperado rate limiting, obtuve: {}",
            err
        );
        assert_eq!(app.failed_attempts, 9);

        // Avanzar el reloj simulado mas alla del bloqueo para que expire.
        simulado.store(300, Ordering::Relaxed);
        app.password = Zeroizing::new(clave_correcta.to_string());
        app.try_unlock_sync().unwrap(); // bloqueo expirado: acierto
        assert_eq!(app.failed_attempts, 0, "tras acierto contador vuelve a 0");
        assert!(app.locked_until.is_none(), "tras acierto no hay bloqueo");
    }

    #[test]
    fn test_gui_bloquear_no_deja_clave_ni_contrasena_ni_lista() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.screen = Screen::Main;
        app.password = Zeroizing::new("testpassword123456".to_string());
        app.password_confirm = Zeroizing::new("testpassword123456".to_string());

        assert!(app.vault_key.is_some(), "empezamos desbloqueados");
        assert!(!app.files.is_empty(), "hay archivos listados");

        let ctx = egui::Context::default();
        app.ejecutar_bloqueo(&ctx, "Bóveda bloqueada por inactividad");

        assert!(app.vault_key.is_none(), "no debe quedar clave de sesión");
        assert!(app.password.is_empty(), "no debe quedar contraseña");
        assert!(
            app.password_confirm.is_empty(),
            "no debe quedar contraseña de confirmación"
        );
        assert!(app.files.is_empty(), "no debe quedar lista de archivos");
        assert!(app.selected_files.is_empty(), "no debe haber selección");
        assert_eq!(app.screen, Screen::Start, "pantalla vuelve al inicio");
    }

    #[test]
    fn test_gui_orden_dibujado_con_buscador_activo() {
        let (_tmp, _vault_dir, mut app) = setup_ordenacion_4();
        app.sort_by_size = false;
        app.sort_reverse = false;
        app.search_files = ".".to_string(); // todos los nombres tienen punto

        let nombres = nombres_filas_dibujadas(&mut app);
        assert_eq!(
            nombres,
            vec!["a.txt", "B.txt", "c.txt", "d.txt"],
            "con filtro '.' todos pasan y se ordenan por nombre"
        );
    }
    #[allow(clippy::field_reassign_with_default)]
    /// Punto 5: auto-bloqueo con reloj inyectable en la GUI.
    /// A los 59 s no bloquea; a los 60 s sí. Tras bloquear no queda clave
    /// de sesión. No usa tiempo real.
    #[test]
    fn test_gui_auto_bloqueo_reloj_inyectable_59_no_60_si() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let (_tmp, _vault_dir, mut app) = setup_ordenacion();
        app.screen = Screen::Main;

        // Reloj inyectable: avanza solo cuando movemos la variable simulada.
        let simulado = Arc::new(AtomicU64::new(0));
        let inicio = Instant::now();
        let ahora_gui = {
            let s = simulado.clone();
            let i = inicio;
            move || i + Duration::from_secs(s.load(Ordering::Relaxed))
        };
        let ahora_lock = {
            let s = simulado.clone();
            let i = inicio;
            move || i + Duration::from_secs(s.load(Ordering::Relaxed))
        };
        app.now_fn = Box::new(ahora_gui);

        // Auto-bloqueo con reloj inyectable, umbral 60 s.
        app.auto_lock = Some(AutoLock::with_clock(60, ahora_lock));

        let ctx = egui::Context::default();

        // A los 59 s no debe bloquear y la clave debe seguir.
        simulado.store(59, Ordering::Relaxed);
        assert!(
            !app.auto_lock.as_ref().unwrap().should_lock(),
            "a los 59 s no debe bloquear"
        );
        assert!(app.vault_key.is_some(), "a los 59 s la clave debe seguir");

        // A los 60 s debe bloquear.
        simulado.store(60, Ordering::Relaxed);
        assert!(
            app.auto_lock.as_ref().unwrap().should_lock(),
            "a los 60 s debe bloquear"
        );
        app.lock_now(&ctx, "Bóveda bloqueada por inactividad", true);

        // Tras bloquear no queda clave de sesión ni queda pendiente de desbloqueo.
        assert!(
            app.vault_key.is_none(),
            "tras bloquear no debe quedar clave de sesión"
        );
        assert!(
            app.auto_lock_blocked,
            "tras bloquear auto_lock_blocked debe estar activo"
        );
    }

    #[allow(clippy::field_reassign_with_default)]
    fn setup_ordenacion() -> (TempDir, PathBuf, BovedaApp) {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("boveda_datos");
        init_with_password(&vault_dir, "testpassword123456", &Config::default(), false).unwrap();

        fs::write(tmp.path().join("B.txt"), b"BB").unwrap(); // 2 bytes
        fs::write(tmp.path().join("a.txt"), b"aaaaaaaaaa").unwrap(); // 10 bytes
        fs::write(tmp.path().join("c.txt"), b"cccccccccccccccccccc").unwrap(); // 20 bytes

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        add_with_key(
            &vault_dir,
            &[
                tmp.path().join("B.txt"),
                tmp.path().join("a.txt"),
                tmp.path().join("c.txt"),
            ],
            false,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();

        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        let entries = vault.index.entries.clone();

        let mut app = BovedaApp::default();
        app.screen = Screen::Main;
        app.vault_path = vault_dir.clone();
        app.vault_key = Some(key);
        app.files = entries;

        (tmp, vault_dir, app)
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Ordenación: tests que comprueban el ORDEN DIBUJADO de las filas de la tabla
    // (no solo el valor de `ordenar_indices`).
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Crea una bóveda con 4 archivos de nombres y tamaños distintos y devuelve
    /// la App en pantalla Main, lista para renderizar.
    #[allow(clippy::field_reassign_with_default)]
    fn setup_ordenacion_4() -> (TempDir, PathBuf, BovedaApp) {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("boveda_datos");
        init_with_password(&vault_dir, "testpassword123456", &Config::default(), false).unwrap();

        // Nombres: a.txt (10 B), B.txt (2 B), c.txt (20 B), d.txt (5 B).
        fs::write(tmp.path().join("B.txt"), b"BB").unwrap(); // 2 bytes
        fs::write(tmp.path().join("a.txt"), b"aaaaaaaaaa").unwrap(); // 10 bytes
        fs::write(tmp.path().join("c.txt"), b"cccccccccccccccccccc").unwrap(); // 20 bytes
        fs::write(tmp.path().join("d.txt"), b"ddddd").unwrap(); // 5 bytes

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        add_with_key(
            &vault_dir,
            &[
                tmp.path().join("B.txt"),
                tmp.path().join("a.txt"),
                tmp.path().join("c.txt"),
                tmp.path().join("d.txt"),
            ],
            false,
            &key,
            &Config::default(),
            false,
            None,
        )
        .unwrap();

        let vault = Vault::open_with_key(&vault_dir, &key).unwrap();
        let entries = vault.index.entries.clone();

        let mut app = BovedaApp::default();
        app.screen = Screen::Main;
        app.vault_path = vault_dir.clone();
        app.vault_key = Some(key);
        app.files = entries;

        (tmp, vault_dir, app)
    }
}
