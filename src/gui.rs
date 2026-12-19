//! Interfaz gráfica de escritorio con eframe + egui + rfd.
//! Reemplaza la interfaz web (axum) por una app de escritorio nativa.
//! Usa las funciones `*_with_key` de `core` (reciben la clave derivada),
//! nunca `rpassword`/stdin y nunca mantiene la contraseña en `String` plano persistente.

use crate::core::{
    add_with_key, get_with_key, init_with_password, is_dangerous_extension, list_downloads,
    lockout_delay_secs, open_file, passwd_with_password, read_vault_key, remove_download,
    rm_with_key, show_in_folder, validate_safe_name, verify_with_key, Config, DownloadFile, Entry,
    Vault, MIN_PASS_LEN,
};
use crate::paths::{downloads_boveda_dir, ensure_blocked_files_file, vault_dir_from};
use anyhow::{bail, Result};
use eframe::egui;
use image::GenericImageView;
use indicatif::HumanBytes;
use rfd::FileDialog;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// ┌─────────────────────────────────────────────────────────────────────────────┐
// │ Paleta de colores (estilo moderno, colorido y vivo, inspirado en Figma)     │
// └─────────────────────────────────────────────────────────────────────────────┘
const COLOR_PRIMARIO: egui::Color32 = egui::Color32::from_rgb(79, 70, 229); // índigo-vívido #4f46e5
const COLOR_PRIMARIO_HOVER: egui::Color32 = egui::Color32::from_rgb(67, 56, 202);
const COLOR_TARJETA: egui::Color32 = egui::Color32::from_rgb(241, 245, 249); // slate-50 muy claro #f1f5f9
const COLOR_TARJETA_OSCURO: egui::Color32 = egui::Color32::from_rgb(226, 232, 240);
const COLOR_TARJETA_BORDE: egui::Color32 = egui::Color32::from_rgb(203, 213, 225); // slate-300
const COLOR_TEXTO: egui::Color32 = egui::Color32::from_rgb(15, 23, 42); // slate-900 #0f172a
const COLOR_TEXTO_SUAVE: egui::Color32 = egui::Color32::from_rgb(94, 114, 138); // slate-500 #5e728a
const COLOR_TEXTO_MENOR: egui::Color32 = egui::Color32::from_rgb(148, 163, 184); // slate-400
const COLOR_EXITO: egui::Color32 = egui::Color32::from_rgb(34, 197, 94); // emerald-500 #22c55e
const COLOR_ERROR: egui::Color32 = egui::Color32::from_rgb(239, 68, 68); // red-500 #ef4444
const COLOR_ADVERTENCIA: egui::Color32 = egui::Color32::from_rgb(245, 158, 11); // amber-500 #f59e0b
const COLOR_FONDO_APP: egui::Color32 = egui::Color32::from_rgb(236, 240, 245); // fondo general muy claro

#[derive(Clone, Copy, PartialEq)]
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
}

impl Default for BovedaApp {
    fn default() -> Self {
        Self {
            screen: Screen::Start,
            vault_path: vault_dir_from(None),
            vault_key: None,
            files: Vec::new(),
            worker: WorkerState::new(),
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
            downloads: Vec::new(),
            selected_download: None,
            selected_files: Vec::new(),
            search_files: String::new(),
            sort_by_size: false,
            sort_reverse: false,
            pending_open: None,
            blocked_files_error: None,
            pending_remove: None,
            pending_remove_download: None,
            change_old_password: Zeroizing::new(String::new()),
            change_new_password: Zeroizing::new(String::new()),
            change_new_confirm: Zeroizing::new(String::new()),
            change_old_buffer: Zeroizing::new(String::new()),
            change_new_buffer: Zeroizing::new(String::new()),
            change_new_confirm_buffer: Zeroizing::new(String::new()),
        }
    }
}

impl BovedaApp {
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
    // Pantalla de inicio
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn draw_start_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(16.0);

            // Badge decorativo superior
            ui.label(
                egui::RichText::new("🔒 BÓVEDA CIFRADA")
                    .color(COLOR_PRIMARIO)
                    .strong()
                    .small(),
            );
            ui.add_space(4.0);

            egui::Frame::none()
                .fill(COLOR_TARJETA)
                .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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
                            egui::RichText::new("🔐 Bóveda Cifrada")
                                .color(COLOR_PRIMARIO)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Tus archivos, protegidos con contraseña maestra")
                                .color(COLOR_TEXTO_SUAVE)
                                .small(),
                        );
                        ui.add_space(26.0);

                        // Botón crear bóveda (primario, más llamativo)
                        let btn_crear = egui::Button::new(
                            egui::RichText::new("✨ Crear bóveda nueva")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(COLOR_PRIMARIO)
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
                            egui::RichText::new("🔓 Abrir bóveda existente")
                                .color(COLOR_PRIMARIO)
                                .strong(),
                        )
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(egui::Stroke::new(1.5_f32, COLOR_PRIMARIO))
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
                                COLOR_ERROR
                            } else {
                                COLOR_EXITO
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        if let Some(err) = &self.blocked_files_error {
                            ui.add_space(8.0);
                            ui.colored_label(COLOR_ADVERTENCIA, err);
                        }

                        ui.add_space(22.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "📁 Carpeta de datos: {}",
                                self.vault_path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                            ))
                            .color(COLOR_TEXTO_MENOR)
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
        let mut submitted = false;

        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(COLOR_TARJETA)
                .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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
                        ui.heading(egui::RichText::new(title).color(COLOR_PRIMARIO).strong());
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(hint).color(COLOR_TEXTO_SUAVE).small());
                        ui.add_space(20.0);

                        // Campo contraseña (edita el buffer Zeroizing directamente;
                        // no se clona en cada fotograma, solo al enviar).
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Contraseña:")
                                    .strong()
                                    .color(COLOR_TEXTO)
                                    .small(),
                            );
                            let text_edit = if self.password_visible {
                                egui::TextEdit::singleline(&mut *self.password_buffer)
                                    .hint_text("Escribe la contraseña maestra")
                                    .text_color(COLOR_TEXTO)
                            } else {
                                egui::TextEdit::singleline(&mut *self.password_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(COLOR_TEXTO)
                            };
                            ui.add(text_edit);
                        });
                        ui.add_space(12.0);

                        if confirm {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Confirmar:")
                                        .strong()
                                        .color(COLOR_TEXTO)
                                        .small(),
                                );
                                let text_edit = if self.password_visible {
                                    egui::TextEdit::singleline(&mut *self.password_confirm_buffer)
                                        .hint_text("Repite la contraseña")
                                        .text_color(COLOR_TEXTO)
                                } else {
                                    egui::TextEdit::singleline(&mut *self.password_confirm_buffer)
                                        .password(true)
                                        .hint_text("••••••••")
                                        .text_color(COLOR_TEXTO)
                                };
                                ui.add(text_edit);
                            });
                            ui.add_space(12.0);
                        }

                        ui.add_space(4.0);

                        let btn_aceptar = egui::Button::new(
                            egui::RichText::new("Aceptar")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(COLOR_PRIMARIO)
                        .rounding(12.0)
                        .min_size(egui::Vec2::new(120.0, 44.0));
                        if ui.add(btn_aceptar).clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            self.password = Zeroizing::new(self.password_buffer.to_string());
                            if confirm {
                                self.password_confirm =
                                    Zeroizing::new(self.password_confirm_buffer.to_string());
                            }
                            submitted = true;
                        }

                        if !self.status_message.is_empty() {
                            ui.add_space(16.0);
                            let color = if self.status_is_error {
                                COLOR_ERROR
                            } else {
                                COLOR_EXITO
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        ui.add_space(22.0);
                        let btn_volver = egui::Button::new(
                            egui::RichText::new("← Volver").color(COLOR_TEXTO_MENOR),
                        )
                        .rounding(12.0)
                        .fill(COLOR_TARJETA_OSCURO)
                        .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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
        let config = Config::default();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Creando bóveda...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                init_with_password(&vault_path, &password, &config, false)?;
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
        // Rate limiting: si estamos en periodo de bloqueo, rechazar sin probar.
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            let remaining = until.saturating_duration_since(now);
            if !remaining.is_zero() {
                let rem = remaining.as_secs().max(1);
                bail!("Demasiados intentos fallidos. Inténtalo de nuevo en {rem} segundos.");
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
                self.locked_until = Some(Instant::now() + Duration::from_secs(delay));
                self.password = Zeroizing::new(String::new());
                bail!(
                    "Contraseña incorrecta. Espera {delay} segundos antes de volver a intentarlo."
                )
            }
        };
        self.vault_key = Some(key);
        self.clear_password_fields();
        self.failed_attempts = 0;
        self.locked_until = None;
        self.screen = Screen::Main;
        self.selected_files.clear();
        self.reload_files();
        self.clear_status();
        Ok(())
    }

    /// Bloquea la bóveda: zeroiza clave y contraseña, vacía lista y selección,
    /// limpia descargas y el estado de egui, y vuelve a la pantalla de inicio.
    fn lock_now(&mut self, ctx: &egui::Context, motivo: &str) {
        self.ejecutar_bloqueo(ctx, motivo);
    }

    /// Ejecuta el bloqueo propiamente dicho: zeroiza credenciales, cambia a
    /// pantalla de inicio y muestra el motivo dado.
    fn ejecutar_bloqueo(&mut self, ctx: &egui::Context, motivo: &str) {
        self.vault_key = None;
        self.screen = Screen::Start;
        self.files.clear();
        self.selected_files.clear();
        self.clear_password_fields();
        self.downloads.clear();
        self.selected_download = None;

        // Limpiar estado de egui: memoria y todo el historial de deshacer de
        // los campos de edición (para no dejar rastros de contraseña en pantalla).
        ctx.memory_mut(|mem| mem.data.clear());

        self.set_status(motivo, false);
    }

    /// Modal de confirmación para eliminar varios archivos de la bóveda.
    /// Se muestra tras pulsar "Eliminar seleccionado(s)": lista los archivos y
    /// sólo los borra si el usuario acepta.
    fn draw_confirmar_eliminacion_modal(&mut self, ctx: &egui::Context) {
        let nombres = self.pending_remove.clone().unwrap_or_default();
        let mut resultado: Option<bool> = None;
        egui::Window::new("Confirmar eliminación")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(COLOR_TARJETA)
                    .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
                    .rounding(16.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.set_width(420.0);
                        ui.heading(
                            egui::RichText::new("⚠ Eliminar archivo(s)").color(COLOR_PRIMARIO),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "¿Eliminar {} archivo(s) de la bóveda?",
                                nombres.len()
                            ))
                            .color(COLOR_TEXTO),
                        );
                        ui.add_space(8.0);
                        egui::ScrollArea::vertical()
                            .max_height(160.0)
                            .show(ui, |ui| {
                                for nombre in &nombres {
                                    ui.label(
                                        egui::RichText::new(format!("• {nombre}"))
                                            .small()
                                            .color(COLOR_TEXTO_MENOR),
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
                            .color(COLOR_TEXTO_SUAVE),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let btn_eliminar = egui::Button::new(
                                egui::RichText::new("Sí, eliminar")
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(COLOR_ERROR)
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
            Some(false) | None => {
                self.pending_remove.take();
            }
        }
    }

    /// Modal de confirmación para eliminar una descarga de `Descargas_Boveda`.
    /// Se muestra tras pulsar "Eliminar descarga": sólo borra si el usuario
    /// acepta.
    fn draw_confirmar_eliminacion_descarga_modal(&mut self, ctx: &egui::Context) {
        let nombre = self.pending_remove_download.clone().unwrap_or_default();
        let mut resultado: Option<bool> = None;
        egui::Window::new("Confirmar eliminación")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(COLOR_TARJETA)
                    .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
                    .rounding(16.0)
                    .inner_margin(24.0)
                    .show(ui, |ui| {
                        ui.set_width(420.0);
                        ui.heading(
                            egui::RichText::new("⚠ Eliminar descarga").color(COLOR_PRIMARIO),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(format!("¿Eliminar la descarga \"{nombre}\"?"))
                                .color(COLOR_TEXTO),
                        );
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new(
                                "Esta acción no se puede deshacer. El archivo se borra \
                                 definitivamente de Descargas_Boveda.",
                            )
                            .small()
                            .color(COLOR_TEXTO_SUAVE),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let btn_eliminar = egui::Button::new(
                                egui::RichText::new("Sí, eliminar")
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(COLOR_ERROR)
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
            Some(false) | None => {
                self.pending_remove_download.take();
            }
        }
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Pantalla principal (bóveda desbloqueada)
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    fn draw_main_screen(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        // Header con fondo de color primario y efecto de tarjeta
        egui::Frame::none()
            .fill(COLOR_PRIMARIO)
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
                        egui::RichText::new("🔐 Bloquear")
                            .color(egui::Color32::WHITE)
                            .strong(),
                    )
                    .rounding(10.0)
                    .fill(COLOR_PRIMARIO_HOVER)
                    .min_size(egui::Vec2::new(100.0, 38.0));
                    if ui.add(btn_bloquear).clicked() {
                        self.lock_now(ctx, "Bóveda bloqueada.");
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
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.loading {
                            if let Some((frac, msg)) = &self.progress {
                                ui.add(egui::ProgressBar::new(*frac).text(msg.clone()));
                            } else {
                                ui.spinner();
                            }
                        }
                        if !self.status_message.is_empty() {
                            ui.colored_label(COLOR_EXITO, &self.status_message);
                        }
                    });
                });
            });

        ui.add_space(14.0);
        ui.separator();
        ui.add_space(14.0);

        // Barra de herramientas
        ui.horizontal(|ui| {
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

            if style_btn(ui, "✨ Añadir archivos", COLOR_PRIMARIO) {
                if let Some(path) = FileDialog::new().pick_file() {
                    self.new_file_path = Some(path);
                    self.do_add_file();
                }
            }
            if style_btn(ui, "📁 Añadir carpeta", COLOR_PRIMARIO) {
                if let Some(path) = FileDialog::new().pick_folder() {
                    self.new_file_path = Some(path);
                    self.do_add_folder();
                }
            }
            if style_btn(ui, "⬇ Extraer seleccionado(s)", COLOR_PRIMARIO) {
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
            if style_btn(ui, "📥 Extraer a Descargas_Boveda", COLOR_PRIMARIO) {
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
            if style_btn(ui, "🗑 Eliminar seleccionado(s)", COLOR_ERROR) {
                if self.selected_files.is_empty() {
                    self.set_status("Selecciona uno o más archivos de la lista", true);
                } else {
                    self.pending_remove = Some(self.selected_files.clone());
                    self.selected_files.clear();
                }
            }
            if style_btn(ui, "🔐 Cambiar contraseña", COLOR_PRIMARIO) {
                self.do_change_password();
            }
            if style_btn(ui, "🔍 Verificar integridad", COLOR_PRIMARIO) {
                self.do_verify();
            }
            if style_btn(ui, "🔄 Actualizar lista", COLOR_PRIMARIO) {
                self.reload_files();
            }
            if style_btn(ui, "📥 Descargas", COLOR_PRIMARIO) {
                self.screen = Screen::Downloads;
                self.reload_downloads();
            }
        });

        ui.add_space(14.0);
        ui.separator();
        ui.add_space(14.0);

        // Tabla de archivos
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading(egui::RichText::new("Archivos en la bóveda").color(COLOR_TEXTO));
            ui.add_space(10.0);

            // Índices de archivos que pasan el filtro de búsqueda, ordenados.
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
                    self.files[a].name.cmp(&self.files[b].name)
                };
                if self.sort_reverse {
                    cmp.reverse()
                } else {
                    cmp
                }
            });

            // Filtro y ordenación.
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Buscar:")
                        .color(COLOR_TEXTO_SUAVE)
                        .small(),
                );
                ui.text_edit_singleline(&mut self.search_files);
                ui.add_space(16.0);
                if ui.button("Ordenar por nombre").clicked() {
                    self.sort_by_size = false;
                    self.sort_reverse = false;
                }
                if ui.button("Ordenar por tamaño").clicked() {
                    self.sort_by_size = true;
                    self.sort_reverse = false;
                }
                ui.add_space(16.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} de {} archivo(s)",
                        indices.len(),
                        self.files.len()
                    ))
                    .color(COLOR_TEXTO_MENOR)
                    .small(),
                );
            });
            ui.add_space(10.0);

            if indices.is_empty() {
                if self.search_files.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "No hay archivos. Añade archivos con el botón de arriba.",
                        )
                        .color(COLOR_TEXTO_SUAVE),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("No hay archivos que coincidan con la búsqueda.")
                            .color(COLOR_TEXTO_SUAVE),
                    );
                }
            } else {
                // Barra de selección rápida
                ui.horizontal(|ui| {
                    let todo_está_seleccionado = indices
                        .iter()
                        .all(|i| self.selected_files.contains(&self.files[*i].name));
                    let btn_texto = if todo_está_seleccionado {
                        "☐ Ninguno"
                    } else {
                        "☑ Seleccionar todo"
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
                        .color(COLOR_TEXTO_SUAVE)
                        .small(),
                    );
                });
                ui.add_space(12.0);

                egui::Frame::none()
                    .fill(COLOR_TARJETA)
                    .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
                    .rounding(12.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        egui::Grid::new("file_grid").striped(true).show(ui, |ui| {
                            ui.strong(
                                egui::RichText::new("Nombre")
                                    .color(COLOR_TEXTO_SUAVE)
                                    .small(),
                            );
                            ui.strong(
                                egui::RichText::new("Tamaño")
                                    .color(COLOR_TEXTO_SUAVE)
                                    .small(),
                            );
                            ui.strong(
                                egui::RichText::new("Seleccionar")
                                    .color(COLOR_TEXTO_SUAVE)
                                    .small(),
                            );
                            ui.end_row();

                            for &idx in &indices {
                                let entry = &self.files[idx];
                                let mut is_selected = self.selected_files.contains(&entry.name);
                                let nombre_color = if is_selected {
                                    COLOR_PRIMARIO
                                } else {
                                    COLOR_TEXTO
                                };
                                let mut nombre_texto =
                                    egui::RichText::new(&entry.name).color(nombre_color);
                                if is_selected {
                                    nombre_texto = nombre_texto.strong();
                                }
                                ui.label(nombre_texto);
                                ui.label(
                                    egui::RichText::new(HumanBytes(entry.size).to_string())
                                        .color(COLOR_TEXTO_SUAVE),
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
        let config = Config::default();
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
        let config = Config::default();
        self.loading = true;
        self.progress = Some((0.0, "Extrayendo...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                let out_path = extract_dir.join(&name);
                get_with_key(
                    &vault_path,
                    &name,
                    &out_path,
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
        let config = Config::default();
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
        let config = Config::default();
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
        ui.vertical(|ui| {
            // Header de la carpeta de descargas
            egui::Frame::none()
                .fill(COLOR_TARJETA)
                .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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
                        egui::RichText::new("📥 Descargas de la bóveda")
                            .color(COLOR_PRIMARIO)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Carpeta propia: Descargas_Boveda (junto al ejecutable). No usa Descargas de Windows.")
                            .color(COLOR_TEXTO_SUAVE)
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

                        if style_btn(ui, "🔄 Actualizar", COLOR_PRIMARIO) {
                            self.reload_downloads();
                        }
                        if style_btn(ui, "⬇ Abrir seleccionado", COLOR_PRIMARIO) {
                            self.do_open_download();
                        }
                        if style_btn(ui, "📂 Mostrar en carpeta", COLOR_PRIMARIO) {
                            self.do_show_in_download();
                        }
                        if style_btn(ui, "📁 Abrir carpeta Descargas_Boveda", COLOR_PRIMARIO) {
                            if let Err(e) = open_file(&downloads_boveda_dir()) {
                                self.set_status(&format!("No se pudo abrir la carpeta: {e}"), true);
                            } else {
                                self.set_status("Carpeta Descargas_Boveda abierta.", false);
                            }
                        }
                        if style_btn(ui, "🗑 Eliminar descarga", COLOR_ERROR) {
                            if let Some(rel) = &self.selected_download {
                                self.pending_remove_download = Some(rel.clone());
                            }
                        }
                        if style_btn(ui, "← Volver a la bóveda", COLOR_PRIMARIO) {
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
                            .color(COLOR_TEXTO_SUAVE),
                    );
                } else {
                    egui::Frame::none()
                        .fill(COLOR_TARJETA)
                        .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
                        .rounding(12.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            egui::Grid::new("download_grid")
                                .striped(true)
                                .min_col_width(120.0)
                                .show(ui, |ui| {
                                    ui.strong(
                                        egui::RichText::new("Nombre").color(COLOR_TEXTO_SUAVE).small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Tamaño").color(COLOR_TEXTO_SUAVE).small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Ruta relativa")
                                            .color(COLOR_TEXTO_SUAVE)
                                            .small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Seleccionar")
                                            .color(COLOR_TEXTO_SUAVE)
                                            .small(),
                                    );
                                    ui.strong(
                                        egui::RichText::new("Acciones")
                                            .color(COLOR_TEXTO_SUAVE)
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
                                                    .color(COLOR_PRIMARIO)
                                                    .strong(),
                                            );
                                        } else {
                                            ui.label(name);
                                        }
                                        ui.label(
                                            egui::RichText::new(HumanBytes(*size).to_string())
                                                .color(COLOR_TEXTO_SUAVE),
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
                                                    egui::RichText::new(texto).color(COLOR_TEXTO),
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
                    COLOR_ERROR
                } else {
                    COLOR_EXITO
                };
                ui.colored_label(color, &self.status_message);
            }
        });
    }

    fn draw_change_password_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(COLOR_TARJETA)
                .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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
                                .color(COLOR_PRIMARIO)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Escribe la contraseña actual y la nueva.")
                                .color(COLOR_TEXTO_SUAVE)
                                .small(),
                        );
                        ui.add_space(20.0);

                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Actual:")
                                    .strong()
                                    .color(COLOR_TEXTO)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_old_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(COLOR_TEXTO),
                            );
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Nueva:")
                                    .strong()
                                    .color(COLOR_TEXTO)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_new_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(COLOR_TEXTO),
                            );
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Confirmar:")
                                    .strong()
                                    .color(COLOR_TEXTO)
                                    .small(),
                            );
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut *self.change_new_confirm_buffer)
                                    .password(true)
                                    .hint_text("••••••••")
                                    .text_color(COLOR_TEXTO),
                            );
                        });

                        ui.add_space(22.0);

                        let btn_cambiar = egui::Button::new(
                            egui::RichText::new("Cambiar")
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(COLOR_PRIMARIO)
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
                                COLOR_ERROR
                            } else {
                                COLOR_EXITO
                            };
                            ui.colored_label(color, &self.status_message);
                        }

                        ui.add_space(22.0);
                        let btn_volver = egui::Button::new(
                            egui::RichText::new("← Volver").color(COLOR_TEXTO_MENOR),
                        )
                        .rounding(12.0)
                        .fill(COLOR_TARJETA_OSCURO)
                        .stroke(egui::Stroke::new(1.0_f32, COLOR_TARJETA_BORDE))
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

    /// Cambia la contraseña maestra (no recifra los datos: solo re-envuelve la clave de bóveda).
    fn submit_change_password(&mut self) {
        if self.change_new_password != self.change_new_confirm {
            self.set_status("La nueva contraseña y su confirmación no coinciden", true);
            return;
        }
        if self.change_new_password.chars().count() < MIN_PASS_LEN {
            self.set_status(
                &format!("Contraseña demasiado corta (mínimo {MIN_PASS_LEN} caracteres)"),
                true,
            );
            return;
        }
        if self.change_old_password.is_empty() {
            self.set_status("Escribe la contraseña actual", true);
            return;
        }

        let vault_path = self.vault_path.clone();
        let old_pass = self.change_old_password.clone();
        let new_pass = self.change_new_password.clone();
        let config = Config::default();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.progress = Some((0.0, "Cambiando contraseña...".to_string()));

        thread::spawn(move || {
            let result = (move || -> Result<String> {
                // read_vault_key valida que la contraseña antigua es correcta.
                let _key = read_vault_key(&vault_path, &old_pass)?;
                passwd_with_password(&vault_path, &old_pass, &new_pass, &config, false)?;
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

        self.clear_password_fields();
    }

    /// Punto de entrada de la app de escritorio.
    pub(crate) fn run_gui(vault_dir: Option<PathBuf>) -> Result<()> {
        let vault_path = vault_dir.unwrap_or_else(|| vault_dir_from(None));

        // Crear ARCHIVOS_BLOQUEADOS.txt junto al exe antes de mostrar la ventana.
        // Si falla, no impide el arranque: se muestra un aviso en pantalla.
        let blocked_files_error = ensure_blocked_files_file()
            .err()
            .map(|e| format!("No se pudo crear ARCHIVOS_BLOQUEADOS.txt junto al ejecutable: {e}"));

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
                    blocked_files_error,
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
        // Sin configuración de vaciado: al cerrar la app no se borra nada
        // automáticamente de Descargas_Boveda.
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);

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
            .frame(egui::Frame::none().fill(COLOR_FONDO_APP))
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
                }
                Screen::Main => self.draw_main_screen(ctx, ui),
                Screen::Downloads => self.draw_downloads_screen(ui),
                Screen::ChangePassword => self.draw_change_password_screen(ui),
            });
    }
}
