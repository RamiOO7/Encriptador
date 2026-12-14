//! Interfaz gráfica de escritorio con eframe + egui + rfd.
//! Reemplaza la interfaz web (axum) por una app de escritorio nativa.
//! Usa las funciones `*_with_key` de `core` (reciben la clave derivada),
//! nunca `rpassword`/stdin y nunca mantiene la contraseña en `String` plano persistente.

use crate::core::{
    add_with_key, get_with_key, init_with_password, list_downloads, load_config,
    lockout_delay_secs, open_file, passwd_with_password, read_vault_key, remove_download,
    rm_with_key, show_in_folder, validate_safe_name, AutoLock, Config, DownloadFile, Entry, Vault,
    MIN_PASS_LEN,
};
use crate::paths::{downloads_boveda_dir, ensure_blocked_files_file, vault_dir_from};
use anyhow::{bail, Result};
use eframe::egui;
use indicatif::HumanBytes;
use rfd::FileDialog;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// Colores de la app (diseño moderno y legible)
const COLOR_ACENTO: egui::Color32 = egui::Color32::from_rgb(70, 130, 180); // acero azul
const COLOR_ACENTO_HOVER: egui::Color32 = egui::Color32::from_rgb(100, 160, 210);
const COLOR_EXITO: egui::Color32 = egui::Color32::from_rgb(76, 175, 80);
const COLOR_ERROR: egui::Color32 = egui::Color32::from_rgb(244, 67, 54);
const COLOR_ADVERTENCIA: egui::Color32 = egui::Color32::from_rgb(251, 192, 45);
const COLOR_TEXTO_SUAVE: egui::Color32 = egui::Color32::from_rgb(160, 160, 160);
const COLOR_FONDO_TARJETA: egui::Color32 = egui::Color32::from_rgb(30, 30, 30);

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
struct BovedaApp {
    screen: Screen,
    vault_path: PathBuf,
    /// Clave de bóveda (solo cuando está desbloqueada). Zeroizing la borra al soltarla.
    vault_key: Option<Zeroizing<[u8; 32]>>,
    files: Vec<Entry>,
    worker: WorkerState,
    /// Auto-bloqueo por inactividad (`None` si está desactivado).
    auto_lock: Option<AutoLock>,

    // Formularios de contraseña (Zeroizing: no queda en String plano persistente).
    password: Zeroizing<String>,
    password_confirm: Zeroizing<String>,
    password_visible: bool,

    // Estado de la UI
    status_message: String,
    status_is_error: bool,
    loading: bool,
    progress: Option<(f32, String)>,
    selected_files: Vec<String>,
    new_file_path: Option<PathBuf>,
    extract_dir: Option<PathBuf>,

    // Rate limiting (fallos de desbloqueo)
    failed_attempts: u32,
    locked_until: Option<Instant>,

    // Descargas
    downloads: Vec<DownloadFile>,
    selected_download: Option<String>,

    // Aviso si no se pudo crear ARCHIVOS_BLOQUEADOS.txt al arrancar.
    blocked_files_error: Option<String>,

    // Cambio de contraseña (pantalla dedicada).
    change_old_password: Zeroizing<String>,
    change_new_password: Zeroizing<String>,
    change_new_confirm: Zeroizing<String>,

    // Auto-bloqueo ya disparó (bóveda bloqueada por inactividad): no reiniciar el
    // temporizador hasta que el usuario desbloquee explícitamente.
    auto_lock_blocked: bool,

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
            password_visible: false,
            status_message: String::new(),
            status_is_error: false,
            loading: false,
            progress: None,
            selected_files: Vec::new(),
            new_file_path: None,
            extract_dir: None,
            failed_attempts: 0,
            locked_until: None,
            downloads: Vec::new(),
            selected_download: None,
            blocked_files_error: None,
            change_old_password: Zeroizing::new(String::new()),
            change_new_password: Zeroizing::new(String::new()),
            change_new_confirm: Zeroizing::new(String::new()),
            auto_lock_blocked: false,
            config: Config::default(),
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

    fn draw_start_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(20.0);

            egui::Frame::none()
                .fill(COLOR_FONDO_TARJETA)
                .rounding(10.0)
                .inner_margin(24.0)
                .outer_margin(16.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(2.0, 2.0),
                    blur: 20.0,
                    spread: 1.0,
                    color: egui::Color32::from_black_alpha(80),
                })
                .show(ui, |ui| {
                    ui.set_width(340.0);
                    ui.vertical_centered(|ui| {
                        ui.add_space(8.0);
                        ui.heading(egui::RichText::new("🔐 Bóveda Cifrada").color(COLOR_ACENTO));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(
                                "Gestor de archivos cifrados con contraseña maestra",
                            )
                            .color(COLOR_TEXTO_SUAVE)
                            .small(),
                        );
                        ui.add_space(24.0);

                        // Botones con ancho completo y color de acento
                        let btn_create = egui::Button::new(
                            egui::RichText::new("➕ Crear bóveda nueva")
                                .color(egui::Color32::WHITE),
                        )
                        .fill(COLOR_ACENTO)
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(120.0, 36.0));
                        if ui.add(btn_create).clicked() {
                            self.screen = Screen::Create;
                            self.password = Zeroizing::new(String::new());
                            self.password_confirm = Zeroizing::new(String::new());
                            self.clear_status();
                        }
                        ui.add_space(10.0);
                        let btn_abrir = egui::Button::new(
                            egui::RichText::new("📂 Abrir bóveda existente")
                                .color(egui::Color32::WHITE),
                        )
                        .fill(COLOR_ACENTO)
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(120.0, 36.0));
                        if ui.add(btn_abrir).clicked() {
                            self.screen = Screen::Unlock;
                            self.password = Zeroizing::new(String::new());
                            self.clear_status();
                        }

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(16.0);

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

                        ui.add_space(20.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Carpeta de datos: {}",
                                self.vault_path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                            ))
                            .color(COLOR_TEXTO_SUAVE)
                            .small(),
                        );
                        ui.add_space(8.0);
                    });
                });
        });
    }

    fn draw_password_form(
        &mut self,
        ui: &mut egui::Ui,
        title: &str,
        hint: &str,
        confirm: bool,
        on_submit: &mut dyn FnMut(&mut Self),
    ) {
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(COLOR_FONDO_TARJETA)
                .rounding(10.0)
                .inner_margin(24.0)
                .outer_margin(16.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(2.0, 2.0),
                    blur: 16.0,
                    spread: 1.0,
                    color: egui::Color32::from_black_alpha(80),
                })
                .show(ui, |ui| {
                    ui.set_width(360.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(egui::RichText::new(title).color(COLOR_ACENTO));
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new(hint).color(COLOR_TEXTO_SUAVE).small());
                        ui.add_space(16.0);

                        // Campo contraseña
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Contraseña:").strong());
                            let mut text = String::new();
                            text.push_str(&self.password);
                            let text_edit = if self.password_visible {
                                egui::TextEdit::singleline(&mut text)
                                    .hint_text("Escribe la contraseña maestra")
                            } else {
                                egui::TextEdit::singleline(&mut text)
                                    .password(true)
                                    .hint_text("••••••••")
                            };
                            let _response = ui.add(text_edit);
                            self.password = Zeroizing::new(text);
                        });
                        ui.add_space(10.0);

                        if confirm {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Confirmar:").strong());
                                let mut text = String::new();
                                text.push_str(&self.password_confirm);
                                let text_edit = if self.password_visible {
                                    egui::TextEdit::singleline(&mut text)
                                        .hint_text("Repite la contraseña")
                                } else {
                                    egui::TextEdit::singleline(&mut text)
                                        .password(true)
                                        .hint_text("••••••••")
                                };
                                let _response = ui.add(text_edit);
                                self.password_confirm = Zeroizing::new(text);
                            });
                            ui.add_space(10.0);
                        }

                        ui.add_space(4.0);

                        let btn_aceptar = egui::Button::new(
                            egui::RichText::new("Aceptar").color(egui::Color32::WHITE),
                        )
                        .fill(COLOR_ACENTO)
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(100.0, 34.0));
                        if ui.add(btn_aceptar).clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            on_submit(self);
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

                        ui.add_space(16.0);
                        let btn_volver = egui::Button::new(
                            egui::RichText::new("← Volver").color(COLOR_TEXTO_SUAVE),
                        )
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(100.0, 34.0));
                        if ui.add(btn_volver).clicked() {
                            self.screen = Screen::Start;
                            self.password = Zeroizing::new(String::new());
                            self.password_confirm = Zeroizing::new(String::new());
                            self.clear_status();
                        }
                    });
                });
        });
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

        self.password = Zeroizing::new(String::new());
        self.password_confirm = Zeroizing::new(String::new());
    }

    /// Intenta desbloquear la bóveda con la contraseña actual.
    /// Aplica rate limiting por fallos consecutivos (tope 60 s).
    /// La clave derivada se guarda en `vault_key` y la contraseña se borra de memoria.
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
        self.password = Zeroizing::new(String::new());
        self.password_confirm = Zeroizing::new(String::new());
        self.failed_attempts = 0;
        self.locked_until = None;
        self.auto_lock_blocked = false;
        self.screen = Screen::Main;
        self.reload_files();
        self.clear_status();
        Ok(())
    }

    fn draw_main_screen(&mut self, ui: &mut egui::Ui) {
        // Header con fondo de acento
        egui::Frame::none()
            .fill(COLOR_ACENTO)
            .rounding(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let btn_bloquear = egui::Button::new(
                        egui::RichText::new("🔒 Bloquear").color(egui::Color32::WHITE),
                    )
                    .rounding(4.0)
                    .fill(COLOR_ACENTO_HOVER);
                    if ui.add(btn_bloquear).clicked() {
                        self.vault_key = None;
                        self.screen = Screen::Start;
                        self.files.clear();
                        self.selected_files.clear();
                        self.clear_status();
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
                            ui.label(
                                egui::RichText::new(format!(
                                    "⏱️ Bloqueo automático en {} s",
                                    al.remaining_secs()
                                ))
                                .color(egui::Color32::from_rgb(220, 230, 240)),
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
                            ui.colored_label(COLOR_EXITO, &self.status_message);
                        }
                    });
                });
            });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(10.0);

        // Barra de herramientas
        ui.horizontal(|ui| {
            let style_btn = |ui: &mut egui::Ui, texto: &str, color: egui::Color32| {
                let btn = egui::Button::new(egui::RichText::new(texto).color(egui::Color32::WHITE))
                    .fill(color)
                    .rounding(5.0)
                    .min_size(egui::Vec2::new(100.0, 30.0));
                ui.add(btn).clicked()
            };

            if style_btn(ui, "➕ Añadir archivos", COLOR_ACENTO) {
                if let Some(path) = FileDialog::new().pick_file() {
                    self.new_file_path = Some(path);
                    self.do_add_file();
                }
            }
            if style_btn(ui, "📁 Añadir carpeta", COLOR_ACENTO) {
                if let Some(path) = FileDialog::new().pick_folder() {
                    self.new_file_path = Some(path);
                    self.do_add_folder();
                }
            }
            if style_btn(ui, "⬇️ Extraer seleccionado(s)", COLOR_ACENTO) {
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
            if style_btn(ui, "🗑️ Eliminar seleccionado(s)", COLOR_ERROR) {
                if self.selected_files.is_empty() {
                    self.set_status("Selecciona uno o más archivos de la lista", true);
                } else {
                    let names = self.selected_files.clone();
                    for name in names {
                        self.do_remove(name);
                    }
                }
            }
            if style_btn(ui, "🔑 Cambiar contraseña", COLOR_ACENTO) {
                self.do_change_password();
            }
            if style_btn(ui, "🔄 Actualizar lista", COLOR_ACENTO) {
                self.reload_files();
            }
            if style_btn(ui, "📥 Descargas", COLOR_ACENTO) {
                self.screen = Screen::Downloads;
                self.reload_downloads();
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(10.0);

        // Tabla de archivos
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Archivos en la bóveda");
            ui.add_space(10.0);

            if self.files.is_empty() {
                ui.label("No hay archivos. Añade archivos con el botón de arriba.");
            } else {
                // Barra de selección rápida
                ui.horizontal(|ui| {
                    if ui.button("☑ Seleccionar todo").clicked() {
                        self.selected_files = self.files.iter().map(|e| e.name.clone()).collect();
                    }
                    if ui.button("☐ Ninguno").clicked() {
                        self.selected_files.clear();
                    }
                    ui.label(format!(
                        "{} de {} seleccionado(s)",
                        self.selected_files.len(),
                        self.files.len()
                    ));
                });
                ui.add_space(6.0);

                egui::Frame::none()
                    .fill(egui::Color32::from_gray(30))
                    .rounding(4.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        egui::Grid::new("file_grid").striped(true).show(ui, |ui| {
                            ui.strong("Nombre");
                            ui.strong("Tamaño");
                            ui.strong("Seleccionar");
                            ui.end_row();

                            for entry in &self.files {
                                let mut is_selected = self.selected_files.contains(&entry.name);
                                if is_selected {
                                    ui.label(
                                        egui::RichText::new(&entry.name)
                                            .color(COLOR_ACENTO)
                                            .strong(),
                                    );
                                } else {
                                    ui.label(&entry.name);
                                }
                                ui.label(HumanBytes(entry.size).to_string());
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
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = Zeroizing::new(key_ref.clone());
        let vault_path = self.vault_path.clone();
        let config = self.config.clone();
        let tx = self.worker.tx.clone();
        let tx_progress = tx.clone();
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

    fn do_remove(&mut self, name: String) {
        let Some(key_ref) = self.vault_key.as_ref() else {
            return;
        };
        let key = Zeroizing::new(key_ref.clone());
        let vault_path = self.vault_path.clone();
        let config = self.config.clone();
        let tx = self.worker.tx.clone();
        self.loading = true;
        self.selected_files.clear();

        thread::spawn(move || {
            let result = (move || -> Result<Vec<Entry>> {
                rm_with_key(&vault_path, &name, &key, &config, false)?;
                let v = Vault::open_with_key(&vault_path, &key)?;
                Ok(v.index.entries.clone())
            })();
            match result {
                Ok(entries) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Success(
                        "Archivo eliminado.".to_string(),
                    )));
                    let _ = tx.send(WorkerMsg::Done(OpResult::VaultListed(entries)));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Done(OpResult::Error(format!("{e}"))));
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
    fn do_open_download(&mut self) {
        let Some(rel) = self.selected_download.clone() else {
            return;
        };
        if validate_safe_name(&rel).is_err() {
            self.set_status("Ruta de descarga no válida", true);
            return;
        }
        let path = downloads_boveda_dir().join(rel);
        if let Err(e) = open_file(&path) {
            self.set_status(&format!("No se pudo abrir el archivo: {e}"), true);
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
}

impl eframe::App for BovedaApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);

        // Actividad de usuario para el auto-bloqueo (cualquier evento de entrada).
        // Si el auto-bloqueo ya disparó y bloqueó la bóveda, no se reinicia el
        // temporizador hasta que el usuario desbloquee explícitamente.
        if let Some(al) = &mut self.auto_lock {
            if !self.auto_lock_blocked {
                let has_input = ctx.input(|i| !i.raw.events.is_empty() || i.pointer.any_pressed());
                if has_input {
                    al.record_activity();
                }
            }
        }

        // Auto-bloqueo por inactividad: bloquea de verdad al llegar a 0.
        if let Some(al) = &self.auto_lock {
            if self.vault_key.is_some() && al.should_lock() {
                self.vault_key = None;
                self.screen = Screen::Start;
                self.files.clear();
                self.selected_files.clear();
                self.auto_lock_blocked = true;
                self.set_status("Bóveda bloqueada por inactividad", false);
            }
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

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Start => self.draw_start_screen(ui),
            Screen::Create => {
                let mut on_submit = |app: &mut BovedaApp| app.submit_create();
                self.draw_password_form(
                    ui,
                    "Crear bóveda nueva",
                    "Elige una contraseña maestra segura.",
                    true,
                    &mut on_submit,
                );
            }
            Screen::Unlock => {
                let mut on_submit = |app: &mut BovedaApp| {
                    if let Err(e) = app.try_unlock_sync() {
                        app.set_status(&format!("{e}"), true);
                    }
                };
                self.draw_password_form(
                    ui,
                    "Desbloquear bóveda",
                    "Escribe la contraseña maestra.",
                    false,
                    &mut on_submit,
                );
            }
            Screen::Main => self.draw_main_screen(ui),
            Screen::Downloads => self.draw_downloads_screen(ui),
            Screen::ChangePassword => self.draw_change_password_screen(ui),
        });
    }
}

impl BovedaApp {
    /// Pantalla de descargas propia de la bóveda (Descargas_Boveda junto al ejecutable).
    /// No usa la carpeta de Descargas del usuario; solo lista y gestiona archivos dentro
    /// de la carpeta propia, con filtrado contra path traversal.
    fn draw_downloads_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical(|ui| {
            // Header con Frame
            egui::Frame::none()
                .fill(COLOR_FONDO_TARJETA)
                .rounding(8.0)
                .inner_margin(14.0)
                .show(ui, |ui| {
                    ui.heading(egui::RichText::new("📥 Descargas de la bóveda").color(COLOR_ACENTO));
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Carpeta propia: Descargas_Boveda (junto al ejecutable). No usa Descargas de Windows.")
                            .color(COLOR_TEXTO_SUAVE)
                            .small(),
                    );
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        let style_btn = |ui: &mut egui::Ui, texto: &str, color: egui::Color32| {
                            let btn = egui::Button::new(
                                egui::RichText::new(texto).color(egui::Color32::WHITE),
                            )
                            .fill(color)
                            .rounding(5.0)
                            .min_size(egui::Vec2::new(100.0, 30.0));
                            ui.add(btn).clicked()
                        };

                        if style_btn(ui, "🔄 Actualizar", COLOR_ACENTO) {
                            self.reload_downloads();
                        }
                        if style_btn(ui, "⬇️ Abrir seleccionado", COLOR_ACENTO) {
                            self.do_open_download();
                        }
                        if style_btn(ui, "📁 Mostrar en carpeta", COLOR_ACENTO) {
                            self.do_show_in_download();
                        }
                        if style_btn(ui, "🗑️ Eliminar descarga", COLOR_ERROR) {
                            self.do_remove_download();
                        }
                        if style_btn(ui, "← Volver a la bóveda", COLOR_ACENTO) {
                            self.screen = Screen::Main;
                            self.selected_download = None;
                            self.clear_status();
                        }
                    });
                });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);

            if self.loading {
                if let Some((frac, msg)) = &self.progress {
                    ui.add(egui::ProgressBar::new(*frac).text(msg.clone()));
                } else {
                    ui.spinner();
                }
            }

            egui::ScrollArea::vertical().show(ui, |ui| {
                if self.downloads.is_empty() {
                    ui.label("No hay archivos en Descargas_Boveda.");
                } else {
                    egui::Frame::none()
                        .fill(COLOR_FONDO_TARJETA)
                        .rounding(4.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            egui::Grid::new("download_grid")
                                .striped(true)
                                .min_col_width(120.0)
                                .show(ui, |ui| {
                                    ui.strong("Nombre");
                                    ui.strong("Tamaño");
                                    ui.strong("Ruta relativa");
                                    ui.strong("Seleccionar");
                                    ui.strong("Acciones");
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
                                                    .color(COLOR_ACENTO)
                                                    .strong(),
                                            );
                                        } else {
                                            ui.label(name);
                                        }
                                        ui.label(HumanBytes(*size).to_string());
                                        ui.label(rel_path);
                                        if ui.checkbox(&mut selected, "").changed() {
                                            if selected {
                                                self.selected_download = Some(name.clone());
                                            } else {
                                                self.selected_download = None;
                                            }
                                        }
                                        ui.horizontal(|ui| {
                                            if ui.button("Abrir").clicked() {
                                                self.selected_download = Some(name.clone());
                                                self.do_open_download();
                                            }
                                            if ui.button("Carpeta").clicked() {
                                                self.selected_download = Some(name.clone());
                                                self.do_show_in_download();
                                            }
                                            if ui.button("Eliminar").clicked() {
                                                self.selected_download = Some(name.clone());
                                                self.do_remove_download();
                                            }
                                        });
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });

            if let Some(name) = &self.selected_download {
                ui.add_space(10.0);
                ui.label(format!("Seleccionado: {name}"));
            }

            if !self.status_message.is_empty() {
                ui.add_space(10.0);
                let color = if self.status_is_error {
                    egui::Color32::from_rgb(255, 100, 100)
                } else {
                    egui::Color32::from_rgb(100, 255, 100)
                };
                ui.colored_label(color, &self.status_message);
            }
        });
    }
}

impl BovedaApp {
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
        let config = self.config.clone();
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

        self.change_old_password = Zeroizing::new(String::new());
        self.change_new_password = Zeroizing::new(String::new());
        self.change_new_confirm = Zeroizing::new(String::new());
    }

    /// Pantalla de cambio de contraseña maestra.
    fn draw_change_password_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(COLOR_FONDO_TARJETA)
                .rounding(10.0)
                .inner_margin(24.0)
                .outer_margin(16.0)
                .shadow(egui::epaint::Shadow {
                    offset: egui::Vec2::new(2.0, 2.0),
                    blur: 16.0,
                    spread: 1.0,
                    color: egui::Color32::from_black_alpha(80),
                })
                .show(ui, |ui| {
                    ui.set_width(360.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(egui::RichText::new("Cambiar contraseña").color(COLOR_ACENTO));
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("Escribe la contraseña actual y la nueva.")
                                .color(COLOR_TEXTO_SUAVE)
                                .small(),
                        );
                        ui.add_space(16.0);

                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Actual:").strong());
                            let mut text = String::new();
                            text.push_str(&self.change_old_password);
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut text)
                                    .password(true)
                                    .hint_text("••••••••"),
                            );
                            self.change_old_password = Zeroizing::new(text);
                        });
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Nueva:").strong());
                            let mut text = String::new();
                            text.push_str(&self.change_new_password);
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut text)
                                    .password(true)
                                    .hint_text("••••••••"),
                            );
                            self.change_new_password = Zeroizing::new(text);
                        });
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Confirmar:").strong());
                            let mut text = String::new();
                            text.push_str(&self.change_new_confirm);
                            let _response = ui.add(
                                egui::TextEdit::singleline(&mut text)
                                    .password(true)
                                    .hint_text("••••••••"),
                            );
                            self.change_new_confirm = Zeroizing::new(text);
                        });

                        ui.add_space(16.0);

                        let btn_cambiar = egui::Button::new(
                            egui::RichText::new("Cambiar").color(egui::Color32::WHITE),
                        )
                        .fill(COLOR_ACENTO)
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(100.0, 34.0));
                        if ui.add(btn_cambiar).clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            self.submit_change_password();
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

                        ui.add_space(16.0);
                        let btn_volver = egui::Button::new(
                            egui::RichText::new("← Volver").color(COLOR_TEXTO_SUAVE),
                        )
                        .rounding(6.0)
                        .min_size(egui::Vec2::new(100.0, 34.0));
                        if ui.add(btn_volver).clicked() {
                            self.screen = Screen::Main;
                            self.change_old_password = Zeroizing::new(String::new());
                            self.change_new_password = Zeroizing::new(String::new());
                            self.change_new_confirm = Zeroizing::new(String::new());
                            self.clear_status();
                        }
                    });
                });
        });
    }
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

    let native_options = eframe::NativeOptions::default();
    eframe::run_native(
        "Bóveda Cifrada",
        native_options,
        Box::new(move |_cc| {
            Ok(Box::new(BovedaApp {
                vault_path: vault_path.clone(),
                auto_lock,
                blocked_files_error,
                config,
                ..Default::default()
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("Error iniciando GUI: {e}"))
}
