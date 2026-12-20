//! Bóveda cifrada personal con contraseña única.
//!
//! Interfaz de escritorio (eframe + egui + rfd) y CLI.
//! El núcleo criptográfico (cifrado, Meta, Vault, lock, add/get/list/remove/verify/passwd) vive en `core`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod core;
mod gui;
mod paths;

use anyhow::{bail, Context, Result};
use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use std::{
    fs, io,
    path::{Path, PathBuf},
    ptr, thread,
    time::Duration,
};

use crate::core::{
    auto_lock_seconds, get_vault_path, load_config, print_info, print_success, Config,
};
use crate::gui::BovedaApp;

#[derive(Parser)]
#[command(
    name = "boveda",
    about = "Bóveda cifrada con contraseña única (Argon2id + AES-256-GCM)"
)]
struct Cli {
    /// Carpeta de la bóveda (por defecto, junto al ejecutable)
    #[arg(short = 'd', long, default_value = "boveda_datos", global = true)]
    vault: PathBuf,

    /// Modo prueba: muestra qué se haría sin ejecutar
    #[arg(long, global = true)]
    dry_run: bool,

    /// Aumenta verbosidad (-v, -vv, -vvv)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    verbose: u8,

    /// Modo silencioso (solo errores)
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Desactivar barras de progreso
    #[arg(long, global = true)]
    no_progress: bool,

    /// Desactivar confirmaciones interactivas
    #[arg(long, global = true)]
    no_interactive: bool,

    /// Ejecutar interfaz gráfica de escritorio
    #[arg(long, global = true)]
    gui: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Crea una bóveda nueva
    Init,
    /// Cifra y añade uno o varios archivos o carpetas (recursivo)
    Add {
        /// Archivos o carpetas a añadir
        paths: Vec<PathBuf>,
        /// Añadir recursivamente si es carpeta
        #[arg(short, long)]
        recursive: bool,
    },
    /// Lista los archivos guardados
    List,
    /// Descifra un archivo hacia una carpeta
    Get {
        /// Nombre del archivo (o "all" para extraer todo)
        name: String,
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
        /// Extraer todos los archivos
        #[arg(long, action = ArgAction::SetTrue)]
        all: bool,
    },
    /// Elimina un archivo de la bóveda
    Rm { name: String },
    /// Cambia la contraseña (no recifra los datos)
    Passwd,
    /// Verifica la integridad de toda la bóveda
    Verify,
    /// Gestiona la configuración
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Crea una copia de seguridad de la bóveda en una carpeta destino
    Backup {
        /// Carpeta destino de la copia de seguridad
        destino: PathBuf,
    },
    /// Genera autocompletado para shell
    Completions {
        /// Shell destino (bash, zsh, fish, powershell, elvish)
        #[arg(value_name = "SHELL")]
        shell: String,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Muestra la configuración actual
    Show,
    /// Establece la ruta por defecto de la bóveda
    SetVault { path: PathBuf },
    /// Establece recursividad por defecto para add
    SetRecursive { value: String },
    /// Establece carpeta de salida por defecto para get
    SetOutput { path: PathBuf },
    /// Activa/desactiva barras de progreso
    SetProgress { value: String },
    /// Establece nivel de verbosidad (0-3)
    SetVerbosity { level: u8 },
    /// Activa/desactiva confirmaciones interactivas
    SetInteractive { value: String },
    /// Restablece configuración a valores por defecto
    Reset,
}

/// Adjunta este proceso a la consola del padre (cmd / PowerShell) cuando se
/// ejecuta con subcomandos CLI desde un ejecutable sin ventana
/// (`windows_subsystem = "windows"`). No-op si no hay consola padre.
#[cfg(target_os = "windows")]
fn attach_parent_console() -> Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{
        AttachConsole, SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    const ATTACH_PARENT: u32 = 0xFFFFFFFF;

    unsafe {
        if AttachConsole(ATTACH_PARENT) == 0 {
            return Ok(());
        }
        if let Ok(f) = std::fs::File::create("CONOUT$") {
            SetStdHandle(STD_OUTPUT_HANDLE, f.into_raw_handle());
        }
        if let Ok(f) = std::fs::File::create("CONOUT$") {
            SetStdHandle(STD_ERROR_HANDLE, f.into_raw_handle());
        }
        if let Ok(f) = std::fs::File::open("CONIN$") {
            SetStdHandle(STD_INPUT_HANDLE, f.into_raw_handle());
        }
    }
    Ok(())
}

/// Instala un panic hook global. Ante un panic, escribe un log sin datos
/// sensibles junto al ejecutable y muestra un diálogo genérico. Nunca se
/// escriben contraseñas, claves ni rutas completas.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // Ubicación corta: solo nombre de archivo (sin ruta completa) y línea.
        let (archivo, linea) = info
            .location()
            .map(|loc| {
                let archivo = std::path::Path::new(loc.file())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("?")
                    .to_string();
                (archivo, loc.line())
            })
            .unwrap_or(("?".to_string(), 0));

        let hilo = std::thread::current()
            .name()
            .unwrap_or("desconocido")
            .to_string();

        let mensaje_log = format!(
            "PANIC: la aplicación ha cerrado inesperadamente.\n\
             Hilo: {hilo}\n\
             Ubicación: {archivo}:{linea}\n\
             No se registran datos sensibles (contraseñas, claves o rutas completas).\n",
        );

        // Escribir log junto al ejecutable (modo portable).
        if let Some(exe_dir) = crate::paths::exe_dir_from_system() {
            let log_path = exe_dir.join("panic.log");
            let _ = std::fs::write(&log_path, mensaje_log);
        }

        // Diálogo genérico en Windows.
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
            let titulo: Vec<u16> = "Bóveda Cifrada - Error"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let cuerpo: Vec<u16> =
                "La aplicación ha encontrado un error inesperado y se cerrará.\n\
                Consulte el archivo panic.log junto al ejecutable para más detalles.\n\
                No se registran datos sensibles.\n"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
            unsafe {
                MessageBoxW(
                    ptr::null_mut(),
                    cuerpo.as_ptr(),
                    titulo.as_ptr(),
                    MB_ICONERROR | MB_OK,
                );
            }
        }

        eprintln!(
            "La aplicación ha cerrado inesperadamente. Consulte panic.log junto al ejecutable."
        );
    }));
}

fn main() -> Result<()> {
    // Panic hook global: ante un panic escribe un log sin datos sensibles y
    // muestra un diálogo genérico. Nunca registra contraseñas, claves ni
    // rutas completas. Se instala antes de cualquier otra operación.
    install_panic_hook();

    // Test hook: procesos hijos que mantienen el lock de la bóveda para probar
    // la exclusión mutua entre procesos (--hold-lock / --hold-lock-and-exit).
    if let Some(code) = maybe_hold_lock_for_test() {
        std::process::exit(code);
    }

    let cli = Cli::parse();

    #[cfg(target_os = "windows")]
    if cli.cmd.is_some() {
        attach_parent_console()?;
    }

    // Si se pide GUI o no hay subcomando, ejecutar la app de escritorio
    if cli.gui || cli.cmd.is_none() {
        let config = load_config();
        let vault_path = get_vault_path(&cli.vault, &config);
        return BovedaApp::run_gui(Some(vault_path), auto_lock_seconds(&config));
    }

    let mut config = load_config();

    // Flags globales (tienen prioridad sobre la configuración)
    if cli.quiet {
        config.verbosity = Some(0);
    } else if cli.verbose > 0 {
        config.verbosity = Some(cli.verbose);
    }
    if cli.no_progress {
        config.show_progress = Some(false);
    }
    if cli.no_interactive {
        config.interactive = Some(false);
    }

    let dry_run = cli.dry_run;
    let vault_path = get_vault_path(&cli.vault, &config);

    match cli.cmd.unwrap() {
        Cmd::Init => core::cmd_init(&vault_path, &config, dry_run),
        Cmd::Add { paths, recursive } => {
            core::cmd_add(&vault_path, &paths, recursive, &config, dry_run)
        }
        Cmd::List => core::cmd_list(&vault_path, &config),
        Cmd::Get { name, out, all } => {
            core::cmd_get(&vault_path, &name, &out, all, &config, dry_run)
        }
        Cmd::Rm { name } => core::cmd_rm(&vault_path, &name, &config, dry_run),
        Cmd::Passwd => core::cmd_passwd(&vault_path, &config, dry_run),
        Cmd::Verify => core::cmd_verify(&vault_path, &config),
        Cmd::Config { action } => cmd_config(action, &mut config),
        Cmd::Backup { destino } => cmd_backup(&vault_path, &destino, &config, dry_run),
        Cmd::Completions { shell } => cmd_completions(shell),
    }
}

fn cmd_config(action: ConfigAction, config: &mut Config) -> Result<()> {
    match action {
        ConfigAction::Show => {
            let path = core::config_path();
            println!("Configuración en: {}", path.display());
            println!("{}", toml::to_string_pretty(config)?);
        }
        ConfigAction::SetVault { path } => {
            config.vault_path = Some(path.to_string_lossy().to_string());
            core::save_config(config)?;
            core::print_success(
                config,
                &format!("Ruta de bóveda por defecto: {}", path.display()),
            );
        }
        ConfigAction::SetRecursive { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.default_recursive = Some(value);
            core::save_config(config)?;
            core::print_success(config, &format!("Recursividad por defecto: {}", value));
        }
        ConfigAction::SetOutput { path } => {
            config.default_output = Some(path.to_string_lossy().to_string());
            core::save_config(config)?;
            core::print_success(
                config,
                &format!("Carpeta de salida por defecto: {}", path.display()),
            );
        }
        ConfigAction::SetProgress { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.show_progress = Some(value);
            core::save_config(config)?;
            core::print_success(
                config,
                &format!(
                    "Barras de progreso: {}",
                    if value { "activadas" } else { "desactivadas" }
                ),
            );
        }
        ConfigAction::SetVerbosity { level } => {
            config.verbosity = Some(level.min(3));
            core::save_config(config)?;
            core::print_success(config, &format!("Nivel de verbosidad: {}", level.min(3)));
        }
        ConfigAction::SetInteractive { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.interactive = Some(value);
            core::save_config(config)?;
            core::print_success(
                config,
                &format!(
                    "Confirmaciones interactivas: {}",
                    if value { "activadas" } else { "desactivadas" }
                ),
            );
        }
        ConfigAction::Reset => {
            *config = Config::default();
            core::save_config(config)?;
            core::print_success(config, "Configuración restablecida a valores por defecto");
        }
    }
    Ok(())
}

/// Crea una copia de seguridad de la bóveda (vault.meta, index.enc y blobs)
/// en una carpeta destino. No copia el fichero de bloqueo (.lock), que es
/// transitorio y se recrea solo.
fn cmd_backup(dir: &Path, destino: &Path, config: &Config, dry_run: bool) -> Result<()> {
    if !dir.join("vault.meta").exists() {
        bail!("No hay bóveda en {dir:?}; ejecute 'init' primero.");
    }

    // Recopilar los archivos que forman la bóveda (sin el .lock, transitorio).
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s == "vault.meta" || name_s == "index.enc" || name_s.ends_with(".blob") {
            files.push(entry.path());
        }
    }

    if dry_run {
        print_info(
            config,
            &format!(
                "[DRY-RUN] Se copiarían {} archivo(s) a {}",
                files.len(),
                destino.display()
            ),
        );
        for f in &files {
            print_info(
                config,
                &format!(
                    "  {} -> {}",
                    f.display(),
                    destino.join(f.file_name().unwrap()).display()
                ),
            );
        }
        return Ok(());
    }

    fs::create_dir_all(destino)?;
    for src in &files {
        let dst = destino.join(src.file_name().unwrap());
        fs::copy(src, &dst)?;
    }

    print_success(
        config,
        &format!(
            "Copia de seguridad de {} archivo(s) en {}",
            files.len(),
            destino.display()
        ),
    );
    Ok(())
}

fn cmd_completions(shell: String) -> Result<()> {
    let shell = match shell.to_lowercase().as_str() {
        "bash" => clap_complete::Shell::Bash,
        "zsh" => clap_complete::Shell::Zsh,
        "fish" => clap_complete::Shell::Fish,
        "powershell" => clap_complete::Shell::PowerShell,
        "elvish" => clap_complete::Shell::Elvish,
        _ => bail!(
            "Shell no soportado: {}. Use: bash, zsh, fish, powershell, elvish",
            shell
        ),
    };
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    clap_complete::generate(shell, &mut cmd, name, &mut io::stdout());
    Ok(())
}

/// Test hook: si los argumentos son `--hold-lock <dir>` o
/// `--hold-lock-and-exit <dir>`, el proceso adquiere el bloqueo de la bóveda
/// en `dir` y (en el primer caso) duerme 2 s antes de salir. Se usa desde los
/// tests de `core` para comprobar la exclusión mutua entre procesos. Devuelve
/// `Some(código de salida)` cuando se trató como test hook, `None` en otro caso.
fn maybe_hold_lock_for_test() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        return None;
    }
    let dir = PathBuf::from(&args[2]);
    match args[1].as_str() {
        "--hold-lock" => match crate::core::VaultLock::acquire(&dir) {
            Ok(_lock) => {
                thread::sleep(Duration::from_secs(2));
                Some(0)
            }
            Err(e) => {
                eprintln!("{}", e);
                Some(1)
            }
        },
        "--hold-lock-and-exit" => match crate::core::VaultLock::acquire(&dir) {
            Ok(_lock) => Some(0),
            Err(e) => {
                eprintln!("{}", e);
                Some(1)
            }
        },
        _ => None,
    }
}
