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
use std::{io, path::PathBuf, thread, time::Duration};

use crate::core::{get_vault_path, load_config, Config, AUTO_LOCK_DEFAULT_SECS};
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

fn main() -> Result<()> {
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
        let vault_path = get_vault_path(&cli.vault, &load_config());
        return BovedaApp::run_gui(Some(vault_path), AUTO_LOCK_DEFAULT_SECS);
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
