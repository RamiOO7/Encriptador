//! boveda: bóveda cifrada personal con contraseña única.
//!
//! Diseño:
//! - Contraseña -> Argon2id -> clave que "envuelve" una clave de bóveda ALEATORIA (AES-256-GCM).
//!   Así cambiar la contraseña (`passwd`) no obliga a recifrar los archivos.
//! - Cada archivo se cifra en trozos de 64 KiB con AES-256-GCM (modo stream BE32), con una
//!   clave propia derivada por HKDF de la clave de bóveda y una sal aleatoria de 32 bytes.
//!   Detecta manipulación, reordenación y truncado.
//! - Los archivos se guardan como `<hex>.blob`; los nombres reales van en un índice cifrado.

use aes_gcm::aead::{
    generic_array::{typenum::U7, GenericArray},
    stream::{DecryptorBE32, EncryptorBE32},
    Aead, KeyInit,
};
use aes_gcm::Aes256Gcm;
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use colored::*;
use hkdf::Hkdf;
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
use zxcvbn::zxcvbn;

const CHUNK: usize = 64 * 1024;
const MAGIC: &[u8; 4] = b"BVD1";
const FORMAT_VERSION: u8 = 1;
const MIN_PASS_LEN: usize = 12;
const LOCK_FILE: &str = ".lock";
const CONFIG_FILE: &str = "config.toml";
const VAULT_DIR_DEFAULT: &str = "boveda_datos";
// Argon2: mínimos seguros (OWASP: m=64MiB, t=3, p=1) y máximos de cordura
// (evitan que un vault.meta manipulado provoque una reserva de memoria absurda).
const ARGON2_MIN_M_COST: u32 = 64 * 1024;
const ARGON2_MIN_T_COST: u32 = 3;
const ARGON2_MIN_P_COST: u32 = 1;
const ARGON2_MAX_M_COST: u32 = 1024 * 1024; // 1 GiB
const ARGON2_MAX_T_COST: u32 = 20;
const ARGON2_MAX_P_COST: u32 = 16;
// Cabecera del stream: 12 bytes aleatorios guardados en el archivo. El modo stream BE32 de
// AES-GCM usa solo los 7 primeros como nonce (los otros 5 se guardan por compatibilidad de
// formato). No hay riesgo de reutilización: cada archivo tiene su propia clave (sal de 32 bytes).
const STREAM_PREFIX_BYTES: usize = 12;

// Constantes de la app web
const SESSION_COOKIE_NAME: &str = "boveda_session";
const SESSION_TOKEN_BYTES: usize = 32;
const SESSION_TTL_SECS: u64 = 30 * 60; // 30 minutos
const MAX_UPLOAD_SIZE: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const PASSWORD_MAX_ATTEMPTS: u32 = 5;
const PASSWORD_LOCKOUT_BASE_SECS: u64 = 2; // backoff exponencial: 1, 2, 4, 8, 16, 32, 60...
const PASSWORD_LOCKOUT_MAX_SECS: u64 = 60; // tope máximo de bloqueo

type Key = Zeroizing<[u8; 32]>;

/// Retardo de bloqueo exponencial con tope máximo y sin overflow.
/// `failed` = número de fallos consecutivos (1 = primer fallo).
fn lockout_delay_secs(failed: u32) -> u64 {
    PASSWORD_LOCKOUT_BASE_SECS
        .saturating_pow(failed.saturating_sub(1))
        .min(PASSWORD_LOCKOUT_MAX_SECS)
}

static VAULT_PASSWORD: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

// ---------- Sesiones (en memoria, se borran al cerrar) ----------

#[derive(Clone)]
struct SessionStore {
    sessions: Arc<RwLock<HashMap<String, SessionData>>>,
    failed_attempts: Arc<RwLock<HashMap<String, (u32, Instant)>>>, // clave -> (intentos, último)
}

#[derive(Clone)]
struct SessionData {
    vault_key: Key,
    created_at: Instant,
    last_access: Instant,
    vault_path: PathBuf,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            failed_attempts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn create_session(&self, vault_key: Key, vault_path: PathBuf) -> String {
        let mut token_bytes = [0u8; SESSION_TOKEN_BYTES];
        OsRng.fill_bytes(&mut token_bytes);
        let token = hex::encode(token_bytes);
        let now = Instant::now();
        let session = SessionData {
            vault_key,
            created_at: now,
            last_access: now,
            vault_path,
        };
        self.sessions
            .write()
            .unwrap()
            .insert(token.clone(), session);
        token
    }

    /// Valida la sesión (TTL + inactividad). Si `touch` es true y la sesión es válida,
    /// renueva `last_access` EN EL ALMACÉN. Las sesiones caducadas se eliminan.
    fn validate_session(
        &self,
        token: &str,
        auto_lock_secs: u64,
        touch: bool,
    ) -> Option<SessionData> {
        let mut sessions = self.sessions.write().unwrap();
        let s = sessions.get(token)?;
        let expired = s.created_at.elapsed() > Duration::from_secs(SESSION_TTL_SECS)
            || (auto_lock_secs > 0
                && s.last_access.elapsed() > Duration::from_secs(auto_lock_secs));
        if expired {
            sessions.remove(token);
            return None;
        }
        let s = sessions.get_mut(token)?;
        if touch {
            s.last_access = Instant::now();
        }
        Some(s.clone())
    }

    fn delete_session(&self, token: &str) {
        self.sessions.write().unwrap().remove(token);
    }

    fn clear_all(&self) {
        self.sessions.write().unwrap().clear();
        self.failed_attempts.write().unwrap().clear();
    }

    fn record_failed_attempt(&self, key: &str) -> u64 {
        let mut attempts = self.failed_attempts.write().unwrap();
        let now = Instant::now();
        let entry = attempts.entry(key.to_string()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
        lockout_delay_secs(entry.0)
    }

    fn check_rate_limit(&self, key: &str) -> Option<u64> {
        let attempts = self.failed_attempts.read().unwrap();
        if let Some((count, last)) = attempts.get(key) {
            if *count >= PASSWORD_MAX_ATTEMPTS {
                let delay = lockout_delay_secs(*count);
                let elapsed = last.elapsed().as_secs();
                if elapsed < delay {
                    return Some(delay - elapsed);
                }
            }
        }
        None
    }

    fn clear_failed_attempts(&self, key: &str) {
        self.failed_attempts.write().unwrap().remove(key);
    }
}

// Estado compartido por los handlers
#[derive(Clone)]
pub(crate) struct AppState {
    session_store: SessionStore,
    vault_dir: PathBuf,
    auto_lock_secs: u64,
}

impl AppState {
    pub(crate) fn new(vault_dir: PathBuf, auto_lock_secs: u64) -> Self {
        Self {
            session_store: SessionStore::new(),
            vault_dir,
            auto_lock_secs,
        }
    }
}

// ---------- Configuración ----------

#[derive(Serialize, Deserialize, Default, Clone)]
struct Config {
    vault_path: Option<String>,
    default_recursive: Option<bool>,
    default_output: Option<String>,
    show_progress: Option<bool>,
    verbosity: Option<u8>,
    interactive: Option<bool>,
}

fn config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("boveda")
        .join(CONFIG_FILE)
}

fn load_config() -> Config {
    let path = config_path();
    if path.exists() {
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(config) = toml::from_str(&content) {
                return config;
            }
        }
    }
    Config::default()
}

fn save_config(config: &Config) -> Result<()> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(config)?;
    fs::write(path, content)?;
    Ok(())
}

/// Carpeta de la bóveda por defecto: junto al ejecutable (modo portable para el pendrive).
fn default_vault_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(VAULT_DIR_DEFAULT)))
        .unwrap_or_else(|| PathBuf::from(VAULT_DIR_DEFAULT))
}

fn get_vault_path(cli_vault: &Path, config: &Config) -> PathBuf {
    cli_vault
        .to_str()
        .filter(|s| *s != VAULT_DIR_DEFAULT)
        .map(PathBuf::from)
        .or_else(|| config.vault_path.clone().map(PathBuf::from))
        .unwrap_or_else(default_vault_dir)
}

fn verbosity_level(config: &Config) -> u8 {
    config.verbosity.unwrap_or(0)
}

fn should_show_progress(config: &Config) -> bool {
    config.show_progress.unwrap_or(true) && verbosity_level(config) < 2
}

fn is_interactive(config: &Config) -> bool {
    config.interactive.unwrap_or(true)
}

fn print_info(config: &Config, msg: &str) {
    if verbosity_level(config) > 0 {
        println!("{} {}", "\u{2139}".blue(), msg);
    } else {
        println!("{}", msg);
    }
}

fn print_success(_config: &Config, msg: &str) {
    println!("{} {}", "\u{2713}".green(), msg);
}

fn print_warning(_config: &Config, msg: &str) {
    eprintln!("{} {}", "\u{26A0}".yellow(), msg);
}

fn check_password_strength(password: &str, config: &Config) -> Result<()> {
    let result = zxcvbn(password, &[]);
    // Entropía en bits = log2(guesses) = guesses_log10 * log2(10)
    let entropy_bits = result.guesses_log10() * 3.3219280948873626;
    let score = result.score();
    let score_num = score as u8;

    if score_num < 3 {
        print_warning(
            config,
            &format!(
                "Contraseña débil (entropía: {:.1} bits, puntuación: {}/4)",
                entropy_bits, score_num
            ),
        );

        if let Some(feedback) = result.feedback() {
            if let Some(warning) = feedback.warning() {
                print_warning(config, &format!("Advertencia: {:?}", warning));
            }
            for suggestion in feedback.suggestions() {
                print_info(config, &format!("Sugerencia: {:?}", suggestion));
            }
        }
    } else {
        print_success(
            config,
            &format!(
                "Contraseña fuerte (entropía: {:.1} bits, puntuación: {}/4)",
                entropy_bits, score_num
            ),
        );
    }
    Ok(())
}

fn confirm_destructive(config: &Config, action: &str, target: &str) -> Result<bool> {
    if !is_interactive(config) {
        return Ok(true);
    }

    print!("{} {} '{}'? [y/N] ", "\u{26A0}".yellow(), action, target);
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().eq_ignore_ascii_case("y"))
}

fn create_progress_bar(len: u64, msg: &str, config: &Config) -> Option<ProgressBar> {
    if !should_show_progress(config) {
        return None;
    }

    let pb = ProgressBar::new(len);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );
    pb.set_message(msg.to_string());
    Some(pb)
}

// ---------- CLI ----------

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

    #[command(subcommand)]
    cmd: Cmd,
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
    /// Inicia la app de escritorio con interfaz web (puerto aleatorio, abre navegador)
    App {
        /// Tiempo de auto-bloqueo por inactividad en segundos (0 = desactivado)
        #[arg(long, default_value = "300")]
        auto_lock: u64,
        /// Puerto específico (0 = aleatorio)
        #[arg(long, default_value = "0")]
        port: u16,
        /// No abrir navegador automáticamente
        #[arg(long)]
        no_browser: bool,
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

// ---------- Formato de bóveda ----------

#[derive(Serialize, Deserialize)]
struct Meta {
    version: u8,
    salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    wrapped_key: String, // hex(nonce || ciphertext): clave de bóveda cifrada con la clave de Argon2
}

impl Meta {
    fn validate_version(&self) -> Result<()> {
        if self.version != FORMAT_VERSION {
            bail!(
                "Versión de formato no soportada: {} (esperada {})",
                self.version,
                FORMAT_VERSION
            );
        }
        if self.m_cost < ARGON2_MIN_M_COST
            || self.t_cost < ARGON2_MIN_T_COST
            || self.p_cost < ARGON2_MIN_P_COST
        {
            bail!(
                "Parámetros Argon2 por debajo del mínimo seguro (m>={}, t>={}, p>={})",
                ARGON2_MIN_M_COST,
                ARGON2_MIN_T_COST,
                ARGON2_MIN_P_COST
            );
        }
        if self.m_cost > ARGON2_MAX_M_COST
            || self.t_cost > ARGON2_MAX_T_COST
            || self.p_cost > ARGON2_MAX_P_COST
        {
            bail!("Parámetros Argon2 fuera de rango: vault.meta dañado o manipulado");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    name: String,
    blob: String,
    size: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct Index {
    entries: Vec<Entry>,
}

// ---------- utilidades criptográficas ----------

fn kdf(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Key> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| anyhow!("Parámetros Argon2: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|e| anyhow!("Error Argon2: {e}"))?;
    Ok(out)
}

fn subkey(master: &[u8; 32], salt: &[u8], info: &[u8]) -> Result<Key> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .map_err(|e| anyhow!("HKDF expand falló: {e}"))?;
    Ok(out)
}

fn cipher(key: &[u8; 32]) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("Clave inválida: {e}"))
}

/// Cifra de una vez (para datos pequeños). Devuelve nonce || ciphertext.
fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher(key)?
        .encrypt(GenericArray::from_slice(&nonce), plaintext)
        .map_err(|_| anyhow!("Fallo al cifrar"))?;
    let mut out = nonce.to_vec();
    out.extend(ct);
    Ok(out)
}

fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 12 + 16 {
        bail!("Datos demasiado cortos");
    }
    let (nonce, ct) = data.split_at(12);
    cipher(key)?
        .decrypt(GenericArray::from_slice(nonce), ct)
        .map_err(|_| anyhow!("Contraseña incorrecta o datos dañados"))
}

// ---------- E/S ----------

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?; // fsync para durabilidad
    }
    fs::rename(&tmp, path)?;
    // fsync del directorio para que el rename persista (en Windows abrir un directorio
    // con File::open falla, así que solo se hace en Unix)
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

/// Contraseña por variable de entorno: SOLO en builds de test (no en el ejecutable real,
/// porque las variables de entorno las heredan los procesos hijos).
#[cfg(test)]
fn env_password(var: &str) -> Result<Option<Zeroizing<String>>> {
    match std::env::var(var) {
        Ok(p) if p.chars().count() >= MIN_PASS_LEN => Ok(Some(Zeroizing::new(p))),
        Ok(_) => bail!("La contraseña de {var} es demasiado corta (mínimo {MIN_PASS_LEN})"),
        Err(_) => Ok(None),
    }
}

#[cfg(not(test))]
fn env_password(_var: &str) -> Result<Option<Zeroizing<String>>> {
    Ok(None)
}

fn prompt_password(msg: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = env_password("BOVEDA_PASSWORD")? {
        return Ok(p);
    }
    print!("{msg}");
    io::stdout().flush()?;
    Ok(Zeroizing::new(rpassword::read_password()?))
}

fn get_password() -> Result<Zeroizing<String>> {
    // Cachear la contraseña en memoria durante la ejecución
    {
        let guard = VAULT_PASSWORD.lock().unwrap();
        if let Some(pass) = guard.as_ref() {
            return Ok(pass.clone());
        }
    }
    let pass = prompt_password("Contraseña: ")?;
    VAULT_PASSWORD.lock().unwrap().replace(pass.clone());
    Ok(pass)
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_frame(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let n = read_full(r, &mut len)?;
    if n == 0 {
        return Ok(None);
    }
    if n < 4 {
        bail!("Archivo cifrado truncado");
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > CHUNK + 16 {
        bail!("Archivo cifrado corrupto");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).context("Archivo cifrado truncado")?;
    Ok(Some(buf))
}

fn write_frame(w: &mut impl Write, ct: &[u8]) -> Result<()> {
    w.write_all(&(ct.len() as u32).to_le_bytes())?;
    w.write_all(ct)?;
    Ok(())
}

// ---------- Bloqueo de la bóveda (reintenta con backoff) ----------

struct VaultLock {
    _file: File,
    lock_path: PathBuf,
}

impl VaultLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let lock_path = dir.join(LOCK_FILE);
        let mut delay = Duration::from_millis(10);
        let max_delay = Duration::from_millis(500);
        let start = Instant::now();
        let timeout = Duration::from_secs(10);

        loop {
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    let _ = writeln!(file, "{}", std::process::id());
                    return Ok(VaultLock {
                        _file: file,
                        lock_path,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if start.elapsed() >= timeout {
                        bail!(
                            "No se pudo obtener el bloqueo de la bóveda tras 10 s (¿otro proceso la está usando? Si no, borra el archivo .lock)"
                        );
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(max_delay);
                }
                Err(e) => {
                    return Err(e).context("No se pudo crear el archivo de bloqueo");
                }
            }
        }
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        // En Windows el archivo .lock persistiría y bloquearía create_new(): lo borramos.
        let _ = fs::remove_file(&self.lock_path);
    }
}

// ---------- cifrado de archivos (streaming) ----------

fn encrypt_file_with_progress(
    vault_key: &[u8; 32],
    src: &Path,
    dst: &Path,
    pb: Option<&ProgressBar>,
) -> Result<u64> {
    let mut file_salt = [0u8; 32];
    let mut prefix = [0u8; STREAM_PREFIX_BYTES];
    OsRng.fill_bytes(&mut file_salt);
    OsRng.fill_bytes(&mut prefix);
    let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;

    let mut r =
        BufReader::new(File::open(src).with_context(|| format!("No se pudo abrir {src:?}"))?);
    let mut w = BufWriter::new(File::create(dst)?);
    w.write_all(MAGIC)?;
    w.write_all(&file_salt)?;
    w.write_all(&prefix)?;

    let mut enc = Some(EncryptorBE32::from_aead(
        cipher(&fk)?,
        GenericArray::<u8, U7>::from_slice(&prefix[..7]),
    ));
    let mut total = 0u64;
    let mut buf = vec![0u8; CHUNK];
    let mut n = read_full(&mut r, &mut buf)?;
    loop {
        total += n as u64;
        if let Some(pb) = pb {
            pb.inc(n as u64);
        }
        let mut next = vec![0u8; CHUNK];
        let m = if n == CHUNK {
            read_full(&mut r, &mut next)?
        } else {
            0
        };
        if m == 0 {
            let ct = enc
                .take()
                .unwrap()
                .encrypt_last(&buf[..n])
                .map_err(|_| anyhow!("Fallo al cifrar"))?;
            write_frame(&mut w, &ct)?;
            break;
        }
        let ct = enc
            .as_mut()
            .unwrap()
            .encrypt_next(&buf[..n])
            .map_err(|_| anyhow!("Fallo al cifrar"))?;
        write_frame(&mut w, &ct)?;
        buf = next;
        n = m;
    }
    w.flush()?;
    w.get_mut().sync_all()?; // fsync del archivo cifrado
    Ok(total)
}

/// Descifra un blob completo hacia `out`, verificando todos los trozos y el marcador de
/// último trozo (detecta truncado). Devuelve los bytes descifrados.
fn decrypt_stream(vault_key: &[u8; 32], src: &Path, out: &mut impl Write) -> Result<u64> {
    let mut r = BufReader::new(File::open(src).context("Falta el archivo cifrado en la bóveda")?);
    let mut magic = [0u8; 4];
    let mut file_salt = [0u8; 32];
    let mut prefix = [0u8; STREAM_PREFIX_BYTES];
    r.read_exact(&mut magic)
        .context("Archivo cifrado truncado")?;
    if &magic != MAGIC {
        bail!("Formato de archivo desconocido");
    }
    r.read_exact(&mut file_salt)
        .context("Archivo cifrado truncado")?;
    r.read_exact(&mut prefix)
        .context("Archivo cifrado truncado")?;
    let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;

    let mut dec = Some(DecryptorBE32::from_aead(
        cipher(&fk)?,
        GenericArray::<u8, U7>::from_slice(&prefix[..7]),
    ));
    let bad = || anyhow!("Archivo manipulado o dañado");
    let mut total = 0u64;
    let mut cur = read_frame(&mut r)?.ok_or_else(bad)?;
    loop {
        match read_frame(&mut r)? {
            Some(next) => {
                let pt = dec
                    .as_mut()
                    .unwrap()
                    .decrypt_next(cur.as_slice())
                    .map_err(|_| bad())?;
                out.write_all(&pt)?;
                total += pt.len() as u64;
                cur = next;
            }
            None => {
                let pt = dec
                    .take()
                    .unwrap()
                    .decrypt_last(cur.as_slice())
                    .map_err(|_| bad())?;
                out.write_all(&pt)?;
                total += pt.len() as u64;
                break;
            }
        }
    }
    Ok(total)
}

/// Descifra a un archivo temporal `.part` y solo lo renombra al nombre final si TODO el
/// archivo se verificó. Así nunca queda un archivo parcial o sin verificar con el nombre real.
fn decrypt_file(vault_key: &[u8; 32], src: &Path, dst: &Path) -> Result<()> {
    let mut tmp_name = dst.as_os_str().to_owned();
    tmp_name.push(".part");
    let tmp = PathBuf::from(tmp_name);

    let result = (|| -> Result<()> {
        let mut w = BufWriter::new(File::create(&tmp)?);
        decrypt_stream(vault_key, src, &mut w)?;
        w.flush()?;
        Ok(())
    })();

    match result {
        Ok(()) => {
            fs::rename(&tmp, dst)?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// ---------- bóveda ----------

struct Vault {
    dir: PathBuf,
    key: Key,
    index: Index,
    _lock: VaultLock,
}

/// Lee `vault.meta` y desenvuelve la clave de bóveda con la contraseña.
fn read_vault_key(dir: &Path, password: &str) -> Result<Key> {
    let meta: Meta = serde_json::from_slice(
        &fs::read(dir.join("vault.meta")).context("No hay bóveda aquí. Ejecuta 'init' primero.")?,
    )?;
    meta.validate_version()?;
    let salt = hex::decode(&meta.salt)?;
    let wrap_key = kdf(password, &salt, meta.m_cost, meta.t_cost, meta.p_cost)?;
    let wrapped = hex::decode(&meta.wrapped_key)?;
    let raw = Zeroizing::new(open(&wrap_key, &wrapped)?);
    if raw.len() != 32 {
        bail!("Bóveda dañada");
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(key)
}

impl Vault {
    fn index_key(&self) -> Result<Key> {
        subkey(&self.key, b"boveda index", b"index v1")
    }

    fn save_index(&self) -> Result<()> {
        let plain = serde_json::to_vec(&self.index)?;
        let enc = seal(&*self.index_key()?, &plain)?;
        write_atomic(&self.dir.join("index.enc"), &enc)
    }

    /// Abre la bóveda pidiendo (o recordando) la contraseña.
    fn open(dir: &Path) -> Result<Vault> {
        let pass = get_password()?;
        Vault::open_with_password(dir, &pass)
    }

    /// Abre la bóveda con la contraseña dada.
    fn open_with_password(dir: &Path, password: &str) -> Result<Vault> {
        let _lock = VaultLock::acquire(dir)?;
        let key = read_vault_key(dir, password)?;
        let mut v = Vault {
            dir: dir.to_path_buf(),
            key,
            index: Index::default(),
            _lock,
        };
        let enc = fs::read(dir.join("index.enc")).context("Falta index.enc")?;
        v.index = serde_json::from_slice(&open(&*v.index_key()?, &enc)?)?;
        Ok(v)
    }
}

fn list_vault_entries(dir: &Path, password: &str) -> Result<Vec<Entry>> {
    let v = Vault::open_with_password(dir, password)?;
    Ok(v.index.entries)
}

fn new_meta(
    password: &str,
    vault_key: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Meta> {
    let m = m_cost.max(ARGON2_MIN_M_COST);
    let t = t_cost.max(ARGON2_MIN_T_COST);
    let p = p_cost.max(ARGON2_MIN_P_COST);
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let wrap_key = kdf(password, &salt, m, t, p)?;
    Ok(Meta {
        version: FORMAT_VERSION,
        salt: hex::encode(salt),
        m_cost: m,
        t_cost: t,
        p_cost: p,
        wrapped_key: hex::encode(seal(&wrap_key, vault_key)?),
    })
}

fn ask_new_password() -> Result<Zeroizing<String>> {
    if let Some(p) = env_password("BOVEDA_NEW_PASSWORD")? {
        return Ok(p);
    }
    let p1 = prompt_password(&format!(
        "Nueva contraseña (mín. {MIN_PASS_LEN} caracteres, mejor una frase): "
    ))?;
    if p1.chars().count() < MIN_PASS_LEN {
        bail!("Contraseña demasiado corta (mínimo {MIN_PASS_LEN} caracteres).");
    }
    let p2 = prompt_password("Repite la contraseña: ")?;
    if *p1 != *p2 {
        bail!("Las contraseñas no coinciden.");
    }
    Ok(p1)
}

fn cmd_init(dir: &Path, config: &Config, dry_run: bool) -> Result<()> {
    if dir.join("vault.meta").exists() {
        bail!("Ya existe una bóveda en {dir:?}");
    }
    let pass = ask_new_password()?;
    check_password_strength(&pass, config)?;

    if dry_run {
        print_info(
            config,
            &format!("[DRY-RUN] Se crearía bóveda en: {}", dir.display()),
        );
        return Ok(());
    }

    fs::create_dir_all(dir)?;
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    let meta = new_meta(
        &pass,
        &key,
        ARGON2_MIN_M_COST,
        ARGON2_MIN_T_COST,
        ARGON2_MIN_P_COST,
    )?;
    let v = Vault {
        dir: dir.to_path_buf(),
        key,
        index: Index::default(),
        _lock: VaultLock::acquire(dir)?,
    };
    v.save_index()?;
    write_atomic(&dir.join("vault.meta"), &serde_json::to_vec_pretty(&meta)?)?;
    print_success(
        config,
        &format!(
            "Bóveda creada en {}. Si olvidas la contraseña, los datos no se pueden recuperar.",
            dir.display()
        ),
    );
    Ok(())
}

/// Valida que un nombre de archivo no intente path traversal
fn validate_safe_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("Nombre de archivo vacío");
    }
    let path = Path::new(name);
    if path.is_absolute() {
        bail!("El nombre de archivo no puede ser una ruta absoluta: {name}");
    }
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => bail!("Path traversal detectado en nombre: {name}"),
            std::path::Component::CurDir => bail!("Componente '.' no permitido en nombre: {name}"),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                bail!("Ruta absoluta o con unidad no permitida en nombre: {name}")
            }
            std::path::Component::Normal(_) => {}
        }
    }
    Ok(())
}

/// Recopila archivos preservando rutas relativas al directorio base
fn collect_files(paths: &[PathBuf], recursive: bool) -> Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    for p in paths {
        let p = p
            .canonicalize()
            .with_context(|| format!("No se pudo resolver ruta: {p:?}"))?;
        if p.is_file() {
            let name = p
                .file_name()
                .context("Nombre inválido")?
                .to_string_lossy()
                .to_string();
            validate_safe_name(&name)?;
            files.push((name, p));
        } else if p.is_dir() {
            if !recursive {
                bail!("{p:?} es una carpeta. Usa -r para añadir recursivamente.");
            }
            for entry in walkdir::WalkDir::new(&p).into_iter().filter_map(|e| e.ok()) {
                if entry.file_type().is_file() {
                    let abs_path = entry.path().to_path_buf();
                    let rel_path = abs_path
                        .strip_prefix(&p)
                        .context("Error calculando ruta relativa")?
                        .to_string_lossy()
                        .to_string();
                    // Normalizar separadores a '/'
                    let rel_path = rel_path.replace('\\', "/");
                    validate_safe_name(&rel_path)?;
                    files.push((rel_path, abs_path));
                }
            }
        } else {
            bail!("{p:?} no existe");
        }
    }
    Ok(files)
}

fn cmd_add(
    dir: &Path,
    paths: &[PathBuf],
    recursive: bool,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    let files = collect_files(paths, recursive)?;
    if files.is_empty() {
        bail!("No hay archivos para añadir.");
    }

    if dry_run {
        print_info(config, "[DRY-RUN] Se añadirían los siguientes archivos:");
        for (name, path) in &files {
            let size = fs::metadata(path)?.len();
            println!("  {} ({})", name, HumanBytes(size));
        }
        return Ok(());
    }

    let mut v = Vault::open(dir)?;
    let total_size: u64 = files
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    let pb = create_progress_bar(total_size, "Cifrando", config);

    for (name, src_path) in files {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let tmp = dir.join(format!("{blob}.tmp"));
        let size = match encrypt_file_with_progress(&v.key, &src_path, &tmp, pb.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        fs::rename(&tmp, dir.join(&blob))?;

        let old = v.index.entries.iter().find(|e| e.name == name).cloned();
        v.index.entries.retain(|e| e.name != name);
        v.index.entries.push(Entry {
            name: name.clone(),
            blob,
            size,
        });
        v.save_index()?;
        if let Some(o) = old {
            let _ = fs::remove_file(dir.join(o.blob));
        }
        if let Some(pb) = &pb {
            pb.set_message(format!("Cifrado: {}", name));
        } else {
            print_success(config, &format!("Cifrado: {} ({})", name, HumanBytes(size)));
        }
    }

    if let Some(pb) = pb {
        pb.finish_with_message("Completado");
    }
    Ok(())
}

fn cmd_list(dir: &Path, config: &Config) -> Result<()> {
    let pass = get_password()?;
    let entries = list_vault_entries(dir, &pass)?;
    print_info(config, &format!("{} archivo(s):", entries.len()));
    for e in &entries {
        println!("  {}  ({})", e.name, HumanBytes(e.size));
    }
    Ok(())
}

fn cmd_get(
    dir: &Path,
    name: &str,
    out: &Path,
    all: bool,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    let v = Vault::open(dir)?;
    let extract_all = all || name == "all";

    let targets: Vec<Entry> = if extract_all {
        v.index.entries.clone()
    } else {
        vec![v
            .index
            .entries
            .iter()
            .find(|e| e.name == name)
            .cloned()
            .context("Ese archivo no está en la bóveda")?]
    };
    for e in &targets {
        validate_safe_name(&e.name)?;
    }

    if dry_run {
        print_info(config, "[DRY-RUN] Se extraerían los siguientes archivos:");
        for e in &targets {
            println!(
                "  {} ({}) -> {}",
                e.name,
                HumanBytes(e.size),
                out.join(&e.name).display()
            );
        }
        return Ok(());
    }

    fs::create_dir_all(out)?;
    let total_size: u64 = targets.iter().map(|e| e.size).sum();
    let pb = create_progress_bar(total_size, "Descifrando", config);

    for e in &targets {
        let dst = out.join(&e.name);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst.exists() {
            if extract_all {
                print_warning(config, &format!("Saltando {} (ya existe)", e.name));
                continue;
            }
            bail!("{dst:?} ya existe; elige otra carpeta o bórralo.");
        }
        decrypt_file(&v.key, &dir.join(&e.blob), &dst)?;
        if let Some(pb) = &pb {
            pb.inc(e.size);
            pb.set_message(format!("Descifrado: {}", e.name));
        } else {
            print_success(
                config,
                &format!("Descifrado: {} ({})", dst.display(), HumanBytes(e.size)),
            );
        }
    }

    if let Some(pb) = pb {
        pb.finish_with_message("Completado");
    }
    Ok(())
}

fn cmd_rm(dir: &Path, name: &str, config: &Config, dry_run: bool) -> Result<()> {
    let mut v = Vault::open(dir)?;
    let e = v
        .index
        .entries
        .iter()
        .find(|e| e.name == name)
        .cloned()
        .context("Ese archivo no está en la bóveda")?;

    if dry_run {
        print_info(
            config,
            &format!("[DRY-RUN] Se eliminaría: {} ({})", name, HumanBytes(e.size)),
        );
        return Ok(());
    }

    if !confirm_destructive(config, "Eliminar", name)? {
        print_info(config, "Cancelado");
        return Ok(());
    }

    v.index.entries.retain(|x| x.name != name);
    v.save_index()?;
    let _ = fs::remove_file(dir.join(e.blob));
    print_success(
        config,
        &format!("Eliminado: {} ({})", name, HumanBytes(e.size)),
    );
    Ok(())
}

fn cmd_passwd(dir: &Path, config: &Config, dry_run: bool) -> Result<()> {
    let v = Vault::open(dir)?;
    let pass = ask_new_password()?;
    check_password_strength(&pass, config)?;

    if dry_run {
        print_info(
            config,
            "[DRY-RUN] Se cambiaría la contraseña (los datos no se recifran)",
        );
        return Ok(());
    }

    // Misma clave de bóveda y mismos parámetros Argon2: solo se re-envuelve la clave.
    let meta_old: Meta = serde_json::from_slice(&fs::read(dir.join("vault.meta"))?)?;
    let meta = new_meta(
        &pass,
        &v.key,
        meta_old.m_cost,
        meta_old.t_cost,
        meta_old.p_cost,
    )?;
    write_atomic(&dir.join("vault.meta"), &serde_json::to_vec_pretty(&meta)?)?;

    // Limpiar la contraseña recordada para que la siguiente operación use la nueva
    VAULT_PASSWORD.lock().unwrap().take();
    std::env::remove_var("BOVEDA_PASSWORD");
    std::env::remove_var("BOVEDA_NEW_PASSWORD");

    print_success(config, "Contraseña cambiada.");
    Ok(())
}

fn cmd_verify(dir: &Path, config: &Config) -> Result<()> {
    let v = Vault::open(dir)?;
    print_info(
        config,
        &format!("Verificando {} archivo(s)...", v.index.entries.len()),
    );
    let pb = create_progress_bar(v.index.entries.len() as u64, "Verificando", config);

    // Índice sin blobs duplicados
    let mut seen_blobs = std::collections::HashSet::new();
    for e in &v.index.entries {
        if !seen_blobs.insert(&e.blob) {
            bail!("Índice corrupto: blob duplicado {}", e.blob);
        }
    }

    for e in &v.index.entries {
        let blob_path = dir.join(&e.blob);
        if !blob_path.exists() {
            bail!("Falta el blob de {}: {}", e.name, e.blob);
        }
        // Descifra TODO el archivo (descartando la salida) para verificar cada trozo
        let written = decrypt_stream(&v.key, &blob_path, &mut io::sink())
            .with_context(|| format!("{} - fallo de integridad", e.name))?;
        if written != e.size {
            bail!(
                "{} - el tamaño descifrado ({}) no coincide con el del índice ({})",
                e.name,
                written,
                e.size
            );
        }
        if let Some(pb) = &pb {
            pb.inc(1);
            pb.set_message(format!("Verificado: {}", e.name));
        } else {
            print_success(config, &format!("  \u{2713} {}", e.name));
        }
    }

    // Blobs huérfanos (no están en el índice)
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".blob") && !seen_blobs.contains(&name) {
            print_warning(
                config,
                &format!("Blob huérfano detectado (no está en el índice): {}", name),
            );
        }
    }

    if let Some(pb) = pb {
        pb.finish_with_message("Todos los archivos verificados correctamente");
    } else {
        print_success(config, "Todos los archivos verificados correctamente.");
    }
    Ok(())
}

fn main() -> Result<()> {
    // Sin argumentos: ejecutar 'app' (para abrirlo con doble clic en Windows)
    let args: Vec<String> = std::env::args().collect();
    let cli = if args.len() <= 1 {
        Cli::try_parse_from(["boveda", "app"]).unwrap_or_else(|_| Cli::parse())
    } else {
        Cli::parse()
    };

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

    match cli.cmd {
        Cmd::Init => cmd_init(&vault_path, &config, dry_run),
        Cmd::Add { paths, recursive } => cmd_add(&vault_path, &paths, recursive, &config, dry_run),
        Cmd::List => cmd_list(&vault_path, &config),
        Cmd::Get { name, out, all } => cmd_get(&vault_path, &name, &out, all, &config, dry_run),
        Cmd::Rm { name } => cmd_rm(&vault_path, &name, &config, dry_run),
        Cmd::Passwd => cmd_passwd(&vault_path, &config, dry_run),
        Cmd::Verify => cmd_verify(&vault_path, &config),
        Cmd::Config { action } => cmd_config(action, &mut config),
        Cmd::Completions { shell } => cmd_completions(shell),
        #[cfg(feature = "serve")]
        Cmd::App {
            auto_lock,
            port,
            no_browser,
        } => app::cmd_app(&vault_path, auto_lock, port, no_browser, &config, dry_run),
        #[cfg(not(feature = "serve"))]
        Cmd::App { .. } => bail!(
            "El comando 'app' requiere la feature 'serve'. Compila con: cargo build --features serve"
        ),
    }
}

fn cmd_config(action: ConfigAction, config: &mut Config) -> Result<()> {
    match action {
        ConfigAction::Show => {
            let path = config_path();
            println!("Configuración en: {}", path.display());
            println!("{}", toml::to_string_pretty(config)?);
        }
        ConfigAction::SetVault { path } => {
            config.vault_path = Some(path.to_string_lossy().to_string());
            save_config(config)?;
            print_success(
                config,
                &format!("Ruta de bóveda por defecto: {}", path.display()),
            );
        }
        ConfigAction::SetRecursive { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.default_recursive = Some(value);
            save_config(config)?;
            print_success(config, &format!("Recursividad por defecto: {}", value));
        }
        ConfigAction::SetOutput { path } => {
            config.default_output = Some(path.to_string_lossy().to_string());
            save_config(config)?;
            print_success(
                config,
                &format!("Carpeta de salida por defecto: {}", path.display()),
            );
        }
        ConfigAction::SetProgress { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.show_progress = Some(value);
            save_config(config)?;
            print_success(
                config,
                &format!(
                    "Barras de progreso: {}",
                    if value { "activadas" } else { "desactivadas" }
                ),
            );
        }
        ConfigAction::SetVerbosity { level } => {
            config.verbosity = Some(level.min(3));
            save_config(config)?;
            print_success(config, &format!("Nivel de verbosidad: {}", level.min(3)));
        }
        ConfigAction::SetInteractive { value } => {
            let value = value
                .parse::<bool>()
                .context("El valor debe ser 'true' o 'false'")?;
            config.interactive = Some(value);
            save_config(config)?;
            print_success(
                config,
                &format!(
                    "Confirmaciones interactivas: {}",
                    if value { "activadas" } else { "desactivadas" }
                ),
            );
        }
        ConfigAction::Reset => {
            *config = Config::default();
            save_config(config)?;
            print_success(config, "Configuración restablecida a valores por defecto");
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

#[cfg(feature = "serve")]
mod app {
    use super::*;
    use axum::{
        body::Body,
        extract::{Extension, Multipart, Path as AxumPath, State},
        http::{
            header::{self, HeaderMap, HeaderValue, CONTENT_TYPE},
            Method, StatusCode,
        },
        middleware::{self, Next},
        response::{Json, Response},
        routing::{delete, get, post},
        Router,
    };
    use cookie::{time::Duration as CookieDuration, Cookie, SameSite};
    use http::header::HeaderName;
    use mime_guess::from_path;
    use std::net::SocketAddr;
    use tokio::{fs as tokio_fs, io::AsyncReadExt, net::TcpListener, signal};
    use tower_http::trace::TraceLayer;

    // Todo el tráfico llega desde 127.0.0.1: un único contador global de intentos.
    // No se confía en X-Forwarded-For (lo controla quien envía la petición).
    const RATE_KEY: &str = "local";

    // ---------- Tipos de petición/respuesta ----------

    #[derive(Deserialize)]
    struct UnlockRequest {
        password: String,
    }

    #[derive(Serialize)]
    struct UnlockResponse {
        success: bool,
        redirect: Option<String>,
        error: Option<String>,
    }

    #[derive(Serialize)]
    struct ListResponse {
        entries: Vec<Entry>,
    }

    #[derive(Serialize)]
    struct ErrorResponse {
        error: String,
    }

    #[derive(Serialize)]
    struct UploadResponse {
        success: bool,
        entries: Vec<Entry>,
        error: Option<String>,
    }

    #[derive(Serialize)]
    struct SessionStatusResponse {
        locked: bool,
        remaining_secs: Option<u64>,
        auto_lock_secs: u64,
    }

    #[derive(Deserialize)]
    struct DeleteRequest {
        name: String,
    }

    // ---------- Middlewares ----------

    async fn security_headers_middleware(
        request: axum::http::Request<Body>,
        next: Next,
    ) -> Response {
        let mut response = next.run(request).await;
        let headers = response.headers_mut();

        // Las páginas HTML ya traen su propia CSP con nonce; el resto, la más restrictiva.
        if !headers.contains_key("content-security-policy") {
            headers.insert(
                HeaderName::from_static("content-security-policy"),
                HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
            );
        }
        headers.insert(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        );
        headers.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        );
        headers.insert(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
        );
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );

        response
    }

    // Validación de Host (anti DNS-rebinding) y de Origin exacto en peticiones mutantes (anti CSRF)
    async fn host_validation_middleware(
        State(_state): State<AppState>,
        request: axum::http::Request<Body>,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let headers = request.headers();
        let host = headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .ok_or(StatusCode::FORBIDDEN)?;
        if !(host.starts_with("127.0.0.1:") || host.starts_with("localhost:")) {
            return Err(StatusCode::FORBIDDEN);
        }
        if matches!(
            request.method(),
            &Method::POST | &Method::DELETE | &Method::PUT | &Method::PATCH
        ) {
            let origin = headers
                .get("origin")
                .and_then(|o| o.to_str().ok())
                .ok_or(StatusCode::FORBIDDEN)?;
            // Debe ser EXACTAMENTE nuestro origen (mismo host y puerto).
            if origin != format!("http://{host}") {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(next.run(request).await)
    }

    fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
        let prefix = format!("{SESSION_COOKIE_NAME}=");
        headers
            .get("cookie")
            .and_then(|c| c.to_str().ok())
            .and_then(|s| {
                s.split(';').find_map(|p| {
                    p.trim()
                        .strip_prefix(prefix.as_str())
                        .map(|v| v.to_string())
                })
            })
    }

    // Extrae y valida la sesión. Cualquier petición válida renueva la actividad,
    // salvo /api/status (la cuenta atrás de la interfaz no debe mantener la sesión viva).
    async fn extract_session(
        State(state): State<AppState>,
        mut request: axum::http::Request<Body>,
        next: Next,
    ) -> Response {
        if let Some(token) = session_token_from_headers(request.headers()) {
            let touch = request.uri().path() != "/api/status";
            if let Some(session) =
                state
                    .session_store
                    .validate_session(&token, state.auto_lock_secs, touch)
            {
                request.extensions_mut().insert(session);
            }
        }
        next.run(request).await
    }

    async fn require_session(
        State(state): State<AppState>,
        mut request: axum::http::Request<Body>,
        next: Next,
    ) -> Result<Response, StatusCode> {
        match request.extensions_mut().remove::<SessionData>() {
            Some(session) => {
                if session.vault_path != state.vault_dir {
                    return Err(StatusCode::FORBIDDEN);
                }
                request.extensions_mut().insert(session);
                Ok(next.run(request).await)
            }
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }

    // ---------- HTML y respuestas ----------

    const UNLOCK_HTML: &str = include_str!("unlock.html");
    const APP_HTML: &str = include_str!("app.html");

    fn json_response<T: Serialize>(data: &T, status: StatusCode) -> Response {
        let body = serde_json::to_vec(data).unwrap_or_default();
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    // CSP estricta con nonce por respuesta: permite los <script> y <style> de la propia
    // página sin abrir 'unsafe-inline'. (No cubre atributos como onclick="...".)
    fn html_response(html: &str) -> Response {
        let mut n = [0u8; 16];
        OsRng.fill_bytes(&mut n);
        let nonce = hex::encode(n);
        let body = html
            .replace("<script", &format!("<script nonce=\"{nonce}\""))
            .replace("<style", &format!("<style nonce=\"{nonce}\""));
        let csp = format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
             img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'self'"
        );
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header("content-security-policy", csp)
            .body(Body::from(body))
            .unwrap()
    }

    fn error_response(msg: &str, status: StatusCode) -> Response {
        json_response(
            &ErrorResponse {
                error: msg.to_string(),
            },
            status,
        )
    }

    fn content_disposition(name: &str) -> String {
        let ascii: String = name
            .chars()
            .map(|c| {
                if (c.is_ascii_graphic() || c == ' ') && c != '"' && c != '\\' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let encoded: String = name
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
    }

    fn session_cookie(token: String) -> String {
        let mut cookie = Cookie::new(SESSION_COOKIE_NAME, token);
        cookie.set_http_only(true);
        cookie.set_secure(false); // localhost por HTTP
        cookie.set_same_site(SameSite::Strict);
        cookie.set_path("/");
        cookie.set_max_age(CookieDuration::seconds(SESSION_TTL_SECS as i64));
        cookie.to_string()
    }

    fn with_cookie(mut response: Response, cookie: &str) -> Response {
        if let Ok(v) = cookie.parse() {
            response
                .headers_mut()
                .insert(HeaderName::from_static("set-cookie"), v);
        }
        response
    }

    // ---------- Handlers ----------

    async fn get_unlock(State(state): State<AppState>) -> Response {
        if !state.vault_dir.join("vault.meta").exists() {
            return html_response(&UNLOCK_HTML.replace("{{CREATE_VAULT}}", "true"));
        }
        html_response(&UNLOCK_HTML.replace("{{CREATE_VAULT}}", "false"))
    }

    async fn post_unlock(
        State(state): State<AppState>,
        Json(payload): Json<UnlockRequest>,
    ) -> Response {
        let key = RATE_KEY.to_string();

        if let Some(remaining) = state.session_store.check_rate_limit(&key) {
            return error_response(
                &format!(
                    "Demasiados intentos. Intenta de nuevo en {} segundos",
                    remaining
                ),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }

        if !state.vault_dir.join("vault.meta").exists() {
            return error_response("No hay bóveda. Crea una primero.", StatusCode::BAD_REQUEST);
        }

        // Argon2 es pesado: se ejecuta fuera del hilo async para no bloquear el servidor.
        let dir = state.vault_dir.clone();
        let pw = Zeroizing::new(payload.password);
        let vault_key = match tokio::task::spawn_blocking(move || read_vault_key(&dir, &pw)).await {
            Ok(Ok(k)) => k,
            _ => {
                let delay = state.session_store.record_failed_attempt(&key);
                return error_response(
                    &format!(
                        "Contraseña incorrecta. Siguiente intento en {} segundos",
                        delay
                    ),
                    StatusCode::UNAUTHORIZED,
                );
            }
        };

        state.session_store.clear_failed_attempts(&key);
        let token = state
            .session_store
            .create_session(vault_key, state.vault_dir.clone());

        let response = json_response(
            &UnlockResponse {
                success: true,
                redirect: Some("/app".to_string()),
                error: None,
            },
            StatusCode::OK,
        );
        with_cookie(response, &session_cookie(token))
    }

    async fn get_app(
        State(_state): State<AppState>,
        Extension(_session): Extension<SessionData>,
    ) -> Response {
        html_response(APP_HTML)
    }

    async fn get_list(
        State(_state): State<AppState>,
        Extension(session): Extension<SessionData>,
    ) -> Response {
        match list_vault_entries_with_key(&session.vault_path, &session.vault_key) {
            Ok(entries) => json_response(&ListResponse { entries }, StatusCode::OK),
            Err(_) => error_response("Error listando archivos", StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    // Cifra por trozos a medida que llegan los datos (nunca carga el archivo entero).
    pub(crate) struct ChunkWriter {
        w: BufWriter<File>,
        enc: Option<EncryptorBE32<Aes256Gcm>>,
        buf: Vec<u8>,
        total: u64,
    }

    impl ChunkWriter {
        pub(crate) fn create(vault_key: &[u8; 32], dst: &Path) -> Result<Self> {
            let mut file_salt = [0u8; 32];
            let mut prefix = [0u8; STREAM_PREFIX_BYTES];
            OsRng.fill_bytes(&mut file_salt);
            OsRng.fill_bytes(&mut prefix);
            let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;
            let mut w = BufWriter::new(File::create(dst)?);
            w.write_all(MAGIC)?;
            w.write_all(&file_salt)?;
            w.write_all(&prefix)?;
            let enc = EncryptorBE32::from_aead(
                cipher(&fk)?,
                GenericArray::<u8, U7>::from_slice(&prefix[..7]),
            );
            Ok(Self {
                w,
                enc: Some(enc),
                buf: Vec::with_capacity(2 * CHUNK),
                total: 0,
            })
        }

        pub(crate) fn push(&mut self, data: &[u8]) -> Result<()> {
            self.buf.extend_from_slice(data);
            // ">" estricto: siempre queda al menos un trozo para marcarlo como último.
            while self.buf.len() > CHUNK {
                let chunk: Vec<u8> = self.buf.drain(..CHUNK).collect();
                let ct = self
                    .enc
                    .as_mut()
                    .unwrap()
                    .encrypt_next(chunk.as_slice())
                    .map_err(|_| anyhow!("Fallo al cifrar"))?;
                write_frame(&mut self.w, &ct)?;
                self.total += CHUNK as u64;
            }
            Ok(())
        }

        pub(crate) fn finish(mut self) -> Result<u64> {
            let ct = self
                .enc
                .take()
                .unwrap()
                .encrypt_last(self.buf.as_slice())
                .map_err(|_| anyhow!("Fallo al cifrar"))?;
            write_frame(&mut self.w, &ct)?;
            self.total += self.buf.len() as u64;
            self.w.flush()?;
            self.w.get_mut().sync_all()?;
            Ok(self.total)
        }
    }

    async fn post_upload(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
        mut multipart: Multipart,
    ) -> Response {
        loop {
            let mut field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    return error_response(
                        &format!("Subida inválida: {e}"),
                        StatusCode::BAD_REQUEST,
                    )
                }
            };
            let name = match field.file_name() {
                Some(n) => n.to_string(),
                None => continue,
            };
            if let Err(e) = validate_safe_name(&name) {
                return error_response(&format!("Nombre inválido: {e}"), StatusCode::BAD_REQUEST);
            }

            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let blob = format!("{}.blob", hex::encode(id));
            let tmp = state.vault_dir.join(format!("{blob}.tmp"));

            let mut cw = match ChunkWriter::create(&session.vault_key, &tmp) {
                Ok(c) => c,
                Err(e) => {
                    return error_response(
                        &format!("Error cifrando: {e}"),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    )
                }
            };

            let mut total = 0u64;
            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        total += chunk.len() as u64;
                        if total > MAX_UPLOAD_SIZE {
                            drop(cw);
                            let _ = fs::remove_file(&tmp);
                            return error_response(
                                "Archivo demasiado grande (máx 2 GiB)",
                                StatusCode::PAYLOAD_TOO_LARGE,
                            );
                        }
                        if let Err(e) = cw.push(&chunk) {
                            drop(cw);
                            let _ = fs::remove_file(&tmp);
                            return error_response(
                                &format!("Error cifrando: {e}"),
                                StatusCode::INTERNAL_SERVER_ERROR,
                            );
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        drop(cw);
                        let _ = fs::remove_file(&tmp);
                        return error_response(
                            &format!("Subida interrumpida: {e}"),
                            StatusCode::BAD_REQUEST,
                        );
                    }
                }
            }

            let size = match cw.finish() {
                Ok(s) => s,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return error_response(
                        &format!("Error cifrando: {e}"),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    );
                }
            };
            if let Err(e) = fs::rename(&tmp, state.vault_dir.join(&blob)) {
                let _ = fs::remove_file(&tmp);
                return error_response(
                    &format!("Error guardando: {e}"),
                    StatusCode::INTERNAL_SERVER_ERROR,
                );
            }

            let mut v = match Vault::open_with_key(&state.vault_dir, session.vault_key.clone()) {
                Ok(v) => v,
                Err(_) => {
                    return error_response(
                        "Error abriendo bóveda",
                        StatusCode::INTERNAL_SERVER_ERROR,
                    )
                }
            };
            let old = v.index.entries.iter().find(|e| e.name == name).cloned();
            v.index.entries.retain(|e| e.name != name);
            v.index.entries.push(Entry { name, blob, size });
            if let Err(e) = v.save_index() {
                return error_response(
                    &format!("Error guardando índice: {e}"),
                    StatusCode::INTERNAL_SERVER_ERROR,
                );
            }
            if let Some(o) = old {
                let _ = fs::remove_file(state.vault_dir.join(o.blob));
            }
        }

        match list_vault_entries_with_key(&session.vault_path, &session.vault_key) {
            Ok(entries) => json_response(
                &UploadResponse {
                    success: true,
                    entries,
                    error: None,
                },
                StatusCode::OK,
            ),
            Err(_) => error_response("Error recargando lista", StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    async fn get_download(
        State(_state): State<AppState>,
        Extension(session): Extension<SessionData>,
        AxumPath(name): AxumPath<String>,
    ) -> Response {
        let v = match Vault::open_with_key(&session.vault_path, session.vault_key.clone()) {
            Ok(v) => v,
            Err(_) => {
                return error_response("Error abriendo bóveda", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        let entry = match v.index.entries.iter().find(|e| e.name == name) {
            Some(e) => e.clone(),
            None => return error_response("Archivo no encontrado", StatusCode::NOT_FOUND),
        };
        drop(v); // libera el bloqueo antes de empezar a transmitir

        let blob_path = session.vault_path.join(&entry.blob);
        if !blob_path.exists() {
            return error_response("Archivo no encontrado en disco", StatusCode::NOT_FOUND);
        }

        let mut file = match tokio_fs::File::open(&blob_path).await {
            Ok(f) => f,
            Err(_) => {
                return error_response("Error abriendo archivo", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        let mut magic = [0u8; 4];
        let mut file_salt = [0u8; 32];
        let mut prefix = [0u8; STREAM_PREFIX_BYTES];
        if file.read_exact(&mut magic).await.is_err() {
            return error_response("Error leyendo archivo", StatusCode::INTERNAL_SERVER_ERROR);
        }
        if &magic != MAGIC {
            return error_response("Formato inválido", StatusCode::INTERNAL_SERVER_ERROR);
        }
        if file.read_exact(&mut file_salt).await.is_err() {
            return error_response("Error leyendo archivo", StatusCode::INTERNAL_SERVER_ERROR);
        }
        if file.read_exact(&mut prefix).await.is_err() {
            return error_response("Error leyendo archivo", StatusCode::INTERNAL_SERVER_ERROR);
        }

        let fk = match subkey(&session.vault_key, &file_salt, b"boveda file v1") {
            Ok(k) => k,
            Err(_) => {
                return error_response("Error derivando clave", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };
        let aead = match cipher(&fk) {
            Ok(c) => c,
            Err(_) => {
                return error_response("Error creando cifrado", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };
        let mut dec =
            DecryptorBE32::from_aead(aead, GenericArray::<u8, U7>::from_slice(&prefix[..7]));

        // Primer trozo: si falla, devolvemos un error (no un archivo vacío con estado 200).
        let first = match read_frame_async(&mut file).await {
            Ok(Some(c)) => c,
            _ => {
                return error_response(
                    "Archivo cifrado dañado o vacío",
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
        };

        let stream = async_stream::stream! {
            let mut cur = first;
            loop {
                match read_frame_async(&mut file).await {
                    Ok(Some(next)) => {
                        match dec.decrypt_next(cur.as_slice()) {
                            Ok(pt) => yield Ok::<_, std::io::Error>(pt),
                            Err(_) => {
                                yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Decrypt failed"));
                                return;
                            }
                        }
                        cur = next;
                    }
                    Ok(None) => {
                        match dec.decrypt_last(cur.as_slice()) {
                            Ok(pt) => yield Ok(pt),
                            Err(_) => {
                                yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Decrypt failed"));
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        yield Err(std::io::Error::other(e.to_string()));
                        break;
                    }
                }
            }
        };

        let mime = from_path(&entry.name).first_or_octet_stream();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime.as_ref())
            .header(
                header::CONTENT_DISPOSITION,
                content_disposition(&entry.name),
            )
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from_stream(stream))
            .unwrap()
    }

    async fn delete_file(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
        Json(payload): Json<DeleteRequest>,
    ) -> Response {
        let mut v = match Vault::open_with_key(&state.vault_dir, session.vault_key.clone()) {
            Ok(v) => v,
            Err(_) => {
                return error_response("Error abriendo bóveda", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        let entry = match v
            .index
            .entries
            .iter()
            .find(|e| e.name == payload.name)
            .cloned()
        {
            Some(e) => e,
            None => return error_response("Archivo no encontrado", StatusCode::NOT_FOUND),
        };

        v.index.entries.retain(|e| e.name != payload.name);
        if let Err(e) = v.save_index() {
            return error_response(
                &format!("Error guardando índice: {}", e),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
        let _ = fs::remove_file(state.vault_dir.join(&entry.blob));
        let entries = v.index.entries.clone();
        json_response(&ListResponse { entries }, StatusCode::OK)
    }

    async fn post_lock(
        State(state): State<AppState>,
        Extension(_session): Extension<SessionData>,
        headers: HeaderMap,
    ) -> Response {
        if let Some(token) = session_token_from_headers(&headers) {
            state.session_store.delete_session(&token);
        }

        let mut cookie = Cookie::new(SESSION_COOKIE_NAME, "");
        cookie.set_http_only(true);
        cookie.set_secure(false);
        cookie.set_same_site(SameSite::Strict);
        cookie.set_path("/");
        cookie.set_max_age(CookieDuration::seconds(-1));

        let response = json_response(
            &serde_json::json!({ "success": true, "redirect": "/" }),
            StatusCode::OK,
        );
        with_cookie(response, &cookie.to_string())
    }

    async fn get_status(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
    ) -> Response {
        // /api/status no renueva la sesión: last_access es el de la última actividad real.
        let elapsed = session.last_access.elapsed().as_secs();
        let remaining = if state.auto_lock_secs > 0 {
            Some(state.auto_lock_secs.saturating_sub(elapsed))
        } else {
            None
        };

        json_response(
            &SessionStatusResponse {
                locked: false,
                remaining_secs: remaining,
                auto_lock_secs: state.auto_lock_secs,
            },
            StatusCode::OK,
        )
    }

    async fn post_create_vault(
        State(state): State<AppState>,
        Json(payload): Json<UnlockRequest>,
    ) -> Response {
        let pw = Zeroizing::new(payload.password);

        if pw.chars().count() < MIN_PASS_LEN {
            return error_response(
                &format!(
                    "Contraseña demasiado corta (mínimo {} caracteres)",
                    MIN_PASS_LEN
                ),
                StatusCode::BAD_REQUEST,
            );
        }

        let result = zxcvbn(&pw, &[]);
        let entropy_bits = result.guesses_log10() * 3.3219280948873626;
        let score = result.score() as u8;
        if score < 3 {
            return error_response(
                &format!(
                    "Contraseña débil (entropía: {:.1} bits, puntuación: {}/4)",
                    entropy_bits, score
                ),
                StatusCode::BAD_REQUEST,
            );
        }

        if state.vault_dir.join("vault.meta").exists() {
            return error_response(
                "Ya existe una bóveda en esta ubicación",
                StatusCode::CONFLICT,
            );
        }

        if let Err(e) = fs::create_dir_all(&state.vault_dir) {
            return error_response(
                &format!("No se pudo crear la carpeta: {e}"),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }

        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);

        // Argon2 fuera del hilo async
        let pw2 = pw.clone();
        let key2 = key.clone();
        let meta = match tokio::task::spawn_blocking(move || {
            new_meta(
                &pw2,
                &key2,
                ARGON2_MIN_M_COST,
                ARGON2_MIN_T_COST,
                ARGON2_MIN_P_COST,
            )
        })
        .await
        {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => {
                return error_response(
                    &format!("Error creando bóveda: {}", e),
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
            Err(e) => {
                return error_response(
                    &format!("Error creando bóveda: {}", e),
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
        };

        let lock = match VaultLock::acquire(&state.vault_dir) {
            Ok(l) => l,
            Err(e) => return error_response(&format!("{e}"), StatusCode::INTERNAL_SERVER_ERROR),
        };
        let v = Vault {
            dir: state.vault_dir.clone(),
            key: key.clone(),
            index: Index::default(),
            _lock: lock,
        };

        if let Err(e) = v.save_index() {
            return error_response(
                &format!("Error guardando índice: {}", e),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
        let meta_bytes = match serde_json::to_vec_pretty(&meta) {
            Ok(b) => b,
            Err(e) => return error_response(&format!("{e}"), StatusCode::INTERNAL_SERVER_ERROR),
        };
        if let Err(e) = write_atomic(&state.vault_dir.join("vault.meta"), &meta_bytes) {
            return error_response(
                &format!("Error guardando metadatos: {}", e),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
        drop(v);

        let token = state
            .session_store
            .create_session(key, state.vault_dir.clone());

        let response = json_response(
            &UnlockResponse {
                success: true,
                redirect: Some("/app".to_string()),
                error: None,
            },
            StatusCode::OK,
        );
        with_cookie(response, &session_cookie(token))
    }

    // ---------- Auxiliares ----------

    fn list_vault_entries_with_key(dir: &Path, vault_key: &[u8; 32]) -> Result<Vec<Entry>> {
        let index_key = subkey(vault_key, b"boveda index", b"index v1")?;
        let enc = fs::read(dir.join("index.enc")).context("Falta index.enc")?;
        let index: Index = serde_json::from_slice(&open(&index_key, &enc)?)?;
        Ok(index.entries)
    }

    impl Vault {
        fn open_with_key(dir: &Path, vault_key: Key) -> Result<Vault> {
            let _lock = VaultLock::acquire(dir)?;
            let enc = fs::read(dir.join("index.enc")).context("Falta index.enc")?;
            let index_key = subkey(&vault_key, b"boveda index", b"index v1")?;
            let index: Index = serde_json::from_slice(&open(&index_key, &enc)?)?;
            Ok(Vault {
                dir: dir.to_path_buf(),
                key: vault_key,
                index,
                _lock,
            })
        }
    }

    // Lectura asíncrona de un trozo cifrado. EOF limpio (0 bytes) = fin; cualquier otro error
    // (longitud truncada, datos truncados, longitud absurda) es un error.
    async fn read_frame_async(file: &mut tokio_fs::File) -> Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        let mut read = 0;
        while read < 4 {
            let n = file.read(&mut len[read..]).await?;
            if n == 0 {
                break;
            }
            read += n;
        }
        if read == 0 {
            return Ok(None);
        }
        if read < 4 {
            bail!("Archivo cifrado truncado");
        }
        let len = u32::from_le_bytes(len) as usize;
        if len > CHUNK + 16 {
            bail!("Archivo cifrado corrupto");
        }
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)
            .await
            .context("Archivo cifrado truncado")?;
        Ok(Some(buf))
    }

    // ---------- Router y arranque ----------

    pub(crate) fn create_router(state: AppState) -> Router {
        let public_routes = Router::new()
            .route("/", get(get_unlock))
            .route("/unlock", post(post_unlock))
            .route("/create", post(post_create_vault));

        let protected_routes = Router::new()
            .route("/app", get(get_app))
            .route("/api/list", get(get_list))
            .route(
                "/api/upload",
                post(post_upload).layer(axum::extract::DefaultBodyLimit::max(
                    MAX_UPLOAD_SIZE as usize,
                )),
            )
            .route("/api/download/:name", get(get_download))
            .route("/api/delete", delete(delete_file))
            .route("/api/lock", post(post_lock))
            .route("/api/status", get(get_status))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                require_session,
            ));

        Router::new()
            .merge(public_routes)
            .merge(protected_routes)
            .layer(middleware::from_fn_with_state(
                state.clone(),
                extract_session,
            ))
            .layer(middleware::from_fn(security_headers_middleware))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                host_validation_middleware,
            ))
            .layer(TraceLayer::new_for_http())
            .with_state(state)
    }

    fn open_browser(url: &str) {
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("cmd")
                .args(["/c", "start", "", url])
                .spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(url).spawn();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("xdg-open").arg(url).spawn();
        }
    }

    pub(super) fn cmd_app(
        vault_dir: &Path,
        auto_lock_secs: u64,
        port: u16,
        no_browser: bool,
        config: &Config,
        dry_run: bool,
    ) -> Result<()> {
        if dry_run {
            let puerto = if port == 0 {
                "<puerto aleatorio>".to_string()
            } else {
                port.to_string()
            };
            print_info(
                config,
                &format!("[DRY-RUN] App server en http://127.0.0.1:{puerto}"),
            );
            print_info(
                config,
                &format!("[DRY-RUN] Auto-bloqueo: {} segundos", auto_lock_secs),
            );
            return Ok(());
        }

        let state = AppState::new(vault_dir.to_path_buf(), auto_lock_secs);
        let app = create_router(state.clone());

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            // Solo 127.0.0.1. Con puerto 0 el sistema elige uno libre (sin carreras).
            let listener = TcpListener::bind(("127.0.0.1", port))
                .await
                .context("No se pudo abrir el puerto")?;
            let addr = listener.local_addr()?;
            let url = format!("http://{addr}");

            print_success(config, &format!("Bóveda iniciada en {url}"));
            print_info(
                config,
                &format!(
                    "Auto-bloqueo: {} segundos (0 = desactivado)",
                    auto_lock_secs
                ),
            );
            print_info(config, "Presiona Ctrl+C para cerrar y limpiar la memoria.");

            if !no_browser {
                open_browser(&url);
            }

            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal(state.clone()));

            if let Err(e) = server.await {
                eprintln!("Error del servidor: {}", e);
            }

            state.session_store.clear_all();
            VAULT_PASSWORD.lock().unwrap().take();
            println!("\nServidor detenido. Memoria limpiada.");
            Ok::<_, anyhow::Error>(())
        })
    }

    async fn shutdown_signal(state: AppState) {
        let ctrl_c = async {
            signal::ctrl_c().await.ok();
        };

        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut s) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
                s.recv().await;
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }

        state.session_store.clear_all();
    }
} // end mod app

// ---------- TESTS ----------

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::env;
    use tempfile::tempdir;

    fn setup_test_vault() -> (tempfile::TempDir, PathBuf, Zeroizing<String>, Config) {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let pass = Zeroizing::new("testpassword123456".to_string());
        env::set_var("BOVEDA_PASSWORD", pass.as_str());
        env::remove_var("BOVEDA_NEW_PASSWORD");
        VAULT_PASSWORD.lock().unwrap().replace(pass.clone());
        let config = Config {
            interactive: Some(false),   // sin confirmaciones en tests
            show_progress: Some(false), // sin barras de progreso en tests
            ..Default::default()
        };
        (tmp, vault_dir, pass, config)
    }

    fn create_test_file(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// Crea una bóveda vacía "a mano" y devuelve el objeto abierto.
    fn make_vault(vault_dir: &Path) -> Vault {
        fs::create_dir_all(vault_dir).unwrap();
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        let meta = new_meta(
            "testpassword123456",
            &key,
            ARGON2_MIN_M_COST,
            ARGON2_MIN_T_COST,
            ARGON2_MIN_P_COST,
        )
        .unwrap();
        let v = Vault {
            dir: vault_dir.to_path_buf(),
            key,
            index: Index::default(),
            _lock: VaultLock::acquire(vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();
        v
    }

    fn roundtrip(content: &[u8]) {
        let (tmp, vault_dir, _pass, _config) = setup_test_vault();
        let v = make_vault(&vault_dir);

        let src = create_test_file(tmp.path(), "in.bin", content);
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let size = encrypt_file_with_progress(&v.key, &src, &vault_dir.join(&blob), None).unwrap();
        assert_eq!(size, content.len() as u64);

        let dst = tmp.path().join("out.bin");
        decrypt_file(&v.key, &vault_dir.join(&blob), &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), content);
    }

    #[test]
    fn test_kdf_deterministic() {
        let salt = [42u8; 16];
        let k1 = kdf("password123456", &salt, 65536, 3, 1).unwrap();
        let k2 = kdf("password123456", &salt, 65536, 3, 1).unwrap();
        assert_eq!(*k1, *k2);
    }

    #[test]
    fn test_kdf_different_passwords() {
        let salt = [42u8; 16];
        let k1 = kdf("password123456", &salt, 65536, 3, 1).unwrap();
        let k2 = kdf("differentpass123", &salt, 65536, 3, 1).unwrap();
        assert_ne!(*k1, *k2);
    }

    #[test]
    fn test_subkey_deterministic() {
        let master = [7u8; 32];
        let salt = [1u8; 16];
        let k1 = subkey(&master, &salt, b"test info").unwrap();
        let k2 = subkey(&master, &salt, b"test info").unwrap();
        assert_eq!(*k1, *k2);
    }

    #[test]
    fn test_seal_open_roundtrip() {
        let key = [9u8; 32];
        let plaintext = b"hola mundo";
        let sealed = seal(&key, plaintext).unwrap();
        let opened = open(&key, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn test_seal_open_wrong_key_fails() {
        let key1 = [9u8; 32];
        let key2 = [8u8; 32];
        let sealed = seal(&key1, b"hola mundo").unwrap();
        assert!(open(&key2, &sealed).is_err());
    }

    #[test]
    fn test_seal_open_tampered_fails() {
        let key = [9u8; 32];
        let mut sealed = seal(&key, b"hola mundo").unwrap();
        sealed[15] ^= 1;
        assert!(open(&key, &sealed).is_err());
    }

    #[test]
    fn test_validate_safe_name() {
        assert!(validate_safe_name("a.txt").is_ok());
        assert!(validate_safe_name("dir/sub/a.txt").is_ok());
        assert!(validate_safe_name("").is_err());
        assert!(validate_safe_name("../x").is_err());
        assert!(validate_safe_name("a/../../x").is_err());
        assert!(validate_safe_name("./x").is_err());
        assert!(validate_safe_name("/etc/passwd").is_err());
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_empty_file() {
        roundtrip(b"");
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_exact_chunk() {
        roundtrip(&vec![0xABu8; CHUNK]);
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_chunk_plus_one() {
        roundtrip(&vec![0x5Au8; CHUNK + 1]);
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_multiple_chunks() {
        roundtrip(&vec![0xCDu8; CHUNK * 3 + CHUNK / 2]);
    }

    #[test]
    #[serial]
    fn test_full_vault_workflow() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"contenido archivo 1");
        let f2 = create_test_file(tmp.path(), "file2.txt", b"contenido archivo 2 mas largo");
        cmd_add(&vault_dir, &[f1, f2], false, &config, false).unwrap();

        {
            let v = Vault::open(&vault_dir).unwrap();
            assert_eq!(v.index.entries.len(), 2);
        }

        let out_dir = tmp.path().join("out");
        cmd_get(&vault_dir, "file1.txt", &out_dir, false, &config, false).unwrap();
        assert_eq!(
            fs::read(out_dir.join("file1.txt")).unwrap(),
            b"contenido archivo 1"
        );

        cmd_rm(&vault_dir, "file1.txt", &config, false).unwrap();
        let v = Vault::open(&vault_dir).unwrap();
        assert_eq!(v.index.entries.len(), 1);
    }

    #[test]
    #[serial]
    fn test_password_change() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"datos importantes");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        // La contraseña antigua está en caché; la nueva se toma de la variable de entorno
        VAULT_PASSWORD
            .lock()
            .unwrap()
            .replace(Zeroizing::new("testpassword123456".to_string()));
        env::set_var("BOVEDA_PASSWORD", "nuevapassword123456");
        cmd_passwd(&vault_dir, &config, false).unwrap();

        // La contraseña antigua ya no abre la bóveda
        assert!(Vault::open_with_password(&vault_dir, "testpassword123456").is_err());

        // La nueva sí, y los datos siguen intactos
        VAULT_PASSWORD.lock().unwrap().take();
        env::set_var("BOVEDA_PASSWORD", "nuevapassword123456");
        let out_dir = tmp.path().join("out");
        cmd_get(&vault_dir, "file1.txt", &out_dir, false, &config, false).unwrap();
        assert_eq!(
            fs::read(out_dir.join("file1.txt")).unwrap(),
            b"datos importantes"
        );
    }

    #[test]
    #[serial]
    fn test_wrong_password_fails() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"secreto");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        VAULT_PASSWORD.lock().unwrap().take();
        env::set_var("BOVEDA_PASSWORD", "passwordincorrecto123");
        assert!(Vault::open(&vault_dir).is_err());
    }

    #[test]
    #[serial]
    fn test_tampered_blob_detected() {
        let (tmp, vault_dir, _pass, _config) = setup_test_vault();
        let v = make_vault(&vault_dir);

        let f1 = create_test_file(tmp.path(), "file1.txt", b"datos secretos");
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        encrypt_file_with_progress(&v.key, &f1, &vault_dir.join(&blob), None).unwrap();

        // Cabecera = 48 bytes; el byte 60 cae dentro del texto cifrado
        let mut blob_data = fs::read(vault_dir.join(&blob)).unwrap();
        assert!(blob_data.len() > 60);
        blob_data[60] ^= 0xFF;
        fs::write(vault_dir.join(&blob), blob_data).unwrap();

        let dst = tmp.path().join("out.txt");
        assert!(decrypt_file(&v.key, &vault_dir.join(&blob), &dst).is_err());
        // No debe quedar ningún archivo (ni parcial) con datos sin verificar
        assert!(!dst.exists());
        assert!(!tmp.path().join("out.txt.part").exists());
    }

    #[test]
    #[serial]
    fn test_truncated_blob_detected() {
        let (tmp, vault_dir, _pass, _config) = setup_test_vault();
        let v = make_vault(&vault_dir);

        // 3 trozos: al quitar el último, el penúltimo no está marcado como "último"
        let content = vec![0x11u8; CHUNK * 3];
        let f1 = create_test_file(tmp.path(), "big.bin", &content);
        let blob = vault_dir.join("t.blob");
        encrypt_file_with_progress(&v.key, &f1, &blob, None).unwrap();

        let data = fs::read(&blob).unwrap();
        let frame = 4 + CHUNK + 16;
        // Cabecera (48) + 2 trozos completos: se corta justo en el límite de un trozo
        fs::write(&blob, &data[..48 + 2 * frame]).unwrap();

        let dst = tmp.path().join("out.bin");
        assert!(decrypt_file(&v.key, &blob, &dst).is_err());
        assert!(!dst.exists());
    }

    #[test]
    #[serial]
    fn test_verify_command() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"verificar esto");
        let f2 = create_test_file(tmp.path(), "file2.txt", b"y esto tambien");
        cmd_add(&vault_dir, &[f1, f2], false, &config, false).unwrap();

        cmd_verify(&vault_dir, &config).unwrap();
    }

    #[test]
    #[serial]
    fn test_verify_detects_tampering() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let blob = {
            let v = Vault::open(&vault_dir).unwrap();
            v.index.entries[0].blob.clone()
        };
        let p = vault_dir.join(&blob);
        let mut data = fs::read(&p).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0x01; // un solo bit en la etiqueta de autenticación
        fs::write(&p, data).unwrap();

        assert!(cmd_verify(&vault_dir, &config).is_err());
    }

    #[test]
    #[serial]
    fn test_init_twice_fails() {
        let (_tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();
        assert!(cmd_init(&vault_dir, &config, false).is_err());
    }

    #[test]
    #[serial]
    fn test_add_nonexistent_fails() {
        let (_tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let result = cmd_add(
            &vault_dir,
            &[PathBuf::from("noexiste.txt")],
            false,
            &config,
            false,
        );
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_get_nonexistent_fails() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let out_dir = tmp.path().join("out");
        let result = cmd_get(&vault_dir, "noexiste.txt", &out_dir, false, &config, false);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_rm_nonexistent_fails() {
        let (_tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        assert!(cmd_rm(&vault_dir, "noexiste.txt", &config, false).is_err());
    }

    #[test]
    #[serial]
    fn test_short_password_rejected() {
        let (_tmp, vault_dir, _pass, config) = setup_test_vault();
        VAULT_PASSWORD.lock().unwrap().take();
        env::set_var("BOVEDA_PASSWORD", "corta");

        assert!(cmd_init(&vault_dir, &config, false).is_err());
    }

    #[test]
    fn test_lockout_delay_secs_basic() {
        assert_eq!(lockout_delay_secs(1), 1);
        assert_eq!(lockout_delay_secs(2), 2);
        assert_eq!(lockout_delay_secs(3), 4);
        assert_eq!(lockout_delay_secs(4), 8);
        assert_eq!(lockout_delay_secs(5), 16);
        assert_eq!(lockout_delay_secs(6), 32);
        // 2^6 = 64, con tope en 60
        assert_eq!(lockout_delay_secs(7), 60);
        assert_eq!(lockout_delay_secs(1000), 60);
        assert_eq!(lockout_delay_secs(u32::MAX), 60);
    }

    #[test]
    fn test_lockout_delay_secs_monotonic() {
        let mut prev = 0u64;
        for i in 1..=20 {
            let d = lockout_delay_secs(i);
            assert!(d >= prev, "delay({i}) = {d} < {prev}");
            prev = d;
        }
        for i in 7..=100 {
            assert_eq!(lockout_delay_secs(i), 60, "delay({i}) should be 60");
        }
    }

    #[test]
    fn test_rate_limit_reset_on_success() {
        let store = SessionStore::new();
        let key = "local";

        for _ in 0..5 {
            store.record_failed_attempt(key);
        }
        assert!(
            store.check_rate_limit(key).is_some(),
            "debería estar limitado tras 5 fallos"
        );

        store.clear_failed_attempts(key);
        assert!(
            store.check_rate_limit(key).is_none(),
            "no debería estar limitado tras un acierto"
        );
    }

    #[test]
    #[serial]
    fn test_add_directory_recursive() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        // Estructura de carpetas FUERA de la bóveda
        let src_dir = tmp.path().join("source_files");
        let subdir = src_dir.join("subdir");
        fs::create_dir_all(&subdir).unwrap();
        create_test_file(&src_dir, "root.txt", b"en raiz");
        create_test_file(&subdir, "nested.txt", b"anidado");
        let subsub = subdir.join("deep");
        fs::create_dir_all(&subsub).unwrap();
        create_test_file(&subsub, "deep.txt", b"profundo");

        // Sin -r debe fallar
        let result = cmd_add(
            &vault_dir,
            std::slice::from_ref(&src_dir),
            false,
            &config,
            false,
        );
        assert!(result.is_err());

        // Con -r
        cmd_add(&vault_dir, &[src_dir], true, &config, false).unwrap();

        let v = Vault::open(&vault_dir).unwrap();
        assert_eq!(v.index.entries.len(), 3);

        // Las rutas relativas se conservan al extraer
        drop(v);
        let out_dir = tmp.path().join("out_tree");
        cmd_get(&vault_dir, "all", &out_dir, true, &config, false).unwrap();
        assert_eq!(fs::read(out_dir.join("root.txt")).unwrap(), b"en raiz");
        assert_eq!(
            fs::read(out_dir.join("subdir/nested.txt")).unwrap(),
            b"anidado"
        );
        assert_eq!(
            fs::read(out_dir.join("subdir/deep/deep.txt")).unwrap(),
            b"profundo"
        );
    }

    #[test]
    #[serial]
    fn test_get_all() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "a.txt", b"uno");
        let f2 = create_test_file(tmp.path(), "b.txt", b"dos");
        cmd_add(&vault_dir, &[f1, f2], false, &config, false).unwrap();

        let out_dir = tmp.path().join("out_all");
        cmd_get(&vault_dir, "all", &out_dir, true, &config, false).unwrap();

        assert_eq!(fs::read(out_dir.join("a.txt")).unwrap(), b"uno");
        assert_eq!(fs::read(out_dir.join("b.txt")).unwrap(), b"dos");
    }

    #[test]
    #[serial]
    fn test_overwrite_protection_on_get() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file.txt", b"original");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("file.txt"), b"existente").unwrap();

        let result = cmd_get(&vault_dir, "file.txt", &out_dir, false, &config, false);
        assert!(result.is_err());
        // El archivo existente no se ha tocado
        assert_eq!(fs::read(out_dir.join("file.txt")).unwrap(), b"existente");
    }
}

// Tests de integración de la app web (requieren la feature "serve")
#[cfg(all(test, feature = "serve"))]
mod app_integration_tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use reqwest::Client;
    use serial_test::serial;
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    async fn create_test_server(
        vault_dir: PathBuf,
        auto_lock_secs: u64,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let state = crate::AppState::new(vault_dir, auto_lock_secs);
        let app = crate::app::create_router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);

        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        (url, handle)
    }

    fn create_test_vault_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(&vault_dir).unwrap();

        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        let meta = new_meta(
            "testpassword123456",
            &key,
            ARGON2_MIN_M_COST,
            ARGON2_MIN_T_COST,
            ARGON2_MIN_P_COST,
        )
        .unwrap();

        let v = Vault {
            dir: vault_dir.clone(),
            key: key.clone(),
            index: Index::default(),
            _lock: VaultLock::acquire(&vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        (tmp, vault_dir)
    }

    fn extract_host_origin(url: &str) -> (String, String) {
        let url = url.strip_prefix("http://").unwrap_or(url);
        let host = url.split('/').next().unwrap_or(url);
        let origin = format!("http://{}", host);
        (host.to_string(), origin)
    }

    async fn unlock_and_get_cookie(client: &Client, url: &str, password: &str) -> String {
        let (host, origin) = extract_host_origin(url);
        let res = client
            .post(format!("{}/unlock", url))
            .header("Host", &host)
            .header("Origin", &origin)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);

        let mut session_cookie = String::new();
        for cookie in res.headers().get_all("set-cookie") {
            let cookie_str = cookie.to_str().unwrap();
            if cookie_str.starts_with("boveda_session=") {
                session_cookie = cookie_str.split(';').next().unwrap().to_string();
                break;
            }
        }
        assert!(!session_cookie.is_empty(), "No session cookie found");
        session_cookie
    }

    fn authed_req(
        client: &Client,
        method: reqwest::Method,
        url: &str,
        cookie: &str,
    ) -> reqwest::RequestBuilder {
        let (host, origin) = extract_host_origin(url);
        let is_mutating = matches!(
            method,
            reqwest::Method::POST
                | reqwest::Method::DELETE
                | reqwest::Method::PUT
                | reqwest::Method::PATCH
        );
        let mut req = client
            .request(method, url)
            .header("Host", &host)
            .header("Cookie", cookie);
        if is_mutating {
            req = req.header("Origin", &origin);
        }
        req
    }

    async fn status_of(client: &Client, url: &str, path: &str, cookie: &str) -> StatusCode {
        authed_req(
            client,
            reqwest::Method::GET,
            &format!("{url}{path}"),
            cookie,
        )
        .send()
        .await
        .unwrap()
        .status()
    }

    #[test]
    fn test_chunkwriter_roundtrip_sizes() {
        let tmp = tempfile::tempdir().unwrap();
        let key = [5u8; 32];
        for len in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7] {
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let blob = tmp.path().join(format!("b{len}.blob"));
            let mut cw = crate::app::ChunkWriter::create(&key, &blob).unwrap();
            // Se empuja en trozos irregulares, como llegaría por red
            for piece in content.chunks(10_000) {
                cw.push(piece).unwrap();
            }
            let size = cw.finish().unwrap();
            assert_eq!(size, len as u64);

            let out = tmp.path().join(format!("o{len}.bin"));
            decrypt_file(&key, &blob, &out).unwrap();
            assert_eq!(fs::read(&out).unwrap(), content, "falla con len={len}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_401_without_session() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();
        let (host, origin) = extract_host_origin(&url);

        for path in ["/api/list", "/api/status", "/app"] {
            let res = client
                .get(format!("{}{}", url, path))
                .header("Host", &host)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{path}");
        }

        let res = client
            .post(format!("{}/api/lock", url))
            .header("Host", &host)
            .header("Origin", &origin)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[serial]
    async fn test_403_fake_host_origin() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let state = crate::AppState::new(vault_dir, 0);
        let app = crate::app::create_router(state);

        // Host falso
        let req = Request::builder()
            .method("GET")
            .uri("/api/list")
            .header("Host", "evil.com")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Origin falso en POST
        let req = Request::builder()
            .method("POST")
            .uri("/api/lock")
            .header("Host", "127.0.0.1:8080")
            .header("Origin", "http://evil.com")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Origin de localhost pero con OTRO puerto: también debe rechazarse
        let req = Request::builder()
            .method("POST")
            .uri("/api/lock")
            .header("Host", "127.0.0.1:8080")
            .header("Origin", "http://127.0.0.1:9999")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // POST sin Origin
        let req = Request::builder()
            .method("POST")
            .uri("/api/lock")
            .header("Host", "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    #[serial]
    async fn test_upload_list_download_delete_roundtrip() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();

        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        let file_content = b"Hello, encrypted world!";
        let part = reqwest::multipart::Part::bytes(file_content.to_vec())
            .file_name("test.txt")
            .mime_str("text/plain")
            .unwrap();
        let form = reqwest::multipart::Form::new().part("file", part);

        let res = authed_req(
            &client,
            reqwest::Method::POST,
            &format!("{}/api/upload", url),
            &cookie,
        )
        .multipart(form)
        .send()
        .await
        .unwrap();

        assert_eq!(res.status(), StatusCode::OK);
        let upload_res: serde_json::Value = res.json().await.unwrap();
        assert!(upload_res["success"].as_bool().unwrap());
        assert_eq!(upload_res["entries"].as_array().unwrap().len(), 1);

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let list_res: serde_json::Value = res.json().await.unwrap();
        assert_eq!(list_res["entries"].as_array().unwrap().len(), 1);
        assert_eq!(list_res["entries"][0]["name"], "test.txt");

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/download/test.txt", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let downloaded = res.bytes().await.unwrap();
        assert_eq!(&downloaded[..], file_content);

        let res = authed_req(
            &client,
            reqwest::Method::DELETE,
            &format!("{}/api/delete", url),
            &cookie,
        )
        .json(&serde_json::json!({ "name": "test.txt" }))
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let delete_res: serde_json::Value = res.json().await.unwrap();
        assert_eq!(delete_res["entries"].as_array().unwrap().len(), 0);

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let list_res: serde_json::Value = res.json().await.unwrap();
        assert_eq!(list_res["entries"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial]
    async fn test_upload_large_file_roundtrip() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // 5 MB: supera el límite por defecto de 2 MB de axum y ocupa varios trozos
        let content: Vec<u8> = (0..5 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let part = reqwest::multipart::Part::bytes(content.clone()).file_name("grande.bin");
        let form = reqwest::multipart::Form::new().part("file", part);

        let res = authed_req(
            &client,
            reqwest::Method::POST,
            &format!("{}/api/upload", url),
            &cookie,
        )
        .multipart(form)
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/download/grande.bin", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(&res.bytes().await.unwrap()[..], &content[..]);
    }

    #[tokio::test]
    #[serial]
    async fn test_session_expiry() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 1).await; // auto-lock 1 s
        let client = Client::new();
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        assert_eq!(
            status_of(&client, &url, "/api/list", &cookie).await,
            StatusCode::OK
        );

        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(
            status_of(&client, &url, "/api/list", &cookie).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_session_renewed_by_activity() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 3).await; // auto-lock 3 s
        let client = Client::new();
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // Accesos cada 2 s durante 8 s (más que el auto-lock): la sesión NO debe caducar
        for i in 0..4 {
            assert_eq!(
                status_of(&client, &url, "/api/list", &cookie).await,
                StatusCode::OK,
                "el acceso {i} debería seguir autorizado"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }

        // 4 s sin actividad (> 3 s): ahora sí debe caducar
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            status_of(&client, &url, "/api/list", &cookie).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_status_polling_does_not_renew_session() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 2).await; // auto-lock 2 s
        let client = Client::new();
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        assert_eq!(
            status_of(&client, &url, "/api/status", &cookie).await,
            StatusCode::OK
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            status_of(&client, &url, "/api/status", &cookie).await,
            StatusCode::OK
        );
        tokio::time::sleep(Duration::from_millis(1000)).await;

        // Han pasado 2,5 s sin actividad real: las consultas de /api/status no cuentan
        assert_eq!(
            status_of(&client, &url, "/api/list", &cookie).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_rate_limit_not_bypassed_by_forwarded_for() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();
        let (host, origin) = extract_host_origin(&url);

        for i in 0..5 {
            let res = client
                .post(format!("{}/unlock", url))
                .header("Host", &host)
                .header("Origin", &origin)
                .header("X-Forwarded-For", format!("10.0.0.{i}"))
                .json(&serde_json::json!({ "password": "incorrecta-incorrecta" }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }

        // Sexto intento con OTRA IP falsa (y la contraseña correcta): sigue bloqueado
        let res = client
            .post(format!("{}/unlock", url))
            .header("Host", &host)
            .header("Origin", &origin)
            .header("X-Forwarded-For", "10.0.0.99")
            .json(&serde_json::json!({ "password": "testpassword123456" }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    #[serial]
    async fn test_csp_nonce_and_no_inline_handlers() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let (host, _) = extract_host_origin(&url);

        let res = Client::new()
            .get(format!("{}/", url))
            .header("Host", &host)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("'nonce-"));
        assert!(!csp.contains("unsafe-inline"));

        let body = res.text().await.unwrap();
        assert_eq!(
            body.matches("<script").count(),
            body.matches("<script nonce=\"").count()
        );
        assert_eq!(
            body.matches("<style").count(),
            body.matches("<style nonce=\"").count()
        );
        // Los atributos en línea (onclick="...") NO los cubre el nonce y la CSP los bloquea:
        // si este test falla, pasa esos manejadores a addEventListener dentro del <script>.
        for attr in [
            " onclick=",
            " onsubmit=",
            " onchange=",
            " oninput=",
            " onkeydown=",
        ] {
            assert!(
                !body.contains(attr),
                "atributo en línea bloqueado por la CSP:{attr}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_lock_endpoint() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        let res = authed_req(
            &client,
            reqwest::Method::POST,
            &format!("{}/api/lock", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let lock_res: serde_json::Value = res.json().await.unwrap();
        assert!(lock_res["success"].as_bool().unwrap());

        // Tras bloquear, la sesión ya no sirve
        assert_eq!(
            status_of(&client, &url, "/api/list", &cookie).await,
            StatusCode::UNAUTHORIZED
        );
    }
}
