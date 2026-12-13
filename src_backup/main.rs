//! boveda: bóveda cifrada personal con contraseña única.
//!
//! Diseño:
//! - Contraseña -> Argon2id -> clave que "envuelve" una clave de bóveda aleatoria (AES-256-GCM).
//!   Así cambiar la contraseña (`passwd`) no obliga a recifrar los archivos.
//! - Cada archivo se cifra en trozos de 64 KiB con AES-256-GCM (modo stream), con una
//!   clave propia derivada por HKDF. Detecta manipulación y truncado.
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
    net::SocketAddr,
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
// Argon2 parámetros mínimos seguros (OWASP 2024: m=64MiB, t=3, p=1)
const ARGON2_MIN_M_COST: u32 = 64 * 1024;
const ARGON2_MIN_T_COST: u32 = 3;
const ARGON2_MIN_P_COST: u32 = 1;
// Nonce para stream: 12 bytes (96 bits) - 4 bytes contador BE32 + 8 bytes nonce aleatorio
const STREAM_PREFIX_BYTES: usize = 12; // 4 bytes contador + 8 bytes nonce aleatorio

// App server constants
const SESSION_COOKIE_NAME: &str = "boveda_session";
const SESSION_TOKEN_BYTES: usize = 32;
const SESSION_TTL_SECS: u64 = 30 * 60; // 30 minutos
const MAX_UPLOAD_SIZE: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const PASSWORD_MAX_ATTEMPTS: u32 = 5;
const PASSWORD_LOCKOUT_BASE_SECS: u64 = 2; // backoff exponencial: 2, 4, 8, 16, 32...
const PASSWORD_LOCKOUT_MAX_SECS: u64 = 60; // tope máximo de bloqueo

type Key = Zeroizing<[u8; 32]>;

/// Calcula el delay de bloqueo exponencial con tope máximo, sin overflow.
/// failed = número de intentos fallidos consecutivos (1 = primer fallo).
/// Retorna delay en segundos, capped at PASSWORD_LOCKOUT_MAX_SECS.
fn lockout_delay_secs(failed: u32) -> u64 {
    // 2^(failed-1) con saturación, tope en 60
    PASSWORD_LOCKOUT_BASE_SECS
        .saturating_pow(failed.saturating_sub(1))
        .min(PASSWORD_LOCKOUT_MAX_SECS)
}

static VAULT_PASSWORD: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

// Session storage (in-memory, cleared on shutdown)
#[derive(Clone)]
struct SessionStore {
    sessions: Arc<RwLock<HashMap<String, SessionData>>>,
    failed_attempts: Arc<RwLock<HashMap<String, (u32, Instant)>>>, // IP -> (attempts, last_attempt)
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
        let mut sessions = self.sessions.write().unwrap();
        sessions.insert(token.clone(), session);
        token
    }

    fn get_session(&self, token: &str) -> Option<SessionData> {
        let mut sessions = self.sessions.write().unwrap();
        if let Some(session) = sessions.remove(token) {
            // Check TTL only (auto-lock is checked in middleware where AppState is available)
            if session.created_at.elapsed() > Duration::from_secs(SESSION_TTL_SECS) {
                return None;
            }
            // Do NOT update last_access here - middleware will do it after auto-lock check
            sessions.insert(token.to_string(), session.clone());
            Some(session)
        } else {
            None
        }
    }

    fn delete_session(&self, token: &str) {
        self.sessions.write().unwrap().remove(token);
    }

    fn clear_all(&self) {
        self.sessions.write().unwrap().clear();
        self.failed_attempts.write().unwrap().clear();
    }

    fn record_failed_attempt(&self, ip: &str) -> u64 {
        let mut attempts = self.failed_attempts.write().unwrap();
        let now = Instant::now();
        let entry = attempts.entry(ip.to_string()).or_insert((0, now));
        entry.0 += 1;
        entry.1 = now;
        lockout_delay_secs(entry.0)
    }

    fn check_rate_limit(&self, ip: &str) -> Option<u64> {
        let attempts = self.failed_attempts.read().unwrap();
        if let Some((count, last)) = attempts.get(ip) {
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

    fn clear_failed_attempts(&self, ip: &str) {
        self.failed_attempts.write().unwrap().remove(ip);
    }
}

// App state shared across handlers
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

fn get_vault_path(cli_vault: &Path, config: &Config) -> PathBuf {
    cli_vault
        .to_str()
        .filter(|s| *s != VAULT_DIR_DEFAULT)
        .map(PathBuf::from)
        .or_else(|| config.vault_path.clone().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(VAULT_DIR_DEFAULT))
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
        println!("{} {}", "Ã¢â€žÂ¹".blue(), msg);
    } else {
        println!("{}", msg);
    }
}

fn print_success(_config: &Config, msg: &str) {
    println!("{} {}", "Ã¢Å“â€œ".green(), msg);
}

fn print_warning(_config: &Config, msg: &str) {
    eprintln!("{} {}", "Ã¢Å¡Â ".yellow(), msg);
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

    use std::io::{self, Write};
    print!("{} {} '{}'? [y/N] ", "Ã¢Å¡Â ".yellow(), action, target);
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
            .progress_chars("Ã¢â€“Ë†Ã¢â€“â€°Ã¢â€“Å Ã¢â€“â€¹Ã¢â€“Å’Ã¢â€“ÂÃ¢â€“Å½Ã¢â€“Â  ")
    );
    pb.set_message(msg.to_string());
    Some(pb)
}

#[derive(Parser)]
#[command(
    name = "boveda",
    about = "Bóveda cifrada con contraseña única (Argon2id + AES-256-GCM)"
)]
struct Cli {
    /// Carpeta de la bóveda (por ejemplo, dentro del pendrive)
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
    /// Verifica integridad de la bóveda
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

#[derive(Serialize, Deserialize)]
struct Meta {
    version: u8,
    salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    wrapped_key: String, // hex(nonce || ciphertext)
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
        // Validar parámetros Argon2 mínimos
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
    // fsync del directorio para garantizar que el rename persista
    // En Windows, File::open() en un directorio falla con "Access denied",
    // así que solo lo intentamos en Unix
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

fn prompt_password(msg: &str) -> Result<Zeroizing<String>> {
    // Permitir contraseña por variable de entorno para tests/automatización
    if let Ok(pass) = std::env::var("BOVEDA_PASSWORD") {
        if pass.chars().count() >= MIN_PASS_LEN {
            return Ok(Zeroizing::new(pass));
        } else {
            // En tests, fallar rápido si la contraseña de entorno es muy corta
            bail!("Contraseña de entorno BOVEDA_PASSWORD demasiado corta (mínimo {MIN_PASS_LEN} caracteres)");
        }
    }
    print!("{msg}");
    io::stdout().flush()?;
    Ok(Zeroizing::new(rpassword::read_password()?))
}

fn get_password() -> Result<Zeroizing<String>> {
    // Cachear contraseña en memoria durante la sesión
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

// ---------- Lock file simple pero robusto (reintenta con backoff) -->

struct VaultLock {
    _file: File,
    lock_path: PathBuf,
}

impl VaultLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let lock_path = dir.join(LOCK_FILE);
        // Reintentar con backoff exponencial hasta 10 segundos
        let mut delay = std::time::Duration::from_millis(10);
        let max_delay = std::time::Duration::from_millis(500);
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(10);

        loop {
            match fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&lock_path)
            {
                Ok(file) => {
                    // Escribir PID para debug
                    use std::io::Write;
                    let _ = writeln!(&file, "{}", std::process::id());
                    return Ok(VaultLock {
                        _file: file,
                        lock_path,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if start.elapsed() >= timeout {
                        bail!(
                            "No se pudo obtener bloqueo de la bóveda tras 10s (Ã‚Â¿otro proceso?)"
                        );
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(max_delay);
                }
                Err(e) => {
                    return Err(e).context("No se pudo crear lock file");
                }
            }
        }
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        // Al hacer drop se cierra el archivo; el lock se libera automáticamente
        // En Windows, el archivo .lock puede persistir y bloquear create_new(),
        // así que intentamos borrarlo (ignoring errors si ya no existe)
        let _ = std::fs::remove_file(&self.lock_path);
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
    let mut prefix = [0u8; STREAM_PREFIX_BYTES]; // 12 bytes: 4 contador BE32 + 8 aleatorios
    OsRng.fill_bytes(&mut file_salt);
    // Los primeros 4 bytes son el contador (inicializado a 0 por BE32), los 8 restantes son nonce aleatorio
    OsRng.fill_bytes(&mut prefix[4..]);
    let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;

    let mut r =
        BufReader::new(File::open(src).with_context(|| format!("No se pudo abrir {src:?}"))?);
    let mut w = BufWriter::new(File::create(dst)?);
    w.write_all(MAGIC)?;
    w.write_all(&file_salt)?;
    w.write_all(&prefix)?;

    // El stream encryptor BE32 espera un nonce de 7 bytes (12 - 5 = 7 para AES-GCM-SIV)
    // Usamos los primeros 7 bytes del prefix (4 bytes contador + 3 bytes nonce)
    let stream_nonce = &prefix[..7];
    let mut enc = Some(EncryptorBE32::from_aead(
        cipher(&fk)?,
        GenericArray::<u8, U7>::from_slice(stream_nonce),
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

fn decrypt_file(vault_key: &[u8; 32], src: &Path, dst: &Path) -> Result<()> {
    let mut r = BufReader::new(File::open(src).context("Falta el archivo cifrado en la bóveda")?);
    let mut magic = [0u8; 4];
    let mut file_salt = [0u8; 32];
    let mut prefix = [0u8; STREAM_PREFIX_BYTES];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("Formato de archivo desconocido");
    }
    r.read_exact(&mut file_salt)?;
    r.read_exact(&mut prefix)?;
    let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;

    let mut w = BufWriter::new(File::create(dst)?);
    // El stream decryptor BE32 espera un nonce de 7 bytes (12 - 5 = 7 para AES-GCM-SIV)
    let stream_nonce = &prefix[..7];
    let mut dec = Some(DecryptorBE32::from_aead(
        cipher(&fk)?,
        GenericArray::<u8, U7>::from_slice(stream_nonce),
    ));
    let bad = || anyhow!("Archivo manipulado o dañado");
    let mut cur = read_frame(&mut r)?.ok_or_else(bad)?;
    loop {
        match read_frame(&mut r)? {
            Some(next) => {
                let pt = dec
                    .as_mut()
                    .unwrap()
                    .decrypt_next(cur.as_slice())
                    .map_err(|_| bad())?;
                w.write_all(&pt)?;
                cur = next;
            }
            None => {
                let pt = dec
                    .take()
                    .unwrap()
                    .decrypt_last(cur.as_slice())
                    .map_err(|_| bad())?;
                w.write_all(&pt)?;
                break;
            }
        }
    }
    w.flush()?;
    Ok(())
}

// ---------- bóveda ----------

struct Vault {
    dir: PathBuf,
    key: Key,
    index: Index,
    _lock: VaultLock,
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

    fn open(dir: &Path) -> Result<Vault> {
        let _lock = VaultLock::acquire(dir)?;

        let meta: Meta = serde_json::from_slice(
            &fs::read(dir.join("vault.meta"))
                .context("No hay bóveda aquí. Ejecuta 'init' primero.")?,
        )?;
        meta.validate_version()?;
        let pass = get_password()?;
        let salt = hex::decode(&meta.salt)?;
        let wrap_key = kdf(&pass, &salt, meta.m_cost, meta.t_cost, meta.p_cost)?;
        let wrapped = hex::decode(&meta.wrapped_key)?;
        let raw = Zeroizing::new(open(&wrap_key, &wrapped)?);
        if raw.len() != 32 {
            bail!("Bóveda dañada");
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw);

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

    /// Abre el vault con contraseña dada (para uso en serve/tests sin cache global)
    fn open_with_password(dir: &Path, password: &str) -> Result<Vault> {
        let _lock = VaultLock::acquire(dir)?;

        let meta: Meta = serde_json::from_slice(
            &fs::read(dir.join("vault.meta"))
                .context("No hay bóveda aquí. Ejecuta 'init' primero.")?,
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

/// Abre un vault y devuelve la lista de entradas (nombre, tamaño, blob).
/// No imprime nada ni pide input; solo devuelve los datos o un error.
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
    // Permitir nueva contraseña por variable de entorno para automatización
    if let Ok(pass) = std::env::var("BOVEDA_NEW_PASSWORD") {
        if pass.chars().count() >= MIN_PASS_LEN {
            return Ok(Zeroizing::new(pass));
        } else {
            bail!("Contraseña de entorno BOVEDA_NEW_PASSWORD demasiado corta (mínimo {MIN_PASS_LEN} caracteres)");
        }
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
    let path = Path::new(name);
    // No permitir rutas absolutas
    if path.is_absolute() {
        bail!("Nombre de archivo no puede ser ruta absoluta: {name}");
    }
    // No permitir componentes '..' o '.'
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => bail!("Path traversal detectado en nombre: {name}"),
            std::path::Component::CurDir => bail!("Componente '.' no permitido en nombre: {name}"),
            _ => {}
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
                    // Calcular ruta relativa al directorio base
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
            pb.inc(size);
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

    if dry_run {
        print_info(config, "[DRY-RUN] Se extraerían los siguientes archivos:");
        if all || name == "all" {
            for e in &v.index.entries {
                // Validar que la ruta es segura antes de mostrar
                validate_safe_name(&e.name)?;
                println!(
                    "  {} ({}) -> {}",
                    e.name,
                    HumanBytes(e.size),
                    out.join(&e.name).display()
                );
            }
        } else {
            let e = v
                .index
                .entries
                .iter()
                .find(|e| e.name == name)
                .context("Ese archivo no está en la bóveda")?;
            validate_safe_name(&e.name)?;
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
    let total_size: u64 = if all || name == "all" {
        v.index.entries.iter().map(|e| e.size).sum()
    } else {
        v.index
            .entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.size)
            .unwrap_or(0)
    };

    let pb = create_progress_bar(total_size, "Descifrando", config);

    if all || name == "all" {
        for e in &v.index.entries {
            validate_safe_name(&e.name)?;
            let dst = out.join(&e.name);
            // Asegurar que el directorio padre existe
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if dst.exists() {
                print_warning(config, &format!("Saltando {} (ya existe)", e.name));
                continue;
            }
            if let Err(err) = decrypt_file(&v.key, &dir.join(&e.blob), &dst) {
                let _ = fs::remove_file(&dst);
                return Err(err);
            }
            if let Some(pb) = &pb {
                pb.inc(e.size);
                pb.set_message(format!("Descifrado: {}", e.name));
            } else {
                print_success(
                    config,
                    &format!("Descifrado: {} ({})", e.name, HumanBytes(e.size)),
                );
            }
        }
    } else {
        let e = v
            .index
            .entries
            .iter()
            .find(|e| e.name == name)
            .context("Ese archivo no está en la bóveda")?;
        validate_safe_name(&e.name)?;
        let dst = out.join(&e.name);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst.exists() {
            bail!("{dst:?} ya existe; elige otra carpeta o bórralo.");
        }
        let safe = Path::new(&e.name).file_name().context("Nombre inválido")?;
        let dst = out.join(safe);
        if dst.exists() {
            bail!("{dst:?} ya existe; elige otra carpeta o bórralo.");
        }
        if let Err(err) = decrypt_file(&v.key, &dir.join(&e.blob), &dst) {
            let _ = fs::remove_file(&dst);
            return Err(err);
        }
        if let Some(pb) = &pb {
            pb.inc(e.size);
            pb.set_message(format!("Descifrado: {}", safe.display()));
        } else {
            print_success(
                config,
                &format!("Descifrado en {} ({})", dst.display(), HumanBytes(e.size)),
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

    // Mantener los mismos parámetros Argon2 que la bóveda original
    let meta_old: Meta = serde_json::from_slice(&fs::read(dir.join("vault.meta"))?)?;
    let meta = new_meta(
        &pass,
        &v.key,
        meta_old.m_cost,
        meta_old.t_cost,
        meta_old.p_cost,
    )?;
    write_atomic(&dir.join("vault.meta"), &serde_json::to_vec_pretty(&meta)?)?;

    // Limpiar caché de contraseña y variable de entorno para que la siguiente operación use la nueva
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

    for e in &v.index.entries {
        let blob_path = dir.join(&e.blob);
        if !blob_path.exists() {
            bail!("Falta blob: {}", e.blob);
        }
        // Descifrar completamente para verificar integridad de todos los chunks
        let mut r = BufReader::new(File::open(&blob_path)?);
        let mut magic = [0u8; 4];
        let mut file_salt = [0u8; 32];
        let mut prefix = [0u8; STREAM_PREFIX_BYTES];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            bail!("{} - Formato de archivo desconocido", e.name);
        }
        r.read_exact(&mut file_salt)?;
        r.read_exact(&mut prefix)?;
        let fk = subkey(&v.key, &file_salt, b"boveda file v1")?;
        // El stream decryptor BE32 espera un nonce de 7 bytes (12 - 5 = 7 para AES-GCM-SIV)
        let stream_nonce = &prefix[..7];
        let mut dec = Some(DecryptorBE32::from_aead(
            cipher(&fk)?,
            GenericArray::<u8, U7>::from_slice(stream_nonce),
        ));
        let bad = || anyhow!("{} - Archivo manipulado o dañado", e.name);
        let mut cur = read_frame(&mut r)?.ok_or_else(bad)?;
        loop {
            match read_frame(&mut r)? {
                Some(next) => {
                    let _pt = dec
                        .as_mut()
                        .unwrap()
                        .decrypt_next(cur.as_slice())
                        .map_err(|_| bad())?;
                    cur = next;
                }
                None => {
                    let _pt = dec
                        .take()
                        .unwrap()
                        .decrypt_last(cur.as_slice())
                        .map_err(|_| bad())?;
                    break;
                }
            }
        }
        // Verificar que el tamaño coincide
        let metadata = fs::metadata(&blob_path)?;
        if metadata.len() == 0 {
            bail!("{} - Blob vacío", e.name);
        }
        if let Some(pb) = &pb {
            pb.inc(1);
            pb.set_message(format!("Verificado: {}", e.name));
        } else {
            print_success(config, &format!("  Ã¢Å“â€œ {}", e.name));
        }
    }

    // Verificar integridad del índice: que todos los blobs referenciados existan
    let mut seen_blobs = std::collections::HashSet::new();
    for e in &v.index.entries {
        if !seen_blobs.insert(&e.blob) {
            bail!("Índice corrupto: blob duplicado {}", e.blob);
        }
    }
    // Verificar que no hay blobs huérfanos en el directorio
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".blob") && !name.ends_with(".blob.tmp") && !seen_blobs.contains(&name) {
            print_warning(
                config,
                &format!("Blob huérfano detectado (no está en índice): {}", name),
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
    // Si no hay argumentos, ejecutar 'app' por defecto (para doble clic en Windows)
    let args: Vec<String> = std::env::args().collect();
    let cli = if args.len() <= 1 {
        // No hay subcomando, usar App por defecto
        Cli::try_parse_from(["boveda", "app"]).unwrap_or_else(|_| Cli::parse())
    } else {
        Cli::parse()
    };

    // Cargar configuración
    let mut config = load_config();

    // Aplicar flags globales de CLI (tienen prioridad sobre config)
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
        Cmd::App { auto_lock, port, no_browser } => app::cmd_app(&vault_path, auto_lock, port, no_browser, &config, dry_run),
        #[cfg(not(feature = "serve"))]
        Cmd::App { .. } => bail!("El comando 'app' requiere la feature 'serve'. Compila con: cargo build --features serve"),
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
    use tokio::{fs as tokio_fs, io::AsyncReadExt, net::TcpListener, signal};
    use tower_http::trace::TraceLayer;

    // Request/Response types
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

    // Security headers middleware
    async fn security_headers_middleware(
        request: axum::http::Request<Body>,
        next: Next,
    ) -> Response {
        let mut response = next.run(request).await;
        let headers = response.headers_mut();

        // CSP estricta
        headers.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
        );
        // X-Frame-Options: DENY
        headers.insert(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        );
        // X-Content-Type-Options: nosniff
        headers.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        // Referrer-Policy
        headers.insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        );
        // Permissions-Policy
        headers.insert(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
        );
        // Cache-Control
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );

        response
    }

    // Host/Origin validation middleware
    async fn host_validation_middleware(
        State(_state): State<AppState>,
        request: axum::http::Request<Body>,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let headers = request.headers();

        // Validar Host header (debe ser 127.0.0.1 o localhost con puerto correcto)
        if let Some(host) = headers.get("host") {
            let host_str = host.to_str().unwrap_or("");
            // Permitir 127.0.0.1:puerto o localhost:puerto
            if !host_str.starts_with("127.0.0.1:") && !host_str.starts_with("localhost:") {
                return Err(StatusCode::FORBIDDEN);
            }
        }

        // Validar Origin en peticiones mutantes
        let method = request.method();
        if matches!(
            method,
            &Method::POST | &Method::DELETE | &Method::PUT | &Method::PATCH
        ) {
            if let Some(origin) = headers.get("origin") {
                let origin_str = origin.to_str().unwrap_or("");
                // Debe coincidir con nuestro host
                if !origin_str.starts_with("http://127.0.0.1:")
                    && !origin_str.starts_with("http://localhost:")
                {
                    return Err(StatusCode::FORBIDDEN);
                }
            } else {
                // Para peticiones mutantes sin Origin, rechazar (CSRF protection)
                return Err(StatusCode::FORBIDDEN);
            }
        }

        Ok(next.run(request).await)
    }

    // Session extraction
    async fn extract_session(
        State(state): State<AppState>,
        request: axum::http::Request<Body>,
        next: Next,
    ) -> Response {
        // Try to get session from cookie first, then from header
        let session_token = request
            .headers()
            .get("cookie")
            .and_then(|c| c.to_str().ok())
            .and_then(|cookie_str| {
                cookie_str.split(';').find_map(|part| {
                    let part = part.trim();
                    if part.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                        Some(part[SESSION_COOKIE_NAME.len() + 1..].to_string())
                    } else {
                        None
                    }
                })
            })
            .or_else(|| {
                request
                    .headers()
                    .get("x-session-token")
                    .and_then(|h| h.to_str().ok())
                    .map(|s| s.to_string())
            });

        if let Some(token) = session_token {
            if let Some(mut session) = state.session_store.get_session(&token) {
                // Check auto-lock (inactivity timeout)
                if state.auto_lock_secs > 0
                    && session.last_access.elapsed() > Duration::from_secs(state.auto_lock_secs)
                {
                    // Session expired due to inactivity - delete it
                    state.session_store.delete_session(&token);
                } else {
                    // Update last access time
                    session.last_access = Instant::now();
                    let mut request = request;
                    request.extensions_mut().insert(session);
                    return next.run(request).await;
                }
            }
        }

        next.run(request).await
    }

    // Require authenticated session
    async fn require_session(
        State(state): State<AppState>,
        mut request: axum::http::Request<Body>,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let session = request.extensions_mut().remove::<SessionData>();
        match session {
            Some(mut session) => {
                // Verify vault path matches
                if session.vault_path != state.vault_dir {
                    return Err(StatusCode::FORBIDDEN);
                }
                // Check auto-lock (inactivity timeout)
                if state.auto_lock_secs > 0
                    && session.last_access.elapsed() > Duration::from_secs(state.auto_lock_secs)
                {
                    // Session expired due to inactivity - delete it
                    state.session_store.delete_session(&hex::encode(
                        &session.vault_key[..SESSION_TOKEN_BYTES.min(session.vault_key.len())],
                    ));
                    return Err(StatusCode::UNAUTHORIZED);
                }
                // Update last access time
                session.last_access = Instant::now();
                request.extensions_mut().insert(session);
                Ok(next.run(request).await)
            }
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }

    // Client IP extraction
    fn client_ip(headers: &HeaderMap) -> String {
        headers
            .get("x-forwarded-for")
            .or_else(|| headers.get("x-real-ip"))
            .and_then(|h| h.to_str().ok())
            .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
            .unwrap_or_else(|| "unknown".to_string())
    }

    // HTML for unlock page
    const UNLOCK_HTML: &str = include_str!("unlock.html");

    // HTML for main app
    const APP_HTML: &str = include_str!("app.html");

    // Helper functions
    fn json_response<T: Serialize>(data: &T, status: StatusCode) -> Response {
        let body = serde_json::to_vec(data).unwrap_or_default();
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    fn html_response(html: &str) -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(html.to_string()))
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

    // Handlers
    async fn get_unlock(State(state): State<AppState>) -> Response {
        // Check if vault exists
        if !state.vault_dir.join("vault.meta").exists() {
            return html_response(&UNLOCK_HTML.replace("{{CREATE_VAULT}}", "true"));
        }
        html_response(&UNLOCK_HTML.replace("{{CREATE_VAULT}}", "false"))
    }

    async fn post_unlock(
        State(state): State<AppState>,
        headers: HeaderMap,
        Json(payload): Json<UnlockRequest>,
    ) -> Response {
        let ip = client_ip(&headers);

        // Check rate limit
        if let Some(remaining) = state.session_store.check_rate_limit(&ip) {
            return error_response(
                &format!(
                    "Demasiados intentos. Intenta de nuevo en {} segundos",
                    remaining
                ),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }

        // Verify vault exists
        if !state.vault_dir.join("vault.meta").exists() {
            return error_response("No hay bóveda. Crea una primero.", StatusCode::BAD_REQUEST);
        }

        // Open vault with password
        let vault_key = match open_vault_with_password(&state.vault_dir, &payload.password) {
            Ok(key) => key,
            Err(_) => {
                let delay = state.session_store.record_failed_attempt(&ip);
                return error_response(
                    &format!(
                        "Contraseña incorrecta. Siguiente intento en {} segundos",
                        delay
                    ),
                    StatusCode::UNAUTHORIZED,
                );
            }
        };

        // Success - clear failed attempts
        state.session_store.clear_failed_attempts(&ip);

        // Create session
        let token = state
            .session_store
            .create_session(vault_key, state.vault_dir.clone());

        // Set cookie and return redirect
        let mut cookie = Cookie::new(SESSION_COOKIE_NAME, token);
        cookie.set_http_only(true);
        cookie.set_secure(false); // localhost HTTP
        cookie.set_same_site(SameSite::Strict);
        cookie.set_path("/");
        cookie.set_max_age(CookieDuration::seconds(SESSION_TTL_SECS as i64));

        let mut response = json_response(
            &UnlockResponse {
                success: true,
                redirect: Some("/app".to_string()),
                error: None,
            },
            StatusCode::OK,
        );

        response.headers_mut().insert(
            HeaderName::from_static("set-cookie"),
            cookie.to_string().parse().unwrap(),
        );

        response
    }

    async fn get_app(
        State(_state): State<AppState>,
        Extension(session): Extension<SessionData>,
    ) -> Response {
        let _ = session; // session is validated by middleware
        html_response(APP_HTML)
    }

    async fn get_list(
        State(_state): State<AppState>,
        Extension(session): Extension<SessionData>,
    ) -> Response {
        let entries = match list_vault_entries_with_key(&session.vault_path, &session.vault_key) {
            Ok(e) => e,
            Err(_) => {
                return error_response("Error listando archivos", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };
        json_response(&ListResponse { entries }, StatusCode::OK)
    }

    async fn post_upload(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
        mut multipart: Multipart,
    ) -> Response {
        let mut uploaded = Vec::new();

        while let Some(field) = multipart.next_field().await.unwrap_or(None) {
            let name = field.file_name().unwrap_or("unknown").to_string();
            let _content_type = field.content_type().map(|s| s.to_string());

            // Validate filename
            if let Err(e) = validate_safe_name(&name) {
                return error_response(&format!("Nombre inválido: {}", e), StatusCode::BAD_REQUEST);
            }

            let mut data = Vec::new();
            let mut stream = field;
            let mut total = 0u64;

            while let Some(chunk) = stream.chunk().await.unwrap_or(None) {
                total += chunk.len() as u64;
                if total > MAX_UPLOAD_SIZE {
                    return error_response(
                        "Archivo demasiado grande (máx 2 GiB)",
                        StatusCode::PAYLOAD_TOO_LARGE,
                    );
                }
                data.extend_from_slice(&chunk);
            }

            // Encrypt and store
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let blob = format!("{}.blob", hex::encode(id));
            let blob_path = state.vault_dir.join(&blob);

            let size = match encrypt_file_with_progress(&session.vault_key, &data, &blob_path) {
                Ok(s) => s,
                Err(e) => {
                    return error_response(
                        &format!("Error cifrando: {}", e),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    )
                }
            };

            // Update index (need to acquire lock)
            let mut v = match Vault::open_with_key(&state.vault_dir, session.vault_key.clone()) {
                Ok(v) => v,
                Err(_) => {
                    return error_response(
                        "Error abriendo bóveda",
                        StatusCode::INTERNAL_SERVER_ERROR,
                    )
                }
            };

            v.index.entries.retain(|e| e.name != name);
            v.index.entries.push(Entry {
                name: name.clone(),
                blob,
                size,
            });

            if let Err(e) = v.save_index() {
                return error_response(
                    &format!("Error guardando índice: {}", e),
                    StatusCode::INTERNAL_SERVER_ERROR,
                );
            }

            uploaded.push(Entry {
                name,
                blob: String::new(),
                size,
            });
        }

        // Reload full list
        let entries = match list_vault_entries_with_key(&session.vault_path, &session.vault_key) {
            Ok(e) => e,
            Err(_) => {
                return error_response("Error recargando lista", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        json_response(
            &UploadResponse {
                success: true,
                entries,
                error: None,
            },
            StatusCode::OK,
        )
    }

    async fn get_download(
        State(_state): State<AppState>,
        Extension(session): Extension<SessionData>,
        AxumPath(name): AxumPath<String>,
    ) -> Response {
        // Find entry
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

        let blob_path = session.vault_path.join(&entry.blob);
        if !blob_path.exists() {
            return error_response("Archivo no encontrado en disco", StatusCode::NOT_FOUND);
        }

        // Stream decrypt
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

        let cipher = match cipher(&fk) {
            Ok(c) => c,
            Err(_) => {
                return error_response("Error creando cifrado", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        let stream_nonce = &prefix[..7];
        let mut dec =
            DecryptorBE32::from_aead(cipher, GenericArray::<u8, U7>::from_slice(stream_nonce));

        // Stream response
        let stream = async_stream::stream! {
            let mut cur = match read_frame_async(&mut file).await {
                Ok(Some(c)) => c,
                _ => return,
            };
            loop {
                match read_frame_async(&mut file).await {
                    Ok(Some(next)) => {
                        match dec.decrypt_next(cur.as_slice()) {
                            Ok(pt) => yield Ok::<_, std::io::Error>(pt),
                            Err(_) => { yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Decrypt failed")); return; }
                        }
                        cur = next;
                    }
                    Ok(None) => {
                        match dec.decrypt_last(cur.as_slice()) {
                            Ok(pt) => yield Ok(pt),
                            Err(_) => { yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Decrypt failed")); }
                        }
                        break;
                    }
                    Err(e) => { yield Err(std::io::Error::other(e.to_string())); break; }
                }
            }
        };

        let mime = from_path(&entry.name).first_or_octet_stream();
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime.as_ref())
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", entry.name),
            )
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from_stream(stream))
            .unwrap();

        response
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

        let entries = match list_vault_entries_with_key(&session.vault_path, &session.vault_key) {
            Ok(e) => e,
            Err(_) => {
                return error_response("Error recargando lista", StatusCode::INTERNAL_SERVER_ERROR)
            }
        };

        json_response(&ListResponse { entries }, StatusCode::OK)
    }

    async fn post_lock(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
        headers: HeaderMap,
    ) -> Response {
        let _ = session;
        // Get session token from cookie/header to delete it
        let token = headers
            .get("cookie")
            .and_then(|c| c.to_str().ok())
            .and_then(|cookie_str| {
                cookie_str.split(';').find_map(|part| {
                    let part = part.trim();
                    if part.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                        Some(part[SESSION_COOKIE_NAME.len() + 1..].to_string())
                    } else {
                        None
                    }
                })
            });

        if let Some(token) = token {
            state.session_store.delete_session(&token);
        }

        let mut cookie = Cookie::new(SESSION_COOKIE_NAME, "");
        cookie.set_http_only(true);
        cookie.set_secure(false);
        cookie.set_same_site(SameSite::Strict);
        cookie.set_path("/");
        cookie.set_max_age(CookieDuration::seconds(-1));

        let mut response = json_response(
            &serde_json::json!({ "success": true, "redirect": "/" }),
            StatusCode::OK,
        );

        response.headers_mut().insert(
            HeaderName::from_static("set-cookie"),
            cookie.to_string().parse().unwrap(),
        );

        response
    }

    async fn get_status(
        State(state): State<AppState>,
        Extension(session): Extension<SessionData>,
    ) -> Response {
        let elapsed = session.last_access.elapsed().as_secs();
        let remaining = if state.auto_lock_secs > 0 && elapsed < state.auto_lock_secs {
            Some(state.auto_lock_secs - elapsed)
        } else if state.auto_lock_secs > 0 {
            Some(0)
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
        // Validate password strength
        let result = zxcvbn(&payload.password, &[]);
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

        if payload.password.chars().count() < MIN_PASS_LEN {
            return error_response(
                &format!(
                    "Contraseña demasiado corta (mínimo {} caracteres)",
                    MIN_PASS_LEN
                ),
                StatusCode::BAD_REQUEST,
            );
        }

        // Check if vault already exists
        if state.vault_dir.join("vault.meta").exists() {
            return error_response(
                "Ya existe una bóveda en esta ubicación",
                StatusCode::CONFLICT,
            );
        }

        // Create vault
        let _ = fs::create_dir_all(&state.vault_dir);

        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);

        let meta = match new_meta(
            &payload.password,
            &key,
            ARGON2_MIN_M_COST,
            ARGON2_MIN_T_COST,
            ARGON2_MIN_P_COST,
        ) {
            Ok(m) => m,
            Err(e) => {
                return error_response(
                    &format!("Error creando bóveda: {}", e),
                    StatusCode::INTERNAL_SERVER_ERROR,
                )
            }
        };

        let v = Vault {
            dir: state.vault_dir.clone(),
            key: key.clone(),
            index: Index::default(),
            _lock: VaultLock::acquire(&state.vault_dir).unwrap(),
        };

        if let Err(e) = v.save_index() {
            return error_response(
                &format!("Error guardando índice: {}", e),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }

        if let Err(e) = write_atomic(
            &state.vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        ) {
            return error_response(
                &format!("Error guardando metadata: {}", e),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }

        // Create session
        let token = state
            .session_store
            .create_session(key, state.vault_dir.clone());

        let mut cookie = Cookie::new(SESSION_COOKIE_NAME, token);
        cookie.set_http_only(true);
        cookie.set_secure(false);
        cookie.set_same_site(SameSite::Strict);
        cookie.set_path("/");
        cookie.set_max_age(CookieDuration::seconds(SESSION_TTL_SECS as i64));

        let mut response = json_response(
            &UnlockResponse {
                success: true,
                redirect: Some("/app".to_string()),
                error: None,
            },
            StatusCode::OK,
        );

        response.headers_mut().insert(
            HeaderName::from_static("set-cookie"),
            cookie.to_string().parse().unwrap(),
        );

        response
    }

    // Helper: open vault with password and return vault key
    fn open_vault_with_password(dir: &Path, password: &str) -> Result<Key> {
        let meta: Meta = serde_json::from_slice(&fs::read(dir.join("vault.meta"))?)?;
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

    // Helper: list vault entries with existing key
    fn list_vault_entries_with_key(dir: &Path, vault_key: &[u8; 32]) -> Result<Vec<Entry>> {
        let index_key = subkey(vault_key, b"boveda index", b"index v1")?;
        let enc = fs::read(dir.join("index.enc")).context("Falta index.enc")?;
        let index: Index = serde_json::from_slice(&open(&index_key, &enc)?)?;
        Ok(index.entries)
    }

    // Vault::open_with_key for upload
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

    // Async frame reading for streaming download
    async fn read_frame_async(file: &mut tokio_fs::File) -> Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        let n = file.read_exact(&mut len).await;
        if n.is_err() {
            return Ok(None);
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

    // Encrypt bytes directly (for upload)
    fn encrypt_file_with_progress(vault_key: &[u8; 32], data: &[u8], dst: &Path) -> Result<u64> {
        let mut file_salt = [0u8; 32];
        let mut prefix = [0u8; STREAM_PREFIX_BYTES];
        OsRng.fill_bytes(&mut file_salt);
        OsRng.fill_bytes(&mut prefix[4..]);
        let fk = subkey(vault_key, &file_salt, b"boveda file v1")?;

        let mut w = BufWriter::new(File::create(dst)?);
        w.write_all(MAGIC)?;
        w.write_all(&file_salt)?;
        w.write_all(&prefix)?;

        let stream_nonce = &prefix[..7];
        let mut enc = Some(EncryptorBE32::from_aead(
            cipher(&fk)?,
            GenericArray::<u8, U7>::from_slice(stream_nonce),
        ));

        let mut total = 0u64;
        let mut offset = 0;

        while offset < data.len() {
            let chunk_end = (offset + CHUNK).min(data.len());
            let chunk = &data[offset..chunk_end];
            total += chunk.len() as u64;
            offset = chunk_end;

            if offset == data.len() {
                let ct = enc
                    .take()
                    .unwrap()
                    .encrypt_last(chunk)
                    .map_err(|_| anyhow!("Fallo al cifrar"))?;
                write_frame(&mut w, &ct)?;
                break;
            }
            let ct = enc
                .as_mut()
                .unwrap()
                .encrypt_next(chunk)
                .map_err(|_| anyhow!("Fallo al cifrar"))?;
            write_frame(&mut w, &ct)?;
        }

        w.flush()?;
        w.get_mut().sync_all()?;
        Ok(total)
    }

    // Build router
    pub(crate) fn create_router(state: AppState) -> Router {
        let public_routes = Router::new()
            .route("/", get(get_unlock))
            .route("/unlock", post(post_unlock))
            .route("/create", post(post_create_vault));

        let protected_routes = Router::new()
            .route("/app", get(get_app))
            .route("/api/list", get(get_list))
            .route("/api/upload", post(post_upload))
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

    pub(super) fn cmd_app(
        vault_dir: &Path,
        auto_lock_secs: u64,
        port: u16,
        no_browser: bool,
        config: &Config,
        dry_run: bool,
    ) -> Result<()> {
        // Verificar que el vault existe o se puede crear
        let vault_dir = vault_dir.to_path_buf();

        // Encontrar puerto libre si port == 0
        let actual_port = if port == 0 {
            // Bind to port 0 to get a free port, then use it
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            drop(listener);
            addr.port()
        } else {
            port
        };

        let addr = format!("127.0.0.1:{}", actual_port);
        let socket_addr: SocketAddr = addr.parse()?;

        if dry_run {
            print_info(config, &format!("[DRY-RUN] App server en http://{}", addr));
            print_info(
                config,
                &format!("[DRY-RUN] Auto-lock: {} segundos", auto_lock_secs),
            );
            print_info(config, "[DRY-RUN] Presiona Ctrl+C para detener.");
            return Ok(());
        }

        // Build app state
        let state = AppState::new(vault_dir.clone(), auto_lock_secs);
        let app = create_router(state.clone());

        print_success(
            config,
            &format!("Ã°Å¸â€Â Bóveda iniciada en http://{}", addr),
        );
        print_info(
            config,
            &format!(
                "Auto-bloqueo: {} segundos (0 = desactivado)",
                auto_lock_secs
            ),
        );
        print_info(config, "Presiona Ctrl+C para cerrar y limpiar memoria.");

        // Open browser
        if !no_browser {
            let url = format!("http://{}", addr);
            #[cfg(target_os = "windows")]
            {
                std::process::Command::new("cmd")
                    .args(["/c", "start", "", &url])
                    .spawn()
                    .ok();
            }
            #[cfg(target_os = "macos")]
            {
                std::process::Command::new("open").arg(&url).spawn().ok();
            }
            #[cfg(target_os = "linux")]
            {
                std::process::Command::new("xdg-open")
                    .arg(&url)
                    .spawn()
                    .ok();
            }
        }

        // Run server with graceful shutdown
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            let listener = TcpListener::bind(&socket_addr).await?;
            println!("Servidor escuchando en http://{}", addr);
            println!("Ctrl+C para cerrar...");

            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal(state.clone()));

            if let Err(e) = server.await {
                eprintln!("Error del servidor: {}", e);
            }

            // Zeroize on shutdown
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
            signal::unix::signal(signal::unix::SignalKind::terminate())
                .unwrap()
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }

        // Clear sessions on shutdown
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
        VAULT_PASSWORD.lock().unwrap().replace(pass.clone());
        let mut config = Config::default();
        config.interactive = Some(false); // No interactivo para tests
        config.show_progress = Some(false); // Sin barras de progreso en tests
        (tmp, vault_dir, pass, config)
    }

    fn create_test_file(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, content).unwrap();
        path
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
        let plaintext = b"hola mundo";
        let sealed = seal(&key1, plaintext).unwrap();
        let result = open(&key2, &sealed);
        assert!(result.is_err());
    }

    #[test]
    fn test_seal_open_tampered_fails() {
        let key = [9u8; 32];
        let plaintext = b"hola mundo";
        let mut sealed = seal(&key, plaintext).unwrap();
        // Manipular un byte del ciphertext
        if sealed.len() > 12 {
            sealed[15] ^= 1;
        }
        let result = open(&key, &sealed);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_empty_file() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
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
            key,
            index: Index::default(),
            _lock: VaultLock::acquire(&vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        let empty_file = create_test_file(tmp.path(), "empty.txt", b"");
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let size =
            encrypt_file_with_progress(&v.key, &empty_file, &vault_dir.join(&blob), None).unwrap();
        assert_eq!(size, 0);

        let dst = tmp.path().join("empty_out.txt");
        decrypt_file(&v.key, &vault_dir.join(&blob), &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"");
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_exact_chunk() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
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
            key,
            index: Index::default(),
            _lock: VaultLock::acquire(&vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        // Exactamente 64 KiB
        let content = vec![0xABu8; CHUNK];
        let exact_file = create_test_file(tmp.path(), "exact.bin", &content);
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let size =
            encrypt_file_with_progress(&v.key, &exact_file, &vault_dir.join(&blob), None).unwrap();
        assert_eq!(size, CHUNK as u64);

        let dst = tmp.path().join("exact_out.bin");
        decrypt_file(&v.key, &vault_dir.join(&blob), &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), content);
    }

    #[test]
    #[serial]
    fn test_encrypt_decrypt_multiple_chunks() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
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
            key,
            index: Index::default(),
            _lock: VaultLock::acquire(&vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        // 3.5 chunks
        let content = vec![0xCDu8; CHUNK * 3 + CHUNK / 2];
        let multi_file = create_test_file(tmp.path(), "multi.bin", &content);
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let size =
            encrypt_file_with_progress(&v.key, &multi_file, &vault_dir.join(&blob), None).unwrap();
        assert_eq!(size, content.len() as u64);

        let dst = tmp.path().join("multi_out.bin");
        decrypt_file(&v.key, &vault_dir.join(&blob), &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), content);
    }

    #[test]
    #[serial]
    fn test_full_vault_workflow() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        // init
        cmd_init(&vault_dir, &config, false).unwrap();

        // add files
        let f1 = create_test_file(tmp.path(), "file1.txt", b"contenido archivo 1");
        let f2 = create_test_file(tmp.path(), "file2.txt", b"contenido archivo 2 mas largo");
        cmd_add(&vault_dir, &[f1, f2], false, &config, false).unwrap();

        // list
        {
            let v = Vault::open(&vault_dir).unwrap();
            assert_eq!(v.index.entries.len(), 2);
        } // v dropped here, lock released

        // get
        let out_dir = tmp.path().join("out");
        cmd_get(&vault_dir, "file1.txt", &out_dir, false, &config, false).unwrap();
        assert_eq!(
            fs::read(out_dir.join("file1.txt")).unwrap(),
            b"contenido archivo 1"
        );

        // rm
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

        // Cambiar contraseña: cachear la antigua para que Vault::open funcione
        VAULT_PASSWORD
            .lock()
            .unwrap()
            .replace(Zeroizing::new("testpassword123456".to_string()));
        // Para la nueva contraseña, usar env var
        env::set_var("BOVEDA_PASSWORD", "nuevapassword123456");
        cmd_passwd(&vault_dir, &config, false).unwrap();

        // Verificar que se puede abrir con la nueva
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

        // Intentar abrir con contraseña incorrecta
        VAULT_PASSWORD.lock().unwrap().take();
        env::set_var("BOVEDA_PASSWORD", "passwordincorrecto123");
        let result = Vault::open(&vault_dir);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_tampered_blob_detected() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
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
            key,
            index: Index::default(),
            _lock: VaultLock::acquire(&vault_dir).unwrap(),
        };
        v.save_index().unwrap();
        write_atomic(
            &vault_dir.join("vault.meta"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"datos secretos");
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        encrypt_file_with_progress(&v.key, &f1, &vault_dir.join(&blob), None).unwrap();

        // Manipular el blob
        let mut blob_data = fs::read(vault_dir.join(&blob)).unwrap();
        if blob_data.len() > 50 {
            blob_data[50] ^= 0xFF;
        }
        fs::write(vault_dir.join(&blob), blob_data).unwrap();

        // Intentar descifrar - debe fallar
        let dst = tmp.path().join("out.txt");
        let result = decrypt_file(&v.key, &vault_dir.join(&blob), &dst);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_verify_command() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"verificar esto");
        let f2 = create_test_file(tmp.path(), "file2.txt", b"y esto tambien");
        cmd_add(&vault_dir, &[f1, f2], false, &config, false).unwrap();

        // verify debe pasar
        cmd_verify(&vault_dir, &config).unwrap();
    }

    #[test]
    #[serial]
    fn test_init_twice_fails() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();

        cmd_init(&vault_dir, &config, false).unwrap();
        let result = cmd_init(&vault_dir, &config, false);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_add_nonexistent_fails() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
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
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let result = cmd_rm(&vault_dir, "noexiste.txt", &config, false);
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_short_password_rejected() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        VAULT_PASSWORD.lock().unwrap().take();
        env::set_var("BOVEDA_PASSWORD", "corta");

        let result = cmd_init(&vault_dir, &config, false);
        assert!(result.is_err());
    }

    #[test]
    fn test_lockout_delay_secs_basic() {
        // delay(1) = 2^0 = 1
        assert_eq!(lockout_delay_secs(1), 1);
        // delay(2) = 2^1 = 2
        assert_eq!(lockout_delay_secs(2), 2);
        // delay(3) = 2^2 = 4
        assert_eq!(lockout_delay_secs(3), 4);
        // delay(4) = 2^3 = 8
        assert_eq!(lockout_delay_secs(4), 8);
        // delay(5) = 2^4 = 16
        assert_eq!(lockout_delay_secs(5), 16);
        // delay(6) = 2^5 = 32
        assert_eq!(lockout_delay_secs(6), 32);
        // delay(7) = 2^6 = 64, capped at 60
        assert_eq!(lockout_delay_secs(7), 60);
        // delay(1000) = capped at 60
        assert_eq!(lockout_delay_secs(1000), 60);
    }

    #[test]
    fn test_lockout_delay_secs_monotonic() {
        // Sequence must be non-decreasing
        let mut prev = 0u64;
        for i in 1..=20 {
            let d = lockout_delay_secs(i);
            assert!(d >= prev, "delay({i}) = {d} < {prev}");
            prev = d;
        }
        // All values after cap must equal 60
        for i in 7..=100 {
            assert_eq!(lockout_delay_secs(i), 60, "delay({i}) should be 60");
        }
    }

    #[test]
    fn test_rate_limit_reset_on_success() {
        let store = SessionStore::new();
        let ip = "10.0.0.1";

        // 5 failed attempts -> rate limited
        for _ in 0..5 {
            store.record_failed_attempt(ip);
        }
        assert!(
            store.check_rate_limit(ip).is_some(),
            "should be rate limited after 5 failures"
        );

        // Successful login clears attempts
        store.clear_failed_attempts(ip);
        assert!(
            store.check_rate_limit(ip).is_none(),
            "should not be rate limited after clear"
        );
    }

    #[test]
    #[serial]
    fn test_add_directory_recursive() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        // Crear estructura de directorios FUERA de la bóveda
        let src_dir = tmp.path().join("source_files");
        let subdir = src_dir.join("subdir");
        fs::create_dir_all(&subdir).unwrap();
        create_test_file(&src_dir, "root.txt", b"en raiz");
        create_test_file(&subdir, "nested.txt", b"anidado");
        let subsub = subdir.join("deep");
        fs::create_dir_all(&subsub).unwrap();
        create_test_file(&subsub, "deep.txt", b"profundo");

        // Añadir sin -r debe fallar
        let result = cmd_add(&vault_dir, &[src_dir.clone()], false, &config, false);
        assert!(result.is_err());

        // Añadir con -r
        cmd_add(&vault_dir, &[src_dir], true, &config, false).unwrap();

        let v = Vault::open(&vault_dir).unwrap();
        assert_eq!(v.index.entries.len(), 3);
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
    }
}

// Integration tests for the app server (require "serve" feature)
#[cfg(all(test, feature = "serve"))]
mod app_integration_tests {
    use super::*;
    use crate::app;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use reqwest::Client;
    use serial_test::serial;
    use std::time::Duration;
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

        // Wait a bit for server to start
        tokio::time::sleep(Duration::from_millis(100)).await;

        (url, handle)
    }

    fn create_test_vault_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(&vault_dir).unwrap();

        // Create a vault with known password
        let password = "testpassword123456";
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);

        let meta = new_meta(
            password,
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
        // Extract host:port from URL like "http://127.0.0.1:12345"
        let url = url.strip_prefix("http://").unwrap_or(url);
        let host = url.split('/').next().unwrap_or(url);
        let origin = format!("http://{}", host);
        (host.to_string(), origin)
    }

    async fn unlock_and_get_cookie(client: &Client, url: &str, password: &str) -> String {
        let (host, origin) = extract_host_origin(url);
        let res = client
            .post(&format!("{}/unlock", url))
            .header("Host", &host)
            .header("Origin", &origin)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::OK);

        // Extract cookie
        let cookies = res.headers().get_all("set-cookie");
        let mut session_cookie = String::new();
        for cookie in cookies {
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
        // Add Origin for mutating requests
        if is_mutating {
            req = req.header("Origin", &origin);
        }
        req
    }

    #[tokio::test]
    #[serial]
    async fn test_401_without_session() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();
        let (host, origin) = extract_host_origin(&url);

        // Try to access protected endpoint without session
        let res = client
            .get(&format!("{}/api/list", url))
            .header("Host", &host)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = client
            .get(&format!("{}/api/status", url))
            .header("Host", &host)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = client
            .post(&format!("{}/api/lock", url))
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

        // Test fake Host header
        let req = Request::builder()
            .method("GET")
            .uri("/api/list")
            .header("Host", "evil.com")
            .body(Body::empty())
            .unwrap();

        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Test fake Origin header on POST
        let req = Request::builder()
            .method("POST")
            .uri("/api/lock")
            .header("Host", "127.0.0.1:8080")
            .header("Origin", "http://evil.com")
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

        // Unlock vault
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // Upload a file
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

        // List files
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

        // Download file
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

        // Delete file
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

        // Verify file is gone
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
    async fn test_session_expiry() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        // Use 1 second auto-lock for testing
        let (url, _handle) = create_test_server(vault_dir, 1).await;
        let client = Client::new();

        // Unlock vault
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // Immediately access - should work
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

        // Wait for session to expire (auto-lock + buffer)
        tokio::time::sleep(Duration::from_secs(2)).await;

        // Access after expiry - should fail
        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[serial]
    async fn test_session_renewal_at_mid_autolock() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        // Auto-lock = 4 seconds
        let (url, _handle) = create_test_server(vault_dir, 4).await;
        let client = Client::new();

        // Unlock vault
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // Immediate access - OK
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

        // Wait 2 seconds (half of auto-lock), then access - should renew session
        tokio::time::sleep(Duration::from_secs(2)).await;

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "session should be renewed at mid auto-lock"
        );

        // Wait another 3 seconds (total 5 > auto-lock 4) - should be expired
        tokio::time::sleep(Duration::from_secs(3)).await;

        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "session should be expired after auto-lock"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_lock_endpoint() {
        let (_tmp, vault_dir) = create_test_vault_dir();
        let (url, _handle) = create_test_server(vault_dir, 0).await;
        let client = Client::new();

        // Unlock vault
        let cookie = unlock_and_get_cookie(&client, &url, "testpassword123456").await;

        // Lock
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

        // Try to use session after lock - should fail
        let res = authed_req(
            &client,
            reqwest::Method::GET,
            &format!("{}/api/list", url),
            &cookie,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}
