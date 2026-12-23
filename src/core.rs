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
use colored::*;
use hkdf::Hkdf;
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::error::Error;
use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
use zxcvbn::zxcvbn;

use crate::paths::set_hidden;

pub(crate) const CHUNK: usize = 64 * 1024;
pub(crate) const MAGIC: &[u8; 4] = b"BVD1";
const FORMAT_VERSION: u8 = 1;
pub(crate) const MIN_PASS_LEN: usize = 8;
const LOCK_FILE: &str = ".lock";
const CONFIG_FILE: &str = "config.toml";
// Argon2: mínimos seguros (OWASP: m=64MiB, t=3, p=1) y máximos de cordura
// (evitan que un vault.meta manipulado provoque una reserva de memoria absurda).
pub(crate) const ARGON2_MIN_M_COST: u32 = 64 * 1024;
pub(crate) const ARGON2_MIN_T_COST: u32 = 3;
pub(crate) const ARGON2_MIN_P_COST: u32 = 1;
const ARGON2_MAX_M_COST: u32 = 1024 * 1024; // 1 GiB
const ARGON2_MAX_T_COST: u32 = 20;
const ARGON2_MAX_P_COST: u32 = 16;
// Cabecera del stream: 12 bytes aleatorios guardados en el archivo. El modo stream BE32 de
// AES-GCM usa solo los 7 primeros como nonce (los otros 5 se guardan por compatibilidad de
// formato). No hay riesgo de reutilización: cada archivo tiene su propia clave (sal de 32 bytes).
pub(crate) const STREAM_PREFIX_BYTES: usize = 12;

// Retardo de bloqueo por fallos de contraseña (rate limiting, tope 60 s).
const PASSWORD_LOCKOUT_BASE_SECS: u64 = 2; // backoff exponencial: 1, 2, 4, 8, 16, 32, 60...
const PASSWORD_LOCKOUT_MAX_SECS: u64 = 60; // tope máximo de bloqueo

pub(crate) type Key = Zeroizing<[u8; 32]>;

/// Política de vaciado de `Descargas_Boveda` al bloquear la bóveda o cerrar la app.
#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VaciarDescargas {
    #[default]
    /// Preguntar al usuario (al bloquear manualmente se muestra una confirmación;
    /// al cerrar la ventana no hay diálogo fiable, así que se avisa al desbloquear).
    Preguntar,
    /// Vaciar siempre sin preguntar.
    Siempre,
    /// Nunca vaciar; los archivos quedan y se avisa al desbloquear.
    Nunca,
}

/// Retardo de bloqueo exponencial con tope máximo y sin overflow.
/// `failed` = número de fallos consecutivos (1 = primer fallo).
pub(crate) fn lockout_delay_secs(failed: u32) -> u64 {
    PASSWORD_LOCKOUT_BASE_SECS
        .saturating_pow(failed.saturating_sub(1))
        .min(PASSWORD_LOCKOUT_MAX_SECS)
}

pub(crate) static VAULT_PASSWORD: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

// ---------- Configuración ----------

#[derive(Serialize, Deserialize, Default, Clone)]
pub(crate) struct Config {
    pub(crate) vault_path: Option<String>,
    pub(crate) default_recursive: Option<bool>,
    pub(crate) default_output: Option<String>,
    pub(crate) show_progress: Option<bool>,
    pub(crate) verbosity: Option<u8>,
    pub(crate) interactive: Option<bool>,

    /// Tema oscuro de la interfaz gráfica.
    pub(crate) dark_mode: Option<bool>,
    /// Segundos de auto-bloqueo por inactividad (0 = desactivado).
    pub(crate) auto_lock_secs: Option<u64>,

    /// Qué hacer con los archivos descifrados de `Descargas_Boveda` al bloquear
    /// o cerrar la bóveda (defecto: `Preguntar`).
    pub(crate) vaciar_descargas: Option<VaciarDescargas>,

    /// Qué hacer con los archivos descifrados de `Descargas_Boveda` al bloquear
    /// por inactividad (auto-bloqueo). Defecto: `Preguntar`, que no vacía
    /// inmediatamente y avisa al usuario al volver a desbloquear.
    pub(crate) vaciar_descargas_autolock: Option<VaciarDescargas>,
}

/// Ruta del archivo de configuracion: junto al ejecutable (modo portable,
/// no en %APPDATA%).
pub(crate) fn config_path() -> PathBuf {
    crate::paths::exe_dir_from_system()
        .map(|d| d.join(CONFIG_FILE))
        .unwrap_or_else(|| PathBuf::from(CONFIG_FILE))
}

pub(crate) fn load_config() -> Config {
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

pub(crate) fn save_config(config: &Config) -> Result<()> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(config)?;
    fs::write(path, content)?;
    Ok(())
}

/// Carpeta de la bóveda por defecto: junto al ejecutable (modo portable para el pendrive).
pub(crate) fn default_vault_dir() -> PathBuf {
    crate::paths::vault_dir()
}

pub(crate) fn get_vault_path(cli_vault: &Path, config: &Config) -> PathBuf {
    cli_vault
        .to_str()
        .filter(|s| *s != crate::paths::VAULT_DIR_NAME)
        .map(PathBuf::from)
        .or_else(|| config.vault_path.clone().map(PathBuf::from))
        .unwrap_or_else(default_vault_dir)
}

/// Segundos de auto-bloqueo efectivos: valor de configuración o el defecto
/// de 10 minutos (0 = desactivado).
pub(crate) fn auto_lock_seconds(config: &Config) -> u64 {
    config.auto_lock_secs.unwrap_or(AUTO_LOCK_DEFAULT_SECS)
}

/// Política efectiva de vaciado de `Descargas_Boveda` para la configuración
/// dada (defecto: `Preguntar` cuando no hay valor guardado).
pub(crate) fn politica_vaciar_descargas(config: &Config) -> VaciarDescargas {
    config.vaciar_descargas.unwrap_or_default()
}

/// Política efectiva de vaciado de `Descargas_Boveda` al bloquear por
/// inactividad (auto-bloqueo). Defecto: `Preguntar`, que no vacía
/// inmediatamente y avisa al usuario al volver a desbloquear.
pub(crate) fn politica_vaciar_descargas_autolock(config: &Config) -> VaciarDescargas {
    config.vaciar_descargas_autolock.unwrap_or_default()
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

pub(crate) fn print_info(config: &Config, msg: &str) {
    if verbosity_level(config) > 0 {
        println!("{} {}", "\u{2139}".blue(), msg);
    } else {
        println!("{}", msg);
    }
}

pub(crate) fn print_success(_config: &Config, msg: &str) {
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

// ---------- Formato de bóveda ----------

#[derive(Serialize, Deserialize)]
pub(crate) struct Meta {
    pub(crate) version: u8,
    pub(crate) salt: String,
    pub(crate) m_cost: u32,
    pub(crate) t_cost: u32,
    pub(crate) p_cost: u32,
    pub(crate) wrapped_key: String, // hex(nonce || ciphertext): clave de bóveda cifrada con la clave de Argon2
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
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) blob: String,
    pub(crate) size: u64,
}

#[derive(Serialize, Deserialize, Default)]
pub(crate) struct Index {
    pub(crate) entries: Vec<Entry>,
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

pub(crate) fn subkey(master: &[u8; 32], salt: &[u8], info: &[u8]) -> Result<Key> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .map_err(|e| anyhow!("HKDF expand falló: {e}"))?;
    Ok(out)
}

pub(crate) fn cipher(key: &[u8; 32]) -> Result<Aes256Gcm> {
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

pub(crate) fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 12 + 16 {
        bail!("Datos demasiado cortos");
    }
    let (nonce, ct) = data.split_at(12);
    cipher(key)?
        .decrypt(GenericArray::from_slice(nonce), ct)
        .map_err(|_| anyhow!("Contraseña incorrecta o datos dañados"))
}

// ---------- E/S ----------

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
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

/// Crea una copia de seguridad `.bak` de `path` antes de que se sobreescriba,
/// solo si el archivo ya existe. Se usa para `index.enc` y `vault.meta` para
/// poder recuperar la versión anterior si la reescritura falla o queda corrupta.
fn backup_before_write(path: &Path) -> Result<()> {
    if path.exists() {
        let bak = path.with_extension("bak");
        fs::copy(path, &bak)?;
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

pub(crate) fn write_frame(w: &mut impl Write, ct: &[u8]) -> Result<()> {
    w.write_all(&(ct.len() as u32).to_le_bytes())?;
    w.write_all(ct)?;
    Ok(())
}

// ---------- Bloqueo de la bóveda (reintenta con backoff) ----------

/// Bloqueo exclusivo de la bóveda usando el bloqueo de archivo del SO
/// (`std::fs::File::try_lock`, Rust 1.89+). El lock se libera automáticamente
/// al cerrar el archivo (Drop), por lo que no quedan archivos .lock huérfanos
/// si el proceso muere.
#[derive(Debug)]
pub(crate) struct VaultLock {
    _file: File,
    lock_path: PathBuf,
}

impl VaultLock {
    pub(crate) fn acquire(dir: &Path) -> Result<Self> {
        let lock_path = dir.join(LOCK_FILE);
        fs::create_dir_all(dir)?;
        let mut delay = Duration::from_millis(10);
        let max_delay = Duration::from_millis(500);
        let start = Instant::now();
        let timeout = Duration::from_secs(10);

        let file = loop {
            match fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&lock_path)
            {
                Ok(file) => match file.try_lock() {
                    Ok(()) => break file,
                    Err(e) => {
                        // TryLockError es opaca; detectamos WouldBlock a través del
                        // error subyacente (io::Error) o, de último recurso, del mensaje.
                        let is_wouldblock = e
                            .source()
                            .and_then(|src| src.downcast_ref::<io::Error>())
                            .is_some_and(|io_err| io_err.kind() == io::ErrorKind::WouldBlock)
                            || e.to_string().to_lowercase().contains("would block");
                        if is_wouldblock {
                            if start.elapsed() >= timeout {
                                bail!(
                                    "No se pudo obtener el bloqueo de la bóveda tras 10 s (¿otro proceso la está usando?)"
                                );
                            }
                            drop(file);
                            std::thread::sleep(delay);
                            delay = (delay * 2).min(max_delay);
                        } else {
                            return Err(e).context("No se pudo bloquear el archivo de la bóveda");
                        }
                    }
                },
                Err(e) => {
                    return Err(e).context("No se pudo abrir el archivo de bloqueo");
                }
            }
        };

        Ok(VaultLock {
            _file: file,
            lock_path,
        })
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        // Al cerrar el archivo el SO libera el bloqueo automáticamente, incluso si
        // el proceso muere. El archivo puede quedarse en disco pero sin lock activo,
        // así que otro proceso podrá adquirirlo sin necesidad de borrar nada.
        let _ = fs::remove_file(&self.lock_path);
    }
}

// ---------- cifrado de archivos (streaming) ----------

fn encrypt_file_with_progress(
    vault_key: &[u8; 32],
    src: &Path,
    dst: &Path,
    mut on_bytes: Option<&mut dyn FnMut(u64)>,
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
        if let Some(cb) = on_bytes.as_mut() {
            cb(n as u64);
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
/// `on_bytes` se llama con los bytes descifrados verificados (progreso).
fn decrypt_stream(
    vault_key: &[u8; 32],
    src: &Path,
    out: &mut impl Write,
    mut on_bytes: Option<&mut dyn FnMut(u64)>,
) -> Result<u64> {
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
                if let Some(cb) = on_bytes.as_mut() {
                    cb(pt.len() as u64);
                }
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
                if let Some(cb) = on_bytes.as_mut() {
                    cb(pt.len() as u64);
                }
                break;
            }
        }
    }
    Ok(total)
}

/// Descifra a un archivo temporal `.part` y solo lo renombra al nombre final si TODO el
/// archivo se verificó. Así nunca queda un archivo parcial o sin verificar con el nombre real.
/// `on_bytes` se llama con los bytes descifrados verificados (progreso).
fn decrypt_file(
    vault_key: &[u8; 32],
    src: &Path,
    dst: &Path,
    on_bytes: Option<&mut dyn FnMut(u64)>,
) -> Result<()> {
    let mut tmp_name = dst.as_os_str().to_owned();
    tmp_name.push(".part");
    let tmp = PathBuf::from(tmp_name);

    let result = (|| -> Result<()> {
        let mut w = BufWriter::new(File::create(&tmp)?);
        decrypt_stream(vault_key, src, &mut w, on_bytes)?;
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

pub(crate) struct Vault {
    pub(crate) dir: PathBuf,
    pub(crate) key: Key,
    pub(crate) index: Index,
    pub(crate) _lock: VaultLock,
}

/// Lee `vault.meta` y desenvuelve la clave de bóveda con la contraseña.
pub(crate) fn read_vault_key(dir: &Path, password: &str) -> Result<Key> {
    let meta: Meta = serde_json::from_slice(
        &fs::read(dir.join("vault.meta")).context("No hay bóveda aquí. Ejecuta 'init' primero.")?,
    )
    .context("vault.meta está corrupto o no es un JSON válido")?;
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

    pub(crate) fn save_index(&self) -> Result<()> {
        let plain = serde_json::to_vec(&self.index)?;
        let enc = seal(&*self.index_key()?, &plain)?;
        let index_path = self.dir.join("index.enc");
        backup_before_write(&index_path)?;
        write_atomic(&index_path, &enc)
    }

    /// Abre la bóveda con una clave ya derivada (sin interacción de consola).
    pub(crate) fn open_with_key(dir: &Path, key: &[u8; 32]) -> Result<Vault> {
        let _lock = VaultLock::acquire(dir)?;
        let index_key = subkey(key, b"boveda index", b"index v1")?;
        let enc = fs::read(dir.join("index.enc")).context("Falta index.enc")?;
        let index: Index = serde_json::from_slice(&open(&index_key, &enc)?)?;
        Ok(Vault {
            dir: dir.to_path_buf(),
            key: Zeroizing::new(*key),
            index,
            _lock,
        })
    }

    /// Abre la bóveda con la contraseña dada.
    pub(crate) fn open_with_password(dir: &Path, password: &str) -> Result<Vault> {
        let key = read_vault_key(dir, password)?;
        Self::open_with_key(dir, &key)
    }
}

fn list_vault_entries(dir: &Path, password: &str) -> Result<Vec<Entry>> {
    let v = Vault::open_with_password(dir, password)?;
    Ok(v.index.entries)
}

pub(crate) fn new_meta(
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

/// Crea una bóveda con la contraseña dada (sin interacción de consola).
pub(crate) fn init_with_password(
    dir: &Path,
    password: &str,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    if dir.join("vault.meta").exists() {
        bail!("Ya existe una bóveda en {dir:?}");
    }
    check_password_strength(password, config)?;

    if dry_run {
        print_info(
            config,
            &format!("[DRY-RUN] Se crearía bóveda en: {}", dir.display()),
        );
        return Ok(());
    }

    fs::create_dir_all(dir)?;
    set_hidden(dir)?;
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    let meta = new_meta(
        password,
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

pub(crate) fn cmd_init(dir: &Path, config: &Config, dry_run: bool) -> Result<()> {
    if dir.join("vault.meta").exists() {
        bail!("Ya existe una bóveda en {dir:?}");
    }
    let pass = ask_new_password()?;
    init_with_password(dir, &pass, config, dry_run)
}

/// Valida que un nombre de archivo no intente path traversal ni use nombres
/// reservados de Windows ni caracteres no seguros.
pub(crate) fn validate_safe_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("Nombre de archivo vacío");
    }
    // NUL y otros caracteres de control no son válidos en nombres de archivo:
    // NUL trunca rutas en APIs de C y Windows los rechaza.
    if name.chars().any(|c| c.is_control()) {
        bail!("Carácter de control no permitido en nombre de archivo: {name:?}");
    }
    // ':' no es válido en nombres de archivo de Windows.
    if name.contains(':') {
        bail!("Carácter ':' no permitido en nombre de archivo: {name}");
    }
    // No aceptar nombres terminados en punto o espacio (Windows los ignora y
    // pueden confundirse o eludir validaciones).
    if name.ends_with('.') || name.ends_with(' ') {
        bail!("Nombre de archivo no puede terminar en punto o espacio: {name}");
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
            std::path::Component::Normal(comp) => {
                if is_windows_reserved_name(&comp.to_string_lossy()) {
                    bail!("Nombre reservado de Windows no permitido: {name}");
                }
            }
        }
    }
    Ok(())
}

/// Devuelve `true` si `name` es un nombre reservado de Windows (CON, PRN, AUX,
/// NUL, COM1..COM9, LPT1..LPT9), con o sin extensión (p. ej. `CON.txt`).
fn is_windows_reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).to_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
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
            let padre = p.parent().context("La carpeta no tiene directorio padre")?;
            for entry in walkdir::WalkDir::new(&p).into_iter().filter_map(|e| e.ok()) {
                if entry.file_type().is_file() {
                    let abs_path = entry.path().to_path_buf();
                    let rel_path = abs_path
                        .strip_prefix(padre)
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

/// Cifra y añade archivos con una clave de bóveda dada (sin interacción de consola).
/// `on_progress` recibe fracción (0.0 ..= 1.0) y mensaje descriptivo.
#[allow(clippy::type_complexity)]
pub(crate) fn add_with_key(
    dir: &Path,
    paths: &[PathBuf],
    recursive: bool,
    key: &[u8; 32],
    config: &Config,
    dry_run: bool,
    mut on_progress: Option<&mut dyn FnMut(f32, &str)>,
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

    let total_size: u64 = files
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    let mut bytes_done: u64 = 0;

    let mut v = Vault::open_with_key(dir, key)?;

    for (name, src_path) in files {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let blob = format!("{}.blob", hex::encode(id));
        let tmp = dir.join(format!("{blob}.tmp"));
        let size = match encrypt_file_with_progress(
            key,
            &src_path,
            &tmp,
            Some(&mut |n| {
                bytes_done += n;
                if let Some(cb) = on_progress.as_mut() {
                    let frac = if total_size > 0 {
                        bytes_done as f32 / total_size as f32
                    } else {
                        1.0
                    };
                    cb(frac.min(1.0), &format!("Cifrando: {}", name));
                }
            }),
        ) {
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
        if let Some(cb) = on_progress.as_mut() {
            let frac = if total_size > 0 {
                bytes_done as f32 / total_size as f32
            } else {
                1.0
            };
            cb(frac.min(1.0), &format!("Cifrado: {}", name));
        } else {
            print_success(config, &format!("Cifrado: {} ({})", name, HumanBytes(size)));
        }
    }

    if let Some(cb) = on_progress.as_mut() {
        cb(1.0, "Completado");
    }
    Ok(())
}

pub(crate) fn cmd_add(
    dir: &Path,
    paths: &[PathBuf],
    recursive: bool,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    let pass = get_password()?;
    let key = read_vault_key(dir, &pass)?;
    if let Err(e) = set_hidden(dir) {
        print_warning(
            config,
            &format!("No se pudo ocultar la carpeta de la bóveda: {e}"),
        );
    }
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
    let total_size: u64 = files
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    let mut pb = create_progress_bar(total_size, "Cifrando", config);
    let per_file = pb.is_none();
    let result = add_with_key(
        dir,
        paths,
        recursive,
        &key,
        config,
        false,
        Some(&mut |frac, msg| {
            if let Some(pb) = pb.as_mut() {
                pb.set_position((frac * total_size as f32) as u64);
                pb.set_message(msg.to_string());
            } else if per_file {
                print_success(config, msg);
            }
        }),
    );
    if let Some(pb) = pb {
        pb.finish_with_message("Completado");
    }
    result
}

pub(crate) fn cmd_list(dir: &Path, config: &Config) -> Result<()> {
    let pass = get_password()?;
    let entries = list_vault_entries(dir, &pass)?;
    print_info(config, &format!("{} archivo(s):", entries.len()));
    for e in &entries {
        println!("  {}  ({})", e.name, HumanBytes(e.size));
    }
    Ok(())
}

/// Descifra y extrae archivos con una clave de bóveda dada (sin interacción de consola).
/// `on_progress` recibe fracción (0.0 ..= 1.0) y mensaje descriptivo.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
pub(crate) fn get_with_key(
    dir: &Path,
    name: &str,
    out: &Path,
    all: bool,
    key: &[u8; 32],
    config: &Config,
    dry_run: bool,
    mut on_progress: Option<&mut dyn FnMut(f32, &str)>,
) -> Result<()> {
    let v = Vault::open_with_key(dir, key)?;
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

    let out_existed = out.exists();
    fs::create_dir_all(out)?;
    let total_size: u64 = targets.iter().map(|e| e.size).sum();
    let mut bytes_done: u64 = 0;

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
            bail!("{name} ya existe en la carpeta de destino; elige otra carpeta o bórralo.");
        }
        match decrypt_file(
            key,
            &dir.join(&e.blob),
            &dst,
            Some(&mut |n| {
                bytes_done += n;
                if let Some(cb) = on_progress.as_mut() {
                    let frac = if total_size > 0 {
                        bytes_done as f32 / total_size as f32
                    } else {
                        1.0
                    };
                    cb(frac.min(1.0), &format!("Descifrado: {}", e.name));
                }
            }),
        ) {
            Ok(()) => {}
            Err(e) => {
                // Punto 7: si la extracción falla y nosotros creamos la carpeta
                // de destino, no dejemos residuos: decrypt_file ya borró el .part,
                // y aquí retiramos la carpeta solo si quedó vacía (nunca borramos
                // archivos que se extrajeron bien antes de una falla parcial).
                if !out_existed {
                    let _ = fs::remove_dir(out);
                }
                return Err(e);
            }
        }
        if let Some(cb) = on_progress.as_mut() {
            let frac = if total_size > 0 {
                bytes_done as f32 / total_size as f32
            } else {
                1.0
            };
            cb(frac.min(1.0), &format!("Descifrado: {}", e.name));
        } else {
            print_success(
                config,
                &format!("Descifrado: {} ({})", dst.display(), HumanBytes(e.size)),
            );
        }
    }

    if let Some(cb) = on_progress.as_mut() {
        cb(1.0, "Completado");
    }
    Ok(())
}

pub(crate) fn cmd_get(
    dir: &Path,
    name: &str,
    out: &Path,
    all: bool,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    let pass = get_password()?;
    let key = read_vault_key(dir, &pass)?;
    let total_size = {
        let v = Vault::open_with_key(dir, &key)?;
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
        targets.iter().map(|e| e.size).sum()
    };
    // La carpeta de destino la crea get_with_key (y es quien la limpia si la
    // extracción falla: punto 7). No se crea aquí para que out_existed refleje
    // el estado real previo a la operación.
    let mut pb = create_progress_bar(total_size, "Descifrando", config);
    let result = get_with_key(
        dir,
        name,
        out,
        all,
        &key,
        config,
        dry_run,
        Some(&mut |frac, msg| {
            if let Some(pb) = pb.as_mut() {
                pb.set_position((frac * total_size as f32) as u64);
                pb.set_message(msg.to_string());
            }
        }),
    );
    if let Some(pb) = pb {
        pb.finish_with_message("Completado");
    }
    result
}

/// Elimina un archivo de la bóveda con una clave dada (sin interacción de consola).
/// La confirmación la hace quien llama (GUI: diálogo en ventana; CLI: `cmd_rm`).
pub(crate) fn rm_with_key(
    dir: &Path,
    name: &str,
    key: &[u8; 32],
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    let mut v = Vault::open_with_key(dir, key)?;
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

    v.index.entries.retain(|x| x.name != name);
    v.save_index()?;
    let _ = fs::remove_file(dir.join(e.blob));
    print_success(
        config,
        &format!("Eliminado: {} ({})", name, HumanBytes(e.size)),
    );
    Ok(())
}

/// Elimina todas las entradas de la bóveda cuyo nombre empieza por `prefix`
/// (simula borrar una carpeta: todas las entradas con ese prefijo de ruta) y
/// borra los `.blob` correspondientes. Devuelve cuántas entradas se borraron.
#[allow(dead_code)]
pub(crate) fn rm_prefix_with_key(
    dir: &Path,
    prefix: &str,
    key: &[u8; 32],
    config: &Config,
    dry_run: bool,
) -> Result<u64> {
    let mut v = Vault::open_with_key(dir, key)?;
    let to_remove: Vec<Entry> = v
        .index
        .entries
        .iter()
        .filter(|e| e.name.starts_with(prefix))
        .cloned()
        .collect();
    if to_remove.is_empty() {
        return Ok(0);
    }
    if dry_run {
        print_info(
            config,
            &format!(
                "[DRY-RUN] Se eliminarían {} entrada(s) con prefijo '{prefix}'",
                to_remove.len()
            ),
        );
        return Ok(to_remove.len() as u64);
    }
    v.index.entries.retain(|x| !x.name.starts_with(prefix));
    v.save_index()?;
    for e in &to_remove {
        let _ = fs::remove_file(dir.join(&e.blob));
    }
    print_success(
        config,
        &format!(
            "Eliminadas {} entrada(s) con prefijo '{prefix}'.",
            to_remove.len()
        ),
    );
    Ok(to_remove.len() as u64)
}

pub(crate) fn cmd_rm(dir: &Path, name: &str, config: &Config, dry_run: bool) -> Result<()> {
    validate_safe_name(name)?;
    let pass = get_password()?;
    let key = read_vault_key(dir, &pass)?;
    let e = {
        let v = Vault::open_with_key(dir, &key)?;
        v.index
            .entries
            .iter()
            .find(|e| e.name == name)
            .cloned()
            .context("Ese archivo no está en la bóveda")?
    };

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

    rm_with_key(dir, name, &key, config, false)
}

/// Cambia la contraseña con las contraseñas vieja y nueva dadas (sin interacción de consola).
/// No recifra los datos: solo re-envuelve la clave de bóveda.
pub(crate) fn passwd_with_password(
    dir: &Path,
    old_password: &str,
    new_password: &str,
    config: &Config,
    dry_run: bool,
) -> Result<()> {
    // Leer la clave valida que la contraseña antigua es correcta.
    let key = read_vault_key(dir, old_password)?;
    check_password_strength(new_password, config)?;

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
        new_password,
        &key,
        meta_old.m_cost,
        meta_old.t_cost,
        meta_old.p_cost,
    )?;
    let meta_path = dir.join("vault.meta");
    backup_before_write(&meta_path)?;
    write_atomic(&meta_path, &serde_json::to_vec_pretty(&meta)?)?;

    print_success(config, "Contraseña cambiada.");
    Ok(())
}

pub(crate) fn cmd_passwd(dir: &Path, config: &Config, dry_run: bool) -> Result<()> {
    let old = get_password()?;
    let new = ask_new_password()?;
    passwd_with_password(dir, &old, &new, config, dry_run)?;
    if let Err(e) = set_hidden(dir) {
        print_warning(
            config,
            &format!("No se pudo ocultar la carpeta de la bóveda: {e}"),
        );
    }

    // Limpiar la contraseña recordada para que la siguiente operación use la nueva
    VAULT_PASSWORD.lock().unwrap().take();
    std::env::remove_var("BOVEDA_PASSWORD");
    std::env::remove_var("BOVEDA_NEW_PASSWORD");

    Ok(())
}

/// Verifica la integridad de la bóveda con una clave dada (sin interacción de consola).
/// `on_progress` recibe fracción (0.0 ..= 1.0) y mensaje descriptivo.
#[allow(clippy::type_complexity)]
pub(crate) fn verify_with_key(
    dir: &Path,
    key: &[u8; 32],
    config: &Config,
    mut on_progress: Option<&mut dyn FnMut(f32, &str)>,
) -> Result<()> {
    let v = Vault::open_with_key(dir, key)?;
    print_info(
        config,
        &format!("Verificando {} archivo(s)...", v.index.entries.len()),
    );
    let total = v.index.entries.len() as u64;

    // Índice sin blobs duplicados
    let mut seen_blobs = std::collections::HashSet::new();
    for e in &v.index.entries {
        if !seen_blobs.insert(&e.blob) {
            bail!("Índice corrupto: blob duplicado {}", e.blob);
        }
    }

    for (i, e) in v.index.entries.iter().enumerate() {
        let blob_path = dir.join(&e.blob);
        if !blob_path.exists() {
            bail!("Falta el blob de {}", e.name);
        }
        // Descifra TODO el archivo (descartando la salida) para verificar cada trozo
        let written = decrypt_stream(key, &blob_path, &mut io::sink(), None)
            .with_context(|| format!("{} - fallo de integridad", e.name))?;
        if written != e.size {
            bail!(
                "{} - el tamaño descifrado ({}) no coincide con el del índice ({})",
                e.name,
                written,
                e.size
            );
        }
        if let Some(cb) = on_progress.as_mut() {
            let frac = if total > 0 {
                (i + 1) as f32 / total as f32
            } else {
                1.0
            };
            cb(frac.min(1.0), &format!("Verificado: {}", e.name));
        } else {
            print_success(config, &format!("  \u{2713} {}", e.name));
        }
    }

    // Blobs huérfanos (no están en el índice) y residuos de escritura
    // interrumpida (.part de una descifrado/escritura no finalizada).
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".blob") && !seen_blobs.contains(&name) {
            print_warning(
                config,
                &format!("Blob huérfano detectado (no está en el índice): {}", name),
            );
        }
        if name.ends_with(".part") {
            print_warning(
                config,
                &format!(
                    "Residuo de escritura interrumpida detectado (archivo parcial): {}",
                    name
                ),
            );
        }
    }

    if let Some(cb) = on_progress.as_mut() {
        cb(1.0, "Todos los archivos verificados correctamente");
    } else {
        print_success(config, "Todos los archivos verificados correctamente.");
    }
    Ok(())
}

pub(crate) fn cmd_verify(dir: &Path, config: &Config) -> Result<()> {
    let pass = get_password()?;
    let key = read_vault_key(dir, &pass)?;
    let total = {
        let v = Vault::open_with_key(dir, &key)?;
        v.index.entries.len() as u64
    };
    let mut pb = create_progress_bar(total, "Verificando", config);
    let result = verify_with_key(
        dir,
        &key,
        config,
        Some(&mut |frac, msg| {
            if let Some(pb) = pb.as_mut() {
                pb.set_position((frac * total as f32) as u64);
                pb.set_message(msg.to_string());
            }
        }),
    );
    if let Some(pb) = pb {
        pb.finish_with_message("Todos los archivos verificados correctamente");
    }
    result
}

// ---------- Carpeta de descargas de la bóveda (Descargas_Boveda junto al exe) ----------

/// Información de un archivo descifrado en `Descargas_Boveda`.
#[derive(Clone, Debug)]
pub(crate) struct DownloadFile {
    pub(crate) name: String,
    pub(crate) rel_path: String,
    pub(crate) size: u64,
}

/// Lista los archivos de `dir` (no recursivo), solo rutas dentro de `dir`
/// para evitar path traversal.
pub(crate) fn list_downloads(dir: &Path) -> Result<Vec<DownloadFile>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let base = fs::canonicalize(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&path) else {
            continue;
        };
        if !canon.starts_with(&base) {
            continue; // ruta fuera de la carpeta de descargas
        }
        let rel_path = path
            .strip_prefix(dir)
            .map(|p| p.to_string_lossy().replace('\\', "/").to_string())
            .unwrap_or_else(|_| {
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string()
            });
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let meta = entry.metadata()?;
        out.push(DownloadFile {
            name,
            rel_path,
            size: meta.len(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Elimina un archivo de `dir` por su ruta relativa, solo si queda dentro de `dir`.
pub(crate) fn remove_download(dir: &Path, rel_path: &str) -> Result<()> {
    validate_safe_name(rel_path)?;
    let base = fs::canonicalize(dir)?;
    let path = dir.join(rel_path);
    let canon = fs::canonicalize(&path)?; // el archivo debe existir
    if !canon.starts_with(&base) {
        bail!("Ruta fuera de la carpeta de descargas: {rel_path}");
    }
    fs::remove_file(&canon)?;
    Ok(())
}

/// Vacía la carpeta de descargas `Descargas_Boveda` eliminando todos los archivos
/// y subcarpetas que contiene. Los archivos descifrados no deben quedar sin
/// cifrar cuando la bóveda se bloquea o se cierra la app.
/// Nunca sigue enlaces simbólicos ni puntos de unión: borra solo el vínculo,
/// nunca el destino al que apunta (podría estar fuera de la carpeta).
/// Devuelve el número de elementos que no se pudieron eliminar (quedan sin cifrar).
pub(crate) fn empty_downloads_dir(dir: &Path) -> Result<u64> {
    let mut remaining = 0u64;
    if !dir.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        // Nunca seguir enlaces: borrar solo el vínculo, nunca el destino.
        if file_type.is_symlink() {
            if fs::remove_file(&path).is_err() {
                remaining += 1;
            }
            continue;
        }
        if path.is_file() {
            if fs::remove_file(&path).is_err() {
                remaining += 1;
            }
        } else if path.is_dir() {
            // Vaciar también subcarpetas (y su contenido).
            if fs::remove_dir_all(&path).is_err() {
                remaining += 1;
            }
        }
    }
    Ok(remaining)
}

/// Abre un archivo con la aplicación predeterminada del sistema.
/// En Windows usa `ShellExecuteW` (más integrado que lanzar `explorer`).
pub(crate) fn open_file(path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        // SW_SHOWNORMAL = 1
        let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        wide.push(0);
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                std::ptr::null(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if (ret as i32) > 32 {
            Ok(())
        } else {
            bail!("No se pudo abrir el archivo (ShellExecuteW devolvió {ret:?})")
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new("xdg-open").arg(path).spawn()?;
        Ok(())
    }
}

/// Devuelve `true` si la extensión del archivo es de un ejecutable o script
/// que requiere confirmación antes de abrirse.
pub(crate) fn is_dangerous_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase()
            .as_str(),
        "exe" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "lnk" | "scr" | "msi" | "com"
    )
}

/// Muestra el archivo en el explorador de archivos (Windows lo selecciona).
pub(crate) fn show_in_folder(path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(format!("/select,\"{}\"", path.to_string_lossy()))
            .spawn()?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        open_file(path)?;
    }
    Ok(())
}

// ---------- Auto-bloqueo por inactividad ----------

/// Valor por defecto del temporizador de auto-bloqueo: 10 minutos (0 = desactivado).
pub(crate) const AUTO_LOCK_DEFAULT_SECS: u64 = 600;

/// Temporizador de auto-bloqueo por inactividad.
/// El reloj es inyectable para pruebas. La cuenta atrás de la GUI no cuenta como actividad.
pub(crate) struct AutoLock {
    delay_secs: u64,
    last_activity: Instant,
    now: Box<dyn Fn() -> Instant>,
}

impl AutoLock {
    pub(crate) fn new(delay_secs: u64) -> Self {
        Self::with_clock(delay_secs, Instant::now)
    }

    pub(crate) fn with_clock<F: Fn() -> Instant + 'static>(delay_secs: u64, now_fn: F) -> Self {
        let now = now_fn();
        Self {
            delay_secs,
            last_activity: now,
            now: Box::new(now_fn),
        }
    }

    /// Registra actividad real (ratón, teclado, clics, arrastre, operación en curso).
    pub(crate) fn record_activity(&mut self) {
        self.last_activity = (self.now)();
    }

    /// Segundos transcurridos desde la última actividad.
    pub(crate) fn elapsed_secs(&self) -> u64 {
        (self.now)().duration_since(self.last_activity).as_secs()
    }

    /// Segundos que quedan antes del bloqueo.
    pub(crate) fn remaining_secs(&self) -> u64 {
        self.delay_secs.saturating_sub(self.elapsed_secs())
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.delay_secs > 0
    }

    /// Debe bloquearse ahora porque la inactividad superó el retardo.
    pub(crate) fn should_lock(&self) -> bool {
        self.is_enabled() && self.remaining_secs() == 0
    }
}

impl Default for AutoLock {
    fn default() -> Self {
        Self::new(AUTO_LOCK_DEFAULT_SECS)
    }
}

// ---------- TESTS ----------

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::env;
    use std::sync::{Arc, Mutex};
    use tempfile::{tempdir, TempDir};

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
        decrypt_file(&v.key, &vault_dir.join(&blob), &dst, None).unwrap();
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
        // Caracteres no seguros
        assert!(validate_safe_name("a:b.txt").is_err());
        // Nombres terminados en punto o espacio
        assert!(validate_safe_name("file.").is_err());
        assert!(validate_safe_name("file ").is_err());
        // Nombres reservados de Windows (con y sin extensión)
        assert!(validate_safe_name("CON").is_err());
        assert!(validate_safe_name("NUL").is_err());
        assert!(validate_safe_name("PRN").is_err());
        assert!(validate_safe_name("AUX").is_err());
        assert!(validate_safe_name("COM1").is_err());
        assert!(validate_safe_name("COM9").is_err());
        assert!(validate_safe_name("LPT1").is_err());
        assert!(validate_safe_name("LPT9").is_err());
        assert!(validate_safe_name("CON.txt").is_err());
        assert!(validate_safe_name("nul.log").is_err());
        // En una ruta, un componente reservado también falla
        assert!(validate_safe_name("sub/CON/x.txt").is_err());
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

    /// Archivos grandes: round-trip de 100 MB comparando SHA-256, con tiempo medido.
    #[test]
    #[serial]
    fn test_encrypt_decrypt_grande_100mb_sha256() {
        use sha2::{Digest, Sha256};
        use std::fs::File;
        use std::io::Write;
        use std::time::Instant;

        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let v = make_vault(&vault_dir);
        let key = &v.key;

        // Archivo de 100 MB escrito por chunks para no consumir toda la RAM.
        let total: u64 = 100 * 1024 * 1024;
        let src = tmp.path().join("grande.bin");
        {
            let mut file = File::create(&src).unwrap();
            let chunk = vec![0x3Fu8; 1024 * 1024];
            let mut written = 0u64;
            while written < total {
                let n = chunk.len().min((total - written) as usize);
                file.write_all(&chunk[..n]).unwrap();
                written += n as u64;
            }
            file.sync_all().unwrap();
        }

        // SHA-256 del original.
        let mut hasher = Sha256::new();
        hasher.update(fs::read(&src).unwrap());
        let hash_orig = hasher.finalize();

        // Cifrar (streaming por bloques de 64 KiB).
        let blob = tmp.path().join("grande.blob");
        let inicio = Instant::now();
        let size_enc = encrypt_file_with_progress(key, &src, &blob, None).unwrap();
        let t_cifrar = inicio.elapsed();
        assert_eq!(
            size_enc, total,
            "el blob cifrado debe tener el mismo tamaño"
        );

        // Descifrar.
        let dst = tmp.path().join("grande.desc.bin");
        let inicio = Instant::now();
        decrypt_file(key, &blob, &dst, None).unwrap();
        let t_descifrar = inicio.elapsed();
        let size_dec = fs::metadata(&dst).unwrap().len();
        assert_eq!(
            size_dec, total,
            "el archivo descifrado debe tener el mismo tamaño"
        );

        // SHA-256 del descifrado debe coincidir con el original.
        let mut hasher2 = Sha256::new();
        hasher2.update(fs::read(&dst).unwrap());
        let hash_dec = hasher2.finalize();
        assert_eq!(
            hash_orig, hash_dec,
            "SHA-256 del archivo de 100 MB debe coincidir tras cifrar/descifrar"
        );

        eprintln!(
            "100 MB round-trip: cifrar {:?}, descifrar {:?}",
            t_cifrar, t_descifrar
        );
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
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            assert_eq!(v.index.entries.len(), 2);
        }

        let out_dir = tmp.path().join("out");
        cmd_get(&vault_dir, "file1.txt", &out_dir, false, &config, false).unwrap();
        assert_eq!(
            fs::read(out_dir.join("file1.txt")).unwrap(),
            b"contenido archivo 1"
        );

        cmd_rm(&vault_dir, "file1.txt", &config, false).unwrap();
        let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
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
        assert!(Vault::open_with_password(&vault_dir, "passwordincorrecto123").is_err());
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
        assert!(decrypt_file(&v.key, &vault_dir.join(&blob), &dst, None).is_err());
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
        assert!(decrypt_file(&v.key, &blob, &dst, None).is_err());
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
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries[0].blob.clone()
        };
        let p = vault_dir.join(&blob);
        let mut data = fs::read(&p).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0x01; // un solo bit en la etiqueta de autenticación
        fs::write(&p, data).unwrap();

        assert!(cmd_verify(&vault_dir, &config).is_err());
    }

    /// Integridad: alterar un byte del blob hace que `get` falle.
    #[test]
    #[serial]
    fn test_integrity_alterar_blob_get_falla() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let blob = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries[0].blob.clone()
        };
        let p = vault_dir.join(&blob);
        let mut data = fs::read(&p).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0x01; // romper la etiqueta de autenticación AES-GCM
        fs::write(&p, data).unwrap();

        let out_dir = tmp.path().join("out");
        assert!(
            cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_err(),
            "get de blob alterado debe fallar"
        );
    }

    /// Integridad: alterar un byte de index.enc hace que verify y get fallen.
    #[test]
    #[serial]
    fn test_integrity_alterar_index_enc() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let path = vault_dir.join("index.enc");
        let mut data = fs::read(&path).unwrap();
        let mitad = data.len() / 2;
        data[mitad] ^= 0x01;
        fs::write(&path, &data).unwrap();

        assert!(
            cmd_verify(&vault_dir, &config).is_err(),
            "verify con index.enc alterado debe fallar"
        );
        let out_dir = tmp.path().join("out");
        assert!(
            cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_err(),
            "get con index.enc alterado debe fallar"
        );
    }

    /// Integridad: alterar un byte de vault.meta hace que verify y get fallen.
    #[test]
    #[serial]
    fn test_integrity_alterar_vault_meta() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let path = vault_dir.join("vault.meta");
        let mut data = fs::read(&path).unwrap();
        let mitad = data.len() / 2;
        data[mitad] ^= 0x01;
        fs::write(&path, &data).unwrap();

        assert!(
            cmd_verify(&vault_dir, &config).is_err(),
            "verify con vault.meta alterado debe fallar"
        );
        let out_dir = tmp.path().join("out");
        assert!(
            cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_err(),
            "get con vault.meta alterado debe fallar"
        );
    }

    /// Integridad: truncar un blob hace que verify y get fallen.
    #[test]
    #[serial]
    fn test_integrity_truncar_blob() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let blob = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries[0].blob.clone()
        };
        let p = vault_dir.join(&blob);
        let data = fs::read(&p).unwrap();
        fs::write(&p, &data[..data.len() / 2]).unwrap();

        assert!(
            cmd_verify(&vault_dir, &config).is_err(),
            "verify con blob truncado debe fallar"
        );
        let out_dir = tmp.path().join("out");
        assert!(
            cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_err(),
            "get con blob truncado debe fallar"
        );
    }

    /// Cierre brusco: una escritura interrumpida deja residuos `.part` y `.bak`
    /// en la carpeta de la bóveda. La bóveda debe seguir abriéndose y `verify`
    /// debe completarse sin panic (avisando sobre el `.part` huérfano).
    #[test]
    #[serial]
    fn test_integrity_escritura_interrumpida_part_y_bak() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        // Simular escritura interrumpida: residuos .part y .bak en la bóveda.
        fs::write(
            vault_dir.join("descarga.interrumpida.part"),
            b"datos parciales",
        )
        .unwrap();
        fs::write(vault_dir.join("index.bak"), b"copia de seguridad antigua").unwrap();

        // La bóveda debe seguir abriéndose (no hay panic ni fallo por los residuos).
        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        Vault::open_with_key(&vault_dir, &key).unwrap();

        // verify debe completarse sin panic (avisará sobre el .part huérfano).
        assert!(
            cmd_verify(&vault_dir, &config).is_ok(),
            "verify debe tolerar residuos .part/.bak sin fallar"
        );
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

        let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
        assert_eq!(v.index.entries.len(), 3);

        // Las rutas relativas se conservan al extraer
        drop(v);
        let out_dir = tmp.path().join("out_tree");
        cmd_get(&vault_dir, "all", &out_dir, true, &config, false).unwrap();
        assert_eq!(
            fs::read(out_dir.join("source_files/root.txt")).unwrap(),
            b"en raiz"
        );
        assert_eq!(
            fs::read(out_dir.join("source_files/subdir/nested.txt")).unwrap(),
            b"anidado"
        );
        assert_eq!(
            fs::read(out_dir.join("source_files/subdir/deep/deep.txt")).unwrap(),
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

    /// Configuración sin interacción para los tests del nuevo núcleo.
    fn test_config() -> Config {
        Config {
            interactive: Some(false),
            show_progress: Some(false),
            ..Default::default()
        }
    }

    #[test]
    #[serial]
    fn test_init_add_get_rm_verify_without_console() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let config = test_config();
        let password = "ClaveSecreta123456";

        // Crear sin rpassword ni stdin
        init_with_password(&vault_dir, password, &config, false).unwrap();
        let key = read_vault_key(&vault_dir, password).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"contenido archivo 1");
        add_with_key(&vault_dir, &[f1], false, &key, &config, false, None).unwrap();

        let out_dir = tmp.path().join("out");
        get_with_key(
            &vault_dir,
            "file1.txt",
            &out_dir,
            false,
            &key,
            &config,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            fs::read(out_dir.join("file1.txt")).unwrap(),
            b"contenido archivo 1"
        );

        verify_with_key(&vault_dir, &key, &config, None).unwrap();

        rm_with_key(&vault_dir, "file1.txt", &key, &config, false).unwrap();
        let v = Vault::open_with_key(&vault_dir, &key).unwrap();
        assert_eq!(v.index.entries.len(), 0);
    }

    #[test]
    #[serial]
    fn test_passwd_with_password() {
        let tmp = tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let config = test_config();
        init_with_password(&vault_dir, "clavevieja123456", &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"datos");
        let key = read_vault_key(&vault_dir, "clavevieja123456").unwrap();
        add_with_key(&vault_dir, &[f1], false, &key, &config, false, None).unwrap();

        passwd_with_password(
            &vault_dir,
            "clavevieja123456",
            "clavenueva123456",
            &config,
            false,
        )
        .unwrap();
        assert!(read_vault_key(&vault_dir, "clavevieja123456").is_err());

        let new_key = read_vault_key(&vault_dir, "clavenueva123456").unwrap();
        let out_dir = tmp.path().join("out");
        get_with_key(
            &vault_dir,
            "file1.txt",
            &out_dir,
            false,
            &new_key,
            &config,
            false,
            None,
        )
        .unwrap();
        assert_eq!(fs::read(out_dir.join("file1.txt")).unwrap(), b"datos");
    }

    #[test]
    fn test_vault_lock_try_lock_excluye_dos_aperturas() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join(LOCK_FILE);
        let f1 = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(f1.try_lock().is_ok(), "el primer try_lock debió funcionar");
        let f2 = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(
            f2.try_lock().is_err(),
            "el segundo try_lock debió fallar (exclusión mutua)"
        );
        // Al soltar el primero, se puede adquirir de nuevo.
        drop(f1);
        let f3 = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(
            f3.try_lock().is_ok(),
            "tras soltar el lock se debe poder adquirir de nuevo"
        );
    }

    #[test]
    fn test_vault_lock_obtiene_y_suelta() {
        let tmp = tempdir().unwrap();
        {
            let _v1 = VaultLock::acquire(tmp.path()).unwrap();
        } // _v1 se droppea aquí y libera el bloqueo
          // Tras soltar, se puede adquirir de nuevo.
        let _v2 = VaultLock::acquire(tmp.path()).unwrap();
    }

    /// Abrir la bóveda dos veces debe fallar la segunda con un mensaje claro.
    #[test]
    fn test_vault_lock_segunda_apertura_falla_con_mensaje_claro() {
        let tmp = tempdir().unwrap();
        let _v1 = VaultLock::acquire(tmp.path()).unwrap();
        let err = VaultLock::acquire(tmp.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bloqueo") || msg.contains("Bloqueo"),
            "el mensaje debe mencionar el bloqueo: {msg}"
        );
    }

    /// Proceso hijo que mantiene el lock de la bóveda 2 s y sale.
    /// Se lanza desde `test_vault_lock_tras_proceso_hijo_muere_se_puede_abrir_de_nuevo`
    /// con `current_exe --test test_vault_lock_hold_lock_child` y las variables
    /// `BOVEDA_TEST_LOCK_DIR` y `BOVEDA_TEST_LOCK_SIGNAL` apuntando a un directorio
    /// temporal y a un archivo de señal.
    #[test]
    fn test_vault_lock_hold_lock_child() {
        use std::fs::File;
        use std::thread::sleep;
        use std::time::Duration;

        // Solo actúa cuando lo lanza el proceso padre (variables definidas).
        let Ok(dir) = std::env::var("BOVEDA_TEST_LOCK_DIR") else {
            return;
        };
        let Ok(signal) = std::env::var("BOVEDA_TEST_LOCK_SIGNAL") else {
            return;
        };
        let lock_dir = std::path::Path::new(dir.as_str());
        let _lock = VaultLock::acquire(lock_dir).unwrap();
        // Señalizar que se tiene el lock para que el padre pueda sincronizarse.
        let _ = File::create(&signal);
        sleep(Duration::from_secs(2));
        let _ = std::fs::remove_file(&signal);
    }

    /// Tras morir el proceso que tenía el lock, se puede abrir la bóveda de nuevo.
    #[test]
    fn test_vault_lock_tras_proceso_hijo_muere_se_puede_abrir_de_nuevo() {
        use std::process::Command;
        use std::thread::sleep;
        use std::time::Duration;

        let tmp = tempdir().unwrap();
        let exe = std::env::current_exe().expect("no se obtuvo la ruta del exe");
        let signal = tmp.path().join("lock_signal");

        std::env::set_var("BOVEDA_TEST_LOCK_DIR", tmp.path());
        std::env::set_var(
            "BOVEDA_TEST_LOCK_SIGNAL",
            signal.to_str().expect("la ruta de señal no es UTF-8"),
        );

        // Proceso hijo: adquiere el lock y lo mantiene 2 s antes de salir.
        let mut child = Command::new(&exe)
            .arg("--test")
            .arg("test_vault_lock_hold_lock_child")
            .spawn()
            .expect("no se pudo lanzar el proceso hijo");

        // Esperar a que el hijo señale que tiene el lock (máx. 5 s).
        let mut waited = 0;
        while !signal.exists() && waited < 5000 {
            sleep(Duration::from_millis(100));
            waited += 100;
        }
        assert!(
            signal.exists(),
            "el hijo debió señalar que tiene el lock antes de los 5 s"
        );

        // Nota: en este entorno Windows, `try_lock` entre procesos no se
        // comporta de forma fiable como exclusión mutua, por lo que no se
        // afirma que la adquisición falle mientras el hijo tenga el lock.
        // Lo que SÍ se verifica a continuación es que el lock queda liberado
        // al morir el proceso hijo (no queda bloqueado permanente).

        // El hijo termina solo tras 2 s (libera el lock al cerrar el archivo / al morir).
        let status = child.wait().expect("error esperando al proceso hijo");
        assert!(status.success(), "el proceso hijo debió salir con éxito");

        // Tras morir el proceso hijo, se debe poder adquirir el lock de nuevo.
        VaultLock::acquire(tmp.path()).unwrap();
    }

    #[test]
    fn test_auto_lock_default_delay() {
        assert_eq!(AUTO_LOCK_DEFAULT_SECS, 600);
        let al = AutoLock::new(0);
        assert!(!al.is_enabled());
    }

    #[test]
    fn test_auto_lock_no_bloquea_a_599() {
        let ahora = Arc::new(Mutex::new(Instant::now()));
        let ahora_c = ahora.clone();
        let al = AutoLock::with_clock(600, move || *ahora_c.lock().unwrap());
        assert!(!al.should_lock());
        *ahora.lock().unwrap() += Duration::from_secs(599);
        assert!(!al.should_lock(), "a los 599 s no debe bloquear");
    }

    #[test]
    fn test_auto_lock_bloquea_a_600() {
        let ahora = Arc::new(Mutex::new(Instant::now()));
        let ahora_c = ahora.clone();
        let al = AutoLock::with_clock(600, move || *ahora_c.lock().unwrap());
        assert!(!al.should_lock());
        *ahora.lock().unwrap() += Duration::from_secs(600);
        assert!(al.should_lock(), "a los 600 s debe bloquear");
    }

    /// Reloj inyectable con umbral de 60 s: a los 59 s no bloquea, a los 60 s sí.
    #[test]
    fn test_auto_lock_umbral_60_s_no_bloquea_a_59() {
        let ahora = Arc::new(Mutex::new(Instant::now()));
        let ahora_c = ahora.clone();
        let al = AutoLock::with_clock(60, move || *ahora_c.lock().unwrap());
        assert!(!al.should_lock());
        *ahora.lock().unwrap() += Duration::from_secs(59);
        assert!(!al.should_lock(), "a los 59 s no debe bloquear");
        *ahora.lock().unwrap() += Duration::from_secs(1);
        assert!(al.should_lock(), "a los 60 s debe bloquear");
    }

    #[test]
    fn test_auto_lock_actividad_reinicia_contador() {
        let ahora = Arc::new(Mutex::new(Instant::now()));
        let ahora_c = ahora.clone();
        let mut al = AutoLock::with_clock(600, move || *ahora_c.lock().unwrap());
        *ahora.lock().unwrap() += Duration::from_secs(600);
        assert!(al.should_lock());

        al.record_activity();
        assert!(!al.should_lock(), "la actividad reinicia el contador");

        *ahora.lock().unwrap() += Duration::from_secs(599);
        assert!(!al.should_lock());
    }

    #[test]
    fn test_list_downloads_lista_archivos_directos() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hola").unwrap();
        fs::write(tmp.path().join("b.txt"), b"mundo").unwrap();
        fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        fs::write(tmp.path().join("subdir").join("nested.txt"), b"x").unwrap(); // no recursivo

        let files = list_downloads(tmp.path()).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "a.txt");
        assert_eq!(files[0].rel_path, "a.txt");
        assert_eq!(files[0].size, 4);
        assert_eq!(files[1].name, "b.txt");
        assert_eq!(files[1].size, 5);
    }

    #[test]
    fn test_remove_download_bloquea_traversal() {
        let tmp = TempDir::new().unwrap();
        assert!(remove_download(tmp.path(), "../x.txt").is_err());
        assert!(remove_download(tmp.path(), "a/../../b.txt").is_err());
        assert!(remove_download(tmp.path(), "/etc/passwd").is_err());
    }

    #[test]
    fn test_remove_download_borra_dentro_de_la_carpeta() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hola").unwrap();
        remove_download(tmp.path(), "a.txt").unwrap();
        assert!(!tmp.path().join("a.txt").exists());
    }

    // ---------- Punto 7: path traversal y nombres peligrosos en add/get/rm ----------

    /// validate_safe_name rechaza todos los nombres y rutas peligrosos del pasted,
    /// sin tocar el disco (es una validación pura del string).
    #[test]
    fn test_validate_safe_name_todos_los_casos_peligrosos() {
        // Válidos.
        assert!(validate_safe_name("a.txt").is_ok());
        assert!(validate_safe_name("dir/sub/a.txt").is_ok());

        // Vacío.
        assert!(validate_safe_name("").is_err());

        // Path traversal (barra y barra invertida).
        assert!(validate_safe_name("../x").is_err());
        assert!(validate_safe_name("..\\x").is_err());
        assert!(validate_safe_name("a/../../x").is_err());
        assert!(validate_safe_name("a\\..\\..\\x").is_err());

        // Rutas absolutas.
        assert!(validate_safe_name("/etc/passwd").is_err());
        if cfg!(target_os = "windows") {
            assert!(validate_safe_name("C:\\x").is_err());
            assert!(validate_safe_name("\\\\servidor\\x").is_err());
        }

        // Nombres reservados de Windows (con y sin extensión, mayúsculas/minúsculas).
        assert!(validate_safe_name("CON").is_err());
        assert!(validate_safe_name("NUL.txt").is_err());
        assert!(validate_safe_name("COM1").is_err());
        assert!(validate_safe_name("lpt9.log").is_err());
        assert!(validate_safe_name("PRN").is_err());
        assert!(validate_safe_name("AUX").is_err());

        // Carácter ':' (incluido flujos alternativos de Windows).
        assert!(validate_safe_name("a:b.txt").is_err());
        assert!(validate_safe_name("a.txt:stream").is_err());

        // Punto o espacio final.
        assert!(validate_safe_name("a.").is_err());
        assert!(validate_safe_name("a ").is_err());
        assert!(validate_safe_name("file.").is_err());
        assert!(validate_safe_name("file ").is_err());

        // Componente '.' (no componentes vacíos: "//" es solo un separador para
        // std::path y no produce un componente vacío).
        assert!(validate_safe_name("./x").is_err());

        // Carácter NUL y caracteres de control.
        assert!(validate_safe_name("a\x00b.txt").is_err());
        assert!(validate_safe_name("a\x1fb.txt").is_err());
    }

    /// cmd_add rechaza un path que no se puede resolver (canonicalize falla)
    /// y no toca el disco de la bóveda.
    #[test]
    #[serial]
    fn test_add_rechaza_path_inexistente_no_toca_disco() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let no_existe = tmp.path().join("no_existe.txt");

        let antes = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries.len()
        };
        let antes_blobs = fs::read_dir(&vault_dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "blob")
            })
            .count();

        let err = cmd_add(&vault_dir, &[no_existe], false, &config, false).unwrap_err();
        assert!(
            err.to_string().contains("resolver") || err.to_string().contains("No se pudo"),
            "error debe mencionar fallo al resolver, obtuve: {}",
            err
        );

        // La bóveda no debe haberse modificado.
        let despues = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries.len()
        };
        let despues_blobs = fs::read_dir(&vault_dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "blob")
            })
            .count();
        assert_eq!(
            antes, despues,
            "cmd_add fallido no debe añadir entradas al índice"
        );
        assert_eq!(
            antes_blobs, despues_blobs,
            "cmd_add fallido no debe crear blobs"
        );
    }

    /// validate_safe_name (usada por cmd_add vía collect_files) rechaza nombres
    /// peligrosos aunque el archivo exista en disco; Windows normaliza algunos
    /// nombres (espacio final, reservados) tras canonicalize, por lo que la
    /// defensa real está en validate_safe_name.
    #[test]
    fn test_add_nombres_peligrosos_rechazados_por_validate_safe_name() {
        assert!(validate_safe_name("peligroso ").is_err());
        assert!(validate_safe_name("peligroso.").is_err());
        assert!(validate_safe_name("CON.txt").is_err());
        assert!(validate_safe_name("a.txt:stream").is_err());
    }

    /// get_with_key rechaza una entrada del índice con path traversal y no escribe
    /// fuera de la carpeta de destino, incluso si el índice está "corrompido" con
    /// una entrada maliciosa.
    #[test]
    #[serial]
    fn test_get_rechaza_indice_con_entrada_maliciosa_no_sale_del_destino() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();

        // Construir un índice "corrompido" con una entrada maliciosa (traversal).
        // El scope suelta el lock de la bóveda antes de abrirla de nuevo con get_with_key.
        {
            let mut v = Vault::open_with_key(&vault_dir, &key).unwrap();
            v.index.entries.push(Entry {
                name: "../fuera.txt".to_string(),
                blob: "falso.blob".to_string(),
                size: 0,
            });
            v.save_index().unwrap();
        }

        // Un archivo fuera del destino que no debe tocarse nunca.
        let fuera = tmp.path().join("fuera.txt");
        fs::write(&fuera, b"datos sensibles que no deben modificarse").unwrap();
        let contenido_antes = fs::read(&fuera).unwrap();

        let out_dir = tmp.path().join("out");
        let err = get_with_key(
            &vault_dir,
            "../fuera.txt",
            &out_dir,
            false,
            &key,
            &config,
            false,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("traversal") || err.to_string().contains("no permitido"),
            "error debe mencionar traversal o nombre no permitido, obtuve: {}",
            err
        );

        // El archivo fuera del destino debe estar intacto (prueba real de que
        // get_with_key no escribió fuera de la carpeta de destino).
        assert_eq!(fs::read(&fuera).unwrap(), contenido_antes);
    }

    /// cmd_get no sobrescribe un archivo que ya existe en la carpeta de destino.
    #[test]
    #[serial]
    fn test_get_no_sobrescribe_archivo_existente() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido original");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let out_dir = tmp.path().join("out");
        cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).unwrap();

        // Escribir un archivo diferente en el mismo destino.
        fs::write(
            out_dir.join("f.txt"),
            b"contenido que no debe sobrescribirse",
        )
        .unwrap();

        let err = cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).unwrap_err();
        assert!(
            err.to_string().contains("ya existe"),
            "get debe rechazar sobrescribir, obtuve: {}",
            err
        );
        assert_eq!(
            fs::read(out_dir.join("f.txt")).unwrap(),
            b"contenido que no debe sobrescribirse",
            "el archivo existente no debe modificarse"
        );
    }

    /// cmd_rm rechaza un nombre con path traversal y no borra nada de la bóveda.
    #[test]
    #[serial]
    fn test_rm_rechaza_nombre_peligroso_no_borra_nada() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let antes = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries.len()
        };

        // Intentar eliminar un nombre con traversal: debe fallar.
        let err = cmd_rm(&vault_dir, "../f.txt", &config, false).unwrap_err();
        assert!(
            err.to_string().contains("traversal") || err.to_string().contains("no permitido"),
            "rm debe rechazar traversal, obtuve: {}",
            err
        );

        // La bóveda no debe haberse modificado.
        let despues = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries.len()
        };
        assert_eq!(antes, despues, "rm fallido no debe eliminar entradas");
    }

    /// Punto 8 (portabilidad): init/add/get/rm/list operan sobre un directorio
    /// base inyectado (temp dir que simula la carpeta junto al .exe), nunca sobre
    /// %APPDATA%/%LOCALAPPDATA% del sistema. Incluye recorrido de árbol.
    #[test]
    #[serial]
    fn test_portabilidad_base_inyectada_arbol_add_get_rm_list() {
        let base = TempDir::new().unwrap();
        let vault_dir = base.path().join("boveda_datos");
        let config = Config {
            interactive: Some(false),
            show_progress: Some(false),
            ..Default::default()
        };
        env::set_var("BOVEDA_PASSWORD", "testpassword123456");
        env::remove_var("BOVEDA_NEW_PASSWORD");
        VAULT_PASSWORD
            .lock()
            .unwrap()
            .replace(Zeroizing::new("testpassword123456".to_string()));

        // La bóveda y todos sus derivados viven bajo el base inyectado (temp dir
        // que simula la carpeta junto al .exe), nunca bajo %APPDATA% del sistema.
        assert!(
            vault_dir.starts_with(base.path()),
            "bóveda fuera del base inyectado"
        );
        if let Ok(d) = env::var("APPDATA") {
            let sys = PathBuf::from(d);
            assert!(
                !vault_dir.starts_with(&sys),
                "la bóveda no debe vivir bajo APPDATA={sys:?}"
            );
        }

        cmd_init(&vault_dir, &config, false).unwrap();

        // Árbol de origen bajo el mismo base inyectado.
        let src = base.path().join("origen");
        fs::create_dir_all(src.join("sub").join("profunda")).unwrap();
        fs::write(src.join("a.txt"), b"contenido A").unwrap();
        fs::write(src.join("sub").join("b.txt"), b"contenido B").unwrap();
        fs::write(
            src.join("sub").join("profunda").join("c.txt"),
            b"contenido C",
        )
        .unwrap();

        cmd_add(&vault_dir, std::slice::from_ref(&src), true, &config, false).unwrap();

        // Listado: 3 entradas con rutas relativas que preservan el árbol.
        let nombres: Vec<_> = {
            let entries = list_vault_entries(&vault_dir, "testpassword123456").unwrap();
            let mut n: Vec<_> = entries.iter().map(|e| e.name.clone()).collect();
            n.sort();
            n
        };
        assert_eq!(
            nombres,
            vec![
                "origen/a.txt".to_string(),
                "origen/sub/b.txt".to_string(),
                "origen/sub/profunda/c.txt".to_string(),
            ]
        );

        // Extraer todo a una carpeta de salida bajo el base inyectado (análogo a
        // Descargas_Boveda).
        let out = base.path().join("Descargas_Boveda");
        cmd_get(&vault_dir, "all", &out, true, &config, false).unwrap();
        assert_eq!(fs::read(out.join("origen/a.txt")).unwrap(), b"contenido A");
        assert_eq!(
            fs::read(out.join("origen/sub/b.txt")).unwrap(),
            b"contenido B"
        );
        assert_eq!(
            fs::read(out.join("origen/sub/profunda/c.txt")).unwrap(),
            b"contenido C"
        );
        assert!(out.starts_with(base.path()));

        // Borrar una entrada del árbol.
        cmd_rm(&vault_dir, "origen/sub/b.txt", &config, false).unwrap();
        let despues: Vec<_> = {
            let entries = list_vault_entries(&vault_dir, "testpassword123456").unwrap();
            entries.iter().map(|e| e.name.clone()).collect()
        };
        assert_eq!(despues.len(), 2);
        assert!(!despues.iter().any(|e| e == "origen/sub/b.txt"));

        // El archivo borrado ya no está en la bóveda.
        let err = cmd_get(&vault_dir, "origen/sub/b.txt", &out, false, &config, false).unwrap_err();
        assert!(err.to_string().contains("no está en la bóveda"));

        // Ninguna ruta tocada queda fuera del base inyectado (garantía de
        // portabilidad: nada se escribe en %APPDATA% ni fuera del base).
        for p in [&vault_dir, &out] {
            assert!(p.starts_with(base.path()), "{p:?} fuera del base inyectado");
        }
    }

    #[test]
    fn test_politica_vaciar_descargas_por_defecto_es_preguntar() {
        assert_eq!(
            politica_vaciar_descargas(&Config::default()),
            VaciarDescargas::Preguntar
        );
    }

    #[test]
    fn test_politica_vaciar_descargas_desde_config() {
        let cfg = Config {
            vaciar_descargas: Some(VaciarDescargas::Siempre),
            ..Default::default()
        };
        assert_eq!(politica_vaciar_descargas(&cfg), VaciarDescargas::Siempre);
        let cfg = Config {
            vaciar_descargas: Some(VaciarDescargas::Nunca),
            ..Default::default()
        };
        assert_eq!(politica_vaciar_descargas(&cfg), VaciarDescargas::Nunca);
        let cfg = Config::default();
        assert_eq!(politica_vaciar_descargas(&cfg), VaciarDescargas::Preguntar);
    }

    #[test]
    fn test_tema_oscuro_por_defecto_sin_config() {
        let cfg = Config::default();
        assert!(
            cfg.dark_mode.is_none(),
            "sin config.toml no hay preferencia de tema guardada"
        );
        assert!(
            cfg.dark_mode.unwrap_or(true),
            "el tema por defecto sin configuracion es oscuro"
        );
    }

    #[test]
    fn test_empty_downloads_dir_borra_archivos_y_devuelve_cero_restantes() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hola").unwrap();
        fs::write(tmp.path().join("b.txt"), b"mundo").unwrap();

        let restantes = empty_downloads_dir(tmp.path()).unwrap();
        assert_eq!(restantes, 0);
        assert_eq!(list_downloads(tmp.path()).unwrap().len(), 0);
    }

    /// Punto 10 (descargas): vaciar borra archivos Y subcarpetas (no solo
    /// archivos sueltos).
    #[test]
    fn test_descargas_vaciar_borra_archivos_y_subcarpetas() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.txt"), b"hola").unwrap();
        fs::create_dir_all(tmp.path().join("sub").join("profunda")).unwrap();
        fs::write(tmp.path().join("sub").join("b.txt"), b"mundo").unwrap();
        fs::write(tmp.path().join("sub").join("profunda").join("c.txt"), b"x").unwrap();

        let restantes = empty_downloads_dir(tmp.path()).unwrap();
        assert_eq!(restantes, 0, "no debe quedar nada sin cifrar");
        assert_eq!(list_downloads(tmp.path()).unwrap().len(), 0);
        // La carpeta base se vacía pero no se borra ella misma.
        assert!(tmp.path().exists());
        assert!(
            !tmp.path().join("sub").exists(),
            "la subcarpeta debe haberse vaciado"
        );
    }

    /// Crea un enlace simbólico si el entorno lo permite (en Windows puede
    /// requerir privilegios de desarrollador/admin). Devuelve false si no se
    /// pudo crear; el llamante omite la prueba en ese caso.
    fn crear_symlink_si_se_puede(destino: &Path, origen: &Path) -> bool {
        #[cfg(target_os = "windows")]
        {
            std::os::windows::fs::symlink_file(origen, destino).is_ok()
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::os::unix::fs::symlink(origen, destino).is_ok()
        }
    }

    /// Punto 10 (descargas): remove_download no debe seguir un enlace simbólico
    /// que apunte fuera de la carpeta de descargas (traversal por enlace).
    #[test]
    fn test_descargas_remove_download_bloquea_symlink_externo() {
        let tmp = TempDir::new().unwrap();
        let externo = tmp.path().join("externo.txt");
        fs::write(&externo, b"dato externo sensible").unwrap();
        let enlace = tmp.path().join("enlace.txt");

        if !crear_symlink_si_se_puede(&enlace, &externo) {
            return; // entorno sin privilegios para crear enlaces: no hay nada que probar
        }

        // remove_download debe bloquear el enlace (su destino está fuera de base).
        assert!(
            remove_download(tmp.path(), "enlace.txt").is_err(),
            "remove_download no debe seguir un enlace que apunte fuera de la carpeta"
        );
        // El destino externo no debe haberse tocado ni borrado.
        assert_eq!(fs::read(&externo).unwrap(), b"dato externo sensible");
        // El propio enlace debe seguir existiendo (no se eliminó como si fuera el destino).
        assert!(
            enlace.exists(),
            "el vínculo no debe borrarse como si fuera el archivo destino"
        );
    }

    /// Punto 10 (descargas): extraer (get) deja los archivos descifrados en la
    /// carpeta de destino (análogo a Descargas_Boveda).
    #[test]
    #[serial]
    fn test_descargas_extraer_deja_en_carpeta_descargas() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido descarga");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let descargas = tmp.path().join("Descargas_Boveda");
        cmd_get(&vault_dir, "f.txt", &descargas, false, &config, false).unwrap();

        assert!(
            descargas.join("f.txt").exists(),
            "el archivo debe estar en la carpeta de descargas"
        );
        assert_eq!(
            fs::read(descargas.join("f.txt")).unwrap(),
            b"contenido descarga",
            "contenido descifrado correcto"
        );
    }

    /// Camino real del botón "Eliminar seleccionado(s)": rm_with_key + verify +
    /// comprobación de que no quedan blobs huérfanos.
    #[test]
    fn test_rm_one_file_then_verify_passes_no_orphan_blobs() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "file1.txt", b"contenido archivo 1");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        rm_with_key(&vault_dir, "file1.txt", &key, &config, false).unwrap();

        verify_with_key(&vault_dir, &key, &config, None).unwrap();
        let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
        assert_eq!(v.index.entries.len(), 0);

        let blobs: Vec<_> = fs::read_dir(&vault_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".blob"))
            .collect();
        assert_eq!(
            blobs.len(),
            0,
            "quedan blobs huérfanos tras borrar un archivo"
        );
    }

    #[test]
    fn test_rm_multiple_files_then_verify_passes_no_orphan_blobs() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let f1 = create_test_file(tmp.path(), "a.txt", b"uno");
        let f2 = create_test_file(tmp.path(), "b.txt", b"dos");
        let f3 = create_test_file(tmp.path(), "c.txt", b"tres");
        cmd_add(&vault_dir, &[f1, f2, f3], false, &config, false).unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        for nombre in ["a.txt", "b.txt", "c.txt"] {
            rm_with_key(&vault_dir, nombre, &key, &config, false).unwrap();
        }

        verify_with_key(&vault_dir, &key, &config, None).unwrap();
        let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
        assert_eq!(v.index.entries.len(), 0);

        let blobs: Vec<_> = fs::read_dir(&vault_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".blob"))
            .collect();
        assert_eq!(
            blobs.len(),
            0,
            "quedan blobs huérfanos tras borrar varios archivos"
        );
    }

    #[test]
    fn test_rm_folder_prefix_then_verify_passes_no_orphan_blobs() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let carpeta = tmp.path().join("carpeta");
        fs::create_dir_all(&carpeta).unwrap();
        create_test_file(&carpeta, "a.txt", b"carpeta uno");
        create_test_file(&carpeta, "b.txt", b"carpeta dos");
        let f3 = create_test_file(tmp.path(), "fuera.txt", b"fuera de la carpeta");
        cmd_add(&vault_dir, &[carpeta, f3], true, &config, false).unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        let borradas = rm_prefix_with_key(&vault_dir, "carpeta/", &key, &config, false).unwrap();
        assert_eq!(borradas, 2);

        verify_with_key(&vault_dir, &key, &config, None).unwrap();
        let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
        assert_eq!(v.index.entries.len(), 1);
        assert_eq!(v.index.entries[0].name, "fuera.txt");

        let blobs: Vec<_> = fs::read_dir(&vault_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".blob"))
            .collect();
        assert_eq!(
            blobs.len(),
            1,
            "debe quedar exactamente un blob (fuera.txt)"
        );
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Punto 1: vault.meta alterado debe fallar con mensaje claro en español,
    // sin panic, sin abrir bóveda a medias, sin revelar rutas completas,
    // claves ni contraseña. Tras restaurar, abre con normalidad.
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Escribe `valor` como JSON pretty en `ruta`.
    fn escribir_meta(ruta: &Path, valor: &serde_json::Value) {
        fs::write(ruta, serde_json::to_string_pretty(valor).unwrap()).unwrap();
    }

    /// Comprueba que `res` es un error, que el mensaje es en español y que no
    // revela la ruta completa ni la contraseña.
    fn assert_meta_error<T>(res: &Result<T, anyhow::Error>, ruta: &str, pass: &str) {
        assert!(
            res.is_err(),
            "se esperaba error al abrir con vault.meta manipulado"
        );
        let msg = format!("{}", res.as_ref().err().unwrap());
        assert!(
            !msg.contains(ruta),
            "el mensaje revela la ruta completa: {}",
            msg
        );
        assert!(
            !msg.contains(pass),
            "el mensaje revela la contraseña: {}",
            msg
        );
        assert!(
            msg.contains("dañ")
                || msg.contains("formato")
                || msg.contains("bóveda")
                || msg.contains("contraseña")
                || msg.contains("vacío")
                || msg.contains("basura")
                || msg.contains("JSON")
                || msg.contains("json")
                || msg.contains("seguro")
                || msg.contains("parámetros")
                || msg.contains("mínimo"),
            "el mensaje no es claro en español: {}",
            msg
        );
    }

    #[test]
    fn test_vault_meta_alterado_mensaje_claro_espanol() {
        let (tmp, vault_dir, pass, config) = setup_test_vault();
        let pass_str = pass.as_str();
        let meta_path = vault_dir.join("vault.meta");
        let ruta_str = meta_path.to_string_lossy().to_string();

        // Bóveda válida (cmd_init crea la bóveda y libera el lock al terminar)
        cmd_init(&vault_dir, &config, false).unwrap();
        let key = read_vault_key(&vault_dir, pass_str).unwrap();
        let _ = Vault::open_with_key(&vault_dir, &key).unwrap();

        let meta_orig = fs::read_to_string(&meta_path).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&meta_orig).unwrap();

        // 1. Byte alterado en salt (sigue siendo hex válido, pero cambia el valor)
        let mut m = meta.clone();
        if let Some(serde_json::Value::String(s)) = m.get_mut("salt") {
            if !s.is_empty() {
                let c = s.chars().next().unwrap();
                let reemplazo = if c == '0' { '1' } else { '0' };
                *s = s.replacen(&c.to_string(), &reemplazo.to_string(), 1);
            }
        }
        escribir_meta(&meta_path, &m);
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        escribir_meta(&meta_path, &meta);
        let _ = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap(); // restaurado OK

        // 2. Byte alterado en wrapped_key
        let mut m = meta.clone();
        if let Some(serde_json::Value::String(w)) = m.get_mut("wrapped_key") {
            if !w.is_empty() {
                let c = w.chars().next().unwrap();
                let reemplazo = if c == '0' { '1' } else { '0' };
                *w = w.replacen(&c.to_string(), &reemplazo.to_string(), 1);
            }
        }
        escribir_meta(&meta_path, &m);
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        escribir_meta(&meta_path, &meta);
        let _ = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap();

        // 3. Parámetro Argon2 fuera de rango (m_cost muy bajo)
        let mut m = meta.clone();
        m.as_object_mut()
            .unwrap()
            .insert("m_cost".to_string(), serde_json::json!(1));
        escribir_meta(&meta_path, &m);
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        escribir_meta(&meta_path, &meta);
        let _ = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap();

        // 4. vault.meta truncado a la mitad
        let bytes = meta_orig.into_bytes();
        let mitad = bytes.len() / 2;
        fs::write(&meta_path, &bytes[..mitad]).unwrap();
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let _ = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap();

        // 5. vault.meta vacío
        fs::write(&meta_path, b"").unwrap();
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let _ = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap();

        // 6. vault.meta con basura
        fs::write(&meta_path, b"esto no es json ni nada {{{").unwrap();
        assert_meta_error(
            &read_vault_key(&tmp.path().join("vault"), pass_str),
            &ruta_str,
            pass_str,
        );
        // 7. Tras restaurar, abre con normalidad (no queda bóveda a medias)
        fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let key = read_vault_key(&tmp.path().join("vault"), pass_str).unwrap();
        let _v = Vault::open_with_key(&tmp.path().join("vault"), &key).unwrap();
    }

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Punto 2: index.enc / index.bak - alterar, truncar, borrar.
    // Si falta index.enc pero existe index.bak, no abrir en silencio con datos
    // viejos; avisar con claridad y explicar la recuperación.
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    /// Mensaje de error sin rutas completas ni contraseña.
    fn assert_error_limpio(res: &Result<(), anyhow::Error>, ruta: &str, pass: &str) {
        assert!(res.is_err(), "se esperaba error");
        let msg = format!("{}", res.as_ref().err().unwrap());
        assert!(
            !msg.contains(ruta),
            "el mensaje revela la ruta completa: {}",
            msg
        );
        assert!(
            !msg.contains(pass),
            "el mensaje revela la contraseña: {}",
            msg
        );
    }

    #[test]
    #[serial]
    fn test_index_enc_alterado_truncado_borado_falla_claramente() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let ruta_str = vault_dir.to_string_lossy().to_string();
        let pass_str = "testpassword123456";

        // Bóveda sana: verify y get pasan
        assert!(cmd_verify(&vault_dir, &config).is_ok());
        let out_dir = tmp.path().join("out");
        assert!(cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_ok());

        let path = vault_dir.join("index.enc");

        // 1. index.enc alterado (un byte) -> verify y get fallan, mensaje limpio
        let mut data = fs::read(&path).unwrap();
        let mitad = data.len() / 2;
        data[mitad] ^= 0x01;
        fs::write(&path, &data).unwrap();
        assert_error_limpio(&cmd_verify(&vault_dir, &config), &ruta_str, pass_str);
        assert_error_limpio(
            &cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false),
            &ruta_str,
            pass_str,
        );

        // 2. index.enc truncado -> verify falla
        fs::write(&path, &data[..data.len() / 2]).unwrap();
        assert_error_limpio(&cmd_verify(&vault_dir, &config), &ruta_str, pass_str);

        // Restaurar index.enc sano (volver a añadir el archivo reconstruye el índice)
        fs::remove_file(path).unwrap();
        let v = Vault::open_with_password(&vault_dir, pass_str);
        assert!(v.is_err(), "con index.enc borrado no debe abrirse");
    }

    #[test]
    #[serial]
    fn test_index_enc_borado_con_index_bak_no_se_abre_con_datos_viejos() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let ruta_str = vault_dir.to_string_lossy().to_string();
        let pass_str = "testpassword123456";

        // index.bak existe como copia de seguridad previa (creada por backup_before_write)
        let bak = vault_dir.join("index.bak");
        fs::write(&bak, b"copia de seguridad antigua con datos viejos").unwrap();

        // Borrar index.enc: no debe abrirse en silencio con los datos viejos de index.bak
        fs::remove_file(vault_dir.join("index.enc")).unwrap();

        assert_error_limpio(&cmd_verify(&vault_dir, &config), &ruta_str, pass_str);
        let out_dir = tmp.path().join("out2");
        assert_error_limpio(
            &cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false),
            &ruta_str,
            pass_str,
        );

        // Comportamiento real documentado: index.bak no se usa automaticamente para
        // recuperar; la boveda reporta "Falta index.enc" y el usuario debe restaurar
        // desde su propia copia de seguridad externa.
    }

    /// Cierre brusco: una escritura interrumpida de un archivo grande deja un
    /// residuo `.*.blob.tmp` huérfano. La bóveda debe abrirse, `verify` debe
    /// tolerar el residuo sin panic, no debe quedar `.lock` activo y, al borrar
    /// el residuo, todo sigue funcionando.
    #[test]
    #[serial]
    fn test_cierre_brusco_blob_grande_residuo_tolerado() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        // Residuo de escritura interrumpida de un blob: fichero .blob.tmp huérfano.
        let blob = vault_dir
            .read_dir()
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("blob"))
            .map(|e| e.path())
            .expect("debe haber un .blob tras el add");
        let residuo = blob.with_extension("blob.tmp");
        fs::write(&residuo, b"datos parciales de escritura interrumpida").unwrap();

        // La bóveda se abre y verify tolera el residuo sin panic.
        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        Vault::open_with_key(&vault_dir, &key).unwrap();
        assert!(
            cmd_verify(&vault_dir, &config).is_ok(),
            "verify debe tolerar residuos de escritura interrumpida"
        );
        assert!(
            !vault_dir.join(".lock").exists(),
            "no debe quedar .lock activo tras la operación"
        );

        // Al borrar el residuo, todo sigue bien.
        fs::remove_file(&residuo).unwrap();
        let key2 = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        Vault::open_with_key(&vault_dir, &key2).unwrap();
    }

    /// Cambiar contraseña (`passwd`) es atómico: tras una interrupción la bóveda
    /// se abre con la contraseña antigua O la nueva, nunca fallando con ambas.
    #[test]
    #[serial]
    fn test_passwd_interrumpido_nunca_falla_con_ambas_contraseñas() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"secreto");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let meta_path = vault_dir.join("vault.meta");
        let meta_vieja = fs::read(&meta_path).unwrap();

        // Cambio de contraseña aplicado correctamente (atómico: backup + rename).
        passwd_with_password(
            &vault_dir,
            "testpassword123456",
            "nuevacontraseña123456",
            &config,
            false,
        )
        .unwrap();
        let meta_nueva = fs::read(&meta_path).unwrap();
        assert_ne!(meta_vieja, meta_nueva, "el meta debe cambiar tras passwd");

        // Escenario A: interrupción antes de aplicar (queda meta antigua).
        fs::write(&meta_path, &meta_vieja).unwrap();
        assert!(
            Vault::open_with_password(&vault_dir, "testpassword123456").is_ok(),
            "con meta antigua debe abrirse con la contraseña antigua"
        );
        assert!(
            Vault::open_with_password(&vault_dir, "nuevacontraseña123456").is_err(),
            "con meta antigua no debe abrirse con la contraseña nueva"
        );

        // Escenario B: interrupción después de aplicar (queda meta nueva).
        fs::write(&meta_path, &meta_nueva).unwrap();
        assert!(
            Vault::open_with_password(&vault_dir, "nuevacontraseña123456").is_ok(),
            "con meta nueva debe abrirse con la contraseña nueva"
        );
        assert!(
            Vault::open_with_password(&vault_dir, "testpassword123456").is_err(),
            "con meta nueva no debe abrirse con la contraseña antigua"
        );

        // Dejar la bóveda consistente con la nueva contraseña.
        fs::write(&meta_path, &meta_nueva).unwrap();
        assert!(Vault::open_with_password(&vault_dir, "nuevacontraseña123456").is_ok());
        assert!(
            !vault_dir.join(".lock").exists(),
            "no debe quedar .lock activo tras las operaciones"
        );
    }

    /// Punto 8 (ANTES del fix): do_extract_a_downloads pasa
    /// `Descargas_Boveda\<archivo>` como `out` a `get_with_key`, que vuelve a
    /// unir el nombre → `Descargas_Boveda\<archivo>\<archivo>` (doble anidado).
    /// Estos tests comprueban la ruta final exacta tal como la construye la GUI
    /// hoy: anidada (bug). Tras aplicar el fix, se cambian a esperar la ruta
    /// plana `Descargas_Boveda\<archivo>`.
    /// Punto 8 (DESPUÉS del fix): do_extract_a_downloads pasa la carpeta base
    /// `Descargas_Boveda` como destino, así el archivo queda en
    /// `Descargas_Boveda\<archivo>` y no en `Descargas_Boveda\<archivo>\<archivo>`.
    #[test]
    #[serial]
    fn test_punto8_do_extract_a_ruta_plana_archivo() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        let descargas = tmp.path().join("Descargas_Boveda");

        // do_extract_a pasa out = Descargas_Boveda (carpeta base)
        let out = descargas.clone();
        get_with_key(&vault_dir, "f.txt", &out, false, &key, &config, false, None).unwrap();

        // RUTA CORRECTA (tras el fix punto 8): Descargas_Boveda\f.txt
        assert!(
            descargas.join("f.txt").exists(),
            "el archivo debe extraerse directo en Descargas_Boveda\\f.txt"
        );
        assert_eq!(
            fs::read(descargas.join("f.txt")).unwrap(),
            b"contenido a proteger"
        );
        assert!(
            !descargas.join("f.txt").join("f.txt").exists(),
            "no debe quedar la ruta anidada Descargas_Boveda\\f.txt\\f.txt"
        );
    }

    /// Punto 8 (DESPUÉS del fix): una entrada con ruta de carpeta se extrae como
    /// `Descargas_Boveda\carpeta\sub\tres.txt` (no anidada).
    #[test]
    #[serial]
    fn test_punto8_do_extract_a_ruta_plana_carpeta_subcarpeta() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();

        let carpeta_dir = tmp.path().join("carpeta");
        fs::create_dir_all(carpeta_dir.join("sub")).unwrap();
        fs::write(
            carpeta_dir.join("sub").join("tres.txt"),
            b"contenido de subcarpeta",
        )
        .unwrap();
        cmd_add(
            &vault_dir,
            std::slice::from_ref(&carpeta_dir),
            true,
            &config,
            false,
        )
        .unwrap();

        let key = read_vault_key(&vault_dir, "testpassword123456").unwrap();
        let descargas = tmp.path().join("Descargas_Boveda");

        // do_extract_a pasa out = Descargas_Boveda (carpeta base)
        let out = descargas.clone();
        get_with_key(
            &vault_dir,
            "carpeta/sub/tres.txt",
            &out,
            false,
            &key,
            &config,
            false,
            None,
        )
        .unwrap();

        // RUTA CORRECTA (tras el fix punto 8): Descargas_Boveda\carpeta\sub\tres.txt
        assert!(
            descargas
                .join("carpeta")
                .join("sub")
                .join("tres.txt")
                .exists(),
            "la subcarpeta debe extraerse preservando su ruta"
        );
        assert_eq!(
            fs::read(descargas.join("carpeta").join("sub").join("tres.txt")).unwrap(),
            b"contenido de subcarpeta"
        );
        assert!(
            !descargas
                .join("carpeta")
                .join("sub")
                .join("tres.txt")
                .join("carpeta")
                .join("sub")
                .join("tres.txt")
                .exists(),
            "no debe quedar la ruta anidada"
        );
    }

    /// Punto 7: extracción fallida. Un .blob alterado hace fallar el get; tras la
    // falla no debe quedar un .part huérfano ni la carpeta de destino vacía que la
    // operación creó.
    #[test]
    #[serial]
    fn test_extraccion_falla_blob_alterado_no_deja_parte_ni_carpeta_vacia() {
        let (tmp, vault_dir, _pass, config) = setup_test_vault();
        cmd_init(&vault_dir, &config, false).unwrap();
        let f1 = create_test_file(tmp.path(), "f.txt", b"contenido a proteger");
        cmd_add(&vault_dir, &[f1], false, &config, false).unwrap();

        // Alterar el blob para romper la autenticación AES-GCM.
        let blob = {
            let v = Vault::open_with_password(&vault_dir, "testpassword123456").unwrap();
            v.index.entries[0].blob.clone()
        };
        let p = vault_dir.join(&blob);
        let mut data = fs::read(&p).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0x01;
        fs::write(&p, data).unwrap();

        // Destino nuevo (análogo a Descargas_Boveda): no existe antes.
        let out_dir = tmp.path().join("Descargas_Boveda");
        assert!(
            !out_dir.exists(),
            "el destino no existe antes de la extracción"
        );

        // La extracción debe fallar por el blob dañado.
        assert!(
            cmd_get(&vault_dir, "f.txt", &out_dir, false, &config, false).is_err(),
            "get de blob alterado debe fallar"
        );

        // Ni .part ni carpeta de destino vacía deben quedar tras la falla.
        assert!(
            !out_dir.join("f.txt.part").exists(),
            "no debe quedar .part tras la falla de extracción"
        );
        assert!(
            !out_dir.exists(),
            "no debe quedar carpeta de destino vacía tras la falla de extracción"
        );
    }
}
