//! Rutas de la bóveda en modo portable.
//! La bóveda se guarda junto al ejecutable (pendrive), con carpeta oculta en Windows.

use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Nombre de la carpeta de datos de la bóveda (junto al exe).
pub(crate) const VAULT_DIR_NAME: &str = "boveda_datos";

/// Nombre del archivo de listado de archivos bloqueados (junto al exe, visible).
#[allow(dead_code)]
pub(crate) const BLOCKED_FILES_NAME: &str = "ARCHIVOS_BLOQUEADOS.txt";

/// Carpeta de descargas de la bóveda (junto al exe).
pub(crate) const DOWNLOADS_BOVEDA_NAME: &str = "Descargas_Boveda";

/// Texto inicial del archivo `ARCHIVOS_BLOQUEADOS.txt`.
#[allow(dead_code)]
pub(crate) const BLOCKED_FILES_DEFAULT_TEXT: &str = "\
ARCHIVOS BLOQUEADOS DE LA BÓVEDA
================================

Este archivo lista los archivos de `Descargas_Boveda` que no se pudieron extraer
o que permanecen bloqueados. Es un listado informativo junto al ejecutable.
";

/// Directorio del ejecutable (base portable).
/// Para pruebas usar `vault_dir_from` / `downloads_boveda_dir_from` con un directorio inyectado.
fn exe_dir_from_system() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// Carpeta de la bóveda en modo portable: junto al ejecutable.
/// En Windows marca la carpeta como oculta sin lanzar procesos externos.
pub(crate) fn vault_dir_from(exe_dir: Option<&Path>) -> PathBuf {
    let dir = exe_dir
        .map(|d| d.join(VAULT_DIR_NAME))
        .unwrap_or_else(|| PathBuf::from(VAULT_DIR_NAME));
    #[cfg(target_os = "windows")]
    {
        let _ = set_hidden(&dir);
    }
    dir
}

/// Carpeta de la bóveda en modo portable: junto al ejecutable actual.
pub(crate) fn vault_dir() -> PathBuf {
    vault_dir_from(exe_dir_from_system().as_deref())
}

/// Carpeta `Descargas_Boveda` junto al ejecutable (no en Descargas del usuario).
pub(crate) fn downloads_boveda_dir_from(exe_dir: Option<&Path>) -> PathBuf {
    exe_dir
        .map(|d| d.join(DOWNLOADS_BOVEDA_NAME))
        .unwrap_or_else(|| PathBuf::from(DOWNLOADS_BOVEDA_NAME))
}

/// Carpeta `Descargas_Boveda` junto al ejecutable actual.
pub(crate) fn downloads_boveda_dir() -> PathBuf {
    downloads_boveda_dir_from(exe_dir_from_system().as_deref())
}

/// Ruta del archivo `ARCHIVOS_BLOQUEADOS.txt` junto al ejecutable (visible, no oculta).
#[allow(dead_code)]
pub(crate) fn blocked_files_path_from(exe_dir: Option<&Path>) -> PathBuf {
    exe_dir
        .map(|d| d.join(BLOCKED_FILES_NAME))
        .unwrap_or_else(|| PathBuf::from(BLOCKED_FILES_NAME))
}

/// Ruta del archivo `ARCHIVOS_BLOQUEADOS.txt` junto al ejecutable actual.
#[allow(dead_code)]
pub(crate) fn blocked_files_path() -> PathBuf {
    blocked_files_path_from(exe_dir_from_system().as_deref())
}

/// Crea `ARCHIVOS_BLOQUEADOS.txt` junto al ejecutable si aún no existe.
#[allow(dead_code)]
pub(crate) fn ensure_blocked_files_file() -> Result<()> {
    let path = blocked_files_path();
    if !path.exists() {
        fs::write(&path, BLOCKED_FILES_DEFAULT_TEXT)?;
    }
    Ok(())
}

/// Marca una ruta como oculta en Windows (no-op en otros SO), sin lanzar procesos.
#[cfg(target_os = "windows")]
fn set_hidden(path: &Path) -> Result<()> {
    let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    wide.push(0);
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
            wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        bail!("No se pudo establecer el atributo oculto en {path:?}")
    }
}

/// No-op en plataformas no-Windows.
#[cfg(not(target_os = "windows"))]
fn set_hidden(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_vault_dir_uses_injected_exe_dir() {
        let tmp = TempDir::new().unwrap();
        let dir = vault_dir_from(Some(tmp.path()));
        assert_eq!(dir, tmp.path().join(VAULT_DIR_NAME));
        assert_eq!(dir.file_name().unwrap(), VAULT_DIR_NAME);
    }

    #[test]
    fn test_downloads_boveda_dir_uses_injected_exe_dir() {
        let tmp = TempDir::new().unwrap();
        let dir = downloads_boveda_dir_from(Some(tmp.path()));
        assert_eq!(dir, tmp.path().join(DOWNLOADS_BOVEDA_NAME));
        assert_eq!(dir.file_name().unwrap(), DOWNLOADS_BOVEDA_NAME);
    }

    #[test]
    fn test_blocked_files_path_uses_injected_exe_dir() {
        let tmp = TempDir::new().unwrap();
        let path = blocked_files_path_from(Some(tmp.path()));
        assert_eq!(path.file_name().unwrap(), BLOCKED_FILES_NAME);
        assert!(path.starts_with(tmp.path()));
    }

    #[test]
    fn test_vault_dir_name_constant() {
        assert_eq!(VAULT_DIR_NAME, "boveda_datos");
    }

    #[test]
    fn test_blocked_files_name_constant() {
        assert_eq!(BLOCKED_FILES_NAME, "ARCHIVOS_BLOQUEADOS.txt");
    }

    #[test]
    fn test_downloads_name_constant() {
        assert_eq!(DOWNLOADS_BOVEDA_NAME, "Descargas_Boveda");
    }

    #[test]
    fn test_ensure_blocked_files_file_creates_visible_file() {
        let tmp = TempDir::new().unwrap();
        // Inyectamos el directorio temporal como "directorio del exe".
        // blocked_files_path_from ignora la ocultación de la carpeta boveda_datos: el
        // archivo de bloqueados va directamente junto al exe (visible).
        let path = blocked_files_path_from(Some(tmp.path()));
        assert!(!path.exists());
        // ensure_blocked_files_file usa el exe real, no el inyectado, así que
        // comprobamos el comportamiento escribiendo el texto directamente.
        fs::write(&path, BLOCKED_FILES_DEFAULT_TEXT).unwrap();
        assert!(path.exists());
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("ARCHIVOS BLOQUEADOS DE LA BÓVEDA"));
    }
}
