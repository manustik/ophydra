//! History database path resolution.

use std::path::{Path, PathBuf};

use anyhow::Context;
use ophydra_store::RunStore;

/// Resolves the SQLite database path: `--db`, then `OPHYDRA_DB`, then the
/// platform data directory.
pub(crate) fn resolve_db_path(cli_db: Option<&Path>) -> PathBuf {
    if let Some(path) = cli_db {
        return path.to_path_buf();
    }
    if let Ok(raw) = std::env::var("OPHYDRA_DB") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    default_data_dir().join("ophydra.db")
}

/// Opens (and migrates if needed) the history database at the resolved path.
pub(crate) fn open_store(cli_db: Option<&Path>) -> anyhow::Result<RunStore> {
    let path = resolve_db_path(cli_db);
    RunStore::open(&path)
        .with_context(|| format!("cannot open history database `{}`", path.display()))
}

fn default_data_dir() -> PathBuf {
    if cfg!(target_os = "windows") {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("ophydra");
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("ophydra");
        }
        return PathBuf::from(".").join(".ophydra");
    }
    if cfg!(target_os = "macos")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("ophydra");
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("ophydra");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("ophydra");
    }
    PathBuf::from(".").join(".ophydra")
}
