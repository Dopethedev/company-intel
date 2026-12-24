pub mod cache;
pub mod compaction;
pub mod datasets;
pub mod ledger;
pub mod migrations;
pub mod provider_state;
pub mod row_validator;
pub mod storage_ops;

use crate::error::Result;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Durable SQLite store wrapped for safe use from async tasks via `spawn_blocking` or mutex-guarded calls.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
}

impl Store {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("intel.db");
        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        migrations::migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
            data_dir: data_dir.to_path_buf(),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrations::migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: PathBuf::from(":memory:"),
            data_dir: PathBuf::from("."),
        })
    }

    pub fn with_conn<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T>,
    {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        f(&guard)
    }

    pub fn schema_version(&self) -> Result<i64> {
        self.with_conn(migrations::schema_version)
    }

    /// Compute separate disk usage breakdown of the data directory (never conflating inputs/exports).
    pub fn disk_usage_bytes(&self) -> DiskUsage {
        let db_bytes = file_len(&self.db_path);
        let wal_bytes = file_len(&self.data_dir.join("intel.db-wal"));
        let shm_bytes = file_len(&self.data_dir.join("intel.db-shm"));
        let staging_bytes = dir_size(&self.data_dir.join("staging"));
        let datasets_bytes = dir_size(&self.data_dir.join("datasets"));
        let locks_bytes = dir_size(&self.data_dir.join("locks"));
        let total_bytes = dir_size(&self.data_dir);
        let accounted = db_bytes
            .saturating_add(wal_bytes)
            .saturating_add(shm_bytes)
            .saturating_add(staging_bytes)
            .saturating_add(datasets_bytes)
            .saturating_add(locks_bytes);
        DiskUsage {
            total_bytes,
            db_bytes,
            wal_bytes,
            shm_bytes,
            staging_bytes,
            datasets_bytes,
            locks_bytes,
            other_bytes: total_bytes.saturating_sub(accounted),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DiskUsage {
    pub total_bytes: u64,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub staging_bytes: u64,
    pub datasets_bytes: u64,
    pub locks_bytes: u64,
    pub other_bytes: u64,
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub fn dir_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                total = total.saturating_add(dir_size(&p));
            }
        }
    }
    total
}
