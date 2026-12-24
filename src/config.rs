use crate::error::{IntelError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "company-intel";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RECORD_SCHEMA_VERSION: &str = "1.0.0";
pub const RESOLVER_VERSION: &str = "0.1.0";

/// Default freshness windows (in seconds).
pub const DEFAULT_SITE_TTL_SECS: i64 = 24 * 3600; // 24 hours
pub const DEFAULT_JOBS_TTL_SECS: i64 = 6 * 3600; // 6 hours
pub const DEFAULT_LEGAL_TTL_SECS: i64 = 7 * 24 * 3600; // 7 days
pub const DEFAULT_NEGATIVE_TTL_SECS: i64 = 24 * 3600; // 24 hours (definitive misses only)

/// Safe response size limits (bytes).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_MAX_HTML_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

/// Default disk budget for local state directory (bytes): 4 GiB.
pub const DEFAULT_MAX_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// SEC fair-access default coordinated ceiling (strictly below 10 req/s global user limit).
pub const SEC_MAX_RPS_HARD_CAP: f64 = 8.0;
pub const SEC_DEFAULT_RPS: f64 = 2.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub offline: bool,
    pub sample_dataset: bool,
    pub sequential: bool,
    pub max_requests: Option<u64>,
    pub max_disk_bytes: u64,
    pub max_wait_secs: u64,
    pub request_timeout_secs: u64,
    pub max_response_bytes: u64,
    pub max_redirects: usize,
    pub user_agent: String,
    /// Real user-configured contact for SEC EDGAR live access (`AppName contact@domain`).
    /// Never invented by the tool.
    pub sec_user_agent: Option<String>,
    pub sec_max_rps: f64,
    pub site_ttl_secs: i64,
    pub jobs_ttl_secs: i64,
    pub legal_ttl_secs: i64,
    pub negative_ttl_secs: i64,
    pub global_concurrency: usize,
}

impl AppConfig {
    pub fn default_with_data_dir(data_dir: PathBuf) -> Self {
        let sec_user_agent = std::env::var("INTEL_SEC_USER_AGENT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_sec_user_agent(s));

        Self {
            data_dir,
            offline: false,
            sample_dataset: false,
            sequential: false,
            max_requests: None,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_wait_secs: 60,
            request_timeout_secs: 20,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            user_agent: format!(
                "company-intel/{APP_VERSION} (+local-first CLI; read-only research)"
            ),
            sec_user_agent,
            sec_max_rps: SEC_DEFAULT_RPS,
            site_ttl_secs: DEFAULT_SITE_TTL_SECS,
            jobs_ttl_secs: DEFAULT_JOBS_TTL_SECS,
            legal_ttl_secs: DEFAULT_LEGAL_TTL_SECS,
            negative_ttl_secs: DEFAULT_NEGATIVE_TTL_SECS,
            global_concurrency: 6,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("intel.db")
    }

    pub fn datasets_dir(&self) -> PathBuf {
        self.data_dir.join("datasets")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("staging")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.data_dir.join("locks")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(self.datasets_dir())?;
        std::fs::create_dir_all(self.staging_dir())?;
        std::fs::create_dir_all(self.locks_dir())?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if !self.sec_max_rps.is_finite()
            || self.sec_max_rps <= 0.0
            || self.sec_max_rps > SEC_MAX_RPS_HARD_CAP
        {
            return Err(IntelError::Config(format!(
                "sec_max_rps must be in (0, {SEC_MAX_RPS_HARD_CAP}] to stay safely below SEC's 10 req/s user-wide limit"
            )));
        }
        if self.max_response_bytes < 1024 {
            return Err(IntelError::Config(
                "max_response_bytes must be at least 1024 bytes".to_string(),
            ));
        }
        Ok(())
    }
}

/// Resolve the default data directory (overridable via `--data-dir` or `INTEL_DATA_DIR`).
pub fn resolve_data_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(p) = override_dir {
        if !p.as_os_str().is_empty() {
            return p.to_path_buf();
        }
    }
    if let Ok(env_dir) = std::env::var("INTEL_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
}

/// Validate a user-supplied SEC User-Agent contains an app name and a plausible real email contact.
pub fn is_valid_sec_user_agent(ua: &str) -> bool {
    let trimmed = ua.trim();
    if trimmed.len() < 8 || !trimmed.is_ascii() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    // Reject obvious placeholder domains/addresses.
    let lower = trimmed.to_ascii_lowercase();
    for bad in [
        "example.com",
        "example.org",
        "yourdomain",
        "your_email",
        "your-email",
        "test@test",
        "todo",
        "placeholder",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    // Must contain whitespace (app + contact) and an email-like token with '@' and '.'.
    trimmed.split_whitespace().count() >= 2
        && trimmed
            .split_whitespace()
            .any(|tok| tok.contains('@') && tok.contains('.') && tok.len() >= 5)
}

/// Parse human byte sizes such as `4GiB`, `512MiB`, `10GB`, `1048576`.
pub fn parse_byte_size(input: &str) -> Result<u64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(IntelError::InvalidInput("empty byte size".to_string()));
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_str = s[..split].trim();
    let unit = s[split..].trim().to_ascii_lowercase();
    let value: f64 = num_str
        .parse()
        .map_err(|_| IntelError::InvalidInput(format!("invalid byte size number: '{input}'")))?;
    if !value.is_finite() || value < 0.0 {
        return Err(IntelError::InvalidInput(format!(
            "byte size must be non-negative: '{input}'"
        )));
    }
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" => 1_000_000_000_000.0,
        "ti" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => {
            return Err(IntelError::InvalidInput(format!(
                "unknown byte size unit '{other}' in '{input}'"
            )));
        }
    };
    let rounded = (value * mult).round();
    if !rounded.is_finite() || rounded < 0.0 || rounded > u64::MAX as f64 {
        return Err(IntelError::InvalidInput(format!(
            "byte size overflows u64: '{input}'"
        )));
    }
    Ok(rounded as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_byte_sizes() {
        assert_eq!(parse_byte_size("4GiB").unwrap(), 4 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("10KB").unwrap(), 10_000);
        assert_eq!(parse_byte_size("2048").unwrap(), 2048);
        assert!(parse_byte_size("abc").is_err());
    }

    #[test]
    fn rejects_placeholder_sec_contacts() {
        assert!(!is_valid_sec_user_agent("MyApp you@example.com"));
        assert!(!is_valid_sec_user_agent("MyApp"));
        assert!(is_valid_sec_user_agent(
            "CompanyIntelResearch alice@acme-corp.io"
        ));
    }
}
