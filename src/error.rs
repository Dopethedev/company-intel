use thiserror::Error;

/// Published CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    /// Completed successfully with all requested inputs resolved cleanly.
    Success = 0,
    /// Completed, but one or more rows remain unresolved, in review, or in conflict.
    CompletedWithUnresolved = 2,
    /// Invalid CLI invocation, configuration, or input format.
    InvalidInvocation = 3,
    /// Fatal runtime error.
    Fatal = 4,
    /// Safely paused due to budget exhaustion, disk limit, provider cooldown, or interrupt.
    SafelyPaused = 5,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Error)]
pub enum IntelError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("csv error: {0}")]
    Csv(#[from] csv::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("offline mode blocked outbound request to {0}")]
    OfflineBlocked(String),

    #[error("ssrf policy blocked outbound destination: {0}")]
    SsrfBlocked(String),

    #[error("request budget exhausted ({used}/{limit})")]
    BudgetExhausted { used: u64, limit: u64 },

    #[error("disk budget exhausted ({used_bytes} / {limit_bytes} bytes): {reason}")]
    DiskBudgetExhausted {
        used_bytes: u64,
        limit_bytes: u64,
        reason: String,
    },

    #[error("response size limit exceeded ({actual} > {limit} bytes)")]
    SizeLimitExceeded { actual: u64, limit: u64 },

    #[error("provider {provider} is cooling down until {until}")]
    Cooldown { provider: String, until: String },

    #[error("rate limited by {provider}: retry after {retry_after_secs}s")]
    RateLimited {
        provider: String,
        retry_after_secs: u64,
    },

    #[error("missing prerequisite for {provider}: {detail}")]
    PrerequisiteMissing { provider: String, detail: String },

    #[error("dataset error: {0}")]
    Dataset(String),

    #[error("review validation error: {0}")]
    ReviewValidation(String),

    #[error("incompatible run resume: {0}")]
    IncompatibleResume(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("transport error for {url}: {message}")]
    Transport { url: String, message: String },

    #[error("archive safety violation: {0}")]
    UnsafeArchive(String),

    #[error("fatal error: {0}")]
    Fatal(String),
}

impl IntelError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidInput(_)
            | Self::Config(_)
            | Self::ReviewValidation(_)
            | Self::UnsafeArchive(_) => ExitCode::InvalidInvocation,
            Self::BudgetExhausted { .. }
            | Self::DiskBudgetExhausted { .. }
            | Self::Cooldown { .. }
            | Self::RateLimited { .. } => ExitCode::SafelyPaused,
            _ => ExitCode::Fatal,
        }
    }
}

pub type Result<T> = std::result::Result<T, IntelError>;
