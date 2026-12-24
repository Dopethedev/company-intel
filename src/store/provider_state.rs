use crate::error::Result;
use crate::store::Store;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStateRow {
    pub provider: String,
    pub current_rps: f64,
    pub max_rps: f64,
    pub consecutive_successes: i64,
    pub consecutive_failures: i64,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub next_allowed_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub last_error_detail: Option<String>,
    pub attempts: u64,
    pub cache_hits_positive: u64,
    pub cache_hits_negative: u64,
    pub coalesced: u64,
    pub errors: u64,
    pub throttles_429: u64,
    pub conditional_304: u64,
    pub quota_remaining: Option<i64>,
    pub quota_limit: Option<i64>,
    pub quota_reset_at: Option<String>,
}

fn parse_dt(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
        .map(|d| d.with_timezone(&Utc))
}

impl Store {
    pub fn ensure_provider(&self, provider: &str, default_rps: f64, max_rps: f64) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO provider_state (provider, current_rps, max_rps)
                 VALUES (?1, ?2, ?3)",
                params![provider, default_rps, max_rps],
            )?;
            Ok(())
        })
    }

    pub fn get_provider_state(&self, provider: &str) -> Result<Option<ProviderStateRow>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT provider, current_rps, max_rps, consecutive_successes, consecutive_failures,
                        cooldown_until, next_allowed_at, last_success_at, last_error_at,
                        last_error_detail, attempts, cache_hits_positive, cache_hits_negative,
                        coalesced, errors, throttles_429, conditional_304,
                        quota_remaining, quota_limit, quota_reset_at
                 FROM provider_state WHERE provider = ?1",
                params![provider],
                map_provider_row,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    pub fn list_provider_states(&self) -> Result<Vec<ProviderStateRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT provider, current_rps, max_rps, consecutive_successes, consecutive_failures,
                        cooldown_until, next_allowed_at, last_success_at, last_error_at,
                        last_error_detail, attempts, cache_hits_positive, cache_hits_negative,
                        coalesced, errors, throttles_429, conditional_304,
                        quota_remaining, quota_limit, quota_reset_at
                 FROM provider_state ORDER BY provider",
            )?;
            let rows = stmt
                .query_map([], map_provider_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn record_cache_hit(&self, provider: &str, is_negative: bool) -> Result<()> {
        self.with_conn(|conn| {
            if is_negative {
                conn.execute(
                    "UPDATE provider_state SET cache_hits_negative = cache_hits_negative + 1 WHERE provider = ?1",
                    params![provider],
                )?;
            } else {
                conn.execute(
                    "UPDATE provider_state SET cache_hits_positive = cache_hits_positive + 1 WHERE provider = ?1",
                    params![provider],
                )?;
            }
            Ok(())
        })
    }

    pub fn record_coalesced(&self, provider: &str) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE provider_state SET coalesced = coalesced + 1 WHERE provider = ?1",
                params![provider],
            )?;
            Ok(())
        })
    }

    pub fn record_attempt_and_pace(
        &self,
        provider: &str,
        next_allowed_at: DateTime<Utc>,
    ) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE provider_state
                 SET attempts = attempts + 1,
                     next_allowed_at = ?2
                 WHERE provider = ?1",
                params![provider, next_allowed_at.to_rfc3339()],
            )?;
            Ok(())
        })
    }

    pub fn record_success(
        &self,
        provider: &str,
        now: DateTime<Utc>,
        was_304: bool,
        quota: Option<(Option<i64>, Option<i64>, Option<String>)>,
    ) -> Result<()> {
        self.with_conn(|conn| {
            let (q_rem, q_lim, q_reset) = quota.unwrap_or((None, None, None));
            // AIMD additive increase: after every 5 consecutive successes, nudge RPS +10% up to max_rps.
            conn.execute(
                "UPDATE provider_state
                 SET consecutive_successes = consecutive_successes + 1,
                     consecutive_failures = 0,
                     cooldown_until = CASE
                         WHEN cooldown_until IS NOT NULL AND cooldown_until > ?2
                         THEN cooldown_until
                         ELSE NULL
                     END,
                     last_success_at = ?2,
                     conditional_304 = conditional_304 + ?3,
                     current_rps = CASE
                         WHEN (consecutive_successes + 1) % 5 = 0
                         THEN MIN(max_rps, current_rps * 1.10)
                         ELSE current_rps
                     END,
                     quota_remaining = COALESCE(?4, quota_remaining),
                     quota_limit = COALESCE(?5, quota_limit),
                     quota_reset_at = COALESCE(?6, quota_reset_at)
                 WHERE provider = ?1",
                params![
                    provider,
                    now.to_rfc3339(),
                    if was_304 { 1i64 } else { 0i64 },
                    q_rem,
                    q_lim,
                    q_reset,
                ],
            )?;
            Ok(())
        })
    }

    /// Record throttle or failure: AIMD multiplicative decrease + persisted cooldown.
    pub fn record_failure(
        &self,
        provider: &str,
        now: DateTime<Utc>,
        is_429: bool,
        cooldown_secs: i64,
        detail: &str,
    ) -> Result<DateTime<Utc>> {
        let cooldown_until = if cooldown_secs > 0 {
            let clamped = cooldown_secs.min(86_400);
            now.checked_add_signed(Duration::seconds(clamped))
        } else {
            None
        };
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE provider_state
                 SET consecutive_failures = consecutive_failures + 1,
                     consecutive_successes = 0,
                     errors = errors + 1,
                     throttles_429 = throttles_429 + ?2,
                     current_rps = MAX(0.1, current_rps * 0.5),
                     cooldown_until = CASE
                         WHEN ?3 IS NULL THEN cooldown_until
                         WHEN cooldown_until IS NULL OR ?3 > cooldown_until THEN ?3
                         ELSE cooldown_until
                     END,
                     last_error_at = ?4,
                     last_error_detail = ?5
                 WHERE provider = ?1",
                params![
                    provider,
                    if is_429 { 1i64 } else { 0i64 },
                    cooldown_until.map(|d| d.to_rfc3339()),
                    now.to_rfc3339(),
                    detail,
                ],
            )?;
            Ok(cooldown_until.unwrap_or(now))
        })
    }
}

fn map_provider_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProviderStateRow> {
    Ok(ProviderStateRow {
        provider: r.get(0)?,
        current_rps: r.get(1)?,
        max_rps: r.get(2)?,
        consecutive_successes: r.get(3)?,
        consecutive_failures: r.get(4)?,
        cooldown_until: parse_dt(r.get(5)?),
        next_allowed_at: parse_dt(r.get(6)?),
        last_success_at: parse_dt(r.get(7)?),
        last_error_at: parse_dt(r.get(8)?),
        last_error_detail: r.get(9)?,
        attempts: r.get::<_, i64>(10)? as u64,
        cache_hits_positive: r.get::<_, i64>(11)? as u64,
        cache_hits_negative: r.get::<_, i64>(12)? as u64,
        coalesced: r.get::<_, i64>(13)? as u64,
        errors: r.get::<_, i64>(14)? as u64,
        throttles_429: r.get::<_, i64>(15)? as u64,
        conditional_304: r.get::<_, i64>(16)? as u64,
        quota_remaining: r.get(17)?,
        quota_limit: r.get(18)?,
        quota_reset_at: r.get(19)?,
    })
}
