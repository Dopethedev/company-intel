use crate::error::Result;
use crate::store::Store;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub cache_key: String,
    pub cache_namespace: String,
    pub is_synthetic: bool,
    pub provider: String,
    pub normalized_url: String,
    pub status_code: u16,
    pub is_negative_miss: bool,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub fetched_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl CachedResponse {
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > now
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub total_entries: u64,
    pub positive_entries: u64,
    pub negative_entries: u64,
    pub synthetic_entries: u64,
    pub quarantined_entries: u64,
    pub expired_entries: u64,
    pub total_body_bytes: u64,
    pub by_provider: Vec<ProviderCacheStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderCacheStat {
    pub provider: String,
    pub entries: u64,
    pub body_bytes: u64,
    pub negative_misses: u64,
}

/// Build a canonical cache key scoped to namespace (live vs replay fixture), provider, URL, accept, and scope.
pub fn build_cache_key_ns(
    cache_namespace: &str,
    provider: &str,
    normalized_url: &str,
    accept: &str,
    scope: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cache_namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(provider.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_url.as_bytes());
    hasher.update(b"\0");
    hasher.update(accept.as_bytes());
    hasher.update(b"\0");
    hasher.update(scope.as_bytes());
    hex::encode(hasher.finalize())
}

/// Convenience wrapper for the `live` cache namespace.
pub fn build_cache_key(provider: &str, normalized_url: &str, accept: &str, scope: &str) -> String {
    build_cache_key_ns("live", provider, normalized_url, accept, scope)
}

impl Store {
    pub fn cache_get(&self, cache_key: &str, now: DateTime<Utc>) -> Result<Option<CachedResponse>> {
        self.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT cache_key, cache_namespace, is_synthetic, provider, normalized_url, status_code, is_negative_miss,
                            content_type, etag, last_modified, body, body_sha256,
                            fetched_at, expires_at
                     FROM http_cache WHERE cache_key = ?1 AND quarantined = 0",
                    params![cache_key],
                    |r| {
                        let fetched_s: String = r.get(12)?;
                        let expires_s: String = r.get(13)?;
                        Ok(CachedResponse {
                            cache_key: r.get(0)?,
                            cache_namespace: r.get(1)?,
                            is_synthetic: r.get::<_, i64>(2)? != 0,
                            provider: r.get(3)?,
                            normalized_url: r.get(4)?,
                            status_code: r.get::<_, i64>(5)? as u16,
                            is_negative_miss: r.get::<_, i64>(6)? != 0,
                            content_type: r.get(7)?,
                            etag: r.get(8)?,
                            last_modified: r.get(9)?,
                            body: r.get(10)?,
                            body_sha256: r.get(11)?,
                            fetched_at: DateTime::parse_from_rfc3339(&fetched_s)
                                .map(|d| d.with_timezone(&Utc))
                                .unwrap_or(now),
                            expires_at: DateTime::parse_from_rfc3339(&expires_s)
                                .map(|d| d.with_timezone(&Utc))
                                .unwrap_or(now),
                        })
                    },
                )
                .optional()?;

            if row.is_some() {
                let _ = conn.execute(
                    "UPDATE http_cache SET last_accessed_at = ?1 WHERE cache_key = ?2",
                    params![now.to_rfc3339(), cache_key],
                );
            }
            Ok(row)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cache_put(
        &self,
        cache_key: &str,
        provider: &str,
        normalized_url: &str,
        status_code: u16,
        is_negative_miss: bool,
        content_type: Option<&str>,
        etag: Option<&str>,
        last_modified: Option<&str>,
        body: &[u8],
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<String> {
        self.cache_put_ns(
            cache_key,
            "live",
            false,
            provider,
            normalized_url,
            status_code,
            is_negative_miss,
            content_type,
            etag,
            last_modified,
            body,
            now,
            ttl_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cache_put_ns(
        &self,
        cache_key: &str,
        cache_namespace: &str,
        is_synthetic: bool,
        provider: &str,
        normalized_url: &str,
        status_code: u16,
        is_negative_miss: bool,
        content_type: Option<&str>,
        etag: Option<&str>,
        last_modified: Option<&str>,
        body: &[u8],
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<String> {
        // Hard safety invariant: NEVER negative-cache transient errors, throttles, timeouts, or 5xx.
        if is_negative_miss && status_code != 404 && status_code != 410 {
            return Err(crate::error::IntelError::InvalidInput(format!(
                "refusing to negative-cache non-definitive status {status_code}"
            )));
        }
        let digest = hex::encode(Sha256::digest(body));
        let expires_at = now + Duration::seconds(ttl_secs.max(1));
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO http_cache (
                    cache_key, cache_namespace, is_synthetic, quarantined,
                    provider, normalized_url, status_code, is_negative_miss,
                    content_type, etag, last_modified, body, body_sha256,
                    fetched_at, expires_at, byte_size, last_accessed_at
                ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                ON CONFLICT(cache_key) DO UPDATE SET
                    cache_namespace = excluded.cache_namespace,
                    is_synthetic = excluded.is_synthetic,
                    quarantined = 0,
                    status_code = excluded.status_code,
                    is_negative_miss = excluded.is_negative_miss,
                    content_type = excluded.content_type,
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    body = excluded.body,
                    body_sha256 = excluded.body_sha256,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at,
                    byte_size = excluded.byte_size,
                    last_accessed_at = excluded.last_accessed_at",
                params![
                    cache_key,
                    cache_namespace,
                    if is_synthetic { 1i64 } else { 0i64 },
                    provider,
                    normalized_url,
                    status_code as i64,
                    if is_negative_miss { 1i64 } else { 0i64 },
                    content_type,
                    etag,
                    last_modified,
                    body,
                    digest,
                    now.to_rfc3339(),
                    expires_at.to_rfc3339(),
                    body.len() as i64,
                    now.to_rfc3339(),
                ],
            )?;
            Ok(digest)
        })
    }

    /// Refresh expiration only after a validated HTTP 304 Not Modified response.
    pub fn cache_touch_304(
        &self,
        cache_key: &str,
        now: DateTime<Utc>,
        ttl_secs: i64,
    ) -> Result<()> {
        let expires_at = now + Duration::seconds(ttl_secs.max(1));
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE http_cache SET fetched_at = ?1, expires_at = ?2, last_accessed_at = ?1
                 WHERE cache_key = ?3",
                params![now.to_rfc3339(), expires_at.to_rfc3339(), cache_key],
            )?;
            Ok(())
        })
    }

    /// Evict expired or least-recently-used replaceable HTTP cache entries (never durable evidence).
    pub fn cache_evict_to_budget(&self, bytes_to_free: u64, now: DateTime<Utc>) -> Result<u64> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut freed = 0u64;
            // First drop expired entries atomically.
            let expired_bytes: u64 = tx
                .query_row(
                    "SELECT COALESCE(SUM(byte_size), 0) FROM http_cache WHERE expires_at <= ?1",
                    params![now.to_rfc3339()],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if expired_bytes > 0 {
                tx.execute(
                    "DELETE FROM http_cache WHERE expires_at <= ?1",
                    params![now.to_rfc3339()],
                )?;
                freed = freed.saturating_add(expired_bytes);
            }
            if freed >= bytes_to_free {
                tx.commit()?;
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
                return Ok(freed);
            }
            // Then evict oldest LRU entries until target met.
            let rows: Vec<(String, u64)> = {
                let mut stmt = tx.prepare(
                    "SELECT cache_key, byte_size FROM http_cache ORDER BY last_accessed_at ASC",
                )?;
                stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?
            };
            for (key, sz) in rows {
                if freed >= bytes_to_free {
                    break;
                }
                tx.execute("DELETE FROM http_cache WHERE cache_key = ?1", params![key])?;
                freed = freed.saturating_add(sz);
            }
            tx.commit()?;
            if freed > 0 {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
            }
            Ok(freed)
        })
    }

    pub fn cache_stats(&self, now: DateTime<Utc>) -> Result<CacheStats> {
        self.with_conn(|conn| {
            let (
                total_entries,
                positive_entries,
                negative_entries,
                synthetic_entries,
                quarantined_entries,
                total_body_bytes,
            ): (i64, i64, i64, i64, i64, i64) = conn.query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN is_negative_miss = 0 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN is_negative_miss = 1 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN is_synthetic = 1 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(byte_size), 0)
                 FROM http_cache",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )?;
            let expired_entries: i64 = conn.query_row(
                "SELECT COUNT(*) FROM http_cache WHERE expires_at <= ?1",
                params![now.to_rfc3339()],
                |r| r.get(0),
            )?;
            let mut stmt = conn.prepare(
                "SELECT provider, COUNT(*), COALESCE(SUM(byte_size), 0),
                        COALESCE(SUM(CASE WHEN is_negative_miss = 1 THEN 1 ELSE 0 END), 0)
                 FROM http_cache GROUP BY provider ORDER BY provider",
            )?;
            let by_provider = stmt
                .query_map([], |r| {
                    Ok(ProviderCacheStat {
                        provider: r.get(0)?,
                        entries: r.get::<_, i64>(1)? as u64,
                        body_bytes: r.get::<_, i64>(2)? as u64,
                        negative_misses: r.get::<_, i64>(3)? as u64,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;

            Ok(CacheStats {
                total_entries: total_entries as u64,
                positive_entries: positive_entries as u64,
                negative_entries: negative_entries as u64,
                synthetic_entries: synthetic_entries as u64,
                quarantined_entries: quarantined_entries as u64,
                expired_entries: expired_entries as u64,
                total_body_bytes: total_body_bytes as u64,
                by_provider,
            })
        })
    }
}
