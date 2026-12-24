use crate::clock::Clock;
use crate::config::AppConfig;
use crate::error::{IntelError, Result};
use crate::model::{Freshness, RetrievalMode};
use crate::store::Store;
use crate::store::cache::build_cache_key_ns;
use crate::transport::{HttpRequest, HttpTransport};
use chrono::{DateTime, Duration, Utc};
use fs2::FileExt;
use rand::Rng;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, Semaphore};

/// Outcome returned by the unified scheduler.
#[derive(Debug, Clone)]
pub struct ScheduledResult {
    pub status_code: u16,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub content_type: Option<String>,
    pub final_url: String,
    pub fetched_at: DateTime<Utc>,
    pub retrieval_mode: RetrievalMode,
    pub freshness: Freshness,
    pub is_negative_miss: bool,
    pub cache_key: String,
    pub content_retained: bool,
}

#[derive(Debug, Clone)]
pub struct FetchSpec {
    pub provider: String,
    pub url: String,
    pub accept: String,
    pub scope: String,
    pub user_agent: String,
    pub ttl_secs: i64,
    pub negative_ttl_secs: i64,
    pub max_bytes: u64,
    pub default_rps: f64,
    pub max_rps: f64,
    pub allow_negative_cache: bool,
}

/// Shared request scheduler:
/// - Hard `--offline` boundary (zero transport calls)
/// - Cache-first lookup (positive + definitive-miss negative cache + stale offline disclosure)
/// - Request budget reservation BEFORE dispatch (atomic, cannot overspend)
/// - Single-flight coalescing for identical cache keys
/// - Per-provider pacing, AIMD, Retry-After (int + HTTP-date), jittered backoff, persisted cooldown
/// - Cross-process advisory lock on the state dir for shared limits (e.g., SEC fair access)
/// - Sequential single-worker mode
pub struct Scheduler {
    pub config: AppConfig,
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    transport: Arc<dyn HttpTransport>,
    requests_used: AtomicU64,
    global_sem: Arc<Semaphore>,
    in_flight: Mutex<HashMap<String, Arc<InFlightSlot>>>,
    /// If true, never sleep on Retry-After in simulated-clock tests; persist cooldown & return RateLimited.
    fast_fail_cooldown: bool,
}

struct InFlightSlot {
    notify: Notify,
    result: Mutex<Option<Result<ScheduledResult>>>,
}

impl Scheduler {
    pub fn new(
        config: AppConfig,
        store: Store,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        let concurrency = if config.sequential {
            1
        } else {
            config.global_concurrency.max(1)
        };
        Self {
            config,
            store,
            clock,
            transport,
            requests_used: AtomicU64::new(0),
            global_sem: Arc::new(Semaphore::new(concurrency)),
            in_flight: Mutex::new(HashMap::new()),
            fast_fail_cooldown: false,
        }
    }

    pub fn with_initial_requests_used(self, used: u64) -> Self {
        self.requests_used.store(used, Ordering::SeqCst);
        self
    }

    pub fn with_fast_fail_cooldown(mut self, enabled: bool) -> Self {
        self.fast_fail_cooldown = enabled;
        self
    }

    pub fn is_synthetic(&self) -> bool {
        self.transport.is_synthetic()
    }

    pub fn cache_namespace(&self) -> String {
        self.transport.cache_namespace()
    }

    pub fn requests_used(&self) -> u64 {
        self.requests_used.load(Ordering::SeqCst)
    }

    pub async fn fetch(&self, spec: FetchSpec) -> Result<ScheduledResult> {
        let now = self.clock.now();
        self.store
            .ensure_provider(&spec.provider, spec.default_rps, spec.max_rps)?;

        let ns = self.cache_namespace();
        let cache_key =
            build_cache_key_ns(&ns, &spec.provider, &spec.url, &spec.accept, &spec.scope);

        // 1. Check durable cache first (strictly scoped to namespace — live never sees synthetic!).
        if let Some(cached) = self.store.cache_get(&cache_key, now)? {
            // Defense in depth: never return a synthetic row to a non-synthetic scheduler.
            if cached.is_synthetic && !self.is_synthetic() {
                // Skip silently so ordinary lookup falls through to offline block or live fetch.
            } else if cached.is_fresh(now) {
                self.store
                    .record_cache_hit(&spec.provider, cached.is_negative_miss)?;
                let mode = if cached.is_synthetic {
                    RetrievalMode::OfflineReplay
                } else {
                    RetrievalMode::CacheFresh
                };
                return Ok(ScheduledResult {
                    status_code: cached.status_code,
                    body: cached.body,
                    body_sha256: cached.body_sha256,
                    content_type: cached.content_type,
                    final_url: cached.normalized_url,
                    fetched_at: cached.fetched_at,
                    retrieval_mode: mode,
                    freshness: Freshness::Fresh,
                    is_negative_miss: cached.is_negative_miss,
                    cache_key,
                    content_retained: true,
                });
            } else if self.config.offline {
                // Expired entry in offline mode -> return stale explicitly with ZERO network calls.
                self.store
                    .record_cache_hit(&spec.provider, cached.is_negative_miss)?;
                let mode = if cached.is_synthetic {
                    RetrievalMode::OfflineReplay
                } else {
                    RetrievalMode::CacheStale
                };
                return Ok(ScheduledResult {
                    status_code: cached.status_code,
                    body: cached.body,
                    body_sha256: cached.body_sha256,
                    content_type: cached.content_type,
                    final_url: cached.normalized_url,
                    fetched_at: cached.fetched_at,
                    retrieval_mode: mode,
                    freshness: Freshness::Stale,
                    is_negative_miss: cached.is_negative_miss,
                    cache_key,
                    content_retained: true,
                });
            }
        }
        if self.config.offline {
            // If a synthetic replay transport IS attached, still allow reading from it under --offline
            // so explicit offline replay demos work without touching the network.
            if !self.is_synthetic() {
                return Err(IntelError::OfflineBlocked(spec.url));
            }
        }

        // 2. Single-flight coalescing: if another task is already fetching this exact cache key, wait for it.
        let (slot, is_leader) = {
            let mut map = self.in_flight.lock().expect("in_flight mutex poisoned");
            if let Some(existing) = map.get(&cache_key) {
                (existing.clone(), false)
            } else {
                let s = Arc::new(InFlightSlot {
                    notify: Notify::new(),
                    result: Mutex::new(None),
                });
                map.insert(cache_key.clone(), s.clone());
                (s, true)
            }
        };

        if !is_leader {
            self.store.record_coalesced(&spec.provider)?;
            loop {
                let notified = slot.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(res) = slot.result.lock().unwrap().as_ref() {
                    return clone_result(res);
                }
                notified.await;
            }
        }

        struct InFlightGuard<'a> {
            in_flight: &'a Mutex<HashMap<String, Arc<InFlightSlot>>>,
            cache_key: String,
            slot: Arc<InFlightSlot>,
            finished: bool,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if !self.finished {
                    if let Ok(mut rguard) = self.slot.result.lock() {
                        if rguard.is_none() {
                            *rguard = Some(Err(IntelError::Transport {
                                url: "coalesced".to_string(),
                                message: "leader fetch cancelled or panicked".to_string(),
                            }));
                        }
                    }
                    if let Ok(mut map) = self.in_flight.lock() {
                        map.remove(&self.cache_key);
                    }
                    self.slot.notify.notify_waiters();
                }
            }
        }

        let mut guard = InFlightGuard {
            in_flight: &self.in_flight,
            cache_key: cache_key.clone(),
            slot: slot.clone(),
            finished: false,
        };

        let res = self.execute_live_fetch(&spec, &cache_key).await;

        // Publish result to all waiters and remove from in_flight map.
        {
            let mut rguard = slot.result.lock().unwrap();
            *rguard = Some(clone_result(&res));
        }
        {
            let mut map = self.in_flight.lock().expect("in_flight mutex poisoned");
            map.remove(&cache_key);
        }
        guard.finished = true;
        slot.notify.notify_waiters();
        res
    }

    async fn execute_live_fetch(
        &self,
        spec: &FetchSpec,
        cache_key: &str,
    ) -> Result<ScheduledResult> {
        let now = self.clock.now();

        // Check persisted provider cooldown BEFORE reserving budget or dispatching.
        if let Some(st) = self.store.get_provider_state(&spec.provider)? {
            if let Some(until) = st.cooldown_until {
                if until > now {
                    return Err(IntelError::Cooldown {
                        provider: spec.provider.clone(),
                        until: until.to_rfc3339(),
                    });
                }
            }
        }

        // Load stale validators for conditional GET (ETag / If-Modified-Since).
        let existing_stale = self.store.cache_get(cache_key, now)?;

        // Check disk budget before storing more cache data.
        let usage = self.store.disk_usage_bytes();
        if usage.total_bytes > self.config.max_disk_bytes {
            let need = usage.total_bytes - self.config.max_disk_bytes + spec.max_bytes;
            let freed = self.store.cache_evict_to_budget(need, now)?;
            let after = self.store.disk_usage_bytes();
            if after.total_bytes > self.config.max_disk_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: after.total_bytes,
                    limit_bytes: self.config.max_disk_bytes,
                    reason: format!(
                        "evicted {freed} bytes of replaceable cache, still above budget; increase --max-disk or clean old datasets"
                    ),
                });
            }
        }

        // Acquire global concurrency slot (1 in sequential mode).
        let _permit = self
            .global_sem
            .acquire()
            .await
            .map_err(|_| IntelError::Fatal("scheduler semaphore closed".to_string()))?;

        // Cross-process pace coordination via advisory file lock on data_dir/locks/<provider>.lock.
        let max_ms = if !self.fast_fail_cooldown && !self.is_synthetic() {
            Some(self.config.max_wait_secs.saturating_mul(1000))
        } else {
            None
        };
        let wait_ms = self.reserve_provider_pace(&spec.provider, spec.default_rps, max_ms)?;
        if wait_ms > 0 && !self.fast_fail_cooldown && !self.is_synthetic() {
            tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
        }

        // Re-check persisted provider cooldown AFTER pacing wait in case another request hit 429.
        let check_now = self.clock.now();
        if let Some(st) = self.store.get_provider_state(&spec.provider)? {
            if let Some(until) = st.cooldown_until {
                if until > check_now {
                    return Err(IntelError::Cooldown {
                        provider: spec.provider.clone(),
                        until: until.to_rfc3339(),
                    });
                }
            }
        }

        // Reserve request budget atomically right before dispatch (never burns budget on unsent paced calls).
        self.reserve_request_slot()?;

        let req = HttpRequest {
            url: spec.url.clone(),
            accept: spec.accept.clone(),
            user_agent: spec.user_agent.clone(),
            if_none_match: existing_stale.as_ref().and_then(|c| c.etag.clone()),
            if_modified_since: existing_stale
                .as_ref()
                .and_then(|c| c.last_modified.clone()),
            max_bytes: spec.max_bytes,
        };

        let resp = match self.transport.get(req).await {
            Ok(r) => r,
            Err(err) => {
                let fail_now = self.clock.now();
                let backoff = self.compute_backoff_secs(&spec.provider, None);
                let _ = self.store.record_failure(
                    &spec.provider,
                    fail_now,
                    false,
                    backoff,
                    &err.to_string(),
                );
                // Never negative-cache transport errors!
                return Err(err);
            }
        };

        let done_now = self.clock.now();

        // Handle 304 Not Modified: refresh existing cache entry timestamps only.
        if resp.status == 304 {
            if let Some(prev) = existing_stale {
                self.store
                    .cache_touch_304(cache_key, done_now, spec.ttl_secs)?;
                let quota = extract_quota(&resp);
                self.store
                    .record_success(&spec.provider, done_now, true, quota)?;
                return Ok(ScheduledResult {
                    status_code: prev.status_code,
                    body: prev.body,
                    body_sha256: prev.body_sha256,
                    content_type: prev.content_type,
                    final_url: prev.normalized_url,
                    fetched_at: done_now,
                    retrieval_mode: RetrievalMode::CacheFresh,
                    freshness: Freshness::Fresh,
                    is_negative_miss: prev.is_negative_miss,
                    cache_key: cache_key.to_string(),
                    content_retained: true,
                });
            }
            let detail = format!("unexpected HTTP 304 without cached entry from {}", spec.url);
            self.store
                .record_failure(&spec.provider, done_now, false, 0, &detail)?;
            return Err(IntelError::Transport {
                url: spec.url.clone(),
                message: detail,
            });
        }

        // Handle 429 / 503 throttling: honor Retry-After, persist cooldown, NEVER negative-cache!
        if resp.status == 429 || resp.status == 503 {
            let parsed_retry = resp
                .retry_after
                .as_deref()
                .and_then(|ra| parse_retry_after(ra, done_now));
            let wait_secs = self.compute_backoff_secs(&spec.provider, parsed_retry);
            let detail = format!("HTTP {} from {}", resp.status, spec.url);
            self.store.record_failure(
                &spec.provider,
                done_now,
                resp.status == 429,
                wait_secs,
                &detail,
            )?;
            return Err(IntelError::RateLimited {
                provider: spec.provider.clone(),
                retry_after_secs: wait_secs.max(0) as u64,
            });
        }

        // Handle any other non-2xx status (except definitive 404/410 below): NEVER positive-cache!
        if !matches!(resp.status, 200..=299 | 404 | 410) {
            let detail = format!("HTTP {} from {}", resp.status, spec.url);
            let cooldown = if resp.status >= 500 {
                self.compute_backoff_secs(&spec.provider, None)
            } else {
                0
            };
            self.store
                .record_failure(&spec.provider, done_now, false, cooldown, &detail)?;
            return Err(IntelError::Transport {
                url: spec.url.clone(),
                message: detail,
            });
        }

        // Definitive 404/410 miss: cache only when explicitly allowed for narrowly scoped endpoints.
        if resp.status == 404 || resp.status == 410 {
            let quota = extract_quota(&resp);
            self.store
                .record_success(&spec.provider, done_now, false, quota)?;
            let digest = if spec.allow_negative_cache {
                self.store.cache_put_ns(
                    cache_key,
                    &self.cache_namespace(),
                    self.is_synthetic(),
                    &spec.provider,
                    &resp.final_url,
                    resp.status,
                    true,
                    resp.content_type.as_deref(),
                    resp.etag.as_deref(),
                    resp.last_modified.as_deref(),
                    &resp.body,
                    done_now,
                    spec.negative_ttl_secs,
                )?
            } else {
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&resp.body))
            };
            return Ok(ScheduledResult {
                status_code: resp.status,
                body: resp.body,
                body_sha256: digest,
                content_type: resp.content_type,
                final_url: resp.final_url,
                fetched_at: done_now,
                retrieval_mode: if self.is_synthetic() {
                    RetrievalMode::OfflineReplay
                } else {
                    RetrievalMode::Live
                },
                freshness: Freshness::Fresh,
                is_negative_miss: true,
                cache_key: cache_key.to_string(),
                content_retained: spec.allow_negative_cache,
            });
        }

        // Successful 2xx response.
        let quota = extract_quota(&resp);
        self.store
            .record_success(&spec.provider, done_now, false, quota)?;
        let digest = self.store.cache_put_ns(
            cache_key,
            &self.cache_namespace(),
            self.is_synthetic(),
            &spec.provider,
            &resp.final_url,
            resp.status,
            false,
            resp.content_type.as_deref(),
            resp.etag.as_deref(),
            resp.last_modified.as_deref(),
            &resp.body,
            done_now,
            spec.ttl_secs,
        )?;
        Ok(ScheduledResult {
            status_code: resp.status,
            body: resp.body,
            body_sha256: digest,
            content_type: resp.content_type,
            final_url: resp.final_url,
            fetched_at: done_now,
            retrieval_mode: if self.is_synthetic() {
                RetrievalMode::OfflineReplay
            } else {
                RetrievalMode::Live
            },
            freshness: Freshness::Fresh,
            is_negative_miss: false,
            cache_key: cache_key.to_string(),
            content_retained: true,
        })
    }

    fn reserve_request_slot(&self) -> Result<()> {
        if let Some(limit) = self.config.max_requests {
            loop {
                let cur = self.requests_used.load(Ordering::SeqCst);
                if cur >= limit {
                    return Err(IntelError::BudgetExhausted { used: cur, limit });
                }
                if self
                    .requests_used
                    .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return Ok(());
                }
            }
        } else {
            self.requests_used.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Coordinate pacing across local processes sharing the same state directory using advisory file locking.
    fn reserve_provider_pace(
        &self,
        provider: &str,
        default_rps: f64,
        max_wait_ms: Option<u64>,
    ) -> Result<u64> {
        let locks_dir = self.config.locks_dir();
        let _ = std::fs::create_dir_all(&locks_dir);
        let safe_name: String = provider
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let lock_path = locks_dir.join(format!("{safe_name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        let _ = file.lock_exclusive();

        let now = self.clock.now();
        let st = self.store.get_provider_state(provider)?;
        let rps = st
            .as_ref()
            .map(|s| s.current_rps)
            .unwrap_or(default_rps)
            .max(0.1);
        let spacing_ms = (1000.0 / rps).ceil() as i64;
        let next_existing = st.and_then(|s| s.next_allowed_at).unwrap_or(now);
        let scheduled_at = if next_existing > now {
            next_existing
        } else {
            now
        };
        let wait_ms = (scheduled_at - now).num_milliseconds().max(0) as u64;
        if let Some(limit_ms) = max_wait_ms {
            if wait_ms > limit_ms {
                let _ = FileExt::unlock(&file);
                return Err(IntelError::RateLimited {
                    provider: provider.to_string(),
                    retry_after_secs: wait_ms / 1000,
                });
            }
        }
        let next_allowed = scheduled_at + Duration::milliseconds(spacing_ms);
        self.store.record_attempt_and_pace(provider, next_allowed)?;
        let _ = FileExt::unlock(&file);
        Ok(wait_ms)
    }

    fn compute_backoff_secs(&self, provider: &str, server_retry_after: Option<i64>) -> i64 {
        const MAX_RETRY_AFTER_SECS: i64 = 86_400; // 24h cap prevents chrono overflow & millennium cooldown DoS
        let failures = self
            .store
            .get_provider_state(provider)
            .ok()
            .flatten()
            .map(|s| s.consecutive_failures.max(0) as u32)
            .unwrap_or(0);
        let exp = 2i64.saturating_pow(failures.min(6)).saturating_mul(2);
        let jitter: i64 = if self.is_synthetic() {
            0
        } else {
            rand::thread_rng().gen_range(0..=(exp / 2).max(1))
        };
        let computed = (exp + jitter).min(300);
        // Never retry earlier than a server-specified Retry-After delay (capped safely at 24h).
        match server_retry_after {
            Some(srv) => srv.clamp(0, MAX_RETRY_AFTER_SECS).max(computed),
            None => computed,
        }
    }
}

/// Parse HTTP `Retry-After` as either integer delta-seconds or RFC 7231 HTTP-date.
pub fn parse_retry_after(header: &str, now: DateTime<Utc>) -> Option<i64> {
    const MAX_RETRY_AFTER_SECS: i64 = 86_400;
    let trimmed = header.trim();
    if let Ok(secs) = trimmed.parse::<i64>() {
        return Some(secs.clamp(0, MAX_RETRY_AFTER_SECS));
    }
    if let Ok(sys_time) = httpdate::parse_http_date(trimmed) {
        let dt: DateTime<Utc> = sys_time.into();
        return Some((dt - now).num_seconds().clamp(0, MAX_RETRY_AFTER_SECS));
    }
    None
}

fn extract_quota(
    resp: &crate::transport::HttpResponse,
) -> Option<(Option<i64>, Option<i64>, Option<String>)> {
    if resp.rate_limit_remaining.is_some()
        || resp.rate_limit_limit.is_some()
        || resp.rate_limit_reset.is_some()
    {
        Some((
            resp.rate_limit_remaining,
            resp.rate_limit_limit,
            resp.rate_limit_reset.clone(),
        ))
    } else {
        None
    }
}

fn clone_result(res: &Result<ScheduledResult>) -> Result<ScheduledResult> {
    match res {
        Ok(v) => Ok(v.clone()),
        Err(e) => Err(match e {
            IntelError::OfflineBlocked(s) => IntelError::OfflineBlocked(s.clone()),
            IntelError::BudgetExhausted { used, limit } => IntelError::BudgetExhausted {
                used: *used,
                limit: *limit,
            },
            IntelError::Cooldown { provider, until } => IntelError::Cooldown {
                provider: provider.clone(),
                until: until.clone(),
            },
            IntelError::RateLimited {
                provider,
                retry_after_secs,
            } => IntelError::RateLimited {
                provider: provider.clone(),
                retry_after_secs: *retry_after_secs,
            },
            IntelError::DiskBudgetExhausted {
                used_bytes,
                limit_bytes,
                reason,
            } => IntelError::DiskBudgetExhausted {
                used_bytes: *used_bytes,
                limit_bytes: *limit_bytes,
                reason: reason.clone(),
            },
            IntelError::SsrfBlocked(s) => IntelError::SsrfBlocked(s.clone()),
            IntelError::SizeLimitExceeded { actual, limit } => IntelError::SizeLimitExceeded {
                actual: *actual,
                limit: *limit,
            },
            IntelError::InvalidInput(s) => IntelError::InvalidInput(s.clone()),
            IntelError::Transport { url, message } => IntelError::Transport {
                url: url.clone(),
                message: message.clone(),
            },
            other => IntelError::Transport {
                url: "coalesced".to_string(),
                message: other.to_string(),
            },
        }),
    }
}
