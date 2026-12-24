use crate::error::{IntelError, Result};
use crate::security::{validate_ip, validate_outbound_url};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub url: String,
    pub accept: String,
    pub user_agent: String,
    pub if_none_match: Option<String>,
    pub if_modified_since: Option<String>,
    pub max_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub retry_after: Option<String>,
    pub rate_limit_remaining: Option<i64>,
    pub rate_limit_limit: Option<i64>,
    pub rate_limit_reset: Option<String>,
    pub body: Vec<u8>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injectable transport trait so tests and offline replay never touch the network.
pub trait HttpTransport: Send + Sync {
    fn get(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>>;
    fn is_synthetic(&self) -> bool {
        false
    }
    /// Stable cache namespace isolating live traffic from replay fixtures.
    fn cache_namespace(&self) -> String {
        if self.is_synthetic() {
            "synthetic:default".to_string()
        } else {
            "live".to_string()
        }
    }
}

/// DNS resolver that validates every resolved IP against the OWASP SSRF blocklist before connecting.
struct SsrfSafeResolver;

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS returned no addresses for {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if let Err(err) = validate_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Production rustls HTTP transport with SSRF DNS + redirect validation and streaming byte caps.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn new(timeout_secs: u64, max_redirects: usize) -> Result<Self> {
        let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > max_redirects {
                return attempt.error(std::io::Error::other(format!(
                    "redirect limit exceeded ({max_redirects})"
                )));
            }
            if let Some(prev) = attempt.previous().last() {
                if prev.scheme() == "https" && attempt.url().scheme() == "http" {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "HTTPS to HTTP redirect downgrade blocked",
                    ));
                }
            }
            if let Err(err) = validate_outbound_url(attempt.url()) {
                return attempt.error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    err.to_string(),
                ));
            }
            attempt.follow()
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(10))
            .redirect(redirect_policy)
            .dns_resolver(Arc::new(SsrfSafeResolver))
            .build()
            .map_err(|e| IntelError::Config(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn get(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        let client = self.client.clone();
        Box::pin(async move {
            let parsed = Url::parse(&req.url)
                .map_err(|e| IntelError::InvalidInput(format!("invalid URL '{}': {e}", req.url)))?;
            validate_outbound_url(&parsed)?;

            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&req.accept) {
                headers.insert(HeaderName::from_static("accept"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&req.user_agent) {
                headers.insert(HeaderName::from_static("user-agent"), v);
            }
            if let Some(etag) = &req.if_none_match {
                if let Ok(v) = HeaderValue::from_str(etag) {
                    headers.insert(HeaderName::from_static("if-none-match"), v);
                }
            }
            if let Some(ims) = &req.if_modified_since {
                if let Ok(v) = HeaderValue::from_str(ims) {
                    headers.insert(HeaderName::from_static("if-modified-since"), v);
                }
            }

            let mut resp = client
                .get(parsed)
                .headers(headers)
                .send()
                .await
                .map_err(|e| IntelError::Transport {
                    url: req.url.clone(),
                    message: e.to_string(),
                })?;

            let status = resp.status().as_u16();
            let final_url = resp.url().to_string();
            let hdr = |name: &str| -> Option<String> {
                resp.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            };
            let content_type = hdr("content-type");
            let etag = hdr("etag");
            let last_modified = hdr("last-modified");
            let retry_after = hdr("retry-after");
            let rate_limit_remaining = hdr("x-ratelimit-remaining")
                .or_else(|| hdr("ratelimit-remaining"))
                .and_then(|v| v.parse::<i64>().ok());
            let rate_limit_limit = hdr("x-ratelimit-limit")
                .or_else(|| hdr("ratelimit-limit"))
                .and_then(|v| v.parse::<i64>().ok());
            let rate_limit_reset = hdr("x-ratelimit-reset").or_else(|| hdr("ratelimit-reset"));

            if let Some(cl) = resp.content_length() {
                if cl > req.max_bytes {
                    return Err(IntelError::SizeLimitExceeded {
                        actual: cl,
                        limit: req.max_bytes,
                    });
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| IntelError::Transport {
                url: req.url.clone(),
                message: e.to_string(),
            })? {
                if (body.len() as u64).saturating_add(chunk.len() as u64) > req.max_bytes {
                    return Err(IntelError::SizeLimitExceeded {
                        actual: (body.len() as u64).saturating_add(chunk.len() as u64),
                        limit: req.max_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse {
                status,
                final_url,
                content_type,
                etag,
                last_modified,
                retry_after,
                rate_limit_remaining,
                rate_limit_limit,
                rate_limit_reset,
                body,
            })
        })
    }
}

/// Fixture entry for deterministic replay tests & offline demos.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayEntry {
    pub status: u16,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub retry_after: Option<String>,
    #[serde(default)]
    pub body: serde_json::Value,
    #[serde(default)]
    pub body_text: Option<String>,
    #[serde(default)]
    pub final_url: Option<String>,
}

/// Deterministic transport supporting single responses or scripted sequences per URL.
#[derive(Clone)]
pub struct ReplayTransport {
    entries: Arc<Mutex<BTreeMap<String, Vec<ReplayEntry>>>>,
    calls: Arc<Mutex<Vec<String>>>,
    synthetic: bool,
    namespace: String,
}

impl ReplayTransport {
    pub fn from_map(map: BTreeMap<String, Vec<ReplayEntry>>, synthetic: bool) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for (url, list) in &map {
            h.update(url.as_bytes());
            h.update(b"=");
            if let Ok(j) = serde_json::to_vec(list) {
                h.update(&j);
            }
            h.update(b"\n");
        }
        let fp = &hex::encode(h.finalize())[..16];
        let prefix = if synthetic {
            "replay"
        } else {
            "fixture_non_demo"
        };
        Self {
            entries: Arc::new(Mutex::new(map)),
            calls: Arc::new(Mutex::new(Vec::new())),
            synthetic,
            namespace: format!("{prefix}:{fp}"),
        }
    }

    pub fn from_map_with_namespace(
        map: BTreeMap<String, Vec<ReplayEntry>>,
        synthetic: bool,
        namespace: impl Into<String>,
    ) -> Self {
        Self {
            entries: Arc::new(Mutex::new(map)),
            calls: Arc::new(Mutex::new(Vec::new())),
            synthetic,
            namespace: namespace.into(),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        use sha2::{Digest, Sha256};
        let raw = std::fs::read_to_string(path)?;
        let file_fp = &hex::encode(Sha256::digest(raw.as_bytes()))[..16];
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        let responses = parsed
            .get("responses")
            .unwrap_or(&parsed)
            .as_object()
            .ok_or_else(|| {
                IntelError::InvalidInput("replay fixture must be a JSON object".into())
            })?;
        let mut map = BTreeMap::new();
        for (url, val) in responses {
            let list: Vec<ReplayEntry> = if val.is_array() {
                serde_json::from_value(val.clone())?
            } else {
                vec![serde_json::from_value(val.clone())?]
            };
            map.insert(url.clone(), list);
        }
        let synthetic = parsed
            .get("synthetic")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let prefix = if synthetic {
            "replay"
        } else {
            "fixture_non_demo"
        };
        Ok(Self::from_map_with_namespace(
            map,
            synthetic,
            format!("{prefix}:{file_fp}"),
        ))
    }

    pub fn recorded_calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl HttpTransport for ReplayTransport {
    fn is_synthetic(&self) -> bool {
        self.synthetic
    }

    fn cache_namespace(&self) -> String {
        self.namespace.clone()
    }

    fn get(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        let entries = self.entries.clone();
        let calls = self.calls.clone();
        Box::pin(async move {
            calls.lock().unwrap().push(req.url.clone());
            let entry = {
                let mut guard = entries.lock().unwrap();
                match guard.get_mut(&req.url) {
                    Some(vec) if vec.len() > 1 => Some(vec.remove(0)),
                    Some(vec) if vec.len() == 1 => Some(vec[0].clone()),
                    _ => None,
                }
            };
            let Some(e) = entry else {
                return Ok(HttpResponse {
                    status: 404,
                    final_url: req.url,
                    content_type: Some("application/json".to_string()),
                    etag: None,
                    last_modified: None,
                    retry_after: None,
                    rate_limit_remaining: None,
                    rate_limit_limit: None,
                    rate_limit_reset: None,
                    body: br#"{"error":"fixture_not_found"}"#.to_vec(),
                });
            };
            let body = if let Some(text) = e.body_text {
                text.into_bytes()
            } else {
                serde_json::to_vec(&e.body).unwrap_or_default()
            };
            Ok(HttpResponse {
                status: e.status,
                final_url: e.final_url.unwrap_or(req.url),
                content_type: e.content_type,
                etag: e.etag,
                last_modified: e.last_modified,
                retry_after: e.retry_after,
                rate_limit_remaining: None,
                rate_limit_limit: None,
                rate_limit_reset: None,
                body,
            })
        })
    }
}
