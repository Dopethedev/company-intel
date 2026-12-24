use crate::config::AppConfig;
use crate::diff::diff_runs;
use crate::enrich::{
    ColumnMapping, dry_run_enrich_full, export_run_outputs, run_enrich_new, run_enrich_resume,
};
use crate::error::{IntelError, Result};
use crate::explain::{RowSelector, explain_cell_selected};
use crate::model::LookupInput;
use crate::pdf::render_company_signoff_pdf;
use crate::pipeline::{LookupOptions, run_lookup};
use crate::render::candidate_scope_label;
use crate::report::{
    ReportRunContext, render_company_brief_html_with_context,
    render_company_report_html_with_context,
};
use crate::review::{apply_decisions_csv, preview_decisions_csv};
use crate::scheduler::Scheduler;
use crate::security::encode_row_key;
use crate::sources::all_descriptors;
use crate::store::Store;
use crate::transport::{HttpTransport, ReplayTransport, ReqwestTransport};
use crate::verify::verify_manifest_bundle;
use crate::xlsx::{
    DeliverableRowItem, build_run_packet_zip_bytes_from_rows, build_run_xlsx_bytes_from_rows,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_PAGE_LIMIT: usize = 100;

const DASHBOARD_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

const DEMO_CSV_BYTES: &[u8] = include_bytes!("../fixtures/demo_companies.csv");
const DEMO_REPLAY_BYTES: &[u8] = include_bytes!("../fixtures/demo_replay.json");
const MESSY_SAMPLE_CSV_BYTES: &[u8] = include_bytes!("../fixtures/messy_vendor_sample.csv");
const MESSY_SAMPLE_REPLAY_BYTES: &[u8] = include_bytes!("../fixtures/messy_vendor_replay.json");

#[derive(Clone)]
pub struct DashboardState {
    pub config: AppConfig,
    pub store: Store,
    pub clock: Arc<dyn crate::clock::Clock>,
    pub replay_path: Option<PathBuf>,
    pub token: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct RowSearchHit {
    pub run_id: String,
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    pub status: String,
    pub identity_state: Option<String>,
    pub retrieval_state: Option<String>,
    pub legal_name: Option<String>,
    pub query: String,
    pub country: Option<String>,
    pub company_status: Option<String>,
    pub open_postings: Option<Value>,
    pub has_website: bool,
    pub has_jobs: bool,
    pub synthetic_demo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RowSearchPage {
    pub total: u64,
    pub page: usize,
    pub limit: usize,
    pub items: Vec<RowSearchHit>,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveryFilter {
    pub run_id: Option<String>,
    pub q: Option<String>,
    pub state: Option<String>,
    pub country: Option<String>,
    pub company_status: Option<String>,
    pub missing: Option<String>,
    pub signal: Option<String>,
}

/// Bounded, paginated SQLite query across saved company rows (never dumps raw 10k records into RAM).
/// Also reused by `intel search` CLI command!
pub fn query_saved_rows(
    store: &Store,
    filter: &DiscoveryFilter,
    page: usize,
    limit: usize,
) -> Result<RowSearchPage> {
    let safe_limit = limit.clamp(1, MAX_PAGE_LIMIT);
    let safe_page = page.max(1);
    let offset = (safe_page - 1)
        .saturating_mul(safe_limit)
        .min(i64::MAX as usize);

    let q_lower = filter
        .q
        .as_deref()
        .map(crate::normalize::normalize_search_text)
        .filter(|s| !s.is_empty());
    let state_filter = filter
        .state
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let country_filter = filter
        .country
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let status_filter = filter
        .company_status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let missing_filter = filter
        .missing
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let signal_filter = filter
        .signal
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            filter.run_id.as_deref(),
        )?;
        let mut sql = String::from(
            "SELECT r.run_id, r.row_index, r.row_id, r.status, r.identity_state, r.retrieval_state, r.input_json,
                    r.record_json, r.error_detail
             FROM run_rows r",
        );
        let mut where_sql = String::new();
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_vals: Vec<String> = Vec::new();

        if let Some(ref rid) = filter.run_id {
            bind_vals.push(rid.clone());
            clauses.push(format!("r.run_id = ?{}", bind_vals.len()));
        }
        if let Some(ref st) = state_filter {
            if matches!(st.as_str(), "pending" | "deferred") {
                bind_vals.push(st.clone());
                clauses.push(format!("r.status = ?{}", bind_vals.len()));
            } else {
                bind_vals.push(st.clone());
                clauses.push(format!(
                    "r.status = 'done' AND r.identity_state = ?{}",
                    bind_vals.len()
                ));
            }
        }
        if !clauses.is_empty() {
            where_sql.push_str(" WHERE ");
            where_sql.push_str(&clauses.join(" AND "));
        }
        let needs_json_filter = q_lower.is_some()
            || country_filter.is_some()
            || status_filter.is_some()
            || missing_filter.is_some()
            || signal_filter.is_some();

        // Fast bounded SQL path when no JSON-level filter is requested (avoids decoding 10k blobs!).
        let pre_total: Option<u64> = if !needs_json_filter {
            let count_sql = format!("SELECT COUNT(*) FROM run_rows r{where_sql}");
            let refs: Vec<&dyn rusqlite::ToSql> =
                bind_vals.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            let c: i64 = tx.query_row(&count_sql, refs.as_slice(), |r| r.get(0))?;
            Some(c as u64)
        } else {
            None
        };

        sql.push_str(&where_sql);
        sql.push_str(" ORDER BY r.run_id DESC, r.row_index ASC");
        let fast_paged = pre_total.is_some();
        if fast_paged {
            sql.push_str(&format!(" LIMIT {safe_limit} OFFSET {offset}"));
        }

        let mut total = 0u64;
        let mut items = Vec::new();
        {
            let mut stmt = tx.prepare(&sql)?;
            let params_refs: Vec<&dyn rusqlite::ToSql> =
                bind_vals.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            let mut rows = stmt.query(params_refs.as_slice())?;

            while let Some(row) = rows.next()? {
                let run_id: String = row.get(0)?;
                let idx_i: i64 = row.get(1)?;
                let row_id: String = row.get(2)?;
                let status: String = row.get(3)?;
                let identity_state_col: Option<String> = row.get(4)?;
                let retrieval_state_col: Option<String> = row.get(5)?;
                let input_json: String = row.get(6)?;
                let inline_record_json: Option<String> = row.get(7)?;
                let error_detail: Option<String> = row.get(8)?;

                let validated = crate::store::row_validator::validate_stored_row_conn(
                    &tx,
                    table_kind,
                    crate::store::row_validator::RawLedgerRow {
                        run_id: run_id.clone(),
                        row_index: idx_i.max(0) as u64,
                        row_id: row_id.clone(),
                        input_json,
                        status: status.clone(),
                        identity_state: identity_state_col.clone(),
                        retrieval_state: retrieval_state_col.clone(),
                        inline_record_json,
                        error_detail,
                    },
                )?;
                let stored = validated.row;
                let row_index = stored.row_index;
                let input = stored.input;
                let query = input
                    .name
                    .as_deref()
                    .or(input.domain.as_deref())
                    .or(input.lei.as_deref())
                    .or(input.cik.as_deref())
                    .or(input.ticker.as_deref())
                    .or(input.number.as_deref())
                    .unwrap_or(&row_id)
                    .to_string();

                let mut legal_name: Option<String> = None;
                let mut country: Option<String> = input.country.clone();
                let mut company_status: Option<String> = None;
                let mut open_postings: Option<Value> = None;
                let mut has_website = false;
                let mut has_jobs = false;
                let mut synthetic_demo = false;
                let mut has_lei = false;
                let mut has_cik = false;

                if status == "done" {
                    if let Some(ref rec) = stored.record {
                        synthetic_demo = rec.synthetic_demo;
                        has_website = rec.website.is_some();
                        has_jobs = !rec.job_boards.is_empty();
                        if rec.identity_state.is_accepted() {
                            legal_name = rec
                                .fields
                                .get("legal_name")
                                .or_else(|| rec.fields.get("filer_name"))
                                .and_then(|e| e.value.as_str())
                                .map(str::to_string);
                            if let Some(j) = rec
                                .fields
                                .get("jurisdiction")
                                .or_else(|| rec.fields.get("country"))
                                .and_then(|e| e.value.as_str())
                            {
                                country = Some(j.to_string());
                            }
                            company_status = rec
                                .fields
                                .get("company_status")
                                .and_then(|e| e.value.as_str())
                                .map(str::to_string);
                            open_postings = rec.fields.get("open_postings").map(|e| e.value.clone());
                            has_lei = rec.fields.contains_key("lei");
                            has_cik = rec.fields.contains_key("cik");
                        }
                    }
                }

                if let Some(ref cf) = country_filter {
                    let c_match = country
                        .as_deref()
                        .map(|c| c.to_ascii_uppercase().starts_with(cf))
                        .unwrap_or(false);
                    if cf == "UNKNOWN" {
                        if country.is_some() {
                            continue;
                        }
                    } else if !c_match {
                        continue;
                    }
                }
                if let Some(ref sf) = status_filter {
                    if sf == "unknown" {
                        if company_status.is_some() {
                            continue;
                        }
                    } else if !company_status
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(sf))
                    {
                        continue;
                    }
                }
                if let Some(ref mf) = missing_filter {
                    let is_missing = match mf.as_str() {
                        "legal_name" => legal_name.is_none(),
                        "lei" => !has_lei,
                        "cik" => !has_cik,
                        "open_postings" => open_postings.is_none(),
                        "country" => country.is_none(),
                        "company_status" => company_status.is_none(),
                        _ => false,
                    };
                    if !is_missing {
                        continue;
                    }
                }
                if let Some(ref sig) = signal_filter {
                    let ok = match sig.as_str() {
                        "website" => has_website,
                        "jobs" => has_jobs,
                        "lei" => has_lei,
                        "cik" => has_cik,
                        _ => true,
                    };
                    if !ok {
                        continue;
                    }
                }
                if let Some(ref ql) = q_lower {
                    let norm_tk = input
                        .ticker
                        .as_deref()
                        .and_then(crate::normalize::normalize_ticker)
                        .unwrap_or_default();
                    let extra_vals = input
                        .extra
                        .values()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    let hay = crate::normalize::normalize_search_text(&format!(
                        "{} {} {} {} {} {} {}",
                        row_id,
                        query,
                        input.ticker.as_deref().unwrap_or(""),
                        norm_tk,
                        legal_name.as_deref().unwrap_or(""),
                        country.as_deref().unwrap_or(""),
                        extra_vals
                    ));
                    if !hay.contains(ql) {
                        continue;
                    }
                }

                let idx = total as usize;
                total += 1;
                if fast_paged || (idx >= offset && items.len() < safe_limit) {
                    items.push(RowSearchHit {
                        run_id,
                        row_index,
                        row_id: row_id.clone(),
                        row_key: encode_row_key(&row_id),
                        status: status.clone(),
                        identity_state: if status == "done" {
                            identity_state_col
                        } else {
                            None
                        },
                        retrieval_state: if status == "done" {
                            retrieval_state_col
                        } else {
                            Some("deferred".to_string())
                        },
                        legal_name,
                        query,
                        country,
                        company_status,
                        open_postings,
                        has_website,
                        has_jobs,
                        synthetic_demo,
                    });
                }
            }
        }
        tx.commit()?;

        Ok(RowSearchPage {
            total: pre_total.unwrap_or(total),
            page: safe_page,
            limit: safe_limit,
            items,
        })
    })
}

/// Bind and serve the loopback-only interactive dashboard until Ctrl+C.
pub async fn run_dashboard(
    cfg: AppConfig,
    store: Store,
    clock: Arc<dyn crate::clock::Clock>,
    replay_path: Option<PathBuf>,
    port: u16,
    print_json: bool,
) -> Result<()> {
    run_dashboard_with_options(cfg, store, clock, replay_path, port, print_json, false).await
}

/// Bind and serve the loopback-only interactive local UI until Ctrl+C, optionally opening
/// the authenticated loopback URL in the user's default browser when `open_browser` is true.
pub async fn run_dashboard_with_options(
    cfg: AppConfig,
    store: Store,
    clock: Arc<dyn crate::clock::Clock>,
    replay_path: Option<PathBuf>,
    port: u16,
    print_json: bool,
    open_browser: bool,
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let actual_port = listener.local_addr()?.port();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let url = format!("http://127.0.0.1:{actual_port}/?token={token}");

    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock,
        replay_path,
        token,
        port: actual_port,
    });

    let shutdown = Arc::new(tokio::sync::Notify::new());

    if open_browser {
        try_open_loopback_browser(&url);
    }

    if print_json {
        let info = json!({
            "url": url,
            "host": "127.0.0.1",
            "port": actual_port,
            "offline": state.config.offline,
            "replay_configured": state.replay_path.is_some(),
            "data_dir": state.config.data_dir.display().to_string(),
        });
        println!("{}", serde_json::to_string(&info)?);
    } else {
        println!("Company Intel local UI (loopback only, press Ctrl+C or click Quit to stop):");
        println!("  {url}");
        println!(
            "  Mode: {}  |  Data dir: {}  |  Privacy: 100% local on this computer",
            if state.replay_path.is_some() {
                "REPLAY (synthetic fixture)"
            } else if state.config.offline {
                "OFFLINE (zero network)"
            } else {
                "LIVE (guarded scheduler)"
            },
            state.config.data_dir.display()
        );
    }

    let conn_sem = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = shutdown.notified() => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = state.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_connection(stream, st, Some(sd)).await;
                });
            }
        }
    }
    Ok(())
}

fn try_open_loopback_browser(url: &str) {
    if !url.starts_with("http://127.0.0.1:") {
        return;
    }
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Exposed for integration testing against a real ephemeral loopback listener.
pub async fn handle_http_request_for_test(
    state: Arc<DashboardState>,
    method: &str,
    target: &str,
    headers: HashMap<String, String>,
    body: Vec<u8>,
) -> HttpResponse {
    route_request(state, method, target, &headers, &body, None).await
}

pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, val: &Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
            ],
            body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn html(status: u16, html: String, cookie: Option<String>) -> Self {
        let mut extra = vec![
            ("Content-Security-Policy".into(), DASHBOARD_CSP.into()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("Referrer-Policy".into(), "no-referrer".into()),
            ("Cache-Control".into(), "no-store".into()),
        ];
        if let Some(c) = cookie {
            extra.push(("Set-Cookie".into(), c));
        }
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/html; charset=utf-8",
            extra_headers: extra,
            body: html.into_bytes(),
        }
    }

    fn text(status: u16, msg: &str) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
            ],
            body: msg.as_bytes().to_vec(),
        }
    }

    fn attachment(content_type: &'static str, filename: &str, body: Vec<u8>) -> Self {
        let safe_name: String = filename
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect();
        let disp_name = if safe_name.is_empty() {
            "download.bin".to_string()
        } else {
            safe_name
        };
        Self {
            status: 200,
            reason: "OK",
            content_type,
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
                ("Cache-Control".into(), "no-store".into()),
                (
                    "Content-Disposition".into(),
                    format!("attachment; filename=\"{disp_name}\""),
                ),
            ],
            body,
        }
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        408 => "Request Timeout",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Error",
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<DashboardState>,
    shutdown: Option<Arc<tokio::sync::Notify>>,
) -> std::io::Result<()> {
    let io_timeout = std::time::Duration::from_secs(30);
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let read_res = tokio::time::timeout(io_timeout, stream.read(&mut chunk)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return send_response(&mut stream, HttpResponse::text(408, "header read timeout"))
                    .await;
            }
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return send_response(&mut stream, HttpResponse::text(413, "headers too large")).await;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return send_response(&mut stream, HttpResponse::text(400, "missing request line")).await;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return send_response(
            &mut stream,
            HttpResponse::text(400, "malformed request line"),
        )
        .await;
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return send_response(
            &mut stream,
            HttpResponse::text(400, "unsupported HTTP version"),
        )
        .await;
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut content_len: Option<usize> = None;
    let mut has_host = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "transfer-encoding" {
                return send_response(
                    &mut stream,
                    HttpResponse::text(501, "Transfer-Encoding is not supported"),
                )
                .await;
            }
            if kl == "host" {
                if has_host {
                    return send_response(
                        &mut stream,
                        HttpResponse::text(400, "duplicate Host header"),
                    )
                    .await;
                }
                has_host = true;
            }
            if kl == "content-length" {
                let Ok(parsed_len) = vt.parse::<usize>() else {
                    return send_response(
                        &mut stream,
                        HttpResponse::text(400, "invalid Content-Length header"),
                    )
                    .await;
                };
                if let Some(prev) = content_len {
                    if prev != parsed_len {
                        return send_response(
                            &mut stream,
                            HttpResponse::text(400, "conflicting Content-Length headers"),
                        )
                        .await;
                    }
                }
                content_len = Some(parsed_len);
            }
            if kl == "cookie" {
                headers
                    .entry(kl)
                    .and_modify(|existing| {
                        existing.push_str("; ");
                        existing.push_str(&vt);
                    })
                    .or_insert(vt);
            } else {
                headers.insert(kl, vt);
            }
        }
    }
    if version == "HTTP/1.1" && !has_host {
        return send_response(&mut stream, HttpResponse::text(400, "missing Host header")).await;
    }
    let content_len = content_len.unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return send_response(
            &mut stream,
            HttpResponse::text(413, "request body exceeds 8 MiB limit"),
        )
        .await;
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let read_res = tokio::time::timeout(io_timeout, stream.read(&mut chunk)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return send_response(&mut stream, HttpResponse::text(408, "body read timeout"))
                    .await;
            }
        };
        if n == 0 {
            return send_response(
                &mut stream,
                HttpResponse::text(400, "truncated request body"),
            )
            .await;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > MAX_BODY_BYTES {
            return send_response(
                &mut stream,
                HttpResponse::text(413, "request body exceeds 8 MiB limit"),
            )
            .await;
        }
    }
    body.truncate(content_len);

    let resp = route_request(state, method, target, &headers, &body, shutdown).await;
    match tokio::time::timeout(io_timeout, send_response(&mut stream, resp)).await {
        Ok(res) => res,
        Err(_) => Ok(()),
    }
}

async fn send_response(stream: &mut TcpStream, resp: HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in resp.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_target(target: &str) -> (&str, HashMap<String, String>) {
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let mut params = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(k), percent_decode(v));
    }
    (path, params)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_b) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| ())
                .and_then(|h| u8::from_str_radix(h, 16).map_err(|_| ()))
            {
                out.push(hex_b);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_cookie<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    let raw = headers.get("cookie")?;
    for part in raw.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k.trim() == name {
            return Some(v.trim());
        }
    }
    None
}

fn constant_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn is_valid_host(headers: &HashMap<String, String>, port: u16) -> bool {
    let Some(host) = headers.get("host") else {
        return true;
    };
    let hl = host.trim().to_ascii_lowercase();
    hl == format!("127.0.0.1:{port}") || hl == format!("localhost:{port}")
}

fn is_valid_origin(headers: &HashMap<String, String>, port: u16) -> bool {
    let Some(origin) = headers.get("origin") else {
        return true;
    };
    let ol = origin.trim().to_ascii_lowercase();
    ol == format!("http://127.0.0.1:{port}") || ol == format!("http://localhost:{port}")
}

fn build_scheduler(state: &DashboardState, force_replay: Option<&Path>) -> Result<Scheduler> {
    let transport: Arc<dyn HttpTransport> =
        if let Some(rp) = force_replay.or(state.replay_path.as_deref()) {
            Arc::new(ReplayTransport::from_file(rp)?)
        } else {
            Arc::new(ReqwestTransport::new(
                state.config.request_timeout_secs,
                state.config.max_redirects,
            )?)
        };
    Ok(Scheduler::new(
        state.config.clone(),
        state.store.clone(),
        state.clock.clone(),
        transport,
    ))
}

fn err_resp(status: u16, msg: impl Into<String>) -> HttpResponse {
    HttpResponse::json(status, &json!({ "ok": false, "error": msg.into() }))
}

async fn route_request(
    state: Arc<DashboardState>,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    shutdown: Option<Arc<tokio::sync::Notify>>,
) -> HttpResponse {
    if !is_valid_host(headers, state.port) {
        return HttpResponse::text(403, "invalid Host header (loopback only)");
    }

    let (path, qs) = split_target(target);
    if path == "/healthz" && method == "GET" {
        return HttpResponse::json(
            200,
            &json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }),
        );
    }

    // State-changing requests must pass Origin CSRF validation.
    if method == "POST" && !is_valid_origin(headers, state.port) {
        return err_resp(403, "cross-origin POST blocked");
    }

    let header_or_query_tok = headers
        .get("x-intel-token")
        .map(String::as_str)
        .or_else(|| qs.get("token").map(String::as_str));
    let provided_tok = header_or_query_tok.or_else(|| extract_cookie(headers, "intel_session"));

    let authed = provided_tok.is_some_and(|t| constant_eq(t, &state.token));
    if !authed {
        return if path == "/" {
            HttpResponse::text(
                403,
                "Missing or invalid session token. Open the exact URL printed by `intel dashboard`.",
            )
        } else {
            err_resp(403, "unauthorized: missing or invalid session token")
        };
    }
    // Defend against RFC 6265 cross-port cookie sharing on 127.0.0.1:
    // cookie-only POST requests without a verified loopback Origin header are rejected.
    if method == "POST" && header_or_query_tok.is_none() && !headers.contains_key("origin") {
        return err_resp(403, "POST requires X-Intel-Token header or loopback Origin");
    }

    if path == "/" && method == "GET" {
        let cookie = format!(
            "intel_session={}; HttpOnly; SameSite=Strict; Path=/",
            state.token
        );
        return HttpResponse::html(200, dashboard_index_html(), Some(cookie));
    }

    if path == "/api/status" && method == "GET" {
        let descs = all_descriptors();
        let datasets = state.store.active_dataset_versions().unwrap_or_default();
        return HttpResponse::json(
            200,
            &json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "offline": state.config.offline,
                "sample_dataset": state.config.sample_dataset,
                "replay_configured": state.replay_path.is_some(),
                "data_dir": state.config.data_dir.display().to_string(),
                "max_disk_bytes": state.config.max_disk_bytes,
                "active_datasets": datasets,
                "sources": descs.iter().map(|d| json!({"id": d.id, "name": d.display_name, "quota": d.quota_scope})).collect::<Vec<_>>(),
            }),
        );
    }

    if path == "/api/runs" && method == "GET" {
        let limit = qs
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(25)
            .clamp(1, 100);
        return match state.store.list_runs(limit) {
            Ok(runs) => {
                let items: Vec<Value> = runs
                    .into_iter()
                    .map(|r| {
                        let counts = state.store.reconcile_run_counts(&r.run_id).ok();
                        let pause = if r.status == "paused" {
                            state.store.latest_pause_reason(&r.run_id).ok().flatten()
                        } else {
                            None
                        };
                        let is_synth = serde_json::from_str::<crate::enrich::RunOptionsSnapshot>(
                            &r.options_json,
                        )
                        .is_ok_and(|o| o.is_synthetic)
                            || state.replay_path.is_some();
                        json!({
                            "run_id": r.run_id,
                            "status": r.status,
                            "completed_rows": counts.as_ref().map(|c| c.completed_rows).unwrap_or(r.completed_rows),
                            "deferred_rows": counts.as_ref().map(|c| c.deferred_rows).unwrap_or(0),
                            "pending_rows": counts.as_ref().map(|c| c.pending_rows).unwrap_or(0),
                            "total_rows": r.total_rows,
                            "verified_rows": r.verified_rows,
                            "review_rows": r.review_rows,
                            "conflict_rows": r.conflict_rows,
                            "unresolved_rows": r.unresolved_rows,
                            "output_version": r.output_version,
                            "requests_used": r.requests_used,
                            "dataset_namespace": r.dataset_namespace.unwrap_or_else(|| "legacy".to_string()),
                            "is_synthetic": is_synth,
                            "pause_reason": pause,
                            "updated_at": r.updated_at,
                        })
                    })
                    .collect();
                HttpResponse::json(200, &json!({ "ok": true, "items": items }))
            }
            Err(e) => err_resp(500, e.to_string()),
        };
    }

    if path == "/api/demo" && method == "POST" {
        return run_bundled_synthetic_sample(&state, DEMO_CSV_BYTES, DEMO_REPLAY_BYTES, "demo")
            .await;
    }

    if path == "/api/sample-messy" && method == "POST" {
        return run_bundled_synthetic_sample(
            &state,
            MESSY_SAMPLE_CSV_BYTES,
            MESSY_SAMPLE_REPLAY_BYTES,
            "messy_vendor_list",
        )
        .await;
    }

    if path == "/api/sample-messy.csv" && method == "GET" {
        return HttpResponse::attachment(
            "text/csv; charset=utf-8",
            "sample_messy_vendors.csv",
            MESSY_SAMPLE_CSV_BYTES.to_vec(),
        );
    }

    if path == "/api/lookup" && method == "POST" {
        #[derive(Deserialize)]
        struct LookupReq {
            query: Option<String>,
            name: Option<String>,
            domain: Option<String>,
            country: Option<String>,
            registry: Option<String>,
            number: Option<String>,
            lei: Option<String>,
            cik: Option<String>,
            ticker: Option<String>,
        }
        let req: LookupReq = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return err_resp(400, format!("invalid JSON: {e}")),
        };
        if let Some(ref tk_raw) = req.ticker {
            if !tk_raw.is_empty() && tk_raw.trim().is_empty() {
                return err_resp(400, "ticker cannot be whitespace-only");
            }
            if !tk_raw.trim().is_empty() && crate::normalize::normalize_ticker(tk_raw).is_none() {
                return err_resp(
                    400,
                    "invalid ticker symbol (expected 1-24 ASCII alphanumeric chars with optional '.', '-', or '/')",
                );
            }
        }
        let input = LookupInput {
            raw_query: req.query.filter(|s| !s.trim().is_empty()),
            name: req.name.filter(|s| !s.trim().is_empty()),
            domain: req.domain.filter(|s| !s.trim().is_empty()),
            country: req.country.filter(|s| !s.trim().is_empty()),
            registry: req.registry.filter(|s| !s.trim().is_empty()),
            number: req.number.filter(|s| !s.trim().is_empty()),
            lei: req.lei.filter(|s| !s.trim().is_empty()),
            cik: req.cik.filter(|s| !s.trim().is_empty()),
            ticker: req.ticker.filter(|s| !s.trim().is_empty()),
            ..Default::default()
        };
        let sched = match build_scheduler(&state, None) {
            Ok(s) => s,
            Err(e) => return err_resp(500, e.to_string()),
        };
        let rec = run_lookup(&sched, input, &LookupOptions::default()).await;
        return HttpResponse::json(200, &json!({ "ok": true, "record": rec }));
    }

    if path == "/api/shutdown" && method == "POST" {
        if let Some(sd) = shutdown {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                sd.notify_one();
            });
        }
        return HttpResponse::json(200, &json!({ "ok": true, "shutting_down": true }));
    }

    if path == "/api/xlsx/convert" && method == "POST" {
        #[derive(Deserialize)]
        struct XlsxReq {
            xlsx_base64: String,
        }
        let req: XlsxReq = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return err_resp(400, format!("invalid JSON: {e}")),
        };
        let raw_bytes = match decode_base64_standard(&req.xlsx_base64) {
            Ok(b) => b,
            Err(e) => return err_resp(400, e),
        };
        return match crate::xlsx::parse_xlsx_bytes_to_csv(&raw_bytes) {
            Ok(parsed) => HttpResponse::json(200, &json!({ "ok": true, "sheet": parsed })),
            Err(e) => err_resp(400, e.to_string()),
        };
    }

    if path == "/api/enrich/preview" && method == "POST" {
        #[derive(Deserialize)]
        struct PreviewReq {
            csv_text: Option<String>,
            xlsx_base64: Option<String>,
            map: Option<String>,
        }
        let req: PreviewReq = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return err_resp(400, format!("invalid JSON: {e}")),
        };
        let csv_text = match resolve_request_csv_text(req.csv_text, req.xlsx_base64) {
            Ok(s) => s,
            Err(msg) => return err_resp(400, msg),
        };
        let mapping = match req.map.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(spec) => match ColumnMapping::parse_spec(spec) {
                Ok(m) => m,
                Err(e) => return err_resp(400, e.to_string()),
            },
            None => ColumnMapping::default(),
        };
        let mut tmp = match NamedTempFile::new() {
            Ok(f) => f,
            Err(e) => return err_resp(500, e.to_string()),
        };
        if let Err(e) = std::io::Write::write_all(&mut tmp, csv_text.as_bytes()) {
            return err_resp(500, e.to_string());
        }
        let ns = if state.config.sample_dataset {
            "sample"
        } else {
            "normal"
        };
        return match dry_run_enrich_full(
            &state.store,
            tmp.path(),
            &mapping,
            &[],
            None,
            state.config.offline,
            ns,
            state.config.sec_user_agent.is_some(),
            state.replay_path.is_some(),
        ) {
            Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "preview": rep })),
            Err(e) => err_resp(400, e.to_string()),
        };
    }

    if path == "/api/enrich/start" && method == "POST" {
        #[derive(Deserialize)]
        struct StartReq {
            csv_text: Option<String>,
            xlsx_base64: Option<String>,
            map: Option<String>,
            max_requests: Option<u64>,
        }
        let req: StartReq = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return err_resp(400, format!("invalid JSON: {e}")),
        };
        let csv_text = match resolve_request_csv_text(req.csv_text, req.xlsx_base64) {
            Ok(s) => s,
            Err(msg) => return err_resp(400, msg),
        };
        let mapping = match req.map.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(spec) => match ColumnMapping::parse_spec(spec) {
                Ok(m) => m,
                Err(e) => return err_resp(400, e.to_string()),
            },
            None => ColumnMapping::default(),
        };
        let mut tmp = match NamedTempFile::new() {
            Ok(f) => f,
            Err(e) => return err_resp(500, e.to_string()),
        };
        if let Err(e) = std::io::Write::write_all(&mut tmp, csv_text.as_bytes()) {
            return err_resp(500, e.to_string());
        }
        let mut cfg = state.config.clone();
        if let Some(mr) = req.max_requests {
            cfg.max_requests = Some(mr);
        }
        let transport: Arc<dyn HttpTransport> = match state.replay_path.as_deref() {
            Some(rp) => match ReplayTransport::from_file(rp) {
                Ok(t) => Arc::new(t),
                Err(e) => return err_resp(500, e.to_string()),
            },
            None => match ReqwestTransport::new(cfg.request_timeout_secs, cfg.max_redirects) {
                Ok(t) => Arc::new(t),
                Err(e) => return err_resp(500, e.to_string()),
            },
        };
        let sched = Scheduler::new(cfg, state.store.clone(), state.clock.clone(), transport);
        return match run_enrich_new(
            &sched,
            tmp.path(),
            &mapping,
            &LookupOptions::default(),
            None,
            true,
            false,
        )
        .await
        {
            Ok(res) => HttpResponse::json(200, &json!({ "ok": true, "run": res })),
            Err(e) => err_resp(500, e.to_string()),
        };
    }

    if path == "/api/history/jobs" && method == "GET" {
        let (Some(old_id), Some(new_id), Some(row_id)) =
            (qs.get("old"), qs.get("new"), qs.get("row_id"))
        else {
            return err_resp(400, "specify old, new, and row_id");
        };
        return match crate::jobs_history::compare_runs_jobs_history(
            &state.store,
            old_id,
            new_id,
            row_id,
        ) {
            Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "history": rep })),
            Err(e) => err_resp(400, e.to_string()),
        };
    }

    if path == "/api/diff" && method == "GET" {
        let (Some(old_id), Some(new_id)) = (qs.get("old"), qs.get("new")) else {
            return err_resp(400, "specify both old and new run IDs");
        };
        return match diff_runs(&state.store, old_id, new_id) {
            Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "diff": rep })),
            Err(e) => err_resp(400, e.to_string()),
        };
    }

    // Routes under /api/runs/<run_id>/...
    if let Some(rest) = path.strip_prefix("/api/runs/") {
        let mut segs = rest.split('/');
        let Some(run_id) = segs.next().filter(|s| !s.is_empty()) else {
            return err_resp(400, "missing run_id");
        };
        if !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return err_resp(400, "invalid run_id characters");
        }
        let sub = segs.next().unwrap_or("");
        let sub2 = segs.next().unwrap_or("");

        if sub == "rows" && method == "GET" {
            let page = qs.get("page").and_then(|s| s.parse().ok()).unwrap_or(1);
            let limit = qs.get("limit").and_then(|s| s.parse().ok()).unwrap_or(25);
            let filter = DiscoveryFilter {
                run_id: Some(run_id.to_string()),
                q: qs.get("q").cloned(),
                state: qs.get("state").cloned(),
                country: qs.get("country").cloned(),
                company_status: qs.get("company_status").cloned(),
                missing: qs.get("missing").cloned(),
                signal: qs.get("signal").cloned(),
            };
            return match query_saved_rows(&state.store, &filter, page, limit) {
                Ok(p) => HttpResponse::json(200, &json!({ "ok": true, "data": p })),
                Err(e) => err_resp(500, e.to_string()),
            };
        }

        if sub == "row" && method == "GET" {
            let Ok(idx) = sub2.parse::<u64>() else {
                return err_resp(400, "invalid row_index");
            };
            return match state.store.get_row_by_index(run_id, idx) {
                Ok(Some(row)) => {
                    if row.status != "done" {
                        HttpResponse::json(
                            200,
                            &json!({
                                "ok": true,
                                "row_index": row.row_index,
                                "row_id": row.row_id,
                                "row_key": encode_row_key(&row.row_id),
                                "status": row.status,
                                "pause_reason": row.error_detail,
                                "record": Value::Null,
                            }),
                        )
                    } else {
                        HttpResponse::json(
                            200,
                            &json!({
                                "ok": true,
                                "row_index": row.row_index,
                                "row_id": row.row_id,
                                "row_key": encode_row_key(&row.row_id),
                                "status": row.status,
                                "record": row.record,
                            }),
                        )
                    }
                }
                Ok(None) => err_resp(404, "row not found"),
                Err(e) => err_resp(500, e.to_string()),
            };
        }

        if sub == "timeline" && method == "GET" {
            let Some(row_id) = qs.get("row_id").filter(|s| !s.is_empty()) else {
                return err_resp(400, "missing row_id");
            };
            return match crate::jobs_history::build_run_row_timeline(&state.store, run_id, row_id) {
                Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "timeline": rep })),
                Err(IntelError::NotFound(m)) => err_resp(404, m),
                Err(IntelError::Fatal(m)) => err_resp(500, m),
                Err(e) => err_resp(400, e.to_string()),
            };
        }

        if sub == "audit-tickers" && method == "GET" {
            return match crate::ticker_audit::audit_run_tickers(&state.store, run_id) {
                Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "audit": rep })),
                Err(IntelError::NotFound(m)) => err_resp(404, m),
                Err(IntelError::Fatal(m)) => err_resp(500, m),
                Err(e) => err_resp(400, e.to_string()),
            };
        }

        if sub == "explain" && method == "GET" {
            let Some(idx) = qs.get("row_index").and_then(|s| s.parse::<u64>().ok()) else {
                return err_resp(400, "missing row_index");
            };
            let field = qs.get("field").map(String::as_str).unwrap_or("legal_name");
            return match explain_cell_selected(
                &state.store,
                run_id,
                RowSelector::RowIndex(idx),
                field,
            ) {
                Ok(exp) => HttpResponse::json(200, &json!({ "ok": true, "explanation": exp })),
                Err(IntelError::NotFound(m)) => err_resp(404, m),
                Err(IntelError::Fatal(m)) => err_resp(500, m),
                Err(e) => err_resp(400, e.to_string()),
            };
        }

        if sub == "report" && method == "GET" {
            let Some(idx) = qs.get("row_index").and_then(|s| s.parse::<u64>().ok()) else {
                return err_resp(400, "missing row_index");
            };
            return match state.store.get_row_by_index(run_id, idx) {
                Ok(Some(row)) => {
                    let diag = if row.status == "deferred" {
                        row.record.as_ref().map(|r| {
                            crate::enrich::build_deferred_diagnostics(
                                r,
                                row.error_detail.as_deref(),
                            )
                        })
                    } else {
                        None
                    };
                    let run_meta = state.store.get_run(run_id).ok().flatten();
                    let counts = state.store.reconcile_run_counts(run_id).ok();
                    let run_complete = run_meta.as_ref().is_some_and(|r| r.status == "completed")
                        && counts
                            .as_ref()
                            .is_none_or(|c| c.pending_rows == 0 && c.deferred_rows == 0);
                    let run_ctx = ReportRunContext {
                        run_complete,
                        run_status: run_meta.as_ref().map(|r| r.status.clone()),
                        total_rows: counts
                            .as_ref()
                            .map(|c| c.completed_rows + c.deferred_rows + c.pending_rows)
                            .or_else(|| run_meta.as_ref().map(|r| r.total_rows)),
                        completed_rows: counts
                            .as_ref()
                            .map(|c| c.completed_rows)
                            .or_else(|| run_meta.as_ref().map(|r| r.completed_rows)),
                        deferred_rows: counts.as_ref().map(|c| c.deferred_rows),
                        pending_rows: counts.as_ref().map(|c| c.pending_rows),
                    };
                    let run_is_synth = run_meta.as_ref().is_some_and(|rm| {
                        serde_json::from_str::<crate::enrich::RunOptionsSnapshot>(&rm.options_json)
                            .is_ok_and(|o| o.is_synthetic)
                    });
                    let synth = row.record.as_ref().is_some_and(|r| r.synthetic_demo)
                        || run_is_synth
                        || state.replay_path.is_some();
                    let rk = encode_row_key(&row.row_id);
                    let rec_opt = if row.status == "done" {
                        row.record.as_ref()
                    } else {
                        None
                    };
                    let kind = qs.get("kind").map(String::as_str).unwrap_or("full");
                    match kind {
                        "pdf" => {
                            let pdf_bytes = render_company_signoff_pdf(
                                run_id,
                                row.row_index,
                                &row.row_id,
                                &rk,
                                &row.status,
                                rec_opt,
                                diag.as_ref(),
                                synth,
                                "sqlite",
                                &run_ctx,
                                None,
                            );
                            HttpResponse::attachment(
                                "application/pdf",
                                &format!("signoff_{run_id}_row{}.pdf", row.row_index),
                                pdf_bytes,
                            )
                        }
                        "brief" => {
                            let html = render_company_brief_html_with_context(
                                run_id,
                                row.row_index,
                                &row.row_id,
                                &rk,
                                &row.status,
                                rec_opt,
                                diag.as_ref(),
                                synth,
                                "sqlite",
                                &run_ctx,
                                None,
                            );
                            HttpResponse::html(200, html, None)
                        }
                        _ => {
                            let html = render_company_report_html_with_context(
                                run_id,
                                row.row_index,
                                &row.row_id,
                                &rk,
                                &row.status,
                                rec_opt,
                                diag.as_ref(),
                                synth,
                                "sqlite",
                                &run_ctx,
                                None,
                            );
                            HttpResponse::html(200, html, None)
                        }
                    }
                }
                Ok(None) => HttpResponse::text(404, "row not found"),
                Err(e) => HttpResponse::text(500, &e.to_string()),
            };
        }

        if (sub == "xlsx" || sub == "packet.zip") && method == "GET" {
            return match load_run_deliverable_context(&state, run_id) {
                Ok(Some((run_ctx, synth, rows))) => {
                    let cap = state.config.max_disk_bytes.min(64 * 1024 * 1024);
                    if sub == "xlsx" {
                        match build_run_xlsx_bytes_from_rows(
                            run_id, "sqlite", &run_ctx, synth, &rows, cap,
                        ) {
                            Ok(bytes) => HttpResponse::attachment(
                                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                &format!("signoff_{run_id}.xlsx"),
                                bytes,
                            ),
                            Err(e) => err_resp(400, e.to_string()),
                        }
                    } else {
                        match build_run_packet_zip_bytes_from_rows(
                            run_id, "sqlite", &run_ctx, synth, &rows, cap,
                        ) {
                            Ok(bytes) => HttpResponse::attachment(
                                "application/zip",
                                &format!("signoff_packet_{run_id}.zip"),
                                bytes,
                            ),
                            Err(e) => err_resp(400, e.to_string()),
                        }
                    }
                }
                Ok(None) => err_resp(404, "run not found"),
                Err(e) => err_resp(500, e.to_string()),
            };
        }

        if sub == "review" && sub2.is_empty() && method == "GET" {
            return match list_review_items(&state.store, run_id) {
                Ok(items) => HttpResponse::json(200, &json!({ "ok": true, "items": items })),
                Err(e) => err_resp(500, e.to_string()),
            };
        }

        if sub == "review" && (sub2 == "preview" || sub2 == "apply") && method == "POST" {
            #[derive(Deserialize)]
            struct DecisionReq {
                row_id: String,
                candidate_set_fingerprint: String,
                candidate_id: Option<String>,
                action: String,
                note: Option<String>,
                active_decision_id: Option<i64>,
            }
            let req: DecisionReq = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return err_resp(400, format!("invalid JSON: {e}")),
            };
            let mut tmp = match NamedTempFile::new() {
                Ok(f) => f,
                Err(e) => return err_resp(500, e.to_string()),
            };
            {
                let mut wtr = csv::Writer::from_writer(&mut tmp);
                if let Err(e) = wtr.write_record([
                    "run_id",
                    "row_id",
                    "candidate_set_fingerprint",
                    "candidate_id",
                    "action",
                    "note",
                    "active_decision_id",
                ]) {
                    return err_resp(500, e.to_string());
                }
                if let Err(e) = wtr.write_record([
                    run_id,
                    &req.row_id,
                    &req.candidate_set_fingerprint,
                    req.candidate_id.as_deref().unwrap_or(""),
                    &req.action,
                    req.note.as_deref().unwrap_or(""),
                    &req.active_decision_id
                        .map(|id| id.to_string())
                        .unwrap_or_default(),
                ]) {
                    return err_resp(500, e.to_string());
                }
                if let Err(e) = wtr.flush() {
                    return err_resp(500, e.to_string());
                }
            }
            return if sub2 == "preview" {
                match preview_decisions_csv(&state.store, run_id, tmp.path(), state.clock.as_ref())
                {
                    Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "preview": rep })),
                    Err(e) => err_resp(400, e.to_string()),
                }
            } else {
                match apply_decisions_csv(&state.store, run_id, tmp.path(), state.clock.as_ref()) {
                    Ok(rep) => HttpResponse::json(200, &json!({ "ok": true, "applied": rep })),
                    Err(e) => err_resp(400, e.to_string()),
                }
            };
        }

        if sub == "resume" && method == "POST" {
            // If resuming a synthetic embedded-demo run, automatically attach the matching embedded replay fixture.
            let mut demo_rp_guard: Option<NamedTempFile> = None;
            let force_rp: Option<&Path> = if let Ok(Some(meta)) = state.store.get_run(run_id) {
                if let Ok(snap) =
                    serde_json::from_str::<crate::enrich::RunOptionsSnapshot>(&meta.options_json)
                {
                    if state.replay_path.is_none() && snap.cache_namespace.starts_with("replay:") {
                        for replay_bytes in [DEMO_REPLAY_BYTES, MESSY_SAMPLE_REPLAY_BYTES] {
                            let mut f = match NamedTempFile::new() {
                                Ok(f) => f,
                                Err(e) => return err_resp(500, e.to_string()),
                            };
                            if let Err(e) = std::io::Write::write_all(&mut f, replay_bytes) {
                                return err_resp(500, e.to_string());
                            }
                            if let Ok(rp_t) = ReplayTransport::from_file(f.path()) {
                                if rp_t.cache_namespace() == snap.cache_namespace {
                                    demo_rp_guard = Some(f);
                                    break;
                                }
                            }
                        }
                    }
                }
                demo_rp_guard.as_ref().map(|f| f.path())
            } else {
                None
            };
            let sched = match build_scheduler(&state, force_rp) {
                Ok(s) => s,
                Err(e) => return err_resp(500, e.to_string()),
            };
            return match run_enrich_resume(&sched, run_id, None, false).await {
                Ok(res) => HttpResponse::json(200, &json!({ "ok": true, "run": res })),
                Err(e) => err_resp(400, e.to_string()),
            };
        }

        if sub == "export" && method == "POST" {
            let meta = match state.store.get_run(run_id) {
                Ok(Some(m)) => m,
                Ok(None) => return err_resp(404, "run not found"),
                Err(e) => return err_resp(500, e.to_string()),
            };
            let base_dir = state
                .config
                .data_dir
                .join("dashboard_exports")
                .join(format!("{run_id}_v{}", meta.output_version));
            let mut export_dir = base_dir.clone();
            let mut suffix = 2u32;
            while export_dir.join("results.csv").exists() {
                export_dir = state
                    .config
                    .data_dir
                    .join("dashboard_exports")
                    .join(format!("{run_id}_v{}_{suffix}", meta.output_version));
                suffix += 1;
            }
            let csv_path = export_dir.join("results.csv");
            return match export_run_outputs(
                &state.store,
                run_id,
                &csv_path,
                true,
                false,
                state.clock.now(),
            ) {
                Ok((ev_path, man_path)) => {
                    let verify = verify_manifest_bundle(&man_path).ok();
                    HttpResponse::json(
                        200,
                        &json!({
                            "ok": true,
                            "output_csv": csv_path.display().to_string(),
                            "evidence_jsonl": ev_path.display().to_string(),
                            "manifest_json": man_path.display().to_string(),
                            "verify": verify,
                        }),
                    )
                }
                Err(e) => err_resp(400, e.to_string()),
            };
        }
    }

    err_resp(404, "endpoint not found")
}

async fn run_bundled_synthetic_sample(
    state: &DashboardState,
    csv_bytes: &[u8],
    replay_bytes: &[u8],
    sample_kind: &str,
) -> HttpResponse {
    let mut sample_csv = match NamedTempFile::new() {
        Ok(f) => f,
        Err(e) => return err_resp(500, e.to_string()),
    };
    let mut sample_rp = match NamedTempFile::new() {
        Ok(f) => f,
        Err(e) => return err_resp(500, e.to_string()),
    };
    if let Err(e) = std::io::Write::write_all(&mut sample_csv, csv_bytes)
        .and_then(|_| std::io::Write::write_all(&mut sample_rp, replay_bytes))
    {
        return err_resp(500, e.to_string());
    }
    let sched = match build_scheduler(state, Some(sample_rp.path())) {
        Ok(s) => s,
        Err(e) => return err_resp(500, e.to_string()),
    };
    let opts = LookupOptions::default();
    match run_enrich_new(
        &sched,
        sample_csv.path(),
        &ColumnMapping::default(),
        &opts,
        None,
        true,
        false,
    )
    .await
    {
        Ok(res) => HttpResponse::json(
            200,
            &json!({
                "ok": true,
                "synthetic_demo": true,
                "sample_kind": sample_kind,
                "run": res,
            }),
        ),
        Err(e) => err_resp(500, e.to_string()),
    }
}

fn resolve_request_csv_text(
    csv_text: Option<String>,
    xlsx_base64: Option<String>,
) -> std::result::Result<String, String> {
    if let Some(b64) = xlsx_base64.filter(|s| !s.trim().is_empty()) {
        let bytes = decode_base64_standard(&b64)?;
        let parsed = crate::xlsx::parse_xlsx_bytes_to_csv(&bytes).map_err(|e| e.to_string())?;
        return Ok(parsed.csv_text);
    }
    csv_text
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "provide either csv_text or xlsx_base64".to_string())
}

fn decode_base64_standard(input: &str) -> std::result::Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            vals.push(64);
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("invalid base64 character in Excel payload".to_string()),
        };
        vals.push(v);
    }
    if vals.len() % 4 != 0 {
        return Err("invalid base64 payload length".to_string());
    }
    let mut seen_pad = false;
    for &v in &vals {
        if v == 64 {
            seen_pad = true;
        } else if seen_pad {
            return Err("invalid base64 padding".to_string());
        }
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for chunk in vals.chunks_exact(4) {
        let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        if a == 64 || b == 64 {
            return Err("invalid base64 padding".to_string());
        }
        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push((b << 4) | (c >> 2));
            if d != 64 {
                out.push((c << 6) | d);
            }
        } else if d != 64 {
            return Err("invalid base64 padding".to_string());
        }
    }
    Ok(out)
}

fn load_run_deliverable_context(
    state: &DashboardState,
    run_id: &str,
) -> Result<Option<(ReportRunContext, bool, Vec<DeliverableRowItem>)>> {
    let Some(run_meta) = state.store.get_run(run_id)? else {
        return Ok(None);
    };
    let counts = state.store.reconcile_run_counts(run_id).ok();
    let run_complete = run_meta.status == "completed"
        && counts
            .as_ref()
            .is_none_or(|c| c.pending_rows == 0 && c.deferred_rows == 0);
    let run_ctx = ReportRunContext {
        run_complete,
        run_status: Some(run_meta.status.clone()),
        total_rows: counts
            .as_ref()
            .map(|c| c.completed_rows + c.deferred_rows + c.pending_rows)
            .or(Some(run_meta.total_rows)),
        completed_rows: counts
            .as_ref()
            .map(|c| c.completed_rows)
            .or(Some(run_meta.completed_rows)),
        deferred_rows: counts.as_ref().map(|c| c.deferred_rows),
        pending_rows: counts.as_ref().map(|c| c.pending_rows),
    };
    let run_is_synth =
        serde_json::from_str::<crate::enrich::RunOptionsSnapshot>(&run_meta.options_json)
            .is_ok_and(|o| o.is_synthetic)
            || state.replay_path.is_some();

    let mut rows = Vec::new();
    let mut cursor = 0u64;
    loop {
        let page = state.store.all_rows_page(run_id, cursor, 128)?;
        if page.is_empty() {
            break;
        }
        for row in page {
            cursor = row.row_index;
            let diag = if row.status == "deferred" {
                row.record.as_ref().map(|r| {
                    crate::enrich::build_deferred_diagnostics(r, row.error_detail.as_deref())
                })
            } else {
                None
            };
            let rec = if row.status == "done" {
                row.record
            } else {
                None
            };
            let rk = encode_row_key(&row.row_id);
            rows.push(DeliverableRowItem {
                row_index: row.row_index,
                row_id: row.row_id,
                row_key: rk,
                row_status: row.status,
                record: rec,
                deferred: diag,
            });
        }
    }

    Ok(Some((run_ctx, run_is_synth, rows)))
}

fn list_review_items(store: &Store, run_id: &str) -> Result<Vec<Value>> {
    let mut items = Vec::new();
    let mut cursor = 0u64;
    loop {
        let page = store.all_rows_page(run_id, cursor, 128)?;
        if page.is_empty() {
            break;
        }
        for row in page {
            cursor = row.row_index;
            if row.status != "done" {
                continue;
            }
            let Some(rec) = row.record else { continue };
            let active_dec = store.latest_active_decision_id(run_id, &row.row_id)?;
            let needs = matches!(
                rec.identity_state,
                crate::model::IdentityState::Review | crate::model::IdentityState::Conflict
            );
            if !needs && active_dec.is_none() {
                continue;
            }
            let query = row
                .input
                .name
                .as_deref()
                .or(row.input.domain.as_deref())
                .or(row.input.lei.as_deref())
                .or(row.input.cik.as_deref())
                .or(row.input.ticker.as_deref())
                .or(row.input.number.as_deref())
                .unwrap_or(&row.row_id)
                .to_string();
            let cands: Vec<Value> = rec
                .candidates
                .iter()
                .map(|c| {
                    let is_selected = rec
                        .selected_candidate_id
                        .as_deref()
                        .is_some_and(|sid| sid == c.candidate_id);
                    json!({
                        "candidate_id": c.candidate_id,
                        "display_name": c.display_name,
                        "scope": candidate_scope_label(c),
                        "source_name": c.source_name,
                        "score": c.score,
                        "city": c.city,
                        "country": c.country.as_deref().or(c.jurisdiction.as_deref()),
                        "registry_number": c.registry_number,
                        "company_status": c.company_status,
                        "lei": c.lei,
                        "cik": c.cik,
                        "is_selected": is_selected,
                        "disqualifiers": c.disqualifiers,
                    })
                })
                .collect();
            items.push(json!({
                "row_index": row.row_index,
                "row_id": row.row_id,
                "row_key": encode_row_key(&row.row_id),
                "query": query,
                "country": row.input.country,
                "identity_state": rec.identity_state.as_str(),
                "selected_candidate_id": rec.selected_candidate_id,
                "candidate_set_fingerprint": rec.candidate_set_fingerprint,
                "active_decision_id": active_dec,
                "summary": rec.summary,
                "candidates": cands,
            }));
        }
    }
    Ok(items)
}

#[allow(dead_code)]
fn _unused_err_check(_: &BTreeMap<String, String>) -> std::result::Result<(), IntelError> {
    Ok(())
}

fn dashboard_index_html() -> String {
    r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Company Intel — Local Vendor Check</title>
<style>
:root{
  --bg:#f5f7fa;--card:#ffffff;--ink:#131b26;--muted:#556375;--line:#dce3ec;
  --accent:#1558d6;--accent-soft:#eef4ff;
  --ok:#146c3a;--ok-bg:#e7f6ed;--ok-line:#b8e1c8;
  --warn:#8a4f00;--warn-bg:#fff4e0;--warn-line:#f0cfa0;
  --err:#9e1c24;--err-bg:#fdebec;--err-line:#eab8bd;
}
*{box-sizing:border-box;}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow-x:hidden;}
header{width:100%;background:#112031;color:#fff;padding:12px 20px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;}
header h1{font-size:1.08rem;margin:0;letter-spacing:-0.01em;}
.header-left,.header-right,.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;}
.privacy-pill{font-size:.78rem;font-weight:600;padding:4px 11px;border-radius:999px;background:#154b32;color:#daf7e5;border:1px solid #2b704f;}
.mode-pill{font-size:.76rem;padding:3px 10px;border-radius:999px;background:#233852;color:#dde8f6;}
.header-btn{background:transparent;color:#d6e2f2;border:1px solid #355072;border-radius:8px;padding:5px 11px;font:inherit;font-size:13px;cursor:pointer;}
.header-btn:hover{background:#1c304a;color:#fff;}
main{max-width:960px;width:100%;margin:22px auto;padding:0 16px 48px;display:grid;gap:18px;}
.card{min-width:0;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;box-shadow:0 1px 2px rgba(16,24,40,0.03);}
.hero-title{margin:0 0 4px;font-size:1.35rem;line-height:1.25;letter-spacing:-0.015em;}
.hero-sub{margin:0 0 14px;color:var(--muted);font-size:14px;}
.trust-line{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 13px;border-radius:10px;background:var(--ok-bg);border:1px solid var(--ok-line);color:var(--ok);font-size:13px;font-weight:600;margin-bottom:14px;}
.dropzone{border:2px dashed #b4c4d8;border-radius:12px;padding:26px 18px;text-align:center;background:#f8fafd;cursor:pointer;transition:border-color .15s,background .15s;}
.dropzone:hover,.dropzone.dragover{border-color:var(--accent);background:var(--accent-soft);}
.dropzone.loaded{border-style:solid;border-color:var(--ok);background:#f2fbf6;}
.dropzone strong{display:block;font-size:15px;margin-bottom:4px;color:var(--ink);}
.dropzone span{display:block;font-size:13px;color:var(--muted);}
.primary-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:14px;}
button{background:var(--accent);color:#fff;border:0;border-radius:9px;padding:9px 15px;font:inherit;font-weight:600;cursor:pointer;}
button:hover{filter:brightness(0.95);}
button:disabled{opacity:.55;cursor:not-allowed;filter:none;}
button.ok{background:var(--ok);}
button.sec{background:#edf1f6;color:var(--ink);border:1px solid var(--line);font-weight:500;}
button.danger{background:var(--err);}
.btn-link{display:inline-flex;align-items:center;gap:6px;text-decoration:none;background:#edf1f6;color:var(--ink);border:1px solid var(--line);border-radius:9px;padding:7px 12px;font-size:13px;font-weight:500;white-space:nowrap;}
.btn-link.primary{background:var(--ok);color:#fff;border-color:var(--ok);font-weight:600;}
.btn-link.lg{padding:10px 16px;font-size:14px;}
.btn-link:hover{filter:brightness(0.96);}
.link-btn{background:transparent;color:var(--accent);padding:0 2px;border:0;text-decoration:underline;cursor:pointer;font:inherit;font-size:13px;font-weight:500;}
.link-btn:hover{filter:none;opacity:.82;}
.sample-note{margin:10px 0 0;font-size:12.5px;color:var(--muted);}
.sub-links{display:flex;flex-wrap:wrap;gap:14px;align-items:center;margin-top:10px;font-size:13px;color:var(--muted);}
.sub-links a{color:var(--accent);text-decoration:underline;}
.paste-box{margin-top:12px;padding-top:12px;border-top:1px solid var(--line);display:grid;gap:8px;}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible,.dropzone:focus-visible{outline:2px solid var(--accent);outline-offset:2px;}
input,select,textarea{border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit;background:#fff;color:var(--ink);}
textarea{width:100%;min-height:92px;font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:12px 0 14px;}
.metric{border:1px solid var(--line);border-radius:10px;padding:11px 13px;background:#fafbfd;}
.metric .m-val{font-size:1.45rem;font-weight:700;line-height:1.15;}
.metric .m-lbl{font-size:12px;color:var(--muted);margin-top:2px;}
.metric.m-ok{background:var(--ok-bg);border-color:var(--ok-line);}.metric.m-ok .m-val{color:var(--ok);}
.metric.m-warn{background:var(--warn-bg);border-color:var(--warn-line);}.metric.m-warn .m-val{color:var(--warn);}
.metric.m-err{background:var(--err-bg);border-color:var(--err-line);}.metric.m-err .m-val{color:var(--err);}
.download-box{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:14px 16px;border-radius:12px;background:#f1f9f4;border:1px solid var(--ok-line);margin-bottom:14px;}
.download-copy strong{display:block;font-size:14px;color:var(--ink);}
.download-copy span{display:block;font-size:12.5px;color:var(--muted);}
.act-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}
.callout{border-radius:10px;padding:11px 14px;margin:10px 0;font-size:13px;border:1px solid var(--line);background:#f7f9fc;}
.callout.warn{background:var(--warn-bg);border-color:var(--warn-line);color:var(--warn);}
.callout.err{background:var(--err-bg);border-color:var(--err-line);color:var(--err);}
.callout.ok{background:var(--ok-bg);border-color:var(--ok-line);color:var(--ok);}
.review-banner{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;}
table{width:100%;border-collapse:collapse;font-size:13.5px;}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top;}
th{background:#fafbfd;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted);}
.table-wrap{overflow-x:auto;}
.vendor-sub{display:block;font-size:11.5px;color:var(--muted);margin-top:1px;}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap;}
.b-ok{background:var(--ok-bg);color:var(--ok);}
.b-warn{background:var(--warn-bg);color:var(--warn);}
.b-err{background:var(--err-bg);color:var(--err);}
.b-muted{background:#eef1f5;color:var(--muted);}
.cand-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin-top:8px;}
.cand{border:1px solid var(--line);border-radius:10px;padding:12px;background:#fff;}
.cand.selected{border:2px solid var(--ok);background:#f3fbf6;}
.download-box.draft{background:#fafbfd;border-color:var(--line);}
details.advanced{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 18px;}
details.advanced > summary{cursor:pointer;font-weight:600;color:var(--muted);list-style:none;display:flex;align-items:center;justify-content:space-between;padding:4px 0;}
details.advanced > summary::-webkit-details-marker{display:none;}
details.advanced[open] > summary{color:var(--ink);margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--line);}
.tabs{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;}
.tabs button{background:#edf1f6;color:var(--ink);padding:6px 12px;font-size:13px;font-weight:500;}
.tabs button.active{background:var(--accent);color:#fff;font-weight:600;}
.hidden{display:none !important;}
.muted{color:var(--muted);font-size:12.5px;}
#statusMsg{overflow-wrap:anywhere;}
pre{background:#f3f5f8;padding:10px;border-radius:8px;overflow:auto;max-height:260px;font-size:12px;}
</style>
</head>
<body>
<header>
  <div class="header-left">
    <h1>Company Intel</h1>
    <span class="privacy-pill">100% Local · Nothing uploaded</span>
    <span id="modeBadge" class="mode-pill">Loading...</span>
  </div>
  <div class="header-right">
    <button class="header-btn" id="btnToggleAdvanced" type="button">More tools</button>
    <button class="header-btn" id="btnQuitApp" type="button" title="Stop the local Company Intel server safely">Quit</button>
  </div>
</header>

<main>
  <!-- Primary Non-Technical Flow: Step 1 (Drop List) -->
  <section class="card" aria-label="Drop vendor list">
    <h2 class="hero-title">Check a vendor list locally</h2>
    <p class="hero-sub">Drop a company list in, get a dated audit folder back with 1-page sign-off PDFs and an Excel summary.</p>
    <div class="trust-line">Your vendor list never leaves this computer. All checks and files are created locally.</div>

    <div id="csvDropzone" class="dropzone" tabindex="0" role="button" aria-label="Drop a vendor CSV or Excel file here or click to choose a file">
      <strong id="csvDropTitle">Drop your vendor CSV or Excel (.xlsx) here, or click to choose a file</strong>
      <span id="csvFileStatus">Works with .xlsx or .csv files containing company names, websites, countries, LEIs, or CIKs (up to 5 MB)</span>
      <input id="csvFileInput" type="file" accept=".csv,.xlsx,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" class="hidden">
    </div>

    <div class="primary-actions">
      <button id="btnStartCsv" class="sec" type="button">Check Vendor List</button>
      <button id="btnMessySample" class="ok" type="button">Try messy sample list (5 vendors)</button>
    </div>
    <p class="sample-note">The sample list runs offline with 2 clean matches, 2 similar company names, and 1 missing filing so you can see what gets flagged.</p>

    <div class="sub-links">
      <a href="/api/sample-messy.csv">Download sample CSV</a>
      <button id="btnTogglePaste" class="link-btn" type="button">Paste CSV or set column options</button>
    </div>

    <div id="pasteWrap" class="paste-box hidden">
      <textarea id="csvInput" placeholder="row_id,Company,Website,Country,LEI,CIK&#10;V-001,Meridian Cloud Systems Ltd,meridian-cloud.example,GB,549300DEMO0000000001,"></textarea>
      <div class="row">
        <input id="csvMap" placeholder="Optional column map (e.g. name=Vendor)" style="width:270px">
        <input id="csvBudget" type="number" min="0" placeholder="Max requests (optional)" style="width:185px">
        <button class="sec" id="btnPreviewCsv" type="button">Dry-Run Preview</button>
      </div>
      <div id="importSummary" class="hidden"></div>
      <pre id="importOut" class="hidden"></pre>
    </div>

    <div id="statusMsg" class="callout hidden" role="status" aria-live="polite"></div>
  </section>

  <!-- Primary Non-Technical Flow: Step 2 (Audit Folder Output) -->
  <section id="resultsWrap" class="card hidden" aria-label="Audit folder results">
    <div class="row" style="justify-content:space-between">
      <div class="row">
        <strong id="resultsTitle" style="font-size:1.08rem">Your Audit Folder</strong>
        <span id="synthBadge" class="badge b-warn hidden">Synthetic Sample</span>
        <span id="pausedBadge" class="badge b-warn hidden">Paused</span>
      </div>
      <span id="resultsMeta" class="muted"></span>
    </div>

    <div class="metrics" aria-label="Vendor check summary">
      <div class="metric m-ok"><div id="mVerified" class="m-val">0</div><div class="m-lbl">Verified</div></div>
      <div class="metric m-warn"><div id="mReview" class="m-val">0</div><div class="m-lbl">Needs Review</div></div>
      <div class="metric"><div id="mUnresolved" class="m-val">0</div><div class="m-lbl">No Filing Found</div></div>
      <div id="mConflictTile" class="metric"><div id="mConflict" class="m-val">0</div><div class="m-lbl">Conflicts</div></div>
    </div>

    <div id="reviewAlertBanner" class="callout warn review-banner hidden">
      <span id="reviewAlertText"></span>
      <button id="btnOpenInlineReview" class="sec" type="button">Review Flagged Vendors</button>
    </div>

    <div id="inlineReviewWrap" class="hidden" style="margin:12px 0">
      <div class="row" style="justify-content:space-between;margin-bottom:8px">
        <strong>Pick the right match for flagged vendors</strong>
        <button id="btnCloseInlineReview" class="sec" type="button">Hide</button>
      </div>
      <div id="inlineReviewBody"></div>
    </div>

    <div id="downloadBox" class="download-box">
      <div class="download-copy">
        <strong id="downloadTitle">Ready to forward for sign-off</strong>
        <span id="downloadSubtitle">ZIP folder includes a 4-tab Excel workbook, 1-page PDF per vendor, and a dated source manifest.</span>
      </div>
      <div class="act-btns">
        <a id="btnDownloadPacket" class="btn-link primary lg" href="#" title="Download Sign-Off Packet (.zip)">Download Audit Folder (.zip)</a>
        <a id="btnDownloadXlsx" class="btn-link lg" href="#" title="Download 4-tab Excel workbook with every fact's source and date">Download Excel (.xlsx)</a>
      </div>
    </div>

    <div id="tickerAuditBanner" class="hidden"></div>

    <div class="row" style="justify-content:space-between;margin-top:12px">
      <strong style="font-size:14px">Vendors in this batch</strong>
      <div class="row">
        <input id="filterQ" placeholder="Search vendor..." style="width:190px">
        <select id="filterState" aria-label="Filter by status">
          <option value="">All statuses</option>
          <option value="verified">Verified</option>
          <option value="user_selected">User Approved</option>
          <option value="review">Needs Review</option>
          <option value="unresolved">No Filing Found</option>
          <option value="conflict">Conflict</option>
          <option value="deferred">Paused / Deferred</option>
        </select>
        <button class="sec" id="btnFilterRows" type="button">Filter</button>
        <button class="sec hidden" id="btnClearFilters" type="button">Reset</button>
      </div>
    </div>

    <div class="table-wrap" style="margin-top:8px">
      <table>
        <thead>
          <tr><th>Vendor</th><th>Matched Legal Name</th><th>Status</th><th>Sign-Off Files</th></tr>
        </thead>
        <tbody id="rowsBody"></tbody>
      </table>
    </div>
    <div id="pagerRow" class="row hidden" style="margin-top:10px;justify-content:space-between">
      <span id="pageInfo" class="muted"></span>
      <div class="row">
        <button class="sec" id="btnPrevPage" type="button">Prev</button>
        <button class="sec" id="btnNextPage" type="button">Next</button>
      </div>
    </div>
  </section>

  <!-- Secondary Power-User Tools (Collapsed by Default) -->
  <details id="advancedTools" class="advanced">
    <summary>
      <span>More tools (Past Runs, Single Lookup, Compare Runs, Raw Evidence)</span>
      <span class="muted">Optional</span>
    </summary>

    <nav class="tabs" role="tablist" aria-label="Advanced tools">
      <button role="tab" aria-selected="true" aria-controls="adv-runs" tabindex="0" class="active" data-tab="runs" type="button">Past Runs</button>
      <button role="tab" aria-selected="false" aria-controls="adv-search" tabindex="-1" data-tab="search" type="button">Single Lookup</button>
      <button role="tab" aria-selected="false" aria-controls="adv-review" tabindex="-1" data-tab="review" type="button">Review Ambiguities</button>
      <button role="tab" aria-selected="false" aria-controls="adv-diff" tabindex="-1" data-tab="diff" type="button">Compare Runs</button>
    </nav>

    <section id="adv-runs" role="tabpanel">
      <div class="row" style="justify-content:space-between">
        <strong>Saved Runs on This Computer</strong>
        <div class="row">
          <button class="sec" id="btnDemo" type="button" title="Run original 5-row synthetic demo">Run Original Demo</button>
          <button class="sec" id="btnRefreshRuns" type="button">Refresh</button>
        </div>
      </div>
      <div class="table-wrap" style="margin-top:8px">
        <table>
          <thead><tr><th>Run</th><th>Status</th><th>Rows</th><th>Summary</th><th>Actions</th></tr></thead>
          <tbody id="runsBody"></tbody>
        </table>
      </div>
      <div id="detailBox" class="hidden" style="margin-top:14px"></div>
    </section>

    <section id="adv-search" role="tabpanel" class="hidden">
      <strong>Single Company Lookup</strong>
      <p id="lookupModeNote" class="muted">Uses your local offline/replay/live mode. Uncached live calls stay blocked in offline mode.</p>
      <div class="row">
        <input id="lkName" placeholder="Company name">
        <input id="lkDomain" placeholder="Domain (example.com)">
        <input id="lkLei" placeholder="LEI">
        <input id="lkCik" placeholder="CIK">
        <input id="lkTicker" placeholder="Ticker (e.g. SACME)" style="width:150px">
        <input id="lkCountry" placeholder="Country" style="width:90px">
        <button id="btnLookup" type="button">Look up</button>
      </div>
      <div id="lookupSummary" class="hidden" style="margin-top:10px"></div>
      <pre id="lookupOut" class="hidden"></pre>
    </section>

    <section id="adv-review" role="tabpanel" class="hidden">
      <div class="row"><strong>Review Ambiguities &amp; Decisions</strong><span id="reviewRunLabel" class="muted">Select a run from Past Runs.</span></div>
      <div id="reviewBody" style="margin-top:10px"></div>
    </section>

    <section id="adv-diff" role="tabpanel" class="hidden">
      <strong>Compare Two Runs</strong>
      <div class="row" style="margin-top:8px">
        <select id="diffOld" aria-label="Older run"></select><span>→</span><select id="diffNew" aria-label="Newer run"></select>
        <button id="btnRunDiff" type="button">Compare</button>
        <input id="histRowId" placeholder="Row ID for job history" style="width:180px">
        <button class="sec" id="btnJobHist" type="button">Job History</button>
      </div>
      <div id="diffSummary" class="hidden" style="margin-top:10px"></div>
      <pre id="diffOut" class="hidden"></pre>
    </section>
  </details>
</main>

<script>
let currentRun = null, currentPage = 1, lastTotal = 0, loadedFileName = "", runsById = {};
const PAGE_SIZE = 25;
const tok = new URLSearchParams(location.search).get("token") || "";
if (tok && window.history && window.history.replaceState) {
  const cleanUrl = new URL(location.href);
  cleanUrl.searchParams.delete("token");
  window.history.replaceState(null, "", cleanUrl.pathname + cleanUrl.search + cleanUrl.hash);
}
const gid = id => document.getElementById(id);

function api(path, opts={}){
  const h = Object.assign({}, opts.headers || {});
  if (tok) h["X-Intel-Token"] = tok;
  if (opts.json !== undefined){ h["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  return fetch(path, Object.assign({}, opts, {headers: h})).then(async r => {
    const d = await r.json().catch(() => ({ok:false,error:"invalid response"}));
    if (!r.ok || d.ok === false) throw new Error(d.error || ("HTTP " + r.status));
    return d;
  });
}
function el(tag, attrs, text){
  const n = document.createElement(tag);
  if (attrs) for (const [k,v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function humanStateLabel(st){
  switch(st){
    case "verified": return "Verified";
    case "user_selected": return "User Approved";
    case "review": return "Needs Review";
    case "conflict": return "Conflict";
    case "unresolved": return "No Filing Found";
    case "deferred": return "Paused";
    case "pending": return "Pending";
    case "completed": return "Completed";
    case "paused": return "Paused";
    default: return st || "Pending";
  }
}
function badge(st){
  const s = st || "pending";
  const cls = (s==="verified"||s==="user_selected"||s==="completed")?"b-ok":(s==="conflict"||s==="critical"||s==="identity_changed")?"b-err":(s==="review"||s==="deferred"||s==="pending"||s==="paused"||s==="incomplete"||s==="alignment_uncertain")?"b-warn":"b-muted";
  return el("span", {class:"badge "+cls}, humanStateLabel(s));
}
function setMsg(text, kind){
  const box = gid("statusMsg");
  if (!text){ box.classList.add("hidden"); box.textContent = ""; return; }
  box.className = "callout" + (kind ? (" " + kind) : "");
  box.textContent = text;
}
function countCsvDataRows(csvText){
  const lines = csvText.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  return lines.length > 1 ? lines.length - 1 : 0;
}

const tabButtons = Array.from(document.querySelectorAll("#advancedTools .tabs button"));
function activateAdvTab(btn){
  tabButtons.forEach(x => {
    const active = x === btn;
    x.classList.toggle("active", active);
    x.setAttribute("aria-selected", active ? "true" : "false");
    x.setAttribute("tabindex", active ? "0" : "-1");
  });
  document.querySelectorAll("#advancedTools > section").forEach(s => s.classList.add("hidden"));
  gid("adv-" + btn.dataset.tab).classList.remove("hidden");
  if (btn.dataset.tab === "review" && currentRun) loadReviewInto(currentRun, gid("reviewBody"));
}
tabButtons.forEach((b, i) => {
  b.addEventListener("click", () => activateAdvTab(b));
  b.addEventListener("keydown", ev => {
    if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
      ev.preventDefault();
      const next = tabButtons[(i + (ev.key === "ArrowRight" ? 1 : -1) + tabButtons.length) % tabButtons.length];
      activateAdvTab(next); next.focus();
    }
  });
});

gid("btnToggleAdvanced").onclick = () => {
  const adv = gid("advancedTools");
  adv.open = !adv.open;
  if (adv.open) adv.scrollIntoView({behavior:"smooth", block:"start"});
};
gid("btnTogglePaste").onclick = () => {
  gid("pasteWrap").classList.toggle("hidden");
};

async function loadStatus(){
  const s = await api("/api/status");
  const mode = s.replay_configured ? "Local Replay Sample" : (s.offline ? "Offline · No internet" : "Live Lookups");
  gid("modeBadge").textContent = mode;
  gid("lookupModeNote").textContent = "Current mode: " + mode + ". Uncached live calls stay blocked in offline mode.";
}

async function loadRuns(autoSelectLatest=false){
  const d = await api("/api/runs?limit=50");
  runsById = {};
  const tb = gid("runsBody"), oldS = gid("diffOld"), newS = gid("diffNew");
  const prevOld = oldS.value, prevNew = newS.value;
  tb.textContent = ""; oldS.textContent = ""; newS.textContent = "";
  if (!d.items.length){
    const tr = el("tr");
    tr.append(el("td",{colspan:"5"},"No runs saved yet. Drop a CSV or click 'Try messy sample list (5 vendors)' above."));
    tb.append(tr);
    return;
  }
  for (const r of d.items){
    runsById[r.run_id] = r;
    oldS.append(el("option",{value:r.run_id}, r.run_id+" (v"+r.output_version+", "+r.status+")"));
    newS.append(el("option",{value:r.run_id}, r.run_id+" (v"+r.output_version+", "+r.status+")"));
    const tr = el("tr");
    tr.append(el("td",null, r.run_id+" v"+r.output_version));
    const tdSt = el("td"); tdSt.append(badge(r.status));
    if (r.pause_reason) tdSt.append(el("div",{class:"muted"},r.pause_reason));
    tr.append(tdSt);
    tr.append(el("td",null, r.completed_rows+"/"+r.total_rows));
    tr.append(el("td",null, r.verified_rows+" verified · "+r.review_rows+" review · "+r.unresolved_rows+" no filing"));
    const act = el("td");
    const btns = el("div",{class:"act-btns"});
    const open = el("button",{class:"sec",type:"button"},"Open");
    open.onclick = () => { currentRun = r.run_id; currentPage = 1; loadRows(); gid("resultsWrap").scrollIntoView({behavior:"smooth"}); };
    btns.append(open);
    btns.append(el("a",{class:"btn-link primary",href:"/api/runs/"+r.run_id+"/packet.zip"},"Audit Folder (.zip)"));
    btns.append(el("a",{class:"btn-link",href:"/api/runs/"+r.run_id+"/xlsx"},"Excel (.xlsx)"));
    if (r.status === "paused"){
      const rs = el("button",{type:"button"},"Resume");
      rs.onclick = async () => {
        try {
          setMsg("Resuming check "+r.run_id+"...");
          const rr = await api("/api/runs/"+r.run_id+"/resume",{method:"POST"});
          setMsg("Resumed ("+humanStateLabel(rr.run.status)+").","ok");
          await loadRuns(false);
          if (currentRun === r.run_id) await loadRows();
        } catch(e){ setMsg(e.message,"err"); }
      };
      btns.append(rs);
    }
    const ex = el("button",{class:"sec",type:"button"},"Export Bundle");
    ex.onclick = async () => {
      try {
        const out = await api("/api/runs/"+r.run_id+"/export",{method:"POST"});
        setMsg("Exported verified bundle to "+out.manifest_json+" (verified="+(out.verify&&out.verify.ok)+")","ok");
      } catch(e){ setMsg(e.message,"err"); }
    };
    btns.append(ex);
    act.append(btns); tr.append(act); tb.append(tr);
  }
  if (prevOld && Array.from(oldS.options).some(o => o.value === prevOld)) oldS.value = prevOld;
  if (prevNew && Array.from(newS.options).some(o => o.value === prevNew)) newS.value = prevNew;
  if (autoSelectLatest && !currentRun && d.items.length){
    currentRun = d.items[0].run_id;
    currentPage = 1;
    await loadRows();
  }
}

function updateSummaryCard(meta){
  if (!meta) return;
  gid("mVerified").textContent = String(meta.verified_rows || 0);
  gid("mReview").textContent = String(meta.review_rows || 0);
  gid("mUnresolved").textContent = String(meta.unresolved_rows || 0);
  gid("mConflict").textContent = String(meta.conflict_rows || 0);
  gid("mConflictTile").className = "metric" + ((meta.conflict_rows || 0) > 0 ? " m-err" : "");
  gid("synthBadge").classList.toggle("hidden", !meta.is_synthetic);
  gid("pausedBadge").classList.toggle("hidden", meta.status !== "paused");
  gid("resultsMeta").textContent = meta.completed_rows + " of " + meta.total_rows + " checked · Batch " + meta.run_id;

  const flagged = (meta.review_rows || 0) + (meta.conflict_rows || 0);
  const banner = gid("reviewAlertBanner");
  const dlBox = gid("downloadBox");
  if (flagged > 0){
    banner.classList.remove("hidden");
    gid("reviewAlertText").textContent = flagged + " vendor" + (flagged === 1 ? " has" : "s have") + " similar company names or conflicts, so we did not guess. Review them below before forwarding, or download the draft folder as flagged.";
    gid("btnOpenInlineReview").textContent = "Review Flagged Vendors (" + flagged + ")";
    dlBox.classList.add("draft");
    gid("downloadTitle").textContent = "Draft Audit Folder (" + flagged + " vendor" + (flagged === 1 ? "" : "s") + " still flagged for review)";
  } else {
    banner.classList.add("hidden");
    gid("inlineReviewWrap").classList.add("hidden");
    dlBox.classList.remove("draft");
    gid("downloadTitle").textContent = "Ready to forward for sign-off";
  }
}

async function loadRows(){
  if (!currentRun) return;
  gid("resultsWrap").classList.remove("hidden");
  const meta = runsById[currentRun];
  if (meta) updateSummaryCard(meta);
  const bx = gid("btnDownloadXlsx"), bp = gid("btnDownloadPacket");
  bx.href = "/api/runs/"+currentRun+"/xlsx";
  bp.href = "/api/runs/"+currentRun+"/packet.zip";

  const hasFilter = Boolean(gid("filterQ").value || gid("filterState").value);
  gid("btnClearFilters").classList.toggle("hidden", !hasFilter);

  const qs = new URLSearchParams({
    page:String(currentPage), limit:String(PAGE_SIZE),
    q:gid("filterQ").value,
    state:gid("filterState").value
  });
  const d = await api("/api/runs/"+currentRun+"/rows?"+qs.toString());
  lastTotal = d.data.total;
  const tb = gid("rowsBody"); tb.textContent = "";
  if (!d.data.items.length){
    const tr = el("tr"); tr.append(el("td",{colspan:"4"},"No matching vendors found.")); tb.append(tr);
  }
  for (const it of d.data.items){
    const tr = el("tr");
    const tdV = el("td");
    tdV.append(el("strong",null,it.query));
    tdV.append(el("span",{class:"vendor-sub"},"Row "+it.row_id+(it.country ? " · "+it.country : "")));
    tr.append(tdV);

    let matchTxt = it.legal_name;
    if (!matchTxt){
      if (it.status !== "done") matchTxt = "Paused — not checked yet";
      else if (it.identity_state === "review") matchTxt = "Multiple similar companies — needs review";
      else if (it.identity_state === "conflict") matchTxt = "Conflicting registry records";
      else matchTxt = "No matching filing found";
    }
    const tdM = el("td", it.legal_name ? null : {class:"muted"}, matchTxt);
    tr.append(tdM);

    const tdSt = el("td");
    tdSt.append(badge(it.status==="done"?it.identity_state:it.status));
    tr.append(tdSt);

    const tdA = el("td");
    const rowBtns = el("div",{class:"act-btns"});
    rowBtns.append(el("a",{class:"btn-link primary",href:"/api/runs/"+currentRun+"/report?row_index="+it.row_index+"&kind=pdf",title:"Download 1-page compliance sign-off PDF"},"1-Page PDF"));
    rowBtns.append(el("a",{class:"btn-link",href:"/api/runs/"+currentRun+"/report?row_index="+it.row_index,target:"_blank",rel:"noopener noreferrer",title:"Open full evidence report in a new tab"},"Full Report"));
    tdA.append(rowBtns);
    tr.append(tdA);
    tb.append(tr);
  }
  const totalPages = Math.max(1, Math.ceil(lastTotal / PAGE_SIZE));
  gid("pagerRow").classList.toggle("hidden", totalPages <= 1);
  gid("btnPrevPage").disabled = currentPage <= 1;
  gid("btnNextPage").disabled = currentPage >= totalPages;
  gid("pageInfo").textContent = "Page "+d.data.page+" of "+totalPages+" · "+d.data.total+" vendor(s)";
  loadTickerAuditBanner(currentRun);
}

async function loadTickerAuditBanner(runId){
  const banner = gid("tickerAuditBanner");
  banner.className = "hidden"; banner.textContent = "";
  if (!runId) return;
  try {
    const res = await api("/api/runs/"+runId+"/audit-tickers");
    const a = res.audit;
    if (!a || a.status === "no_ticker_rows" || a.status === "clean") return;
    banner.className = "callout " + (a.status === "mismatch_detected" ? "err" : "warn");
    banner.append(el("strong",null,"Ticker check alert: "));
    banner.append(el("span",null, a.mismatched_rows+" mismatched, "+a.unverifiable_rows+" unverifiable out of "+a.checked_rows+" checked. "));
    if (a.next_action) banner.append(el("div",{class:"muted"},a.next_action));
  } catch(_e){}
}

async function loadReviewInto(runId, container){
  gid("reviewRunLabel").textContent = "Batch " + runId;
  container.textContent = "Loading flagged vendors...";
  const d = await api("/api/runs/"+runId+"/review");
  container.textContent = "";
  if (!d.items.length){
    container.textContent = "No flagged or ambiguous vendors in this batch.";
    return;
  }
  for (const it of d.items){
    const box = el("div",{class:"card",style:"margin-bottom:10px;padding:14px;background:#fafbfd"});
    const head = el("div",{class:"row",style:"justify-content:space-between"});
    const titleLabel = (it.query ? (it.query + " ") : "") + "(Row " + it.row_id + (it.country ? (" · " + it.country) : "") + ")";
    head.append(el("strong",null,titleLabel), badge(it.identity_state));
    box.append(head);
    const chosen = it.candidates.find(c => c.is_selected);
    if (chosen){
      box.append(el("div",{class:"muted",style:"margin-top:4px;color:var(--ok)"},"Matched to " + chosen.display_name + " — already updated in your Audit Folder."));
    } else {
      box.append(el("div",{class:"muted",style:"margin-top:4px"},"Multiple similar companies matched your list. Compare city and registration number below:"));
    }
    const previewArea = el("div",{class:"hidden",style:"margin-top:10px"});
    const grid = el("div",{class:"cand-grid"});
    for (const c of it.candidates){
      const card = el("div",{class: c.is_selected ? "cand selected" : "cand"});
      const cHead = el("div",{class:"row",style:"justify-content:space-between"});
      cHead.append(el("strong",null,c.display_name));
      if (c.is_selected) cHead.append(el("span",{class:"badge b-ok"},"Selected"));
      card.append(cHead);
      const locParts = [c.city, c.country].filter(Boolean).join(", ");
      const factParts = [];
      if (locParts) factParts.push(locParts);
      if (c.registry_number) factParts.push("Reg #" + c.registry_number);
      if (c.company_status) factParts.push(c.company_status);
      if (factParts.length) card.append(el("div",{style:"font-size:12.5px;margin-top:4px"},factParts.join(" · ")));
      const idLine = c.lei ? ("LEI " + c.lei) : (c.cik ? ("CIK " + c.cik) : c.scope);
      card.append(el("div",{class:"muted",style:"margin-top:2px"},idLine + " · Match " + c.score + "/100"));
      if (!c.is_selected){
        const btn = el("button",{class:"sec",type:"button",style:"margin-top:8px"},"Select this company");
        btn.onclick = async () => {
          try {
            await api("/api/runs/"+runId+"/review/preview",{method:"POST",json:{row_id:it.row_id,candidate_set_fingerprint:it.candidate_set_fingerprint,candidate_id:c.candidate_id,action:"SELECT"}});
            previewArea.classList.remove("hidden"); previewArea.textContent = "";
            previewArea.append(el("div",{class:"callout ok"},"Ready to confirm "+c.display_name+" for "+titleLabel+". Your Excel and 1-page PDF will update automatically."));
            const rowAct = el("div",{class:"row"});
            const applyBtn = el("button",{class:"ok",type:"button"},"Confirm Match");
            applyBtn.onclick = async () => {
              try {
                await api("/api/runs/"+runId+"/review/apply",{method:"POST",json:{row_id:it.row_id,candidate_set_fingerprint:it.candidate_set_fingerprint,candidate_id:c.candidate_id,action:"SELECT",note:"Confirmed in local UI"}});
                setMsg("Confirmed "+c.display_name+" for row "+it.row_id+". Download your updated Audit Folder whenever ready.","ok");
                await loadRuns(false);
                await loadRows();
                await loadReviewInto(runId, container);
              } catch(e){ setMsg(e.message,"err"); }
            };
            const cancelBtn = el("button",{class:"sec",type:"button"},"Cancel");
            cancelBtn.onclick = () => { previewArea.classList.add("hidden"); previewArea.textContent = ""; };
            rowAct.append(applyBtn, cancelBtn);
            previewArea.append(rowAct);
          } catch(e){ setMsg(e.message,"err"); }
        };
        card.append(btn);
      }
      grid.append(card);
    }
    box.append(grid, previewArea);
    if (it.active_decision_id){
      const rv = el("button",{class:"sec",type:"button",style:"margin-top:8px"},"Undo selection");
      rv.onclick = async () => {
        try {
          await api("/api/runs/"+runId+"/review/apply",{method:"POST",json:{row_id:it.row_id,candidate_set_fingerprint:it.candidate_set_fingerprint,action:"REVERT",active_decision_id:it.active_decision_id,note:"Reverted in local UI"}});
          setMsg("Reverted selection on row "+it.row_id+".");
          await loadRuns(false);
          await loadRows();
          await loadReviewInto(runId, container);
        } catch(e){ setMsg(e.message,"err"); }
      };
      box.append(rv);
    }
    container.append(box);
  }
}

gid("btnOpenInlineReview").onclick = async () => {
  if (!currentRun) return;
  const wrap = gid("inlineReviewWrap");
  wrap.classList.remove("hidden");
  await loadReviewInto(currentRun, gid("inlineReviewBody"));
  wrap.scrollIntoView({behavior:"smooth",block:"nearest"});
};
gid("btnCloseInlineReview").onclick = () => gid("inlineReviewWrap").classList.add("hidden");

function arrayBufferToBase64(buf){
  const bytes = new Uint8Array(buf);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize){
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

let quitArmedTimer = null;
gid("btnQuitApp").onclick = async () => {
  const btn = gid("btnQuitApp");
  if (!btn.dataset.armed){
    btn.dataset.armed = "1";
    btn.textContent = "Confirm Quit?";
    quitArmedTimer = setTimeout(() => { delete btn.dataset.armed; btn.textContent = "Quit"; }, 4000);
    return;
  }
  if (quitArmedTimer) clearTimeout(quitArmedTimer);
  btn.disabled = true;
  try {
    await api("/api/shutdown",{method:"POST"});
    document.body.textContent = "";
    const wrap = el("main",{style:"max-width:560px;margin:64px auto;padding:0 16px"});
    const card = el("div",{class:"card",style:"text-align:center;padding:28px"});
    card.append(
      el("h2",{style:"margin:0 0 8px"},"Company Intel stopped safely"),
      el("p",{class:"muted",style:"margin:0"},"The local server on this computer has shut down. You can close this window.")
    );
    wrap.append(card);
    document.body.append(wrap);
  } catch(e){
    btn.disabled = false;
    delete btn.dataset.armed;
    btn.textContent = "Quit";
    setMsg(e.message,"err");
  }
};

function markListReady(ready){
  gid("btnStartCsv").className = ready ? "ok" : "sec";
  gid("btnMessySample").className = ready ? "sec" : "ok";
}
gid("csvInput").addEventListener("input", () => markListReady(Boolean(gid("csvInput").value.trim())));

(function wireCsvDropzone(){
  const dz = gid("csvDropzone"), fi = gid("csvFileInput"), st = gid("csvFileStatus"), title = gid("csvDropTitle");
  if (!dz || !fi) return;
  const loadFile = file => {
    if (!file) return;
    if (file.size > 5 * 1024 * 1024){
      setMsg("File is larger than 5 MB. For huge batches, run `intel enrich` from the CLI.","warn");
      return;
    }
    const lowerName = (file.name || "").toLowerCase();
    if (lowerName.endsWith(".xls")){
      setMsg("Legacy .xls binary spreadsheets are not supported. Open it in Excel and Save As .xlsx or .csv, then drop it here.","warn");
      return;
    }
    const isXlsx = lowerName.endsWith(".xlsx");
    const reader = new FileReader();
    if (isXlsx){
      setMsg("Reading Excel workbook locally on this computer...");
      reader.onload = async () => {
        try {
          const b64 = arrayBufferToBase64(reader.result);
          const res = await api("/api/xlsx/convert",{method:"POST",json:{xlsx_base64:b64}});
          const sh = res.sheet;
          gid("csvInput").value = sh.csv_text;
          loadedFileName = file.name;
          dz.classList.add("loaded");
          markListReady(true);
          title.textContent = "Loaded: " + file.name + " (Sheet: " + sh.sheet_name + " · " + sh.row_count + " vendor" + (sh.row_count===1?"":"s") + ")";
          st.textContent = "Ready on this computer (not uploaded). Click 'Check Vendor List' below, or drop a different file.";
          setMsg("Loaded Excel workbook " + file.name + " (" + sh.row_count + " vendors from '" + sh.sheet_name + "'). Click 'Check Vendor List' to create your audit folder.","ok");
        } catch(e){
          dz.classList.remove("loaded");
          markListReady(false);
          setMsg("Could not read Excel file: " + e.message,"err");
        }
      };
      reader.readAsArrayBuffer(file);
      return;
    }
    reader.onload = () => {
      const text = String(reader.result || "");
      gid("csvInput").value = text;
      loadedFileName = file.name;
      const rows = countCsvDataRows(text);
      dz.classList.add("loaded");
      markListReady(true);
      title.textContent = "Loaded: " + file.name + (rows ? (" (" + rows + " vendor" + (rows===1?"":"s") + ")") : "");
      st.textContent = "Ready on this computer (not uploaded). Click 'Check Vendor List' below, or drop a different file.";
      setMsg("Loaded " + file.name + " locally. Click 'Check Vendor List' to create your audit folder.","ok");
    };
    reader.readAsText(file);
  };
  dz.onclick = () => fi.click();
  dz.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " "){ ev.preventDefault(); fi.click(); } });
  fi.addEventListener("change", () => loadFile(fi.files && fi.files[0]));
  dz.addEventListener("dragover", ev => { ev.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", ev => { ev.preventDefault(); dz.classList.remove("dragover"); loadFile(ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]); });
})();

gid("btnMessySample").onclick = async () => {
  const btn = gid("btnMessySample");
  btn.disabled = true;
  try {
    setMsg("Running 5-vendor messy sample list locally (no internet used)...");
    const d = await api("/api/sample-messy",{method:"POST"});
    currentRun = d.run.run_id;
    currentPage = 1;
    gid("inlineReviewWrap").classList.add("hidden");
    await loadRuns(false);
    await loadRows();
    setMsg("Sample check done! 2 vendors verified cleanly, 2 similar names flagged for review, and 1 missing filing marked clearly. Download your Audit Folder below.","ok");
    gid("resultsWrap").scrollIntoView({behavior:"smooth",block:"start"});
  } catch(e){ setMsg(e.message,"err"); }
  finally { btn.disabled = false; }
};

gid("btnDemo").onclick = async () => {
  try {
    setMsg("Running original synthetic demo locally...");
    const d = await api("/api/demo",{method:"POST"});
    currentRun = d.run.run_id;
    currentPage = 1;
    await loadRuns(false);
    await loadRows();
    setMsg("Original synthetic demo ready ("+d.run.run_id+").","ok");
  } catch(e){ setMsg(e.message,"err"); }
};

gid("btnPreviewCsv").onclick = async () => {
  const csv = gid("csvInput").value.trim();
  if (!csv){ setMsg("Drop a CSV file or paste CSV text first.","warn"); return; }
  const out = gid("importOut"), sum = gid("importSummary");
  out.classList.remove("hidden"); sum.classList.remove("hidden"); sum.textContent = "";
  try {
    const d = await api("/api/enrich/preview",{method:"POST",json:{csv_text:csv,map:gid("csvMap").value}});
    const p = d.preview;
    sum.className = "callout";
    sum.textContent = "Dry-run preview (0 network requests): "+p.total_rows+" rows · "+p.invalid_rows.length+" invalid · "+p.duplicate_input_rows+" duplicates · estimated "+p.estimated_requests_min+"-"+p.estimated_requests_max+" lookups.";
    out.textContent = JSON.stringify(p,null,2);
  } catch(e){ sum.className = "callout err"; sum.textContent = e.message; out.textContent = e.message; }
};

gid("btnStartCsv").onclick = async () => {
  const csv = gid("csvInput").value.trim();
  if (!csv){
    setMsg("Drop a CSV file above first, or click 'Try messy sample list (5 vendors)' to see how it works.","warn");
    return;
  }
  const btn = gid("btnStartCsv");
  btn.disabled = true;
  try {
    setMsg("Checking " + (loadedFileName || "your vendor list") + " locally...");
    const mr = gid("csvBudget").value !== "" ? Number(gid("csvBudget").value) : null;
    const d = await api("/api/enrich/start",{method:"POST",json:{csv_text:csv,map:gid("csvMap").value,max_requests:mr}});
    currentRun = d.run.run_id;
    currentPage = 1;
    gid("inlineReviewWrap").classList.add("hidden");
    await loadRuns(false);
    await loadRows();
    setMsg("Audit folder is ready! Download the ZIP folder or Excel workbook below.","ok");
    gid("resultsWrap").scrollIntoView({behavior:"smooth",block:"start"});
  } catch(e){ setMsg(e.message,"err"); }
  finally { btn.disabled = false; }
};

gid("btnRefreshRuns").onclick = () => loadRuns(false);
gid("btnFilterRows").onclick = () => { currentPage = 1; loadRows(); };
gid("btnClearFilters").onclick = () => { gid("filterQ").value=""; gid("filterState").value=""; currentPage=1; loadRows(); };
gid("filterQ").addEventListener("keydown", ev => { if (ev.key === "Enter"){ currentPage=1; loadRows(); } });
gid("filterState").addEventListener("change", () => { currentPage=1; loadRows(); });
gid("btnPrevPage").onclick = () => { if (currentPage>1){ currentPage--; loadRows(); } };
gid("btnNextPage").onclick = () => { const maxP = Math.max(1, Math.ceil(lastTotal / PAGE_SIZE)); if (currentPage < maxP){ currentPage++; loadRows(); } };

gid("btnLookup").onclick = async () => {
  const out = gid("lookupOut"), sum = gid("lookupSummary"); out.classList.remove("hidden"); sum.classList.remove("hidden"); sum.textContent = "";
  try {
    const d = await api("/api/lookup",{method:"POST",json:{name:gid("lkName").value,domain:gid("lkDomain").value,lei:gid("lkLei").value,cik:gid("lkCik").value,ticker:gid("lkTicker").value,country:gid("lkCountry").value}});
    const r = d.record;
    sum.append(badge(r.identity_state), " ", el("span",{class:"muted"},r.summary));
    out.textContent = JSON.stringify(r,null,2);
  } catch(e){ sum.textContent = ""; out.textContent = e.message; }
};

gid("btnRunDiff").onclick = async () => {
  const out = gid("diffOut"), sum = gid("diffSummary"); out.classList.remove("hidden"); sum.classList.remove("hidden"); sum.textContent = "";
  try {
    const d = await api("/api/diff?old="+encodeURIComponent(gid("diffOld").value)+"&new="+encodeURIComponent(gid("diffNew").value));
    const df = d.diff;
    sum.append(el("div",null,"Needs attention: "+df.counts.needs_attention+" · identity changed: "+df.counts.identity_changed+" · unchanged: "+df.counts.unchanged));
    out.textContent = JSON.stringify(df,null,2);
  } catch(e){ sum.textContent = ""; out.textContent = e.message; }
};
gid("btnJobHist").onclick = async () => {
  const out = gid("diffOut"), sum = gid("diffSummary"); out.classList.remove("hidden"); sum.classList.remove("hidden"); sum.textContent = "";
  try {
    const d = await api("/api/history/jobs?old="+encodeURIComponent(gid("diffOld").value)+"&new="+encodeURIComponent(gid("diffNew").value)+"&row_id="+encodeURIComponent(gid("histRowId").value));
    sum.append(el("div",null,"Job history: "+d.history.status+" · "+d.history.note));
    out.textContent = JSON.stringify(d.history,null,2);
  } catch(e){ sum.textContent = ""; out.textContent = e.message; }
};

loadStatus().then(() => loadRuns(true)).catch(e => setMsg(e.message,"err"));
</script>
</body>
</html>"##.to_string()
}
