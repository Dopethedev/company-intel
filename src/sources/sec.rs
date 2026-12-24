use crate::config::{DEFAULT_LEGAL_TTL_SECS, SEC_MAX_RPS_HARD_CAP};
use crate::error::Result;
use crate::model::{Candidate, Evidence, Freshness, RetrievalMode, SourceReport, SubjectKind};
use crate::normalize::normalize_cik;
use crate::scheduler::{FetchSpec, Scheduler};
use crate::sources::{SourceDescriptor, make_candidate_id, make_evidence_id};
use crate::store::datasets::SecTickerRow;
use chrono::Utc;
use serde_json::Value;

pub const SOURCE_ID: &str = "sec-edgar";
pub const SUBMISSIONS_BASE: &str = "https://data.sec.gov/submissions";
pub const COMPANY_FACTS_BASE: &str = "https://data.sec.gov/api/xbrl/companyfacts";
pub const TICKERS_URL: &str = "https://www.sec.gov/files/company_tickers_exchange.json";

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "SEC EDGAR Submissions API",
        docs_url: "https://www.sec.gov/search-filings/edgar-application-programming-interfaces",
        verified_date: "2026-12-22",
        auth_required: false,
        prerequisites: "Real contact User-Agent required for live calls (set INTEL_SEC_USER_AGENT='AppName real@domain.com'). Local fixtures work without contact.",
        supported_identifiers: &["cik", "ticker"],
        supported_fields: &[
            "cik",
            "filer_name",
            "tickers",
            "exchanges",
            "sic",
            "latest_filing",
            "website",
        ],
        quota_scope: "10 req/s user-wide aggregate across all machines (local ceiling <= 8 req/s; default 2 req/s)",
        reuse_note: "Public domain US government filings; follow SEC fair access policy",
        default_ttl_secs: DEFAULT_LEGAL_TTL_SECS,
    }
}

pub async fn lookup_by_cik(
    scheduler: &Scheduler,
    cik_raw: &str,
) -> (Option<Candidate>, SourceReport) {
    let Some(cik) = normalize_cik(cik_raw) else {
        return (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "invalid_input",
                format!("'{cik_raw}' is not a valid SEC CIK"),
                None,
                None,
            ),
        );
    };

    // Never invent an SEC contact for live calls. Local replay/fixtures work without one.
    let ua = if scheduler.is_synthetic() || scheduler.config.offline {
        scheduler
            .config
            .sec_user_agent
            .clone()
            .unwrap_or_else(|| scheduler.config.user_agent.clone())
    } else {
        match &scheduler.config.sec_user_agent {
            Some(configured) => configured.clone(),
            None => {
                return (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "prerequisite_missing",
                        "SEC EDGAR requires a real contact User-Agent. Set INTEL_SEC_USER_AGENT='YourApp you@real-domain.com' (or use --offline with local fixtures).",
                        None,
                        None,
                    ),
                );
            }
        }
    };

    let url = format!("{SUBMISSIONS_BASE}/CIK{cik}.json");
    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: url.clone(),
        accept: "application/json".to_string(),
        scope: "public".to_string(),
        user_agent: ua,
        ttl_secs: scheduler.config.legal_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes,
        default_rps: scheduler.config.sec_max_rps.min(SEC_MAX_RPS_HARD_CAP),
        max_rps: SEC_MAX_RPS_HARD_CAP,
        allow_negative_cache: true,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 404 || res.status_code == 410 => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "not_found",
                format!("CIK {cik} not found in SEC EDGAR"),
                Some(res.freshness),
                Some(res.retrieval_mode),
            ),
        ),
        Ok(res) if res.status_code == 200 => {
            let parsed: Result<Value> = serde_json::from_slice(&res.body).map_err(Into::into);
            match parsed {
                Ok(val) => match parse_submissions(
                    &val,
                    &cik,
                    &url,
                    &res.body_sha256,
                    res.fetched_at,
                    res.retrieval_mode,
                    res.freshness,
                    res.content_retained,
                ) {
                    Ok(cand) => (
                        Some(cand),
                        SourceReport::ok(
                            SOURCE_ID,
                            "ok",
                            format!("fetched SEC submissions for CIK {cik}"),
                            Some(res.freshness),
                            Some(res.retrieval_mode),
                        ),
                    ),
                    Err((status, detail)) => (
                        None,
                        SourceReport::ok(SOURCE_ID, status, detail, None, Some(res.retrieval_mode)),
                    ),
                },
                Err(e) => (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "malformed",
                        format!("invalid SEC JSON: {e}"),
                        None,
                        Some(res.retrieval_mode),
                    ),
                ),
            }
        }
        Ok(res) => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "unavailable",
                format!("unexpected HTTP {} from SEC submissions", res.status_code),
                None,
                Some(res.retrieval_mode),
            ),
        ),
        Err(e) => (None, SourceReport::from_error(SOURCE_ID, &e)),
    }
}

/// Fetch and strictly parse optional SEC EDGAR XBRL Company Facts (`companyfacts/CIK##########.json`).
/// Shares the exact same `sec-edgar` provider ID, rate budget (<= 8 req/s), cross-process lock,
/// SQLite HTTP cache, hard `--offline` boundary, and real `INTEL_SEC_USER_AGENT` prerequisite.
pub async fn lookup_company_facts(
    scheduler: &Scheduler,
    cik_raw: &str,
) -> (
    Option<crate::financials::CompanyFinancialSummary>,
    SourceReport,
) {
    let Some(cik) = normalize_cik(cik_raw) else {
        return (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "invalid_input",
                format!("'{cik_raw}' is not a valid SEC CIK"),
                None,
                None,
            ),
        );
    };

    let ua = if scheduler.is_synthetic() || scheduler.config.offline {
        scheduler
            .config
            .sec_user_agent
            .clone()
            .unwrap_or_else(|| scheduler.config.user_agent.clone())
    } else {
        match &scheduler.config.sec_user_agent {
            Some(configured) => configured.clone(),
            None => {
                return (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "prerequisite_missing",
                        "SEC EDGAR requires a real contact User-Agent. Set INTEL_SEC_USER_AGENT='YourApp you@real-domain.com' (or use --offline/--from with local fixtures).",
                        None,
                        None,
                    ),
                );
            }
        }
    };

    let url = format!("{COMPANY_FACTS_BASE}/CIK{cik}.json");
    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: url.clone(),
        accept: "application/json".to_string(),
        scope: "public".to_string(),
        user_agent: ua,
        ttl_secs: scheduler.config.legal_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes,
        default_rps: scheduler.config.sec_max_rps.min(SEC_MAX_RPS_HARD_CAP),
        max_rps: SEC_MAX_RPS_HARD_CAP,
        allow_negative_cache: true,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 404 || res.status_code == 410 => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "not_found",
                format!("SEC companyfacts for CIK {cik} not found"),
                Some(res.freshness),
                Some(res.retrieval_mode),
            ),
        ),
        Ok(res) if res.status_code == 200 => {
            match crate::financials::parse_sec_company_facts(&cik, &res.body) {
                Ok(summary) => (
                    Some(summary),
                    SourceReport::ok(
                        SOURCE_ID,
                        "ok",
                        format!("fetched SEC companyfacts for CIK {cik}"),
                        Some(res.freshness),
                        Some(res.retrieval_mode),
                    ),
                ),
                Err(e) => (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "malformed_or_mismatch",
                        e.to_string(),
                        None,
                        Some(res.retrieval_mode),
                    ),
                ),
            }
        }
        Ok(res) => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "unavailable",
                format!("unexpected HTTP {} from SEC companyfacts", res.status_code),
                None,
                Some(res.retrieval_mode),
            ),
        ),
        Err(e) => (None, SourceReport::from_error(SOURCE_ID, &e)),
    }
}

/// Summary counters returned when validating and normalizing a local `company_tickers_exchange.json` snapshot.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TickerImportStats {
    pub total_rows: usize,
    pub accepted_rows: usize,
    pub skipped_invalid_rows: usize,
    pub exact_duplicate_rows: usize,
    pub disputed_symbol_groups: usize,
    pub distinct_ciks: usize,
    pub warnings: Vec<String>,
}

/// Parse official `company_tickers_exchange.json` columnar format (`fields` + `data`).
pub fn parse_company_tickers_exchange(raw: &[u8], version: &str) -> Result<Vec<SecTickerRow>> {
    let (rows, _stats) = parse_company_tickers_exchange_detailed(raw, version)?;
    Ok(rows)
}

/// Strictly parse and validate `company_tickers_exchange.json`, reporting accepted, skipped,
/// exact-duplicate, and shared-symbol counts while rejecting empty snapshots, invalid or duplicate
/// headers, conflicting `(cik, ticker)` entries, and zero usable rows.
pub fn parse_company_tickers_exchange_detailed(
    raw: &[u8],
    version: &str,
) -> Result<(Vec<SecTickerRow>, TickerImportStats)> {
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let val: Value = serde_json::from_slice(slice)
        .map_err(|e| crate::error::IntelError::Dataset(format!("invalid SEC ticker JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(crate::error::IntelError::Dataset(
            "SEC ticker file must be a JSON object with 'fields' and 'data'".into(),
        ));
    };
    let fields = obj
        .get("fields")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            crate::error::IntelError::Dataset("SEC ticker file missing 'fields' array".into())
        })?;
    let data = obj.get("data").and_then(|v| v.as_array()).ok_or_else(|| {
        crate::error::IntelError::Dataset("SEC ticker file missing 'data' array".into())
    })?;
    if fields.is_empty() {
        return Err(crate::error::IntelError::Dataset(
            "SEC ticker file has empty 'fields' header list".into(),
        ));
    }

    let mut header_pos: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (idx, f) in fields.iter().enumerate() {
        let Some(name_raw) = f.as_str() else {
            return Err(crate::error::IntelError::Dataset(format!(
                "SEC ticker file has non-string header at index {idx}"
            )));
        };
        let norm = name_raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(crate::error::IntelError::Dataset(format!(
                "SEC ticker file has blank header at index {idx}"
            )));
        }
        if let Some(prev) = header_pos.insert(norm.clone(), idx) {
            return Err(crate::error::IntelError::Dataset(format!(
                "SEC ticker file has ambiguous duplicate header '{norm}' at indices {prev} and {idx}"
            )));
        }
    }

    let cik_i = *header_pos.get("cik").ok_or_else(|| {
        crate::error::IntelError::Dataset("SEC ticker file missing required 'cik' header".into())
    })?;
    let name_i = *header_pos.get("name").ok_or_else(|| {
        crate::error::IntelError::Dataset("SEC ticker file missing required 'name' header".into())
    })?;
    let ticker_i = *header_pos.get("ticker").ok_or_else(|| {
        crate::error::IntelError::Dataset("SEC ticker file missing required 'ticker' header".into())
    })?;
    let exchange_i = header_pos.get("exchange").copied();

    if data.is_empty() {
        return Err(crate::error::IntelError::Dataset(
            "SEC ticker snapshot contains 0 data rows; refusing to replace active snapshot".into(),
        ));
    }

    let mut stats = TickerImportStats {
        total_rows: data.len(),
        ..Default::default()
    };
    let mut out = Vec::with_capacity(data.len());
    let mut seen_by_pk: std::collections::BTreeMap<(String, String), (String, Option<String>)> =
        std::collections::BTreeMap::new();
    let mut ciks_by_ticker: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    let mut distinct_ciks: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for (row_idx, row) in data.iter().enumerate() {
        let Some(arr) = row.as_array() else {
            stats.skipped_invalid_rows += 1;
            continue;
        };
        let cik_raw = match arr.get(cik_i) {
            Some(Value::Number(n)) => match n.as_u64() {
                Some(u) => u.to_string(),
                None => {
                    stats.skipped_invalid_rows += 1;
                    continue;
                }
            },
            Some(Value::String(s)) => s.clone(),
            _ => {
                stats.skipped_invalid_rows += 1;
                continue;
            }
        };
        let Some(cik) = normalize_cik(&cik_raw) else {
            stats.skipped_invalid_rows += 1;
            continue;
        };
        let Some(name_raw) = arr.get(name_i).and_then(|v| v.as_str()) else {
            stats.skipped_invalid_rows += 1;
            continue;
        };
        let name = name_raw.trim();
        if name.is_empty() {
            stats.skipped_invalid_rows += 1;
            continue;
        }
        let Some(ticker_raw) = arr.get(ticker_i).and_then(|v| v.as_str()) else {
            stats.skipped_invalid_rows += 1;
            continue;
        };
        let Some(ticker) = crate::normalize::normalize_ticker(ticker_raw) else {
            stats.skipped_invalid_rows += 1;
            continue;
        };
        let exchange = match exchange_i.and_then(|i| arr.get(i)) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            Some(_) => {
                stats.skipped_invalid_rows += 1;
                continue;
            }
        };

        let pk = (cik.clone(), ticker.clone());
        if let Some((prev_name, prev_exch)) = seen_by_pk.get(&pk) {
            let same_name = prev_name.eq_ignore_ascii_case(name);
            let same_exch = match (prev_exch.as_deref(), exchange.as_deref()) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            };
            if same_name && same_exch {
                stats.exact_duplicate_rows += 1;
                continue;
            }
            return Err(crate::error::IntelError::Dataset(format!(
                "SEC ticker snapshot has conflicting rows for (CIK {cik}, ticker '{ticker}') near row {}: ('{}', {:?}) vs ('{name}', {:?}); refusing to replace active snapshot",
                row_idx + 1,
                prev_name,
                prev_exch,
                exchange
            )));
        }
        seen_by_pk.insert(pk, (name.to_string(), exchange.clone()));
        ciks_by_ticker
            .entry(ticker.clone())
            .or_default()
            .insert(cik.clone());
        distinct_ciks.insert(cik.clone());
        out.push(SecTickerRow {
            dataset_version: version.to_string(),
            cik,
            ticker,
            name: name.to_string(),
            exchange,
        });
    }

    if out.is_empty() {
        return Err(crate::error::IntelError::Dataset(format!(
            "SEC ticker snapshot contains 0 usable rows ({} skipped invalid out of {}); refusing to replace active snapshot",
            stats.skipped_invalid_rows, stats.total_rows
        )));
    }
    stats.accepted_rows = out.len();
    stats.distinct_ciks = distinct_ciks.len();
    stats.disputed_symbol_groups = ciks_by_ticker.values().filter(|s| s.len() > 1).count();
    if stats.skipped_invalid_rows > 0 {
        stats.warnings.push(format!(
            "Skipped {} invalid/malformed row(s) during SEC ticker validation.",
            stats.skipped_invalid_rows
        ));
    }
    if stats.exact_duplicate_rows > 0 {
        stats.warnings.push(format!(
            "Collapsed {} exact duplicate row(s).",
            stats.exact_duplicate_rows
        ));
    }
    if stats.disputed_symbol_groups > 0 {
        stats.warnings.push(format!(
            "Preserved {} shared symbol(s) mapping to multiple distinct CIKs; lookups will abstain instead of auto-picking.",
            stats.disputed_symbol_groups
        ));
    }
    Ok((out, stats))
}

/// Validate that a decoded SEC submissions JSON payload describes the expected issuer CIK
/// independently of the query string before extracting any evidence fields.
pub fn validate_submissions_cik(
    val: &Value,
    expected_cik_padded: &str,
    record_url: &str,
) -> std::result::Result<String, (&'static str, String)> {
    let Some(obj) = val.as_object() else {
        return Err((
            "malformed",
            format!("SEC submissions payload at {record_url} is not a JSON object"),
        ));
    };
    let Some(raw_cik_val) = obj.get("cik") else {
        return Err((
            "malformed",
            format!(
                "SEC submissions payload at {record_url} is missing required 'cik' field (requested {expected_cik_padded})"
            ),
        ));
    };
    let raw_cik = match raw_cik_val {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                return Err((
                    "malformed",
                    format!(
                        "SEC submissions payload at {record_url} has invalid numeric 'cik' (expected non-negative integer)"
                    ),
                ));
            }
        }
        _ => {
            return Err((
                "malformed",
                format!(
                    "SEC submissions payload at {record_url} has invalid 'cik' type (expected digit string or integer)"
                ),
            ));
        }
    };
    let Some(actual_cik) = normalize_cik(&raw_cik) else {
        let bounded: String = raw_cik.chars().take(40).collect();
        return Err((
            "malformed",
            format!(
                "SEC submissions payload at {record_url} has malformed 'cik' value '{bounded}' (requested {expected_cik_padded})"
            ),
        ));
    };
    if actual_cik != expected_cik_padded {
        return Err((
            "issuer_mismatch",
            format!(
                "SEC submissions issuer mismatch at {record_url}: requested CIK {expected_cik_padded}, payload belongs to CIK {actual_cik} (quarantined)"
            ),
        ));
    }
    Ok(actual_cik)
}

#[allow(clippy::too_many_arguments)]
pub fn parse_submissions(
    val: &Value,
    expected_cik_padded: &str,
    record_url: &str,
    body_sha256: &str,
    observed_at: chrono::DateTime<Utc>,
    retrieval_mode: RetrievalMode,
    freshness: Freshness,
    content_retained: bool,
) -> std::result::Result<Candidate, (&'static str, String)> {
    let actual_cik = validate_submissions_cik(val, expected_cik_padded, record_url)?;
    let cik_padded = actual_cik.as_str();

    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let state_of_inc = val
        .get("stateOfIncorporation")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("US-{s}"));
    let tickers: Vec<String> = val
        .get("tickers")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    let exchanges: Vec<String> = val
        .get("exchanges")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    let website = val
        .get("website")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let sic = val
        .get("sic")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let city = val
        .pointer("/addresses/business/city")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    // Find latest valid filing by parsed calendar date (never depends on array order).
    let latest_filing = extract_latest_filing(val, cik_padded);

    let candidate_id = make_candidate_id(SOURCE_ID, "CIK", cik_padded);
    let digest_short = &body_sha256[..body_sha256.len().min(12)];
    let mut fields = Vec::new();

    let mut add_ev = |field: &str, v: Value, loc: &str, reason: &str, eff: Option<String>| {
        fields.push(Evidence {
            evidence_id: make_evidence_id(&candidate_id, field, SOURCE_ID, record_url),
            subject_id: candidate_id.clone(),
            subject_kind: SubjectKind::SecuritiesFiler,
            field_name: field.to_string(),
            value: v,
            source_name: SOURCE_ID.to_string(),
            record_ref: record_url.to_string(),
            locator: loc.to_string(),
            observed_at,
            effective_date: eff,
            dataset_or_digest: Some(format!("sha256:{digest_short}")),
            retrieval_mode,
            freshness,
            selection_reason: reason.to_string(),
            excerpt: None,
            rule_version: None,
            input_evidence_ids: Vec::new(),
            content_retained,
        });
    };

    add_ev(
        "cik",
        Value::String(actual_cik.clone()),
        "/cik",
        "authoritative SEC Central Index Key (10-digit string, verified against response payload)",
        None,
    );
    if let Some(n) = &name {
        add_ev(
            "filer_name",
            Value::String(n.clone()),
            "/name",
            "SEC EDGAR conformed filer name (crosswalk required before assuming legal-entity equality)",
            None,
        );
    }
    if !tickers.is_empty() {
        add_ev(
            "tickers",
            serde_json::json!(tickers),
            "/tickers",
            "SEC filer ticker symbols",
            None,
        );
    }
    if !exchanges.is_empty() {
        add_ev(
            "exchanges",
            serde_json::json!(exchanges),
            "/exchanges",
            "SEC listed exchanges",
            None,
        );
    }
    if let Some(s) = &sic {
        add_ev(
            "sic",
            Value::String(s.clone()),
            "/sic",
            "SEC Standard Industrial Classification code",
            None,
        );
    }
    if let Some(w) = &website {
        add_ev(
            "website",
            Value::String(w.clone()),
            "/website",
            "SEC filer reported website",
            None,
        );
    }
    if let Some(lf) = &latest_filing {
        let skipped_note = if lf.skipped_invalid > 0 {
            format!(
                " ({} invalid/incomplete filing entry skipped)",
                lf.skipped_invalid
            )
        } else {
            String::new()
        };
        let scope_note = if lf.is_preferred_scope {
            "most recent valid filing among supported form types (10-K/10-Q/20-F/8-K/S-1 and /A amendments) by filing date"
        } else {
            "most recent valid filing by filing date (no supported core form present)"
        };
        add_ev(
            "latest_filing",
            serde_json::json!({
                "form": lf.form,
                "filing_date": lf.filing_date,
                "accession_number": lf.accession,
                "url": lf.url,
            }),
            &format!("/filings/recent[index={}]", lf.source_index),
            &format!(
                "{scope_note}; same-date ties favor amendments then higher accession number; single entry only, not full history{skipped_note}"
            ),
            Some(lf.filing_date.clone()),
        );
    }

    Ok(Candidate {
        candidate_id,
        subject_kind: SubjectKind::SecuritiesFiler,
        source_name: SOURCE_ID.to_string(),
        display_name: name.clone().unwrap_or_else(|| format!("CIK {actual_cik}")),
        legal_name: name,
        jurisdiction: state_of_inc,
        country: Some("US".to_string()),
        city,
        lei: None,
        cik: Some(actual_cik.clone()),
        registry: Some("US-SEC".to_string()),
        registry_number: Some(actual_cik),
        company_status: None,
        lei_registration_status: None,
        record_ref: Some(record_url.to_string()),
        effective_date: latest_filing.map(|lf| lf.filing_date),
        dataset_or_digest: Some(format!("sha256:{digest_short}")),
        retrieval_mode,
        freshness,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields,
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    })
}

struct SelectedFiling {
    form: String,
    filing_date: String,
    accession: String,
    url: String,
    source_index: usize,
    is_preferred_scope: bool,
    skipped_invalid: usize,
}

fn parse_strict_iso_ymd(raw: &str) -> Option<chrono::NaiveDate> {
    let s = raw.trim();
    if s.len() != 10 {
        return None;
    }
    let d = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    if d.format("%Y-%m-%d").to_string() == s {
        Some(d)
    } else {
        None
    }
}

fn extract_latest_filing(val: &Value, cik_padded: &str) -> Option<SelectedFiling> {
    let recent = val.pointer("/filings/recent")?;
    let forms = recent.get("form")?.as_array()?;
    let dates = recent.get("filingDate")?.as_array()?;
    let accs = recent.get("accessionNumber")?.as_array()?;
    let docs = match recent.get("primaryDocument") {
        Some(Value::Array(a)) => {
            if a.len() != forms.len() {
                // Parallel arrays misaligned — withhold rather than pairing wrong document.
                return None;
            }
            Some(a)
        }
        Some(Value::Null) | None => None,
        Some(_) => return None,
    };
    if forms.len() != dates.len() || forms.len() != accs.len() {
        // Parallel arrays misaligned — withhold rather than pairing wrong form/date/accession.
        return None;
    }

    let preferred = [
        "10-K", "10-K/A", "10-Q", "10-Q/A", "20-F", "20-F/A", "8-K", "8-K/A", "S-1", "S-1/A",
    ];
    let cik_num = cik_padded.trim_start_matches('0');
    let cik_num = if cik_num.is_empty() { "0" } else { cik_num };

    #[derive(Clone)]
    struct FilingCand {
        rank: (chrono::NaiveDate, bool, String, String),
        idx: usize,
        form: String,
        date_iso: String,
        acc: String,
        url: String,
    }

    let mut skipped_invalid = 0usize;
    let mut best_preferred: Option<FilingCand> = None;
    let mut best_any: Option<FilingCand> = None;

    for i in 0..forms.len() {
        let (Some(form_raw), Some(date_raw), Some(acc_raw)) =
            (forms[i].as_str(), dates[i].as_str(), accs[i].as_str())
        else {
            skipped_invalid += 1;
            continue;
        };
        let form = form_raw.trim();
        let date_str = date_raw.trim();
        let acc = acc_raw.trim();
        if form.is_empty() || acc.is_empty() {
            skipped_invalid += 1;
            continue;
        }
        let Some(parsed_date) = parse_strict_iso_ymd(date_str) else {
            skipped_invalid += 1;
            continue;
        };
        let doc = docs
            .and_then(|d| d[i].as_str())
            .map(str::trim)
            .unwrap_or("");
        let acc_nodash = acc.replace('-', "");
        let url = if doc.is_empty() {
            format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/")
        } else {
            format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{doc}")
        };
        let form_upper = form.to_ascii_uppercase();
        let is_amendment = form_upper.ends_with("/A");
        let candidate = FilingCand {
            rank: (
                parsed_date,
                is_amendment,
                acc.to_string(),
                form_upper.clone(),
            ),
            idx: i,
            form: form.to_string(),
            date_iso: parsed_date.format("%Y-%m-%d").to_string(),
            acc: acc.to_string(),
            url,
        };
        if preferred.contains(&form_upper.as_str())
            && best_preferred
                .as_ref()
                .is_none_or(|b| candidate.rank > b.rank)
        {
            best_preferred = Some(candidate.clone());
        }
        if best_any.as_ref().is_none_or(|b| candidate.rank > b.rank) {
            best_any = Some(candidate);
        }
    }

    let (is_preferred_scope, winner) = match best_preferred {
        Some(w) => (true, w),
        None => (false, best_any?),
    };
    Some(SelectedFiling {
        form: winner.form,
        filing_date: winner.date_iso,
        accession: winner.acc,
        url: winner.url,
        source_index: winner.idx,
        is_preferred_scope,
        skipped_invalid,
    })
}
