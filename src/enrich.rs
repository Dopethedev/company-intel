use crate::config::{RECORD_SCHEMA_VERSION, RESOLVER_VERSION};
use crate::error::{IntelError, Result};
use crate::model::{
    BundleEnvelope, DeferredDiagnostics, Evidence, IntelRecord, LookupInput, PauseReason,
    RetrievalMode, SourceReport, SubjectKind,
};
use crate::pipeline::{LookupOptions, run_lookup};
use crate::render::val_to_plain;
use crate::scheduler::Scheduler;
use crate::security::{csv_formula_safe, encode_row_key};
use crate::store::Store;
use crate::store::ledger::{RunCounts, RunMetadata, all_rows_page_conn, query_run_counts_conn};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use uuid::Uuid;

/// Version of the JSONL row envelope & manifest completion contract (independent of record schema).
pub const ENVELOPE_VERSION: &str = "2.0.0";

const LEDGER_PAGE_SIZE: usize = 128;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ColumnMapping {
    pub name: Option<String>,
    pub domain: Option<String>,
    pub country: Option<String>,
    pub registry: Option<String>,
    pub number: Option<String>,
    pub lei: Option<String>,
    pub cik: Option<String>,
    pub ticker: Option<String>,
    pub job_board_url: Option<String>,
    pub row_id: Option<String>,
}

impl ColumnMapping {
    /// Parse `--map "name=Company,domain=Website,country=Country"`.
    pub fn parse_spec(spec: &str) -> Result<Self> {
        let mut m = Self::default();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(IntelError::InvalidInput(format!(
                    "invalid --map entry '{trimmed}' (expected field=HeaderName)"
                )));
            };
            let val = v.trim().to_string();
            match k.trim().to_ascii_lowercase().as_str() {
                "name" | "company" => m.name = Some(val),
                "domain" | "website" | "url" => m.domain = Some(val),
                "country" => m.country = Some(val),
                "registry" => m.registry = Some(val),
                "number" | "reg_number" | "company_number" => m.number = Some(val),
                "lei" => m.lei = Some(val),
                "cik" => m.cik = Some(val),
                "ticker" | "symbol" => m.ticker = Some(val),
                "job_board_url" | "board_url" | "careers" => m.job_board_url = Some(val),
                "row_id" | "id" => m.row_id = Some(val),
                other => {
                    return Err(IntelError::InvalidInput(format!(
                        "unknown --map key '{other}'"
                    )));
                }
            }
        }
        Ok(m)
    }

    /// Infer unambiguous column mapping from headers, failing loudly if ambiguous.
    pub fn infer_from_headers(headers: &[String], explicit: &Self) -> Result<Self> {
        let mut out = explicit.clone();
        let find_unique = |candidates: &[&str], label: &str| -> Result<Option<String>> {
            let matches: Vec<&String> = headers
                .iter()
                .filter(|h| {
                    let norm = h.trim().to_ascii_lowercase().replace(['-', ' '], "_");
                    candidates.iter().any(|c| norm == *c)
                })
                .collect();
            if matches.len() > 1 {
                return Err(IntelError::InvalidInput(format!(
                    "ambiguous CSV headers for '{label}': {:?}. Supply --map explicitly.",
                    matches
                )));
            }
            Ok(matches.first().map(|s| (*s).clone()))
        };

        if out.name.is_none() {
            out.name = find_unique(
                &[
                    "name",
                    "company",
                    "company_name",
                    "legal_name",
                    "organization",
                ],
                "name",
            )?;
        }
        if out.domain.is_none() {
            out.domain = find_unique(&["domain", "website", "url", "web", "site"], "domain")?;
        }
        if out.country.is_none() {
            out.country = find_unique(&["country", "country_code", "jurisdiction"], "country")?;
        }
        if out.registry.is_none() {
            out.registry = find_unique(&["registry", "register"], "registry")?;
        }
        if out.number.is_none() {
            out.number = find_unique(
                &[
                    "number",
                    "company_number",
                    "registration_number",
                    "reg_number",
                ],
                "number",
            )?;
        }
        if out.lei.is_none() {
            out.lei = find_unique(&["lei"], "lei")?;
        }
        if out.cik.is_none() {
            out.cik = find_unique(&["cik"], "cik")?;
        }
        if out.ticker.is_none() {
            out.ticker = find_unique(&["ticker", "symbol"], "ticker")?;
        }
        if out.job_board_url.is_none() {
            out.job_board_url =
                find_unique(&["job_board_url", "board_url", "ats_url"], "job_board_url")?;
        }
        if out.row_id.is_none() {
            out.row_id = find_unique(&["row_id", "id"], "row_id")?;
        }

        for (field, col_opt) in [
            ("name", &out.name),
            ("domain", &out.domain),
            ("country", &out.country),
            ("registry", &out.registry),
            ("number", &out.number),
            ("lei", &out.lei),
            ("cik", &out.cik),
            ("ticker", &out.ticker),
            ("job_board_url", &out.job_board_url),
            ("row_id", &out.row_id),
        ] {
            if let Some(col) = col_opt {
                if !headers.iter().any(|h| h == col) {
                    return Err(IntelError::InvalidInput(format!(
                        "mapped column '{col}' for field '{field}' not found in CSV headers {headers:?}"
                    )));
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatasetPin {
    pub version: String,
    pub sha256: Option<String>,
    pub namespace: String,
    pub origin_kind: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct InputQualitySummary {
    pub bom_detected: bool,
    pub output_column_prefix: String,
    pub repeated_row_ids: u64,
    pub empty_identifier_rows: u64,
    pub embedded_newline_rows: u64,
    pub formula_like_cells: u64,
    pub numeric_coercion_warnings: u64,
    pub invalid_domains_sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunReport {
    pub input_path: String,
    pub total_rows: u64,
    pub invalid_rows: Vec<String>,
    pub duplicate_input_rows: u64,
    pub headers: Vec<String>,
    pub mapping: ColumnMapping,
    pub unique_domains: u64,
    pub unique_names: u64,
    pub unique_tickers: u64,
    pub ticker_rows: u64,
    pub ticker_unmatched_count: u64,
    pub ticker_ambiguous_count: u64,
    pub ticker_mapped_ciks: u64,
    pub offline: bool,
    pub dataset_namespace: String,
    pub enabled_sources: Option<Vec<String>>,
    pub local_datasets_used: Vec<String>,
    pub destination_services: Vec<String>,
    pub fields_transmitted: Vec<String>,
    pub missing_prerequisites: Vec<String>,
    pub input_warnings: Vec<String>,
    pub input_quality: InputQualitySummary,
    pub estimated_requests_min: u64,
    pub estimated_requests_max: u64,
    pub potential_cold_requests_min: u64,
    pub potential_cold_requests_max: u64,
    pub assumptions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrichRunResult {
    pub run_id: String,
    pub status: String,
    pub total_rows: u64,
    pub completed_rows: u64,
    pub pending_rows: u64,
    pub deferred_rows: u64,
    pub verified_rows: u64,
    pub review_rows: u64,
    pub conflict_rows: u64,
    pub unresolved_rows: u64,
    /// Cumulative outbound requests used across the entire run (all invocations).
    pub requests_used: u64,
    /// Outbound requests consumed during THIS invocation only.
    pub requests_this_invocation: u64,
    pub output_csv: Option<String>,
    pub evidence_jsonl: Option<String>,
    pub manifest_json: Option<String>,
    pub output_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOptionsSnapshot {
    pub requested_fields: Vec<String>,
    pub enabled_sources: Option<Vec<String>>,
    pub safe_csv: bool,
    pub mapping: ColumnMapping,
    /// Original CSV header order persisted so exports never alphabetize user columns.
    #[serde(default)]
    pub input_headers: Vec<String>,
    /// Persisted cache namespace (`live` or `replay:<fp>`) to block silent mode switches on resume.
    #[serde(default = "default_live_ns")]
    pub cache_namespace: String,
    #[serde(default)]
    pub is_synthetic: bool,
    /// Persisted dataset namespace (`normal` or `sample`); `None` indicates legacy pre-v6 run.
    #[serde(default)]
    pub dataset_namespace: Option<String>,
    /// Pinned active datasets at run start (`Some({})` means no datasets were enabled).
    #[serde(default)]
    pub dataset_pins: Option<BTreeMap<String, DatasetPin>>,
}

fn default_live_ns() -> String {
    "live".to_string()
}

pub type ParsedCsv = (
    Vec<String>,
    ColumnMapping,
    Vec<(u64, String, LookupInput)>,
    Vec<String>,
    String,
);

/// Strip an optional leading UTF-8 BOM so Excel-saved CSVs match header names cleanly.
pub fn bom_stripping_reader<R: Read>(inner: R) -> impl Read {
    HashingBomReader::new(inner)
}

/// Reader wrapper that hashes raw bytes incrementally and skips a leading UTF-8 BOM.
struct HashingBomReader<R: Read> {
    inner: R,
    hasher: Sha256,
    checked_bom: bool,
    bom_detected: bool,
    bom_buf: Vec<u8>,
}

impl<R: Read> HashingBomReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            checked_bom: false,
            bom_detected: false,
            bom_buf: Vec::new(),
        }
    }

    fn finish_hex(mut self) -> Result<String> {
        // Consume any trailing bytes for exact file digest.
        let mut sink = [0u8; 8192];
        loop {
            let n = self.inner.read(&mut sink)?;
            if n == 0 {
                break;
            }
            self.hasher.update(&sink[..n]);
        }
        Ok(hex::encode(self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingBomReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.checked_bom {
            self.checked_bom = true;
            let mut prefix = [0u8; 3];
            let mut read_n = 0;
            while read_n < 3 {
                let n = self.inner.read(&mut prefix[read_n..])?;
                if n == 0 {
                    break;
                }
                read_n += n;
            }
            self.hasher.update(&prefix[..read_n]);
            let start = if read_n == 3 && prefix == [0xEF, 0xBB, 0xBF] {
                self.bom_detected = true;
                3
            } else {
                0
            };
            self.bom_buf.extend_from_slice(&prefix[start..read_n]);
        }
        if !self.bom_buf.is_empty() {
            let take = buf.len().min(self.bom_buf.len());
            buf[..take].copy_from_slice(&self.bom_buf[..take]);
            self.bom_buf.drain(..take);
            return Ok(take);
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Streaming writer wrapper computing SHA-256 incrementally without buffering whole files in RAM.
struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(mut self) -> Result<(W, String)> {
        self.inner.flush()?;
        Ok((self.inner, hex::encode(self.hasher.finalize())))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stream-compute SHA-256 of any file using a fixed 64 KiB buffer.
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Validate CSV input headers before any run is created or dry-run completes.
/// Rejects blank/empty headers and duplicate headers with 1-based column positions so no cells can
/// be silently overwritten by a header-keyed map.
pub fn validate_input_headers(headers: &[String]) -> Result<()> {
    if headers.is_empty() {
        return Err(IntelError::InvalidInput("CSV file has no headers".into()));
    }
    let mut empty_positions: Vec<usize> = Vec::new();
    let mut positions: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, h) in headers.iter().enumerate() {
        let col_no = idx + 1;
        if h.trim().is_empty() {
            empty_positions.push(col_no);
        } else {
            positions.entry(h.as_str()).or_default().push(col_no);
        }
    }
    if !empty_positions.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "CSV contains empty header name(s) at 1-based column position(s) {empty_positions:?}; give every column a unique non-empty header before enriching"
        )));
    }
    for (name, cols) in positions {
        if cols.len() > 1 {
            return Err(IntelError::InvalidInput(format!(
                "duplicate CSV header '{name}' at 1-based column positions {cols:?}; rename duplicate columns before enriching so no values are silently lost"
            )));
        }
    }
    Ok(())
}

/// Assign a guaranteed-unique canonical `row_id`, even if suggested `__dup<N>` or `r<N>` values
/// already belong to another row earlier or later in the CSV.
fn assign_unique_row_id(
    raw_opt: Option<String>,
    logical_idx: u64,
    reserved_explicit: &HashSet<String>,
    used: &mut HashSet<String>,
) -> (String, bool) {
    match raw_opt {
        Some(raw) => {
            if used.insert(raw.clone()) {
                (raw, false)
            } else {
                let base = format!("{raw}__dup{logical_idx}");
                let mut cand = base.clone();
                let mut suffix = 1u64;
                while reserved_explicit.contains(&cand) || used.contains(&cand) {
                    cand = format!("{base}_{suffix}");
                    suffix += 1;
                }
                used.insert(cand.clone());
                (cand, true)
            }
        }
        None => {
            let base = format!("r{logical_idx}");
            let mut cand = base.clone();
            let mut suffix = 1u64;
            while reserved_explicit.contains(&cand) || used.contains(&cand) {
                cand = format!("{base}__gen{suffix}");
                suffix += 1;
            }
            used.insert(cand.clone());
            (cand, false)
        }
    }
}

/// Single authoritative list of enrichment column suffixes appended to output CSVs.
pub const ADDED_COLUMN_SUFFIXES: &[&str] = &[
    "row_id",
    "row_key",
    "identity_state",
    "retrieval_state",
    "legal_name",
    "lei",
    "cik",
    "registry_id",
    "jurisdiction",
    "company_status",
    "open_postings",
    "website_title",
    "candidate_set_fingerprint",
    "data_origin",
    "summary",
];

/// Stream CSV rows directly into SQLite while preserving original header order and computing SHA-256.
/// Pre-validates headers, records, and unique row IDs BEFORE creating any run row so a failed
/// import can never leave a phantom `running` job in the ledger.
#[allow(clippy::too_many_arguments)]
fn materialize_csv_or_xlsx(
    path: &Path,
) -> Result<(PathBuf, Option<NamedTempFile>, Option<String>)> {
    if !crate::xlsx::is_xlsx_path(path) {
        return Ok((path.to_path_buf(), None, None));
    }
    const MAX_XLSX_BYTES: u64 = 32 * 1024 * 1024;
    let file = std::fs::File::open(path)?;
    let mut limited = file.take(MAX_XLSX_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_XLSX_BYTES {
        return Err(IntelError::SizeLimitExceeded {
            actual: bytes.len() as u64,
            limit: MAX_XLSX_BYTES,
        });
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let orig_sha = hex::encode(hasher.finalize());
    let parsed = crate::xlsx::parse_xlsx_bytes_to_csv(&bytes)?;
    let mut tmp = NamedTempFile::new()?;
    tmp.write_all(parsed.csv_text.as_bytes())?;
    tmp.flush()?;
    let tmp_path = tmp.path().to_path_buf();
    Ok((tmp_path, Some(tmp), Some(orig_sha)))
}

#[allow(clippy::too_many_arguments)]
fn stream_csv_into_run(
    store: &Store,
    run_id: &str,
    csv_path: &Path,
    recorded_input_path: &Path,
    recorded_input_sha256: Option<&str>,
    explicit_map: &ColumnMapping,
    requested_fields: &[String],
    enabled_sources: Option<Vec<String>>,
    safe_csv: bool,
    max_requests: Option<u64>,
    cache_namespace: &str,
    is_synthetic: bool,
    dataset_namespace: &str,
    now_rfc3339: &str,
) -> Result<(Vec<String>, u64, BTreeMap<String, DatasetPin>)> {
    let get_opt = |rec: &csv::StringRecord, idx: Option<usize>| -> Option<String> {
        idx.and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    // Pass 1: validate headers, verify every record decodes cleanly, compute raw SHA-256,
    // and collect all explicit user row_ids so generated IDs can NEVER collide with later rows.
    let (headers, mapping, reserved_explicit, pass1_rows, input_sha256) = {
        let file = File::open(csv_path)?;
        let hash_reader = HashingBomReader::new(BufReader::new(file));
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(true)
            .flexible(false)
            .from_reader(hash_reader);

        let headers: Vec<String> = rdr
            .headers()
            .map_err(|e| IntelError::InvalidInput(format!("failed to read CSV headers: {e}")))?
            .iter()
            .map(|h| h.to_string())
            .collect();
        validate_input_headers(&headers)?;
        let mapping = ColumnMapping::infer_from_headers(&headers, explicit_map)?;
        let rowid_i = mapping
            .row_id
            .as_ref()
            .and_then(|n| headers.iter().position(|h| h == n));

        let mut reserved: HashSet<String> = HashSet::new();
        let mut count = 0u64;
        let mut rec = csv::StringRecord::new();
        loop {
            match rdr.read_record(&mut rec) {
                Ok(true) => {
                    count += 1;
                    if let Some(rid) = get_opt(&rec, rowid_i) {
                        reserved.insert(rid);
                    }
                }
                Ok(false) => break,
                Err(e) => {
                    return Err(IntelError::InvalidInput(format!(
                        "row {}: malformed CSV record ({e})",
                        count + 1
                    )));
                }
            }
        }
        let sha = rdr.into_inner().finish_hex()?;
        (headers, mapping, reserved, count, sha)
    };

    let col_idx = |name: &Option<String>| {
        name.as_ref()
            .and_then(|n| headers.iter().position(|h| h == n))
    };

    let name_i = col_idx(&mapping.name);
    let domain_i = col_idx(&mapping.domain);
    let country_i = col_idx(&mapping.country);
    let reg_i = col_idx(&mapping.registry);
    let num_i = col_idx(&mapping.number);
    let lei_i = col_idx(&mapping.lei);
    let cik_i = col_idx(&mapping.cik);
    let ticker_i = col_idx(&mapping.ticker);
    let board_i = col_idx(&mapping.job_board_url);
    let rowid_i = col_idx(&mapping.row_id);

    // Pin exact active datasets within this invocation's namespace (empty map is meaningful!).
    let active_ds = store.active_datasets_ns(dataset_namespace)?;
    let mut ds_versions: BTreeMap<String, String> = BTreeMap::new();
    let mut dataset_pins: BTreeMap<String, DatasetPin> = BTreeMap::new();
    for (id, info) in active_ds {
        ds_versions.insert(id.clone(), info.version.clone());
        dataset_pins.insert(
            id,
            DatasetPin {
                version: info.version,
                sha256: info.sha256,
                namespace: info.dataset_namespace,
                origin_kind: info.origin_kind,
            },
        );
    }

    let snap = RunOptionsSnapshot {
        requested_fields: requested_fields.to_vec(),
        enabled_sources,
        safe_csv,
        mapping: mapping.clone(),
        input_headers: headers.clone(),
        cache_namespace: cache_namespace.to_string(),
        is_synthetic,
        dataset_namespace: Some(dataset_namespace.to_string()),
        dataset_pins: Some(dataset_pins.clone()),
    };

    let meta = RunMetadata {
        run_id: run_id.to_string(),
        input_path: recorded_input_path.display().to_string(),
        input_sha256: recorded_input_sha256
            .map(|s| s.to_string())
            .unwrap_or_else(|| input_sha256.clone()),
        options_json: serde_json::to_string(&snap)?,
        schema_version: RECORD_SCHEMA_VERSION.to_string(),
        resolver_version: RESOLVER_VERSION.to_string(),
        dataset_versions_json: serde_json::to_string(&ds_versions)?,
        total_rows: pass1_rows,
        completed_rows: 0,
        verified_rows: 0,
        review_rows: 0,
        conflict_rows: 0,
        unresolved_rows: 0,
        requests_used: 0,
        max_requests,
        status: "running".to_string(),
        output_version: 0,
        created_at: now_rfc3339.to_string(),
        updated_at: now_rfc3339.to_string(),
        dataset_namespace: Some(dataset_namespace.to_string()),
        dataset_pins_json: Some(serde_json::to_string(&dataset_pins)?),
    };

    // Pass 2: insert run header AND all rows atomically inside ONE SQLite transaction.
    let mut used_row_ids: HashSet<String> = HashSet::new();
    let mut total_rows = 0u64;

    let file2 = File::open(csv_path)?;
    let hash_reader2 = HashingBomReader::new(BufReader::new(file2));
    let mut rdr2 = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(hash_reader2);
    let headers2: Vec<String> = rdr2
        .headers()
        .map_err(|e| IntelError::InvalidInput(format!("failed to read CSV headers: {e}")))?
        .iter()
        .map(|h| h.to_string())
        .collect();
    if headers2 != headers {
        return Err(IntelError::InvalidInput(
            "input CSV changed while reading headers; retry enrichment".into(),
        ));
    }

    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO runs (
                run_id, input_path, input_sha256, options_json,
                schema_version, resolver_version, dataset_versions_json,
                total_rows, completed_rows, verified_rows, review_rows,
                conflict_rows, unresolved_rows, requests_used, max_requests,
                status, output_version, created_at, updated_at,
                dataset_namespace, dataset_pins_json
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
            params![
                meta.run_id,
                meta.input_path,
                meta.input_sha256,
                meta.options_json,
                meta.schema_version,
                meta.resolver_version,
                meta.dataset_versions_json,
                meta.total_rows as i64,
                meta.completed_rows as i64,
                meta.verified_rows as i64,
                meta.review_rows as i64,
                meta.conflict_rows as i64,
                meta.unresolved_rows as i64,
                meta.requests_used as i64,
                meta.max_requests.map(|m| m as i64),
                meta.status,
                meta.output_version as i64,
                meta.created_at,
                meta.updated_at,
                meta.dataset_namespace,
                meta.dataset_pins_json,
            ],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO run_rows (run_id, row_index, row_id, input_json, status, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            )?;
            let mut rec = csv::StringRecord::new();
            let mut zero_idx = 0u64;
            loop {
                match rdr2.read_record(&mut rec) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        return Err(IntelError::InvalidInput(format!(
                            "row {}: malformed CSV record ({e})",
                            zero_idx + 1
                        )));
                    }
                }
                zero_idx += 1;
                let logical_idx = zero_idx;
                let mut extra = BTreeMap::new();
                for (i, h) in headers.iter().enumerate() {
                    if let Some(val) = rec.get(i) {
                        extra.insert(h.clone(), val.to_string());
                    }
                }
                let raw_opt = get_opt(&rec, rowid_i);
                let (row_id, _) = assign_unique_row_id(
                    raw_opt,
                    logical_idx,
                    &reserved_explicit,
                    &mut used_row_ids,
                );
                let input = LookupInput {
                    row_id: Some(row_id.clone()),
                    raw_query: None,
                    name: get_opt(&rec, name_i),
                    domain: get_opt(&rec, domain_i),
                    country: get_opt(&rec, country_i),
                    registry: get_opt(&rec, reg_i),
                    number: get_opt(&rec, num_i),
                    lei: get_opt(&rec, lei_i),
                    cik: get_opt(&rec, cik_i),
                    ticker: get_opt(&rec, ticker_i),
                    job_board_urls: get_opt(&rec, board_i).into_iter().collect(),
                    extra,
                };
                let input_json = serde_json::to_string(&input)?;
                stmt.execute(params![
                    run_id,
                    logical_idx as i64,
                    row_id,
                    input_json,
                    now_rfc3339,
                ])?;
                total_rows += 1;
            }
        }
        let sha2 = rdr2.into_inner().finish_hex()?;
        if sha2 != input_sha256 || total_rows != pass1_rows {
            return Err(IntelError::InvalidInput(
                "input CSV changed during import; retry enrichment".into(),
            ));
        }
        tx.commit()?;
        Ok(())
    })?;

    Ok((headers, total_rows, dataset_pins))
}

pub fn read_csv_rows(path: &Path, explicit_map: &ColumnMapping) -> Result<ParsedCsv> {
    let (effective_path, _xlsx_tmp, _) = materialize_csv_or_xlsx(path)?;
    let file = File::open(&effective_path)?;
    let hash_reader = HashingBomReader::new(BufReader::new(file));
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(hash_reader);
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| IntelError::InvalidInput(format!("failed to read CSV headers: {e}")))?
        .iter()
        .map(|h| h.to_string())
        .collect();
    validate_input_headers(&headers)?;
    let mapping = ColumnMapping::infer_from_headers(&headers, explicit_map)?;
    let col_idx = |name: &Option<String>| {
        name.as_ref()
            .and_then(|n| headers.iter().position(|h| h == n))
    };

    let name_i = col_idx(&mapping.name);
    let domain_i = col_idx(&mapping.domain);
    let country_i = col_idx(&mapping.country);
    let reg_i = col_idx(&mapping.registry);
    let num_i = col_idx(&mapping.number);
    let lei_i = col_idx(&mapping.lei);
    let cik_i = col_idx(&mapping.cik);
    let ticker_i = col_idx(&mapping.ticker);
    let board_i = col_idx(&mapping.job_board_url);
    let rowid_i = col_idx(&mapping.row_id);

    let get_opt = |rec: &csv::StringRecord, idx: Option<usize>| -> Option<String> {
        idx.and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let mut rows = Vec::new();
    let mut invalid = Vec::new();
    let mut raw_records: Vec<(u64, csv::StringRecord)> = Vec::new();
    let mut reserved_explicit = HashSet::new();

    for (zero_idx, res) in rdr.records().enumerate() {
        let logical_idx = (zero_idx + 1) as u64;
        let rec = match res {
            Ok(r) => r,
            Err(e) => {
                invalid.push(format!("row {logical_idx}: malformed CSV record ({e})"));
                continue;
            }
        };
        if let Some(rid) = get_opt(&rec, rowid_i) {
            reserved_explicit.insert(rid);
        }
        raw_records.push((logical_idx, rec));
    }

    let mut seen_row_ids = HashSet::new();
    for (logical_idx, rec) in raw_records {
        let mut extra = BTreeMap::new();
        for (i, h) in headers.iter().enumerate() {
            if let Some(val) = rec.get(i) {
                extra.insert(h.clone(), val.to_string());
            }
        }
        let (row_id, _) = assign_unique_row_id(
            get_opt(&rec, rowid_i),
            logical_idx,
            &reserved_explicit,
            &mut seen_row_ids,
        );

        let input = LookupInput {
            row_id: Some(row_id.clone()),
            raw_query: None,
            name: get_opt(&rec, name_i),
            domain: get_opt(&rec, domain_i),
            country: get_opt(&rec, country_i),
            registry: get_opt(&rec, reg_i),
            number: get_opt(&rec, num_i),
            lei: get_opt(&rec, lei_i),
            cik: get_opt(&rec, cik_i),
            ticker: get_opt(&rec, ticker_i),
            job_board_urls: get_opt(&rec, board_i).into_iter().collect(),
            extra,
        };
        if input.name.is_none()
            && input.domain.is_none()
            && input.lei.is_none()
            && input.cik.is_none()
            && input.number.is_none()
            && input.ticker.is_none()
        {
            invalid.push(format!(
                "row {logical_idx} ({row_id}): no identifier, domain, ticker, or company name present"
            ));
        }
        rows.push((logical_idx, row_id, input));
    }
    let input_sha256 = rdr.into_inner().finish_hex()?;
    Ok((headers, mapping, rows, invalid, input_sha256))
}

/// Zero-network streaming dry-run preview showing mapping, privacy footprint, prerequisites, and request range.
pub fn dry_run_enrich(
    store: &Store,
    csv_path: &Path,
    explicit_map: &ColumnMapping,
    requested_fields: &[String],
    sec_configured: bool,
) -> Result<DryRunReport> {
    dry_run_enrich_with_options(
        store,
        csv_path,
        explicit_map,
        requested_fields,
        None,
        false,
        "normal",
        sec_configured,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn dry_run_enrich_with_options(
    store: &Store,
    csv_path: &Path,
    explicit_map: &ColumnMapping,
    requested_fields: &[String],
    enabled_sources: Option<&HashSet<String>>,
    offline: bool,
    dataset_namespace: &str,
    sec_configured: bool,
) -> Result<DryRunReport> {
    dry_run_enrich_full(
        store,
        csv_path,
        explicit_map,
        requested_fields,
        enabled_sources,
        offline,
        dataset_namespace,
        sec_configured,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn dry_run_enrich_full(
    store: &Store,
    csv_path: &Path,
    explicit_map: &ColumnMapping,
    requested_fields: &[String],
    enabled_sources: Option<&HashSet<String>>,
    offline: bool,
    dataset_namespace: &str,
    sec_configured: bool,
    replay_configured: bool,
) -> Result<DryRunReport> {
    let plan_opts = LookupOptions {
        requested_fields: requested_fields.to_vec(),
        enabled_sources: enabled_sources.cloned(),
        explain: false,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    };

    let (effective_path, _xlsx_tmp, _) = materialize_csv_or_xlsx(csv_path)?;
    let file = File::open(&effective_path)?;
    let hash_reader = HashingBomReader::new(BufReader::new(file));
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(hash_reader);
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| IntelError::InvalidInput(format!("failed to read CSV headers: {e}")))?
        .iter()
        .map(|h| h.to_string())
        .collect();
    validate_input_headers(&headers)?;
    let mapping = ColumnMapping::infer_from_headers(&headers, explicit_map)?;
    let col_idx = |name: &Option<String>| {
        name.as_ref()
            .and_then(|n| headers.iter().position(|h| h == n))
    };

    let name_i = col_idx(&mapping.name);
    let domain_i = col_idx(&mapping.domain);
    let country_i = col_idx(&mapping.country);
    let reg_i = col_idx(&mapping.registry);
    let num_i = col_idx(&mapping.number);
    let lei_i = col_idx(&mapping.lei);
    let cik_i = col_idx(&mapping.cik);
    let ticker_i = col_idx(&mapping.ticker);
    let board_i = col_idx(&mapping.job_board_url);

    let sec_enabled = plan_opts.source_enabled("sec-edgar");
    let ticker_index = if sec_enabled && ticker_i.is_some() {
        store.load_active_sec_ticker_index_ns(dataset_namespace)?
    } else {
        None
    };

    let mut input_warnings = Vec::new();
    let chosen_prefix = choose_added_prefix(&headers);
    if chosen_prefix != "ci_" {
        input_warnings.push(format!(
            "existing headers collide with default 'ci_' prefix; output will use '{chosen_prefix}'"
        ));
    }

    let get_opt = |rec: &csv::StringRecord, idx: Option<usize>| -> Option<String> {
        idx.and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let mut total_rows = 0u64;
    let mut invalid_rows = Vec::new();
    let mut domains = HashSet::new();
    let mut names = HashSet::new();
    let mut leis = HashSet::new();
    let mut ciks = HashSet::new();
    let mut tickers = HashSet::new();
    let mut ticker_rows = 0u64;
    let mut ticker_unmatched = 0u64;
    let mut ticker_ambiguous = 0u64;
    let mut ticker_mapped_ciks = HashSet::new();
    let mut gleif_search_names = HashSet::new();
    let mut boards = HashSet::new();
    let mut seen_sigs = HashSet::new();
    let mut seen_row_ids = HashSet::new();
    let mut id_issue_counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut id_issue_samples: Vec<String> = Vec::new();
    let rowid_i = col_idx(&mapping.row_id);
    let mut dup_rows = 0u64;
    let mut has_cik = false;
    let mut has_lei = false;
    let mut has_ticker = false;
    let mut has_gb = false;
    let mut has_board = false;
    let mut quality = InputQualitySummary {
        output_column_prefix: chosen_prefix,
        ..Default::default()
    };

    for (zero_idx, res) in rdr.records().enumerate() {
        let logical_idx = (zero_idx + 1) as u64;
        let rec = match res {
            Ok(r) => r,
            Err(e) => {
                invalid_rows.push(format!("row {logical_idx}: malformed CSV record ({e})"));
                continue;
            }
        };
        total_rows += 1;
        if rec
            .iter()
            .any(|cell| cell.contains('\n') || cell.contains('\r'))
        {
            quality.embedded_newline_rows += 1;
        }
        for cell in rec.iter() {
            if matches!(
                cell.bytes().next(),
                Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
            ) {
                quality.formula_like_cells += 1;
            }
        }
        if let Some(rid) = get_opt(&rec, rowid_i) {
            if !seen_row_ids.insert(rid) {
                quality.repeated_row_ids += 1;
            }
        }
        let name = get_opt(&rec, name_i);
        let domain = get_opt(&rec, domain_i);
        let country = get_opt(&rec, country_i);
        let registry = get_opt(&rec, reg_i);
        let number = get_opt(&rec, num_i);
        let lei = get_opt(&rec, lei_i);
        let cik = get_opt(&rec, cik_i);
        let ticker = get_opt(&rec, ticker_i);
        let board = get_opt(&rec, board_i);

        // Keep exact-identifier metric truthful: a ticker symbol is a mutable hint, NOT an authoritative ID.
        let has_exact_id =
            lei.is_some() || cik.is_some() || (registry.is_some() && number.is_some());
        if !has_exact_id {
            quality.empty_identifier_rows += 1;
        }

        if name.is_none()
            && domain.is_none()
            && lei.is_none()
            && cik.is_none()
            && number.is_none()
            && ticker.is_none()
        {
            invalid_rows.push(format!(
                "row {logical_idx}: no identifier, domain, ticker, or company name present"
            ));
        }

        // Flag likely spreadsheet numeric coercion (e.g. scientific notation or stripped leading zeroes)
        // WITHOUT inventing lost digits. Uses centralized register scope classification (legacy `CH` is NOT UK).
        let is_gb_reg = registry
            .as_deref()
            .is_some_and(crate::normalize::is_uk_register_code);
        for issue in crate::normalize::validate_supplied_identifiers(
            lei.as_deref(),
            cik.as_deref(),
            registry.as_deref(),
            number.as_deref(),
            country.as_deref(),
        ) {
            *id_issue_counts.entry(issue.status).or_insert(0) += 1;
            if id_issue_samples.len() < 10 {
                id_issue_samples.push(format!("row {logical_idx}: {}", issue.message));
            }
        }
        if let Some(issue) = crate::normalize::validate_supplied_ticker(ticker.as_deref()) {
            *id_issue_counts.entry(issue.status).or_insert(0) += 1;
            if id_issue_samples.len() < 10 {
                id_issue_samples.push(format!("row {logical_idx}: {}", issue.message));
            }
        }
        if let Some(ref num) = number {
            let looks_sci = num.contains('E') || num.contains('e');
            let looks_short_gb =
                is_gb_reg && num.len() < 8 && num.bytes().all(|b| b.is_ascii_digit());
            if looks_sci && num.contains('+') || looks_short_gb {
                quality.numeric_coercion_warnings += 1;
            }
        }

        let norm_ticker_for_sig = ticker
            .as_deref()
            .map(|t| {
                crate::normalize::normalize_ticker(t)
                    .unwrap_or_else(|| t.trim().to_ascii_uppercase())
            })
            .unwrap_or_default();
        let sig = (
            name.clone().unwrap_or_default().to_lowercase(),
            domain.clone().unwrap_or_default().to_lowercase(),
            country.unwrap_or_default().to_lowercase(),
            lei.clone().unwrap_or_default(),
            cik.clone()
                .map(|c| crate::normalize::normalize_cik(&c).unwrap_or(c))
                .unwrap_or_default(),
            number.unwrap_or_default(),
            norm_ticker_for_sig,
        );
        if !seen_sigs.insert(sig) {
            dup_rows += 1;
        }
        if let Some(d) = domain {
            if !crate::normalize::looks_like_domain(&d) && quality.invalid_domains_sample.len() < 10
            {
                quality.invalid_domains_sample.push(d.clone());
            }
            domains.insert(d.to_lowercase());
        }
        if let Some(ref n) = name {
            names.insert(n.to_lowercase());
            if !has_exact_id {
                gleif_search_names.insert(n.to_lowercase());
            }
        }
        if let Some(ref l) = lei {
            has_lei = true;
            leis.insert(l.to_ascii_uppercase());
        }
        if let Some(ref c) = cik {
            has_cik = true;
            let norm_c = crate::normalize::normalize_cik(c).unwrap_or_else(|| c.clone());
            ciks.insert(norm_c);
        }
        if let Some(ref tk_raw) = ticker {
            has_ticker = true;
            ticker_rows += 1;
            if let Some(norm_tk) = crate::normalize::normalize_ticker(tk_raw) {
                tickers.insert(norm_tk.clone());
                if sec_enabled && cik.is_none() {
                    if let Some((_, ref idx_map)) = ticker_index {
                        match idx_map.get(&norm_tk) {
                            Some(mapped_set) if mapped_set.len() == 1 => {
                                let mc = mapped_set.iter().next().unwrap();
                                let norm_mc = crate::normalize::normalize_cik(mc)
                                    .unwrap_or_else(|| mc.clone());
                                ticker_mapped_ciks.insert(norm_mc.clone());
                                ciks.insert(norm_mc);
                                has_cik = true;
                            }
                            Some(mapped_set) if mapped_set.len() > 1 => {
                                ticker_ambiguous += 1;
                            }
                            _ => {
                                ticker_unmatched += 1;
                            }
                        }
                    }
                }
            }
        }
        if is_gb_reg {
            has_gb = true;
        }
        if let Some(b) = board {
            has_board = true;
            boards.insert(b.to_lowercase());
        }
    }
    quality.bom_detected = rdr.into_inner().bom_detected;
    if quality.repeated_row_ids > 0 {
        input_warnings.push(format!(
            "{} repeated row_id value(s) detected; output will suffix duplicates with '__dup<row>'",
            quality.repeated_row_ids
        ));
    }
    if quality.numeric_coercion_warnings > 0 {
        input_warnings.push(format!(
            "{} identifier(s) show possible spreadsheet numeric coercion (scientific notation or stripped leading zeroes)",
            quality.numeric_coercion_warnings
        ));
    }
    for (status, count) in &id_issue_counts {
        input_warnings.push(format!(
            "{count} supplied identifier issue(s) with status '{status}' (rows will be preserved and held from automatic acceptance)"
        ));
    }
    for sample in &id_issue_samples {
        input_warnings.push(sample.clone());
    }
    if ticker_unmatched > 0 {
        input_warnings.push(format!(
            "{ticker_unmatched} ticker-only row(s) had no match in the active sec-tickers snapshot (0 SEC calls planned for those rows)"
        ));
    }
    if ticker_ambiguous > 0 {
        input_warnings.push(format!(
            "{ticker_ambiguous} ticker-only row(s) matched multiple distinct CIKs in sec-tickers (ambiguous; 0 SEC calls planned)"
        ));
    }

    let mut destinations = Vec::new();
    let mut transmitted = Vec::new();
    let mut missing = Vec::new();
    let mut local_datasets_used = Vec::new();

    let gleif_enabled = plan_opts.source_enabled("gleif");
    let ch_enabled = plan_opts.source_enabled("companies-house-basic");
    let site_enabled = plan_opts.source_enabled("website");
    let jobs_enabled = plan_opts.source_enabled("job-boards") && !plan_opts.wants_legal_only();

    let mut cold_min = 0u64;
    let mut cold_max = 0u64;

    if ch_enabled && (has_gb || !names.is_empty()) {
        if let Some(ds) = store.active_dataset_ns("companies-house-basic", dataset_namespace)? {
            local_datasets_used.push(format!(
                "companies-house-basic@{} (namespace={}, origin={})",
                ds.version, ds.dataset_namespace, ds.origin_kind
            ));
        } else if has_gb {
            missing.push(if dataset_namespace == "sample" {
                "UK Companies House sample snapshot not imported (run `intel --sample-dataset datasets update companies-house-basic --from fixtures/companies_house_sample.csv`)".to_string()
            } else {
                "UK Companies House local snapshot not imported (run `intel datasets update companies-house-basic --from <file>` for offline GB lookups)".to_string()
            });
        }
    }

    if sec_enabled && has_ticker {
        if let Some((ref ds, _)) = ticker_index {
            let sha_short: String = ds
                .sha256
                .as_deref()
                .unwrap_or("unknown")
                .chars()
                .take(12)
                .collect();
            local_datasets_used.push(format!(
                "sec-tickers@{} (namespace={}, origin={}, sha256={sha_short})",
                ds.version, ds.dataset_namespace, ds.origin_kind
            ));
        } else {
            missing.push(if dataset_namespace == "sample" {
                "SEC ticker crosswalk 'sec-tickers' sample snapshot not imported (run `intel --sample-dataset datasets update sec-tickers --from fixtures/sec_tickers_sample.json`)".to_string()
            } else {
                "SEC ticker crosswalk 'sec-tickers' not imported locally (run `intel datasets update sec-tickers --from <company_tickers_exchange.json>` to map ticker symbols to CIKs)".to_string()
            });
        }
    }

    if gleif_enabled && (has_lei || !gleif_search_names.is_empty()) {
        if !offline {
            destinations.push("https://api.gleif.org/api/v1".to_string());
            if has_lei {
                transmitted.push("lei".to_string());
            }
            if !gleif_search_names.is_empty() {
                transmitted.push("company name + optional country".to_string());
            }
        }
        cold_min += leis.len() as u64 + gleif_search_names.len() as u64;
        cold_max += leis.len() as u64 + gleif_search_names.len() as u64;
    }
    if sec_enabled && has_cik {
        if !offline {
            destinations.push("https://data.sec.gov/submissions".to_string());
            if !ticker_mapped_ciks.is_empty() {
                transmitted.push("10-digit CIK (mapped locally from ticker crosswalk)".to_string());
            } else {
                transmitted.push("10-digit CIK".to_string());
            }
            if !sec_configured && !replay_configured {
                missing.push(
                    "SEC EDGAR contact missing: set INTEL_SEC_USER_AGENT='AppName real@domain.com' before live calls".to_string(),
                );
            }
        }
        cold_min += ciks.len() as u64;
        cold_max += ciks.len() as u64;
    }
    if site_enabled && !domains.is_empty() {
        if !offline {
            destinations.push("supplied public company websites (up to 3 pages each)".to_string());
            transmitted.push("HTTP GET only (no CSV columns uploaded)".to_string());
        }
        cold_min += domains.len() as u64;
        cold_max += domains.len() as u64 * 3;
    }
    if jobs_enabled && (has_board || (!domains.is_empty() && plan_opts.wants_jobs())) {
        if !offline {
            destinations.push(
                "Greenhouse / Lever / Ashby public read-only job board APIs (linked boards only)"
                    .to_string(),
            );
        }
        cold_min += boards.len() as u64;
        cold_max += boards.len() as u64 + domains.len() as u64;
    }

    let (est_min, est_max) = if offline {
        (0, 0)
    } else {
        (cold_min, cold_max)
    };

    let mut assumptions = vec![
        "Dry run made ZERO network requests (including DNS).".to_string(),
        "Only minimal query identifiers (domain, name, country, LEI, CIK) are sent — never the full CSV.".to_string(),
        "Actual requests depend on cache hits, redirects, linked legal/careers pages, and discovered boards (cold max counts uncached dispatches; warm cache hits send 0 network requests).".to_string(),
    ];
    if has_ticker && sec_enabled {
        assumptions.push(
            "Ticker symbols are mapped locally via the pinned sec-tickers snapshot into 10-digit CIKs before calling SEC submissions; raw ticker CSV columns are not transmitted.".to_string(),
        );
    }
    if replay_configured && !offline {
        assumptions.push(
            "Replay mode (--replay) routes potential destination URLs to the local synthetic fixture transport (0 live network requests).".to_string(),
        );
    }
    if offline {
        assumptions.push(
            "Offline mode enabled: estimated outbound network requests are 0-0 (local datasets and cached entries only; uncached remote lookups will be unavailable).".to_string(),
        );
    }

    Ok(DryRunReport {
        input_path: csv_path.display().to_string(),
        total_rows,
        invalid_rows,
        duplicate_input_rows: dup_rows,
        headers,
        mapping,
        unique_domains: domains.len() as u64,
        unique_names: names.len() as u64,
        unique_tickers: tickers.len() as u64,
        ticker_rows,
        ticker_unmatched_count: ticker_unmatched,
        ticker_ambiguous_count: ticker_ambiguous,
        ticker_mapped_ciks: ticker_mapped_ciks.len() as u64,
        offline,
        dataset_namespace: dataset_namespace.to_string(),
        enabled_sources: enabled_sources.map(|s| {
            let mut v: Vec<String> = s.iter().cloned().collect();
            v.sort();
            v
        }),
        local_datasets_used,
        destination_services: destinations,
        fields_transmitted: transmitted,
        missing_prerequisites: missing,
        input_warnings,
        input_quality: quality,
        estimated_requests_min: est_min,
        estimated_requests_max: est_max,
        potential_cold_requests_min: cold_min,
        potential_cold_requests_max: cold_max,
        assumptions,
    })
}

/// Start a new enrichment run backed by the durable SQLite ledger (streaming input!).
#[allow(clippy::too_many_arguments)]
pub async fn run_enrich_new(
    scheduler: &Scheduler,
    csv_path: &Path,
    explicit_map: &ColumnMapping,
    opts: &LookupOptions,
    output_csv: Option<&Path>,
    safe_csv: bool,
    force_overwrite: bool,
) -> Result<EnrichRunResult> {
    if let Some(out) = output_csv {
        if !force_overwrite {
            let parent = match out.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let stem = out
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("results");
            let ev_path = parent.join(format!("{stem}.evidence.jsonl"));
            let man_path = parent.join(format!("{stem}.manifest.json"));
            if std::fs::symlink_metadata(out).is_ok()
                || std::fs::symlink_metadata(&ev_path).is_ok()
                || std::fs::symlink_metadata(&man_path).is_ok()
            {
                return Err(IntelError::InvalidInput(format!(
                    "one or more output files already exist near '{}'; refusing to overwrite silently (choose a new path or pass --overwrite)",
                    out.display()
                )));
            }
        }
    }

    let now = scheduler.clock.now();
    let run_id = format!("run_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let enabled_sources = opts
        .enabled_sources
        .as_ref()
        .map(|s| s.iter().cloned().collect());

    let ds_ns = if scheduler.config.sample_dataset {
        "sample"
    } else {
        "normal"
    };
    let (effective_path, _xlsx_tmp, orig_xlsx_sha) = materialize_csv_or_xlsx(csv_path)?;
    let (_, _, pins) = stream_csv_into_run(
        &scheduler.store,
        &run_id,
        &effective_path,
        csv_path,
        orig_xlsx_sha.as_deref(),
        explicit_map,
        &opts.requested_fields,
        enabled_sources,
        safe_csv,
        scheduler.config.max_requests,
        &scheduler.cache_namespace(),
        scheduler.is_synthetic(),
        ds_ns,
        &now.to_rfc3339(),
    )?;

    let mut pinned_opts = opts.clone();
    pinned_opts.pinned_dataset_shas = Some(
        pins.iter()
            .filter_map(|(id, p)| p.sha256.clone().map(|sha| (id.clone(), sha)))
            .collect(),
    );
    pinned_opts.pinned_datasets = Some(pins.into_iter().map(|(id, p)| (id, p.version)).collect());

    execute_pending_rows(
        scheduler,
        &run_id,
        0, // previous cumulative requests
        &pinned_opts,
        output_csv,
        safe_csv,
        force_overwrite,
    )
    .await
}

/// Resume an existing enrichment run, refusing silent continuation if input or versions changed.
/// On resume, `--max-requests` caps requests made during **this invocation** while `requests_used`
/// tracks the cumulative run total.
pub async fn run_enrich_resume(
    scheduler: &Scheduler,
    run_id: &str,
    output_csv: Option<&Path>,
    force_overwrite: bool,
) -> Result<EnrichRunResult> {
    let meta = scheduler
        .store
        .get_run(run_id)?
        .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

    if meta.resolver_version != RESOLVER_VERSION || meta.schema_version != RECORD_SCHEMA_VERSION {
        return Err(IntelError::IncompatibleResume(format!(
            "run '{run_id}' used schema {} / resolver {}, current is {} / {}. Start a new run instead.",
            meta.schema_version, meta.resolver_version, RECORD_SCHEMA_VERSION, RESOLVER_VERSION
        )));
    }

    let input_path = Path::new(&meta.input_path);
    if input_path.exists() {
        let cur_sha = compute_file_sha256(input_path)?;
        if cur_sha != meta.input_sha256 {
            return Err(IntelError::IncompatibleResume(format!(
                "input CSV '{}' changed since run '{run_id}' started. Start a new run instead.",
                meta.input_path
            )));
        }
    }

    let snap: RunOptionsSnapshot = serde_json::from_str(&meta.options_json)?;
    // Refuse silent transport mode or replay-fixture switches on resume!
    let cur_ns = scheduler.cache_namespace();
    let cur_synth = scheduler.is_synthetic();
    if snap.cache_namespace != cur_ns || snap.is_synthetic != cur_synth {
        return Err(IntelError::IncompatibleResume(format!(
            "run '{run_id}' used mode/namespace '{}' (synthetic={}), current invocation uses '{}' (synthetic={}). Refusing silent mode switch on resume.",
            snap.cache_namespace, snap.is_synthetic, cur_ns, cur_synth
        )));
    }

    // Refuse silent dataset namespace switches (normal <-> sample) AND fail closed on legacy pre-v6 runs!
    let cur_ds_ns = if scheduler.config.sample_dataset {
        "sample"
    } else {
        "normal"
    };
    let pinned_ds_ns = meta
        .dataset_namespace
        .as_deref()
        .or(snap.dataset_namespace.as_deref())
        .ok_or_else(|| {
            IntelError::IncompatibleResume(format!(
                "run '{run_id}' was created before dataset namespace pinning (pre-v6 schema); its dataset mode cannot be verified safely. Historical records and `explain` remain readable — start a new run instead."
            ))
        })?;
    if pinned_ds_ns != cur_ds_ns {
        return Err(IntelError::IncompatibleResume(format!(
            "run '{run_id}' was pinned to dataset namespace '{pinned_ds_ns}', current invocation uses '{cur_ds_ns}'. Refusing silent normal/sample switch on resume (re-run with {}--sample-dataset matching the original run).",
            if pinned_ds_ns == "sample" { "" } else { "no " }
        )));
    }

    // Verify every pinned dataset version still exists in SQLite with matching namespace & digest!
    let pins: BTreeMap<String, DatasetPin> = if let Some(ref json) = meta.dataset_pins_json {
        serde_json::from_str(json)?
    } else if let Some(p) = snap.dataset_pins {
        p
    } else {
        return Err(IntelError::IncompatibleResume(format!(
            "run '{run_id}' has no recorded dataset pins; refusing unsafe resume. Start a new run instead."
        )));
    };
    let mut pinned_versions = BTreeMap::new();
    let mut pinned_shas = BTreeMap::new();
    for (ds_id, pin) in &pins {
        let Some(actual) = scheduler.store.get_dataset(ds_id, &pin.version)? else {
            return Err(IntelError::IncompatibleResume(format!(
                "run '{run_id}' pinned dataset '{ds_id}@{}', which is no longer present in SQLite. Refusing to mix versions — restore that snapshot or start a new run.",
                pin.version
            )));
        };
        if actual.dataset_namespace != pin.namespace || actual.quarantined {
            return Err(IntelError::IncompatibleResume(format!(
                "run '{run_id}' pinned dataset '{ds_id}@{}' (namespace={}), but stored row has namespace={} quarantined={}. Refusing unsafe resume.",
                pin.version, pin.namespace, actual.dataset_namespace, actual.quarantined
            )));
        }
        if let Some(ref exp_sha) = pin.sha256 {
            if actual.sha256.as_deref() != Some(exp_sha.as_str()) {
                return Err(IntelError::IncompatibleResume(format!(
                    "run '{run_id}' pinned dataset '{ds_id}@{}' with sha256={exp_sha}, but stored digest is {:?}. Refusing unsafe resume.",
                    pin.version, actual.sha256
                )));
            }
            pinned_shas.insert(ds_id.clone(), exp_sha.clone());
        }
        pinned_versions.insert(ds_id.clone(), pin.version.clone());
    }

    let opts = LookupOptions {
        requested_fields: snap.requested_fields,
        enabled_sources: snap
            .enabled_sources
            .map(|v| v.into_iter().collect::<HashSet<_>>()),
        explain: false,
        pinned_datasets: Some(pinned_versions),
        pinned_dataset_shas: Some(pinned_shas),
    };

    execute_pending_rows(
        scheduler,
        run_id,
        meta.requests_used,
        &opts,
        output_csv,
        snap.safe_csv,
        force_overwrite,
    )
    .await
}

async fn execute_pending_rows(
    scheduler: &Scheduler,
    run_id: &str,
    previous_requests_total: u64,
    opts: &LookupOptions,
    output_csv: Option<&Path>,
    safe_csv: bool,
    force_overwrite: bool,
) -> Result<EnrichRunResult> {
    let mut paused = false;
    let mut cursor = 0u64;

    'outer: loop {
        let page = scheduler
            .store
            .pending_rows_page(run_id, cursor, LEDGER_PAGE_SIZE)?;
        if page.is_empty() {
            break;
        }
        for row in page {
            cursor = row.row_index;
            // Enforce `--max-requests` strictly inside `Scheduler::reserve_request_slot()` right before
            // an actual outbound transport call would happen. That allows `--max-requests 0` to complete
            // all local-dataset and cached rows cleanly while pausing any row that needs a network call.
            let rec = run_lookup(scheduler, row.input, opts).await;
            let cumulative = previous_requests_total.saturating_add(scheduler.requests_used());

            // Typed pause handling: NEVER mark a budget/disk-interrupted row as `done`!
            if let Some(reason) = rec.pause_reason {
                let msg = format!("{reason:?}");
                scheduler.store.defer_row(
                    run_id,
                    row.row_index,
                    &rec,
                    &msg,
                    cumulative,
                    scheduler.clock.now(),
                )?;
                paused = true;
                break 'outer;
            }

            scheduler.store.checkpoint_row(
                run_id,
                row.row_index,
                &rec,
                cumulative,
                scheduler.clock.now(),
            )?;
        }
    }

    let reqs_this_inv = scheduler.requests_used();
    let cumulative_reqs = previous_requests_total.saturating_add(reqs_this_inv);
    let counts = scheduler.store.reconcile_run_counts(run_id)?;
    let status = if paused || counts.completed_rows < counts.total_rows {
        "paused"
    } else {
        "completed"
    };

    let out_ver = scheduler.store.update_run_status(
        run_id,
        status,
        cumulative_reqs,
        output_csv.is_some(),
        scheduler.clock.now(),
    )?;

    let (out_csv_s, ev_jsonl_s, man_json_s) = if let Some(out_path) = output_csv {
        let (ev_path, man_path) = export_run_outputs(
            &scheduler.store,
            run_id,
            out_path,
            safe_csv,
            force_overwrite,
            scheduler.clock.now(),
        )?;
        (
            Some(out_path.display().to_string()),
            Some(ev_path.display().to_string()),
            Some(man_path.display().to_string()),
        )
    } else {
        (None, None, None)
    };

    let next_action = if status == "paused" {
        Some(format!(
            "Paused ({}/{} completed, {} deferred, {} pending). Resume this run with `intel enrich --resume {run_id}`.",
            counts.completed_rows, counts.total_rows, counts.deferred_rows, counts.pending_rows
        ))
    } else if counts.review_rows > 0 || counts.conflict_rows > 0 {
        Some(format!(
            "Completed with rows awaiting review. Export queue with `intel review {run_id} --export queue.csv`."
        ))
    } else {
        None
    };

    Ok(EnrichRunResult {
        run_id: run_id.to_string(),
        status: status.to_string(),
        total_rows: counts.total_rows,
        completed_rows: counts.completed_rows,
        pending_rows: counts.pending_rows,
        deferred_rows: counts.deferred_rows,
        verified_rows: counts.verified_rows,
        review_rows: counts.review_rows,
        conflict_rows: counts.conflict_rows,
        unresolved_rows: counts.unresolved_rows,
        requests_used: cumulative_reqs,
        requests_this_invocation: reqs_this_inv,
        output_csv: out_csv_s,
        evidence_jsonl: ev_jsonl_s,
        manifest_json: man_json_s,
        output_version: out_ver,
        next_action,
    })
}

/// Choose a guaranteed collision-free prefix for added enrichment columns across ALL
/// `ADDED_COLUMN_SUFFIXES`, checking case-insensitively and expanding numerically if every
/// built-in prefix already exists in the user's CSV.
pub fn choose_added_prefix(orig_cols: &[String]) -> String {
    let lower_set: HashSet<String> = orig_cols.iter().map(|s| s.to_ascii_lowercase()).collect();
    let has_collision = |prefix: &str| {
        ADDED_COLUMN_SUFFIXES
            .iter()
            .any(|sfx| lower_set.contains(&format!("{prefix}{sfx}").to_ascii_lowercase()))
    };
    for prefix in ["ci_", "intel_", "ci2_", "ci3_", "company_intel_"] {
        if !has_collision(prefix) {
            return prefix.to_string();
        }
    }
    let mut n = 2u64;
    loop {
        let candidate = format!("company_intel_{n}_");
        if !has_collision(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Independent origin flags derived from observed source modes and metadata (never substring matching!).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginFlags {
    pub sample: bool,
    pub replay: bool,
    pub local: bool,
    pub live: bool,
    pub synthetic_demo: bool,
}

impl OriginFlags {
    pub fn merge(&mut self, other: &Self) {
        self.sample |= other.sample;
        self.replay |= other.replay;
        self.local |= other.local;
        self.live |= other.live;
        self.synthetic_demo |= other.synthetic_demo;
    }

    pub fn from_sources_and_fields(
        sources: &[SourceReport],
        fields: Option<&BTreeMap<String, Evidence>>,
        extra_evidence: Option<&Evidence>,
        synthetic_demo: bool,
        infer_replay_from_synthetic: bool,
    ) -> Self {
        let mut f = Self {
            synthetic_demo,
            ..Default::default()
        };
        for s in sources {
            match s.retrieval_mode {
                Some(RetrievalMode::FixtureSynthetic) => f.sample = true,
                Some(RetrievalMode::OfflineReplay) => f.replay = true,
                Some(RetrievalMode::LocalDataset) => f.local = true,
                Some(
                    RetrievalMode::Live | RetrievalMode::CacheFresh | RetrievalMode::CacheStale,
                ) => f.live = true,
                _ => {}
            }
        }
        if let Some(fmap) = fields {
            for ev in fmap.values() {
                match ev.retrieval_mode {
                    RetrievalMode::FixtureSynthetic => f.sample = true,
                    RetrievalMode::OfflineReplay => f.replay = true,
                    RetrievalMode::LocalDataset => f.local = true,
                    RetrievalMode::Live | RetrievalMode::CacheFresh | RetrievalMode::CacheStale => {
                        f.live = true
                    }
                    _ => {}
                }
            }
        }
        if let Some(ev) = extra_evidence {
            match ev.retrieval_mode {
                RetrievalMode::FixtureSynthetic => f.sample = true,
                RetrievalMode::OfflineReplay => f.replay = true,
                RetrievalMode::LocalDataset => f.local = true,
                RetrievalMode::Live | RetrievalMode::CacheFresh | RetrievalMode::CacheStale => {
                    f.live = true
                }
                _ => {}
            }
        }
        if infer_replay_from_synthetic && synthetic_demo && !f.sample && !f.replay {
            f.replay = true;
        }
        f
    }

    pub fn label(&self, row_status: &str) -> &'static str {
        let kinds = self.sample as u8 + self.replay as u8 + self.local as u8 + self.live as u8;
        let base = if self.sample && self.replay {
            "mixed_sample_and_replay_fixture"
        } else if kinds > 1 {
            if self.sample {
                "mixed_includes_sample_fixture"
            } else if self.replay {
                "mixed_includes_replay_fixture"
            } else {
                "mixed"
            }
        } else if self.sample {
            "sample_fixture"
        } else if self.replay {
            "replay_fixture"
        } else if self.local {
            "user_supplied_local"
        } else if self.live {
            "live_or_cached"
        } else {
            "none"
        };
        if row_status != "done" {
            match base {
                "mixed_sample_and_replay_fixture" => "deferred_mixed_sample_and_replay_fixture",
                "mixed_includes_sample_fixture" => "deferred_mixed_includes_sample_fixture",
                "mixed_includes_replay_fixture" => "deferred_mixed_includes_replay_fixture",
                "mixed" => "deferred_mixed",
                "sample_fixture" => "deferred_sample_fixture",
                "replay_fixture" => "deferred_replay_fixture",
                "user_supplied_local" => "deferred_user_supplied_local",
                "live_or_cached" => "deferred_live_or_cached",
                _ => "deferred",
            }
        } else {
            base
        }
    }
}

/// Normalize pause reasons from enum Debug strings or serde snake_case into canonical snake_case.
pub fn normalize_pause_reason(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "budgetexhausted" | "budget_exhausted" => "budget_exhausted",
        "diskbudgetexhausted" | "disk_budget_exhausted" => "disk_budget_exhausted",
        _ => "paused",
    }
}

pub fn pause_reason_str(reason: PauseReason) -> &'static str {
    match reason {
        PauseReason::BudgetExhausted => "budget_exhausted",
        PauseReason::DiskBudgetExhausted => "disk_budget_exhausted",
    }
}

pub fn deferred_summary_text(pause_reason: Option<&str>, sources: &[SourceReport]) -> String {
    let paused_src = sources
        .iter()
        .find(|s| s.pause_reason.is_some())
        .map(|s| s.source_name.as_str());
    let target = match paused_src {
        Some("first-party-site" | "website") => "checking the website",
        Some("job-boards") => "checking job boards",
        Some("gleif") => "checking GLEIF",
        Some("sec-edgar") => "checking SEC EDGAR",
        Some(_) => "checking remaining sources",
        None => "completing this row",
    };
    match pause_reason.map(normalize_pause_reason) {
        Some("budget_exhausted") => {
            format!("Paused at the request limit. Resume this run to finish {target}.")
        }
        Some("disk_budget_exhausted") => {
            format!(
                "Paused at the local disk budget limit. Free space or raise --max-disk, then resume this run to finish {target}."
            )
        }
        _ => format!("Paused before this row finished. Resume this run to finish {target}."),
    }
}

pub const PENDING_ROW_SUMMARY: &str =
    "Pending; run paused before this row started. Resume this run to process it.";

/// Build safe, separate diagnostics for a paused/deferred row (never promotes legal facts).
pub fn build_deferred_diagnostics(
    rec: &IntelRecord,
    stored_error_detail: Option<&str>,
) -> DeferredDiagnostics {
    let pause_reason = rec
        .pause_reason
        .map(|p| pause_reason_str(p).to_string())
        .or_else(|| stored_error_detail.map(|s| normalize_pause_reason(s).to_string()));
    let website_title_evidence = rec
        .fields
        .get("website_title")
        .filter(|ev| ev.subject_kind == SubjectKind::Website)
        .cloned();
    let website_title = website_title_evidence
        .as_ref()
        .map(|ev| val_to_plain(&ev.value))
        .filter(|s| !s.is_empty());
    let next_step = deferred_summary_text(pause_reason.as_deref(), &rec.sources);
    DeferredDiagnostics {
        pause_reason,
        retrieval_state: "deferred".to_string(),
        website_title,
        website_title_evidence,
        sources: rec.sources.clone(),
        skipped_calls: rec.skipped_calls.clone(),
        synthetic_demo: rec.synthetic_demo,
        next_step,
    }
}

/// Derive independent origin flags for a completed `IntelRecord`.
pub fn record_origin_flags(rec: &IntelRecord, replay_configured: Option<bool>) -> OriginFlags {
    // Only infer `replay` from `rec.synthetic_demo` when replay is configured or unknown (legacy),
    // never on a pure `--sample-dataset` non-replay run with no replay evidence.
    let infer_replay = replay_configured.unwrap_or(true);
    OriginFlags::from_sources_and_fields(
        &rec.sources,
        Some(&rec.fields),
        None,
        rec.synthetic_demo,
        infer_replay,
    )
}

/// Derive independent origin flags for a deferred row's separate diagnostics.
pub fn deferred_origin_flags(diag: &DeferredDiagnostics) -> OriginFlags {
    // Never invent fetched replay data from configuration flags alone when zero bytes were fetched.
    OriginFlags::from_sources_and_fields(
        &diag.sources,
        None,
        diag.website_title_evidence.as_ref(),
        diag.synthetic_demo,
        false,
    )
}

/// Classify a row's visible provenance label for flat CSV and manifests.
pub fn classify_record_origin(rec: &IntelRecord, row_status: &str) -> &'static str {
    record_origin_flags(rec, None).label(row_status)
}

/// Single authoritative projection of a row's status + evidence into the 15 generated CSV columns.
/// Used identically by BOTH `export_run_outputs()` and `verify::verify_manifest_bundle()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedRow {
    pub row_id: String,
    pub row_key: String,
    pub identity_state: String,
    pub retrieval_state: String,
    pub legal_name: String,
    pub lei: String,
    pub cik: String,
    pub registry_id: String,
    pub jurisdiction: String,
    pub company_status: String,
    pub open_postings: String,
    pub website_title: String,
    pub candidate_set_fingerprint: String,
    pub data_origin: String,
    pub summary: String,
}

impl ProjectedRow {
    pub fn into_csv_cells(self, safe_csv: bool) -> [String; 15] {
        let safe = |s: String| {
            if safe_csv { csv_formula_safe(&s) } else { s }
        };
        [
            safe(self.row_id),
            self.row_key,
            self.identity_state,
            self.retrieval_state,
            safe(self.legal_name),
            safe(self.lei),
            safe(self.cik),
            safe(self.registry_id),
            safe(self.jurisdiction),
            safe(self.company_status),
            safe(self.open_postings),
            safe(self.website_title),
            self.candidate_set_fingerprint,
            self.data_origin,
            safe(self.summary),
        ]
    }
}

/// Project one logical row (done / deferred / pending) into generated CSV columns and origin flags.
pub fn project_row(
    row_id: &str,
    row_status: &str,
    record: Option<&IntelRecord>,
    deferred: Option<&DeferredDiagnostics>,
    replay_configured: Option<bool>,
) -> (ProjectedRow, OriginFlags) {
    let row_key = encode_row_key(row_id);
    if row_status == "done" {
        if let Some(rec) = record {
            let get_f = |k: &str| {
                rec.fields
                    .get(k)
                    .map(|e| val_to_plain(&e.value))
                    .unwrap_or_default()
            };
            let accepted = rec.identity_state.is_accepted();
            let flags = record_origin_flags(rec, replay_configured);
            let origin = flags.label("done").to_string();
            let proj = ProjectedRow {
                row_id: row_id.to_string(),
                row_key,
                identity_state: rec.identity_state.as_str().to_string(),
                retrieval_state: rec.retrieval_state.as_str().to_string(),
                legal_name: if accepted {
                    get_f("legal_name")
                } else {
                    String::new()
                },
                lei: if accepted {
                    get_f("lei")
                } else {
                    String::new()
                },
                cik: if accepted {
                    get_f("cik")
                } else {
                    String::new()
                },
                registry_id: if accepted {
                    get_f("registry_id")
                } else {
                    String::new()
                },
                jurisdiction: if accepted {
                    get_f("jurisdiction")
                } else {
                    String::new()
                },
                company_status: if accepted {
                    get_f("company_status")
                } else {
                    String::new()
                },
                open_postings: if accepted {
                    get_f("open_postings")
                } else {
                    String::new()
                },
                website_title: get_f("website_title"),
                candidate_set_fingerprint: rec.candidate_set_fingerprint.clone(),
                data_origin: origin,
                summary: rec.summary.clone(),
            };
            return (proj, flags);
        }
    }
    if row_status == "deferred" {
        let (flags, summary, website_title) = if let Some(d) = deferred {
            let f = deferred_origin_flags(d);
            let sum = deferred_summary_text(d.pause_reason.as_deref(), &d.sources);
            let wt = d
                .website_title_evidence
                .as_ref()
                .filter(|ev| ev.subject_kind == SubjectKind::Website)
                .map(|ev| val_to_plain(&ev.value))
                .or_else(|| d.website_title.clone())
                .unwrap_or_default();
            (f, sum, wt)
        } else {
            (
                OriginFlags::default(),
                deferred_summary_text(None, &[]),
                String::new(),
            )
        };
        let proj = ProjectedRow {
            row_id: row_id.to_string(),
            row_key,
            identity_state: "deferred".to_string(),
            retrieval_state: "deferred".to_string(),
            legal_name: String::new(),
            lei: String::new(),
            cik: String::new(),
            registry_id: String::new(),
            jurisdiction: String::new(),
            company_status: String::new(),
            open_postings: String::new(),
            website_title,
            candidate_set_fingerprint: String::new(),
            data_origin: flags.label("deferred").to_string(),
            summary,
        };
        return (proj, flags);
    }

    // Pending (or any unknown non-done status handled strictly by verifier).
    let proj = ProjectedRow {
        row_id: row_id.to_string(),
        row_key,
        identity_state: row_status.to_string(),
        retrieval_state: "deferred".to_string(),
        legal_name: String::new(),
        lei: String::new(),
        cik: String::new(),
        registry_id: String::new(),
        jurisdiction: String::new(),
        company_status: String::new(),
        open_postings: String::new(),
        website_title: String::new(),
        candidate_set_fingerprint: String::new(),
        data_origin: "none".to_string(),
        summary: PENDING_ROW_SUMMARY.to_string(),
    };
    (proj, OriginFlags::default())
}

/// Atomically stream-export ordered flat CSV + companion evidence JSONL + manifest JSON (written last!).
/// Bounded memory: reads keyset pages of `LEDGER_PAGE_SIZE` rows and hashes incrementally.
pub fn export_run_outputs(
    store: &Store,
    run_id: &str,
    output_csv: &Path,
    safe_csv: bool,
    force_overwrite: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(PathBuf, PathBuf)> {
    let meta = store
        .get_run(run_id)?
        .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

    let parent = match output_csv.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let stem = output_csv
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("results");
    let ev_path = parent.join(format!("{stem}.evidence.jsonl"));
    let man_path = parent.join(format!("{stem}.manifest.json"));

    if !force_overwrite
        && (std::fs::symlink_metadata(output_csv).is_ok()
            || std::fs::symlink_metadata(&ev_path).is_ok()
            || std::fs::symlink_metadata(&man_path).is_ok())
    {
        return Err(IntelError::InvalidInput(format!(
            "one or more output files already exist near '{}'; refusing to overwrite silently",
            output_csv.display()
        )));
    }

    // Use persisted original CSV header order and run configuration when available.
    let snap: Option<RunOptionsSnapshot> = serde_json::from_str(&meta.options_json).ok();
    let row_id_mapping_col: Option<String> = snap.as_ref().and_then(|s| s.mapping.row_id.clone());
    let has_mapping_snapshot = snap.is_some();
    let ds_ns = meta
        .dataset_namespace
        .as_deref()
        .unwrap_or("legacy_unknown");
    let dataset_pins_map: Option<BTreeMap<String, DatasetPin>> = meta
        .dataset_pins_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok());
    let dataset_pins_val: serde_json::Value = meta
        .dataset_pins_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or(serde_json::Value::Null);
    let replay_configured = snap
        .as_ref()
        .is_some_and(|s| s.is_synthetic || s.cache_namespace.starts_with("replay:"));
    let pins_include_sample = dataset_pins_map.as_ref().is_some_and(|m| {
        m.values()
            .any(|p| p.namespace == "sample" || p.origin_kind == "known_sample_fixture")
    });
    let sample_dataset_configured = ds_ns == "sample" || pins_include_sample;

    let mut orig_cols: Vec<String> = snap
        .map(|s| s.input_headers)
        .filter(|h| !h.is_empty())
        .unwrap_or_default();

    let tmp_csv = NamedTempFile::new_in(parent)?;
    let tmp_ev = NamedTempFile::new_in(parent)?;
    let mut csv_wtr = csv::Writer::from_writer(BufWriter::with_capacity(
        64 * 1024,
        HashingWriter::new(tmp_csv.as_file().try_clone()?),
    ));
    let mut ev_wtr =
        BufWriter::with_capacity(64 * 1024, HashingWriter::new(tmp_ev.as_file().try_clone()?));

    let mut exported_rows = 0u64;
    let mut exported_done = 0u64;
    let mut exported_pending = 0u64;
    let mut exported_deferred = 0u64;
    let mut agg_flags = OriginFlags::default();
    let mut chosen_prefix = String::new();
    let mut counts_snapshot: Option<RunCounts> = None;

    // Stream ALL rows and reconcile counters from ONE coherent SQLite read transaction.
    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(run_id),
        )?;
        let counts = query_run_counts_conn(&tx, run_id)?;
        counts_snapshot = Some(counts);

        // Compute exact logical ID multiplicity when a row_id column was mapped.
        let id_counts: std::collections::HashMap<String, u32> = if let Some(ref hdr) =
            row_id_mapping_col
        {
            let mut map: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
            let mut stmt = tx.prepare(
                "SELECT row_index, input_json FROM run_rows WHERE run_id = ?1 ORDER BY row_index ASC",
            )?;
            let mut rows = stmt.query(params![run_id])?;
            while let Some(r) = rows.next()? {
                let ridx: i64 = r.get(0)?;
                let s: String = r.get(1)?;
                let inp: LookupInput = serde_json::from_str(&s).map_err(|_| {
                    IntelError::Fatal(format!(
                        "stored row integrity error [malformed_input_json] (run={run_id}, row_index={ridx}): run_rows.input_json is not valid JSON"
                    ))
                })?;
                if let Some(raw) = inp
                    .extra
                    .get(hdr)
                    .map(|v| v.trim())
                    .filter(|v| !v.is_empty())
                {
                    let entry = map.entry(raw.to_string()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
            map
        } else {
            std::collections::HashMap::new()
        };

        if orig_cols.is_empty() {
            // Fallback for legacy runs created before header order was persisted.
            let mut seen = HashSet::new();
            let mut cursor = 0u64;
            loop {
                let page = all_rows_page_conn(&tx, run_id, cursor, LEDGER_PAGE_SIZE)?;
                if page.is_empty() {
                    break;
                }
                for r in &page {
                    cursor = r.row_index;
                    for k in r.input.extra.keys() {
                        if seen.insert(k.clone()) {
                            orig_cols.push(k.clone());
                        }
                    }
                }
            }
        }

        let prefix = choose_added_prefix(&orig_cols);
        chosen_prefix = prefix.clone();

        let mut header_row: Vec<String> = orig_cols.clone();
        for sfx in ADDED_COLUMN_SUFFIXES {
            header_row.push(format!("{prefix}{sfx}"));
        }
        csv_wtr.write_record(&header_row)?;

        let mut cursor = 0u64;
        let mut line: Vec<String> =
            Vec::with_capacity(orig_cols.len() + ADDED_COLUMN_SUFFIXES.len());

        loop {
            let page = all_rows_page_conn(&tx, run_id, cursor, LEDGER_PAGE_SIZE)?;
            if page.is_empty() {
                break;
            }
            for row in page {
                cursor = row.row_index;
                exported_rows += 1;
                line.clear();

                for col in &orig_cols {
                    let raw = row.input.extra.get(col).map(|s| s.as_str()).unwrap_or("");
                    line.push(if safe_csv {
                        csv_formula_safe(raw)
                    } else {
                        raw.to_string()
                    });
                }

                let row_id_source = if !has_mapping_snapshot {
                    None
                } else if let Some(ref hdr) = row_id_mapping_col {
                    match row
                        .input
                        .extra
                        .get(hdr)
                        .map(|v| v.trim())
                        .filter(|v| !v.is_empty())
                    {
                        None => Some("blank".to_string()),
                        Some(raw) => match id_counts.get(raw).copied().unwrap_or(0) {
                            1 => Some("explicit_unique".to_string()),
                            _ => Some("duplicate".to_string()),
                        },
                    }
                } else {
                    Some("generated".to_string())
                };

                let row_key = encode_row_key(&row.row_id);
                let (proj, row_flags, envelope) = match row.status.as_str() {
                    "done" => {
                        let Some(rec) = row.record else {
                            return Err(IntelError::Fatal(format!(
                                "run '{run_id}' row {} is marked 'done' but has no stored record",
                                row.row_index
                            )));
                        };
                        exported_done += 1;
                        let (p, f) = project_row(
                            &row.row_id,
                            "done",
                            Some(&rec),
                            None,
                            Some(replay_configured),
                        );
                        let env = BundleEnvelope {
                            envelope_version: ENVELOPE_VERSION.to_string(),
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            status: "done".to_string(),
                            record: Some(rec),
                            deferred_diagnostics: None,
                            next_step: None,
                            row_id_source,
                        };
                        (p, f, env)
                    }
                    "deferred" => {
                        exported_deferred += 1;
                        let diag = row
                            .record
                            .as_ref()
                            .map(|r| build_deferred_diagnostics(r, row.error_detail.as_deref()))
                            .unwrap_or_else(|| DeferredDiagnostics {
                                pause_reason: row
                                    .error_detail
                                    .as_deref()
                                    .map(|s| normalize_pause_reason(s).to_string()),
                                retrieval_state: "deferred".to_string(),
                                website_title: None,
                                website_title_evidence: None,
                                sources: Vec::new(),
                                skipped_calls: Vec::new(),
                                synthetic_demo: replay_configured || sample_dataset_configured,
                                next_step: deferred_summary_text(row.error_detail.as_deref(), &[]),
                            });
                        let (p, f) = project_row(
                            &row.row_id,
                            "deferred",
                            None,
                            Some(&diag),
                            Some(replay_configured),
                        );
                        let next_step = diag.next_step.clone();
                        let env = BundleEnvelope {
                            envelope_version: ENVELOPE_VERSION.to_string(),
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            status: "deferred".to_string(),
                            record: None,
                            deferred_diagnostics: Some(diag),
                            next_step: Some(next_step),
                            row_id_source,
                        };
                        (p, f, env)
                    }
                    _ => {
                        let st = if row.status == "pending" {
                            "pending"
                        } else {
                            row.status.as_str()
                        };
                        exported_pending += 1;
                        let (p, f) =
                            project_row(&row.row_id, st, None, None, Some(replay_configured));
                        let env = BundleEnvelope {
                            envelope_version: ENVELOPE_VERSION.to_string(),
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            status: st.to_string(),
                            record: None,
                            deferred_diagnostics: None,
                            next_step: Some(PENDING_ROW_SUMMARY.to_string()),
                            row_id_source,
                        };
                        (p, f, env)
                    }
                };
                agg_flags.merge(&row_flags);
                for cell in proj.into_csv_cells(safe_csv) {
                    line.push(cell);
                }
                csv_wtr.write_record(&line)?;
                serde_json::to_writer(&mut ev_wtr, &envelope)?;
                ev_wtr.write_all(b"\n")?;
            }
        }
        tx.commit()?;
        Ok(())
    })?;

    if let Some(counts) = counts_snapshot {
        if exported_rows != counts.total_rows
            || exported_done != counts.completed_rows
            || exported_pending != counts.pending_rows
            || exported_deferred != counts.deferred_rows
        {
            return Err(IntelError::Fatal(format!(
                "export snapshot mismatch for run '{run_id}': streamed {exported_rows} (done={exported_done}, deferred={exported_deferred}, pending={exported_pending}) vs ledger {} (done={}, deferred={}, pending={})",
                counts.total_rows, counts.completed_rows, counts.deferred_rows, counts.pending_rows
            )));
        }
    }

    let csv_buf_wtr = csv_wtr
        .into_inner()
        .map_err(|e| IntelError::Io(e.into_error()))?;
    let csv_hash_wtr = csv_buf_wtr
        .into_inner()
        .map_err(|e| IntelError::Io(e.into_error()))?;
    let (_, csv_sha256) = csv_hash_wtr.finish()?;
    let ev_hash_wtr = ev_wtr
        .into_inner()
        .map_err(|e| IntelError::Io(e.into_error()))?;
    let (_, ev_sha256) = ev_hash_wtr.finish()?;

    tmp_csv
        .persist(output_csv)
        .map_err(|e| IntelError::Io(e.error))?;
    tmp_ev
        .persist(&ev_path)
        .map_err(|e| IntelError::Io(e.error))?;

    let run_status = if exported_done == exported_rows {
        "completed"
    } else if meta.status == "running" {
        "running"
    } else {
        "paused"
    };
    let next_action = if run_status == "completed" {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(format!(
            "Paused ({exported_done}/{exported_rows} completed, {exported_deferred} deferred, {exported_pending} pending). Resume using the originating SQLite state: intel enrich --resume {}",
            meta.run_id
        ))
    };

    // Write manifest LAST.
    let manifest = serde_json::json!({
        "run_id": meta.run_id,
        "output_version": meta.output_version,
        "exported_at": now.to_rfc3339(),
        "schema_version": meta.schema_version,
        "envelope_version": ENVELOPE_VERSION,
        "resolver_version": meta.resolver_version,
        "run_status": run_status,
        "completed_rows": exported_done,
        "pending_rows": exported_pending,
        "deferred_rows": exported_deferred,
        "dataset_namespace": ds_ns,
        "dataset_pins": dataset_pins_val,
        "input_sha256": meta.input_sha256,
        "sample_dataset_configured": sample_dataset_configured,
        "replay_configured": replay_configured,
        "sample_data_present": agg_flags.sample,
        "replay_data_present": agg_flags.replay,
        "row_count": exported_rows,
        "column_prefix": chosen_prefix,
        "row_key_format": "rk1:hex-utf8",
        "row_key_column": format!("{chosen_prefix}row_key"),
        "row_id_mapping_column": row_id_mapping_col,
        "alignment_provenance_version": if has_mapping_snapshot { serde_json::Value::String("1".to_string()) } else { serde_json::Value::Null },
        "spreadsheet_safe_csv": safe_csv,
        "next_action": next_action,
        "files": {
            "csv": {
                "path": output_csv.file_name().and_then(|s| s.to_str()).unwrap_or("results.csv"),
                "sha256": csv_sha256,
            },
            "evidence_jsonl": {
                "path": ev_path.file_name().and_then(|s| s.to_str()).unwrap_or("results.evidence.jsonl"),
                "sha256": ev_sha256,
            }
        }
    });
    let tmp_man = NamedTempFile::new_in(parent)?;
    std::fs::write(tmp_man.path(), serde_json::to_string_pretty(&manifest)?)?;
    tmp_man
        .persist(&man_path)
        .map_err(|e| IntelError::Io(e.error))?;

    Ok((ev_path, man_path))
}
