use crate::clock::MockClock;
use crate::config::AppConfig;
use crate::enrich::{ColumnMapping, compute_file_sha256, run_enrich_new};
use crate::error::{IntelError, Result};
use crate::model::{Freshness, IdentityState, LookupInput, RetrievalMode, SubjectKind};
use crate::normalize::normalize_name_for_retrieval;
use crate::pipeline::LookupOptions;
use crate::scheduler::Scheduler;
use crate::store::Store;
use crate::transport::{
    BoxFuture, HttpRequest, HttpResponse, HttpTransport, ReplayEntry, ReplayTransport,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug, Clone, Deserialize)]
pub struct BenchmarkCase {
    pub id: String,
    pub family: String,
    pub input_type: String,
    pub synthetic: bool,
    pub input: LookupInput,
    pub candidates: Vec<crate::model::Candidate>,
    pub gold_candidate_id: Option<String>,
    pub expect_conflict: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverMetrics {
    pub name: String,
    pub total_cases: usize,
    pub gold_resolvable: usize,
    pub auto_verified: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub abstained: usize,
    pub conflict_auto_merges: usize,
    pub precision_pct: Option<f64>,
    pub coverage_pct: Option<f64>,
    pub correct_per_1000: f64,
}

/// Independent verification report read back from exported CSV, JSONL, and manifest files.
#[derive(Debug, Clone, Serialize)]
pub struct ExportIntegrityReport {
    pub ok: bool,
    pub expected_rows: usize,
    pub csv_rows: usize,
    pub jsonl_rows: usize,
    pub missing_row_ids: Vec<String>,
    pub unexpected_row_ids: Vec<String>,
    pub duplicate_row_ids: Vec<String>,
    pub reordered_rows: usize,
    pub csv_hash_match: bool,
    pub jsonl_hash_match: bool,
    pub field_mismatches: usize,
    pub errors: Vec<String>,
}

/// Separate disk usage breakdown so DB bytes are never conflated with inputs or exports.
#[derive(Debug, Clone, Serialize)]
pub struct DiskFootprint {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub datasets_bytes: u64,
    pub staging_bytes: u64,
    pub locks_bytes: u64,
    pub data_dir_total_bytes: u64,
    pub input_csv_bytes: u64,
    pub export_csv_bytes: u64,
    pub export_jsonl_bytes: u64,
    pub export_manifest_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhaseMetrics {
    pub phase: String,
    pub rows: u64,
    pub unique_entities: u64,
    pub elapsed_ms: u128,
    pub rows_per_sec: f64,
    pub scheduler_requests: u64,
    pub transport_dispatches: u64,
    pub peak_rss_mib: Option<f64>,
    pub integrity: ExportIntegrityReport,
    pub disk: DiskFootprint,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaleMetrics {
    pub rows: u64,
    pub unique_entities: u64,
    pub phases: Vec<PhaseMetrics>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub synthetic_only: bool,
    pub note: String,
    pub baseline_exact_id: ResolverMetrics,
    pub baseline_norm_name: ResolverMetrics,
    pub company_intel_resolver: ResolverMetrics,
    pub scale: Option<ScaleMetrics>,
}

const EMBEDDED_IDENTITY_BENCHMARK: &str =
    include_str!("../fixtures/identity_benchmark_synthetic.json");

/// Strict mock transport that records every dispatch and immediately errors if ANY request occurs.
#[derive(Clone)]
pub struct FailOnCallTransport {
    calls: Arc<AtomicU64>,
    namespace: String,
    synthetic: bool,
}

impl Default for FailOnCallTransport {
    fn default() -> Self {
        Self {
            calls: Arc::new(AtomicU64::new(0)),
            namespace: "synthetic:fail-on-call".to_string(),
            synthetic: true,
        }
    }
}

impl FailOnCallTransport {
    pub fn with_namespace(namespace: impl Into<String>, synthetic: bool) -> Self {
        Self {
            calls: Arc::new(AtomicU64::new(0)),
            namespace: namespace.into(),
            synthetic,
        }
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HttpTransport for FailOnCallTransport {
    fn is_synthetic(&self) -> bool {
        self.synthetic
    }

    fn cache_namespace(&self) -> String {
        self.namespace.clone()
    }

    fn get(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Err(IntelError::Transport {
                url: req.url,
                message: "UNEXPECTED outbound call during cache-only warm replay!".to_string(),
            })
        })
    }
}

/// Verify exported CSV, companion evidence JSONL, and manifest hashes against expected ordered row keys.
pub fn verify_export_integrity(
    expected_row_ids: &[String],
    csv_path: &Path,
    jsonl_path: &Path,
    manifest_path: &Path,
    expected_legal_name_by_row: Option<&HashMap<String, String>>,
) -> Result<ExportIntegrityReport> {
    let mut errors = Vec::new();
    let manifest_raw = std::fs::read_to_string(manifest_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw)?;

    let expected_csv_sha = manifest
        .pointer("/files/csv/sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let expected_jsonl_sha = manifest
        .pointer("/files/evidence_jsonl/sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let actual_csv_sha = compute_file_sha256(csv_path)?;
    let actual_jsonl_sha = compute_file_sha256(jsonl_path)?;
    let csv_hash_match = !expected_csv_sha.is_empty() && actual_csv_sha == expected_csv_sha;
    let jsonl_hash_match = !expected_jsonl_sha.is_empty() && actual_jsonl_sha == expected_jsonl_sha;
    if !csv_hash_match {
        errors.push(format!(
            "CSV SHA-256 mismatch: manifest={expected_csv_sha} actual={actual_csv_sha}"
        ));
    }
    if !jsonl_hash_match {
        errors.push(format!(
            "Evidence JSONL SHA-256 mismatch: manifest={expected_jsonl_sha} actual={actual_jsonl_sha}"
        ));
    }

    // Stream CSV back and inspect ordered row IDs + optional legal_name check.
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_path(csv_path)?;
    let headers: Vec<String> = rdr.headers()?.iter().map(String::from).collect();
    let rid_col = headers
        .iter()
        .position(|h| h == "ci_row_id")
        .or_else(|| headers.iter().position(|h| h == "row_id"));
    let lname_col = headers.iter().position(|h| h == "ci_legal_name");
    let state_col = headers.iter().position(|h| h == "ci_identity_state");

    let mut actual_ids: Vec<String> = Vec::with_capacity(expected_row_ids.len());
    let mut field_mismatches = 0usize;
    let mut rec = csv::StringRecord::new();
    while rdr.read_record(&mut rec)? {
        let rid = rid_col.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        if let Some(exp_names) = expected_legal_name_by_row {
            if let Some(exp_ln) = exp_names.get(&rid) {
                let got_ln = lname_col.and_then(|i| rec.get(i)).unwrap_or("");
                let got_st = state_col.and_then(|i| rec.get(i)).unwrap_or("");
                if got_ln != exp_ln || got_st != "verified" {
                    field_mismatches += 1;
                }
            }
        }
        actual_ids.push(rid);
    }

    // Count evidence JSONL lines independently and check row_id sequence.
    let mut jsonl_ids: Vec<String> = Vec::with_capacity(expected_row_ids.len());
    let jfile = BufReader::new(File::open(jsonl_path)?);
    for line in jfile.lines() {
        let l = line?;
        if l.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(&l)?;
        jsonl_ids.push(v["row_id"].as_str().unwrap_or("").to_string());
    }

    if jsonl_ids != actual_ids {
        errors.push(format!(
            "Evidence JSONL row sequence ({}) does not match CSV row sequence ({})",
            jsonl_ids.len(),
            actual_ids.len()
        ));
    }

    let expected_set: HashSet<&str> = expected_row_ids.iter().map(|s| s.as_str()).collect();
    let mut seen_actual: HashSet<String> = HashSet::new();
    let mut duplicate_row_ids: Vec<String> = Vec::new();
    let mut unexpected_row_ids: Vec<String> = Vec::new();

    for id in &actual_ids {
        if !seen_actual.insert(id.clone()) {
            duplicate_row_ids.push(id.clone());
        }
        if !expected_set.contains(id.as_str()) {
            unexpected_row_ids.push(id.clone());
        }
    }

    let missing_row_ids: Vec<String> = expected_row_ids
        .iter()
        .filter(|id| !seen_actual.contains(id.as_str()))
        .cloned()
        .collect();

    let mut reordered_rows = 0usize;
    for (idx, exp_id) in expected_row_ids.iter().enumerate() {
        if let Some(got_id) = actual_ids.get(idx) {
            if got_id != exp_id {
                reordered_rows += 1;
            }
        }
    }

    if !missing_row_ids.is_empty() {
        errors.push(format!("{} missing row ID(s)", missing_row_ids.len()));
    }
    if !unexpected_row_ids.is_empty() {
        errors.push(format!("{} unexpected row ID(s)", unexpected_row_ids.len()));
    }
    if !duplicate_row_ids.is_empty() {
        errors.push(format!("{} duplicate row ID(s)", duplicate_row_ids.len()));
    }
    if reordered_rows > 0 {
        errors.push(format!(
            "{reordered_rows} row(s) out of original input order"
        ));
    }
    if field_mismatches > 0 {
        errors.push(format!(
            "{field_mismatches} row(s) had unexpected legal_name/state"
        ));
    }

    let ok = errors.is_empty();
    Ok(ExportIntegrityReport {
        ok,
        expected_rows: expected_row_ids.len(),
        csv_rows: actual_ids.len(),
        jsonl_rows: jsonl_ids.len(),
        missing_row_ids,
        unexpected_row_ids,
        duplicate_row_ids,
        reordered_rows,
        csv_hash_match,
        jsonl_hash_match,
        field_mismatches,
        errors,
    })
}

/// Evaluate resolver + two fair baselines on the embedded default fixture (works from any cwd!).
pub fn run_identity_benchmark_embedded()
-> Result<(ResolverMetrics, ResolverMetrics, ResolverMetrics, bool)> {
    run_identity_benchmark_str(EMBEDDED_IDENTITY_BENCHMARK)
}

/// Evaluate resolver + two fair baselines on the same frozen candidate sets.
pub fn run_identity_benchmark(
    path: &Path,
) -> Result<(ResolverMetrics, ResolverMetrics, ResolverMetrics, bool)> {
    let raw = std::fs::read_to_string(path)?;
    run_identity_benchmark_str(&raw)
}

pub fn run_identity_benchmark_str(
    raw: &str,
) -> Result<(ResolverMetrics, ResolverMetrics, ResolverMetrics, bool)> {
    let cases: Vec<BenchmarkCase> = serde_json::from_str(raw)?;
    let synthetic_only = cases.iter().all(|c| c.synthetic);
    let now: DateTime<Utc> = "2026-12-22T12:00:00Z".parse().unwrap();

    let mut exact = MetricsAcc::new("baseline_exact_id_only");
    let mut norm = MetricsAcc::new("baseline_normalized_name");
    let mut ours = MetricsAcc::new("company_intel_resolver");

    for case in &cases {
        let b1_pick = exact_id_baseline(&case.input, &case.candidates);
        exact.record(case, b1_pick.as_deref());

        let b2_pick = norm_name_baseline(&case.input, &case.candidates);
        norm.record(case, b2_pick.as_deref());

        let rec = crate::resolver::resolve(
            case.input.clone(),
            case.candidates.clone(),
            None,
            Vec::new(),
            Vec::new(),
            &[],
            now,
            case.synthetic,
        );
        let pick = if rec.identity_state == IdentityState::Verified {
            rec.selected_candidate_id.as_deref()
        } else {
            None
        };
        ours.record(case, pick);
    }

    Ok((exact.finish(), norm.finish(), ours.finish(), synthetic_only))
}

type SyntheticFixture = (
    PathBuf,
    BTreeMap<String, Vec<ReplayEntry>>,
    Vec<String>,
    HashMap<String, String>,
);

fn build_synthetic_fixture(bench_dir: &Path, rows: u64, unique: u64) -> Result<SyntheticFixture> {
    std::fs::create_dir_all(bench_dir)?;
    let csv_path = bench_dir.join(format!("input_{rows}_{unique}.csv"));
    let mut expected_ids = Vec::with_capacity(rows as usize);
    let mut expected_names = HashMap::with_capacity(rows as usize);
    let mut replay_map: BTreeMap<String, Vec<ReplayEntry>> = BTreeMap::new();

    for i in 0..unique {
        let lei = format!("549300BENCH{:09}", i);
        let url = format!("https://api.gleif.org/api/v1/lei-records/{lei}");
        replay_map.insert(
            url,
            vec![ReplayEntry {
                status: 200,
                content_type: Some("application/vnd.api+json".to_string()),
                etag: Some(format!("\"v1-{i}\"")),
                last_modified: None,
                retry_after: None,
                body: serde_json::json!({
                    "meta": {"goldenCopy": {"publishDate": "2026-12-22T00:00:00Z"}},
                    "data": {
                        "type": "lei-records",
                        "id": lei,
                        "attributes": {
                            "lei": lei,
                            "entity": {
                                "legalName": {"name": format!("Synthetic Bench Entity {i} Ltd")},
                                "legalAddress": {"city": "London", "country": "GB"},
                                "jurisdiction": "GB",
                                "registeredAt": {"id": "RA000585"},
                                "registeredAs": format!("{:08}", 100000 + i),
                                "status": "ACTIVE"
                            },
                            "registration": {"status": "ISSUED", "lastUpdateDate": "2026-12-01T00:00:00Z"}
                        }
                    }
                }),
                body_text: None,
                final_url: None,
            }],
        );
    }

    if !csv_path.exists() {
        let mut wtr = csv::Writer::from_path(&csv_path)?;
        wtr.write_record(["row_id", "name", "lei", "country"])?;
        for r in 0..rows {
            let i = r % unique;
            let rid = format!("b{r}");
            let nm = format!("Synthetic Bench Entity {i} Ltd");
            let lei = format!("549300BENCH{:09}", i);
            wtr.write_record([&rid, &nm, &lei, "GB"])?;
            expected_ids.push(rid.clone());
            expected_names.insert(rid, nm);
        }
        wtr.flush()?;
    } else {
        for r in 0..rows {
            let i = r % unique;
            let rid = format!("b{r}");
            expected_ids.push(rid.clone());
            expected_names.insert(rid, format!("Synthetic Bench Entity {i} Ltd"));
        }
    }

    Ok((csv_path, replay_map, expected_ids, expected_names))
}

fn measure_disk(
    store: &Store,
    input_csv: &Path,
    out_csv: &Path,
    out_jsonl: &Path,
    out_manifest: &Path,
) -> DiskFootprint {
    let du = store.disk_usage_bytes();
    let flen = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    DiskFootprint {
        db_bytes: du.db_bytes,
        wal_bytes: du.wal_bytes,
        shm_bytes: du.shm_bytes,
        datasets_bytes: du.datasets_bytes,
        staging_bytes: du.staging_bytes,
        locks_bytes: du.locks_bytes,
        data_dir_total_bytes: du.total_bytes,
        input_csv_bytes: flen(input_csv),
        export_csv_bytes: flen(out_csv),
        export_jsonl_bytes: flen(out_jsonl),
        export_manifest_bytes: flen(out_manifest),
    }
}

/// Run a single benchmark phase (`cold`, `warm-online`, `warm-offline`) or `combined`.
pub async fn run_scale_benchmark(
    rows: u64,
    unique: u64,
    phase: &str,
    bench_dir_override: Option<&Path>,
) -> Result<ScaleMetrics> {
    if rows > 0 && unique == 0 {
        return Err(IntelError::InvalidInput(
            "benchmark 'unique' must be >= 1 when 'rows' > 0".to_string(),
        ));
    }
    let tmp_guard;
    let bench_dir = match bench_dir_override {
        Some(p) => p.to_path_buf(),
        None => {
            tmp_guard = tempfile::tempdir()?;
            tmp_guard.path().to_path_buf()
        }
    };
    let data_dir = bench_dir.join("data");
    let exports_dir = bench_dir.join("exports");
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&exports_dir)?;

    let (csv_path, replay_map, expected_ids, expected_names) =
        build_synthetic_fixture(&bench_dir, rows, unique)?;
    let store = Store::open(&data_dir)?;
    let clock = Arc::new(MockClock::new("2026-12-22T12:00:00Z".parse().unwrap()));
    let opts = LookupOptions {
        requested_fields: vec!["legal_name".to_string(), "lei".to_string()],
        enabled_sources: None,
        explain: false,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    };

    let run_list: Vec<&str> = match phase {
        "cold" => vec!["cold"],
        "warm-online" => vec!["warm-online"],
        "warm-offline" => vec!["warm-offline"],
        "combined" => vec!["cold", "warm-online", "warm-offline"],
        other => {
            return Err(IntelError::InvalidInput(format!(
                "unknown benchmark phase '{other}' (expected combined, cold, warm-online, warm-offline)"
            )));
        }
    };

    let mut phases = Vec::new();
    for ph in run_list {
        let mut cfg = AppConfig::default_with_data_dir(data_dir.clone());
        cfg.sequential = false;
        let out_csv = exports_dir.join(format!("{ph}.csv"));
        let out_jsonl = exports_dir.join(format!("{ph}.evidence.jsonl"));
        let out_manifest = exports_dir.join(format!("{ph}.manifest.json"));

        let bench_ns = format!("synthetic:bench_{rows}_{unique}");
        let (elapsed_ms, sched_reqs, transport_calls) = match ph {
            "cold" => {
                let transport = Arc::new(ReplayTransport::from_map_with_namespace(
                    replay_map.clone(),
                    true,
                    bench_ns.clone(),
                ));
                let sched = Scheduler::new(cfg, store.clone(), clock.clone(), transport.clone());
                let t0 = Instant::now();
                let res = run_enrich_new(
                    &sched,
                    &csv_path,
                    &ColumnMapping::default(),
                    &opts,
                    Some(&out_csv),
                    true,
                    true,
                )
                .await?;
                (
                    t0.elapsed().as_millis().max(1),
                    res.requests_this_invocation,
                    transport.call_count() as u64,
                )
            }
            "warm-online" => {
                // Strict mock: fails immediately if ANY unexpected outbound request happens!
                cfg.offline = false;
                let strict = Arc::new(FailOnCallTransport::with_namespace(bench_ns.clone(), true));
                let sched = Scheduler::new(cfg, store.clone(), clock.clone(), strict.clone());
                let t0 = Instant::now();
                let res = run_enrich_new(
                    &sched,
                    &csv_path,
                    &ColumnMapping::default(),
                    &opts,
                    Some(&out_csv),
                    true,
                    true,
                )
                .await?;
                (
                    t0.elapsed().as_millis().max(1),
                    res.requests_this_invocation,
                    strict.calls(),
                )
            }
            "warm-offline" => {
                cfg.offline = true;
                let strict = Arc::new(FailOnCallTransport::with_namespace(bench_ns, true));
                let sched = Scheduler::new(cfg, store.clone(), clock.clone(), strict.clone());
                let t0 = Instant::now();
                let res = run_enrich_new(
                    &sched,
                    &csv_path,
                    &ColumnMapping::default(),
                    &opts,
                    Some(&out_csv),
                    true,
                    true,
                )
                .await?;
                (
                    t0.elapsed().as_millis().max(1),
                    res.requests_this_invocation,
                    strict.calls(),
                )
            }
            other => {
                return Err(IntelError::InvalidInput(format!(
                    "unknown benchmark phase '{other}' (expected combined, cold, warm-online, warm-offline)"
                )));
            }
        };

        let integrity = verify_export_integrity(
            &expected_ids,
            &out_csv,
            &out_jsonl,
            &out_manifest,
            Some(&expected_names),
        )?;
        let disk = measure_disk(&store, &csv_path, &out_csv, &out_jsonl, &out_manifest);
        phases.push(PhaseMetrics {
            phase: ph.to_string(),
            rows,
            unique_entities: unique,
            elapsed_ms,
            rows_per_sec: (rows as f64) / (elapsed_ms as f64 / 1000.0),
            scheduler_requests: sched_reqs,
            transport_dispatches: transport_calls,
            peak_rss_mib: read_peak_rss_mib(),
            integrity,
            disk,
        });
    }

    Ok(ScaleMetrics {
        rows,
        unique_entities: unique,
        phases,
    })
}

fn read_peak_rss_mib() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some((kb / 1024.0 * 100.0).round() / 100.0);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn exact_id_baseline(input: &LookupInput, cands: &[crate::model::Candidate]) -> Option<String> {
    let matches: Vec<&crate::model::Candidate> = cands
        .iter()
        .filter(|c| {
            (input.lei.is_some() && input.lei == c.lei)
                || (input.cik.is_some() && input.cik == c.cik)
                || (input.registry.is_some()
                    && input.number.is_some()
                    && input.registry.as_deref().map(|s| s.to_ascii_uppercase())
                        == c.registry.as_deref().map(|s| s.to_ascii_uppercase())
                    && input.number == c.registry_number)
        })
        .collect();
    if matches.len() == 1 {
        Some(matches[0].candidate_id.clone())
    } else {
        None
    }
}

fn norm_name_baseline(input: &LookupInput, cands: &[crate::model::Candidate]) -> Option<String> {
    let qn = input.name.as_deref()?;
    let q_norm = normalize_name_for_retrieval(qn);
    cands
        .iter()
        .find(|c| {
            c.legal_name
                .as_deref()
                .map(normalize_name_for_retrieval)
                .as_deref()
                == Some(q_norm.as_str())
        })
        .map(|c| c.candidate_id.clone())
}

struct MetricsAcc {
    name: &'static str,
    total: usize,
    resolvable: usize,
    verified: usize,
    tp: usize,
    fp: usize,
    abstained: usize,
    conflict_auto: usize,
}

impl MetricsAcc {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            total: 0,
            resolvable: 0,
            verified: 0,
            tp: 0,
            fp: 0,
            abstained: 0,
            conflict_auto: 0,
        }
    }

    fn record(&mut self, case: &BenchmarkCase, picked: Option<&str>) {
        self.total += 1;
        if case.gold_candidate_id.is_some() {
            self.resolvable += 1;
        }
        match picked {
            Some(id) => {
                self.verified += 1;
                if case.expect_conflict {
                    self.conflict_auto += 1;
                }
                if case.gold_candidate_id.as_deref() == Some(id) {
                    self.tp += 1;
                } else {
                    self.fp += 1;
                }
            }
            None => self.abstained += 1,
        }
    }

    fn finish(self) -> ResolverMetrics {
        let precision_pct = if self.verified > 0 {
            Some(((self.tp as f64 / self.verified as f64) * 10000.0).round() / 100.0)
        } else {
            None
        };
        let coverage_pct = if self.resolvable > 0 {
            Some(((self.tp as f64 / self.resolvable as f64) * 10000.0).round() / 100.0)
        } else {
            None
        };
        let correct_per_1000 = if self.total > 0 {
            ((self.tp as f64 / self.total as f64) * 1000.0 * 10.0).round() / 10.0
        } else {
            0.0
        };
        ResolverMetrics {
            name: self.name.to_string(),
            total_cases: self.total,
            gold_resolvable: self.resolvable,
            auto_verified: self.verified,
            true_positives: self.tp,
            false_positives: self.fp,
            abstained: self.abstained,
            conflict_auto_merges: self.conflict_auto,
            precision_pct,
            coverage_pct,
            correct_per_1000,
        }
    }
}

/// Helper to build synthetic benchmark candidate entries cleanly in code/tests.
#[allow(clippy::too_many_arguments)]
pub fn synthetic_cand(
    id: &str,
    source: &str,
    name: &str,
    country: &str,
    registry: Option<&str>,
    number: Option<&str>,
    lei: Option<&str>,
    cik: Option<&str>,
) -> crate::model::Candidate {
    crate::model::Candidate {
        candidate_id: id.to_string(),
        subject_kind: SubjectKind::LegalEntity,
        source_name: source.to_string(),
        display_name: name.to_string(),
        legal_name: Some(name.to_string()),
        jurisdiction: Some(country.to_string()),
        country: Some(country.to_string()),
        city: None,
        lei: lei.map(String::from),
        cik: cik.map(String::from),
        registry: registry.map(String::from),
        registry_number: number.map(String::from),
        company_status: Some("ACTIVE".to_string()),
        lei_registration_status: lei.map(|_| "ISSUED".to_string()),
        record_ref: Some(format!("synthetic://{id}")),
        effective_date: Some("2026-12-22".to_string()),
        dataset_or_digest: Some("synthetic".to_string()),
        retrieval_mode: RetrievalMode::FixtureSynthetic,
        freshness: Freshness::Snapshot,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields: Vec::new(),
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    }
}
