use crate::diff::{
    AcceptedIds, AlignmentKind, DiffMeta, compare_accepted_ids, compute_sqlite_alignment,
    extract_accepted_ids, load_run_meta_tx, same_input_proven, scoped_id_of,
};
use crate::error::{IntelError, Result};
use crate::model::{IdentityState, IntelRecord, RetrievalState};
use crate::security::encode_row_key;
use crate::store::Store;
use chrono::{DateTime, Utc};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebaselineRecord {
    pub previous_run_id: String,
    pub previous_output_version: Option<u64>,
    pub previous_scoped_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_accepted_ids: Option<AcceptedIds>,
    pub new_run_id: String,
    pub new_output_version: Option<u64>,
    pub new_scoped_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub rebaselined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchEntry {
    pub row_id: String,
    pub row_key: String,
    pub baseline_run_id: String,
    pub baseline_scoped_id: String,
    pub baseline_identity_state: String,
    pub baseline_open_postings: Option<u64>,
    pub baseline_company_status: Option<String>,
    pub baseline_updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_output_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_accepted_ids: Option<AcceptedIds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_alignment_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_input_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_mapping_col: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_mapping_known: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_row_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_retrieval_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_dataset_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_synthetic: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rebaseline_history: Vec<RebaselineRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchAlert {
    pub event_key: String,
    pub watchlist: String,
    pub row_key: String,
    pub row_id: String,
    /// `"critical_identity"`, `"business_change"`, or `"collection_warning"`.
    pub class: String,
    pub kind: String,
    pub summary: String,
    pub detected_at: String,
    pub acknowledged: bool,
    pub acknowledged_at: Option<String>,
    /// Stable condition identifier (independent of occurrence episode ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchlistFile {
    pub name: String,
    pub created_at: String,
    pub entries: BTreeMap<String, WatchEntry>,
    pub alerts: Vec<WatchAlert>,
    /// Maps active condition key -> active signature so repeated checks emit zero duplicates,
    /// while recovery followed by recurrence allocates a brand-new event occurrence key.
    #[serde(default)]
    pub active_conditions: BTreeMap<String, String>,
    #[serde(default)]
    pub next_event_seq: u64,
}

#[derive(Debug, Clone, Default)]
pub struct WatchAddOptions {
    pub rebaseline: bool,
    pub expect_baseline_run: Option<String>,
    pub expect_output_version: Option<u64>,
    pub reason: Option<String>,
}

fn validate_name(name: &str) -> Result<String> {
    let t = name.trim();
    if t.is_empty()
        || t.len() > 64
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IntelError::InvalidInput(format!(
            "invalid watchlist name '{name}' (use 1-64 ASCII letters, digits, '-', or '_')"
        )));
    }
    Ok(t.to_string())
}

fn watch_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("watchlists")
}

fn watch_path(data_dir: &Path, name: &str) -> PathBuf {
    watch_dir(data_dir).join(format!("{name}.json"))
}

fn watch_lock_path(data_dir: &Path, name: &str) -> PathBuf {
    watch_dir(data_dir).join(format!("{name}.lock"))
}

fn acquire_lock(data_dir: &Path, name: &str, exclusive: bool) -> Result<File> {
    let dir = watch_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(watch_lock_path(data_dir, name))?;
    if exclusive {
        FileExt::lock_exclusive(&f)?;
    } else {
        FileExt::lock_shared(&f)?;
    }
    Ok(f)
}

fn save_atomic(path: &Path, wf: &WatchlistFile) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let bytes = serde_json::to_vec_pretty(wf)?;
    tmp.write_all(&bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| IntelError::Io(e.error))?;
    Ok(())
}

fn load_watchlist_unlocked(data_dir: &Path, valid_name: &str) -> Result<WatchlistFile> {
    let p = watch_path(data_dir, valid_name);
    if !p.exists() {
        return Err(IntelError::NotFound(format!(
            "watchlist '{valid_name}' not found"
        )));
    }
    let raw = std::fs::read(&p)?;
    Ok(serde_json::from_slice(&raw)?)
}

pub fn load_watchlist(data_dir: &Path, name: &str) -> Result<WatchlistFile> {
    let valid = validate_name(name)?;
    let p = watch_path(data_dir, &valid);
    if !p.exists() {
        return Err(IntelError::NotFound(format!(
            "watchlist '{valid}' not found"
        )));
    }
    let _lock = acquire_lock(data_dir, &valid, false)?;
    load_watchlist_unlocked(data_dir, &valid)
}

pub fn create_watchlist(data_dir: &Path, name: &str, now: DateTime<Utc>) -> Result<WatchlistFile> {
    let valid = validate_name(name)?;
    let _lock = acquire_lock(data_dir, &valid, true)?;
    let p = watch_path(data_dir, &valid);
    if p.exists() {
        return Err(IntelError::InvalidInput(format!(
            "watchlist '{valid}' already exists"
        )));
    }
    let wf = WatchlistFile {
        name: valid,
        created_at: now.to_rfc3339(),
        entries: BTreeMap::new(),
        alerts: Vec::new(),
        active_conditions: BTreeMap::new(),
        next_event_seq: 0,
    };
    save_atomic(&p, &wf)?;
    Ok(wf)
}

pub fn add_confirmed_watch(
    data_dir: &Path,
    store: &Store,
    name: &str,
    run_id: &str,
    row_id: &str,
    now: DateTime<Utc>,
) -> Result<WatchEntry> {
    add_confirmed_watch_with_options(
        data_dir,
        store,
        name,
        run_id,
        row_id,
        now,
        &WatchAddOptions::default(),
    )
}

pub fn add_confirmed_watch_with_options(
    data_dir: &Path,
    store: &Store,
    name: &str,
    run_id: &str,
    row_id: &str,
    now: DateTime<Utc>,
    opts: &WatchAddOptions,
) -> Result<WatchEntry> {
    let valid = validate_name(name)?;
    let _lock = acquire_lock(data_dir, &valid, true)?;
    let mut wf = load_watchlist_unlocked(data_dir, &valid)?;

    // Fetch run metadata, alignment kind, and row inside one SQLite read transaction.
    let (meta, align_kind, row_index, status, record_json) = store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let meta = load_run_meta_tx(&tx, run_id)?;
        let align =
            compute_sqlite_alignment(&tx, run_id, meta.mapping_known, meta.mapping_col.as_deref())?;
        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(run_id),
        )?;
        let validated = crate::store::row_validator::load_validated_row_by_id_conn(
            &tx, table_kind, run_id, row_id,
        )?
        .ok_or_else(|| {
            IntelError::NotFound(format!("row '{row_id}' not found in run '{run_id}'"))
        })?;
        let resolved_rj = if validated.row.status == "done" {
            validated.raw_record_json
        } else {
            None
        };
        let ak = align.kind_for(row_id);
        tx.commit()?;
        Ok((
            meta,
            ak,
            validated.row.row_index,
            validated.row.status,
            resolved_rj,
        ))
    })?;

    if status != "done" {
        return Err(IntelError::InvalidInput(
            "cannot watch an unfinished/paused row as a confirmed baseline".to_string(),
        ));
    }
    let rec_str = record_json
        .ok_or_else(|| IntelError::InvalidInput("row has no stored record".to_string()))?;
    let rec: IntelRecord = serde_json::from_str(&rec_str)?;
    if !rec.identity_state.is_accepted() {
        return Err(IntelError::InvalidInput(format!(
            "cannot add unconfirmed row (state={}) as a watch baseline",
            rec.identity_state.as_str()
        )));
    }
    let accepted_ids = extract_accepted_ids(&rec);
    let sid = scoped_id_of(&rec)
        .or_else(|| accepted_ids.primary_display())
        .ok_or_else(|| {
            IntelError::InvalidInput(
                "accepted row has no authoritative scoped identifier".to_string(),
            )
        })?;
    if accepted_ids.is_empty() {
        return Err(IntelError::InvalidInput(
            "accepted row has no authoritative identifiers for safe comparison".to_string(),
        ));
    }

    let rk = encode_row_key(row_id);
    let mut history = Vec::new();
    if let Some(existing) = wf.entries.get(&rk) {
        let same_baseline = existing.baseline_run_id == run_id
            && existing.baseline_output_version == meta.output_version
            && existing.baseline_accepted_ids.as_ref() == Some(&accepted_ids);
        if !opts.rebaseline {
            if same_baseline {
                return Ok(existing.clone());
            }
            return Err(IntelError::InvalidInput(format!(
                "watch baseline for row '{row_id}' is immutable (current baseline run='{}', scoped_id='{}'); pass --rebaseline --expect-baseline-run '{}' --reason '<why>' to replace it explicitly",
                existing.baseline_run_id, existing.baseline_scoped_id, existing.baseline_run_id
            )));
        }
        if opts.expect_baseline_run.as_deref() != Some(existing.baseline_run_id.as_str()) {
            return Err(IntelError::InvalidInput(format!(
                "rebaseline rejected: --expect-baseline-run must match current baseline run '{}'",
                existing.baseline_run_id
            )));
        }
        if let Some(exp_ver) = opts.expect_output_version {
            if existing.baseline_output_version != Some(exp_ver) {
                return Err(IntelError::InvalidInput(format!(
                    "rebaseline rejected: --expect-output-version {exp_ver} does not match current baseline output_version {:?}",
                    existing.baseline_output_version
                )));
            }
        }
        history = existing.rebaseline_history.clone();
        history.push(RebaselineRecord {
            previous_run_id: existing.baseline_run_id.clone(),
            previous_output_version: existing.baseline_output_version,
            previous_scoped_id: existing.baseline_scoped_id.clone(),
            previous_accepted_ids: existing.baseline_accepted_ids.clone(),
            new_run_id: run_id.to_string(),
            new_output_version: meta.output_version,
            new_scoped_id: sid.clone(),
            reason: opts.reason.clone(),
            rebaselined_at: now.to_rfc3339(),
        });
        let suffix = format!(":{rk}");
        wf.active_conditions.retain(|k, _| !k.ends_with(&suffix));
    } else if opts.rebaseline {
        return Err(IntelError::InvalidInput(format!(
            "cannot --rebaseline row '{row_id}': no existing baseline in watchlist '{}'",
            wf.name
        )));
    }

    let entry = WatchEntry {
        row_id: row_id.to_string(),
        row_key: rk.clone(),
        baseline_run_id: run_id.to_string(),
        baseline_scoped_id: sid,
        baseline_identity_state: rec.identity_state.as_str().to_string(),
        baseline_open_postings: rec
            .fields
            .get("open_postings")
            .and_then(|e| e.value.as_u64()),
        baseline_company_status: rec
            .fields
            .get("company_status")
            .and_then(|e| e.value.as_str())
            .map(str::to_string),
        baseline_updated_at: now.to_rfc3339(),
        baseline_output_version: meta.output_version,
        baseline_accepted_ids: Some(accepted_ids),
        baseline_alignment_kind: Some(align_kind.as_str().to_string()),
        baseline_input_sha256: meta.input_sha256,
        baseline_mapping_col: meta.mapping_col,
        baseline_mapping_known: Some(meta.mapping_known),
        baseline_row_index: Some(row_index),
        baseline_retrieval_state: Some(rec.retrieval_state.as_str().to_string()),
        baseline_dataset_namespace: meta.dataset_namespace,
        baseline_synthetic: Some(
            rec.synthetic_demo
                || meta.replay_configured == Some(true)
                || meta.sample_configured == Some(true),
        ),
        rebaseline_history: history,
    };
    wf.entries.insert(rk, entry.clone());
    save_atomic(&watch_path(data_dir, &wf.name), &wf)?;
    Ok(entry)
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchCheckReport {
    pub watchlist: String,
    pub run_id: String,
    pub checked_entries: usize,
    pub new_alerts: Vec<WatchAlert>,
    pub suppressed_duplicates: usize,
    pub baseline_preserved_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn entry_to_meta(entry: &WatchEntry) -> DiffMeta {
    DiffMeta {
        run_id: entry.baseline_run_id.clone(),
        source_kind: "sqlite",
        output_version: entry.baseline_output_version,
        run_status: None,
        input_sha256: entry.baseline_input_sha256.clone(),
        dataset_namespace: entry.baseline_dataset_namespace.clone(),
        resolver_version: None,
        dataset_pins_json: None,
        replay_configured: entry.baseline_synthetic,
        sample_configured: entry
            .baseline_dataset_namespace
            .as_deref()
            .map(|n| n == "sample"),
        mapping_col: entry.baseline_mapping_col.clone(),
        mapping_known: entry.baseline_mapping_known.unwrap_or(false),
        has_legacy_alignment: entry.baseline_alignment_kind.is_none(),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_or_suppress(
    wf: &mut WatchlistFile,
    new_alerts: &mut Vec<WatchAlert>,
    suppressed_duplicates: &mut usize,
    cond_key: String,
    sig: String,
    rk: &str,
    row_id: &str,
    class: &str,
    kind: &str,
    summary: String,
    now: DateTime<Utc>,
) {
    if wf.active_conditions.get(&cond_key).map(String::as_str) == Some(sig.as_str()) {
        *suppressed_duplicates += 1;
        return;
    }
    wf.active_conditions.insert(cond_key.clone(), sig);
    let mut seq = wf
        .next_event_seq
        .max(wf.alerts.len() as u64)
        .saturating_add(1);
    let event_key = loop {
        let candidate = format!("{}:{rk}:{kind}:ep{seq}", wf.name);
        if !wf.alerts.iter().any(|a| a.event_key == candidate) {
            break candidate;
        }
        seq = seq.saturating_add(1);
    };
    wf.next_event_seq = seq;
    let alert = WatchAlert {
        event_key,
        watchlist: wf.name.clone(),
        row_key: rk.to_string(),
        row_id: row_id.to_string(),
        class: class.to_string(),
        kind: kind.to_string(),
        summary,
        detected_at: now.to_rfc3339(),
        acknowledged: false,
        acknowledged_at: None,
        condition_key: Some(cond_key),
        episode: Some(seq),
    };
    wf.alerts.push(alert.clone());
    new_alerts.push(alert);
}

struct LoadedWatchRow {
    row_index: u64,
    status: String,
    record_json: Option<String>,
    align_kind: AlignmentKind,
}

/// Check a watchlist against a saved run using the exact same identity, register-scope,
/// and alignment-provenance primitives as `runs diff` / `bundle diff`.
pub fn check_watchlist_against_run(
    data_dir: &Path,
    store: &Store,
    name: &str,
    run_id: &str,
    now: DateTime<Utc>,
) -> Result<WatchCheckReport> {
    let valid = validate_name(name)?;
    let _lock = acquire_lock(data_dir, &valid, true)?;
    let mut wf = load_watchlist_unlocked(data_dir, &valid)?;

    let entries: Vec<(String, WatchEntry)> = wf
        .entries
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Validate run existence and snapshot all watched rows inside ONE coherent read transaction
    // before mutating the watchlist file.
    let (new_meta, rows_by_rk) = store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let new_meta = load_run_meta_tx(&tx, run_id)?;
        let new_align = compute_sqlite_alignment(
            &tx,
            run_id,
            new_meta.mapping_known,
            new_meta.mapping_col.as_deref(),
        )?;
        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(run_id),
        )?;
        let mut map: BTreeMap<String, Option<LoadedWatchRow>> = BTreeMap::new();
        for (rk, entry) in &entries {
            let loaded = match crate::store::row_validator::load_validated_row_by_id_conn(
                &tx,
                table_kind,
                run_id,
                &entry.row_id,
            )? {
                Some(validated) => {
                    let record_json = if validated.row.status == "done" {
                        validated.raw_record_json
                    } else {
                        None
                    };
                    Some(LoadedWatchRow {
                        row_index: validated.row.row_index,
                        status: validated.row.status,
                        record_json,
                        align_kind: new_align.kind_for(&entry.row_id),
                    })
                }
                None => None,
            };
            map.insert(rk.clone(), loaded);
        }
        tx.commit()?;
        Ok((new_meta, map))
    })?;

    let mut warnings = Vec::new();
    if new_meta.replay_configured == Some(true) || new_meta.sample_configured == Some(true) {
        warnings.push(
            "checked run uses synthetic/replay/sample data — not live production data.".to_string(),
        );
    }
    if matches!(new_meta.run_status.as_deref(), Some("paused" | "running")) {
        warnings.push(format!(
            "checked run '{}' has status '{}'; unfinished rows preserve prior baselines.",
            run_id,
            new_meta.run_status.as_deref().unwrap_or("unknown")
        ));
    }

    let mut new_alerts = Vec::new();
    let mut suppressed_duplicates = 0usize;
    let mut baseline_preserved_count = 0usize;
    let mut missing_entries = Vec::new();
    let checked_entries = entries.len();

    for (rk, entry) in &entries {
        if entry.baseline_dataset_namespace != new_meta.dataset_namespace {
            let msg = format!(
                "dataset namespace differs for '{}': baseline={:?} vs run={:?}",
                entry.row_id, entry.baseline_dataset_namespace, new_meta.dataset_namespace
            );
            if !warnings.contains(&msg) {
                warnings.push(msg);
            }
        }

        // Legacy watchlist entry missing structured AcceptedIds: require reconfirmation instead of guessing!
        let Some(ref old_ids) = entry.baseline_accepted_ids else {
            baseline_preserved_count += 1;
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("legacy:{rk}"),
                "missing_accepted_ids".to_string(),
                rk,
                &entry.row_id,
                "collection_warning",
                "reconfirmation_required",
                format!(
                    "Watch entry '{}' was created by an older format without full accepted identifiers; reconfirm baseline before trusting equivalence.",
                    entry.row_id
                ),
                now,
            );
            continue;
        };
        wf.active_conditions.remove(&format!("legacy:{rk}"));

        let old_meta = entry_to_meta(entry);
        let old_align = AlignmentKind::from_label(entry.baseline_alignment_kind.as_deref());
        let row_opt = rows_by_rk.get(rk).and_then(|o| o.as_ref());

        // Match `runs diff` alignment proof rule: refuse to guess identity changes across changed
        // inputs when either side uses generated/blank/duplicate/unproven row IDs.
        let same_inp = row_opt.is_some_and(|r| {
            same_input_proven(
                &old_meta,
                &new_meta,
                entry.baseline_row_index,
                Some(r.row_index),
                &entry.row_id,
                &entry.row_id,
            )
        });
        let alignment_unsafe = match row_opt {
            Some(r) => !same_inp && (!old_align.is_stable() || !r.align_kind.is_stable()),
            None => !same_inp && !old_align.is_stable(),
        };
        if alignment_unsafe {
            baseline_preserved_count += 1;
            let sig = format!(
                "{}:{}",
                old_align.as_str(),
                row_opt.map(|r| r.align_kind.as_str()).unwrap_or("missing")
            );
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("alignment:{rk}"),
                sig,
                rk,
                &entry.row_id,
                "collection_warning",
                "alignment_uncertain",
                format!(
                    "Row alignment for '{}' is uncertain across changed inputs ({} vs {}); baseline ({}) preserved.",
                    entry.row_id,
                    old_align.as_str(),
                    row_opt.map(|r| r.align_kind.as_str()).unwrap_or("missing"),
                    entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        }
        wf.active_conditions.remove(&format!("alignment:{rk}"));

        // Missing row in a valid run -> explicit warning + preserve baseline!
        let Some(row) = row_opt else {
            missing_entries.push(entry.row_id.clone());
            baseline_preserved_count += 1;
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("missing:{rk}"),
                "missing_from_run".to_string(),
                rk,
                &entry.row_id,
                "collection_warning",
                "watched_row_missing",
                format!(
                    "Watched row '{}' is missing from run '{}'; prior good baseline ({}) preserved.",
                    entry.row_id, run_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        };
        wf.active_conditions.remove(&format!("missing:{rk}"));

        // Unfinished row (never read provisional JSON!).
        if row.status != "done" {
            baseline_preserved_count += 1;
            let sig = format!("paused:{}", row.status);
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("outage:{rk}"),
                sig.clone(),
                rk,
                &entry.row_id,
                "collection_warning",
                "collection_degraded",
                format!(
                    "Watch row '{}' is incomplete ({sig}); prior good baseline ({}) preserved.",
                    entry.row_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        }

        let Some(ref rjson) = row.record_json else {
            baseline_preserved_count += 1;
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("outage:{rk}"),
                "missing_record".to_string(),
                rk,
                &entry.row_id,
                "collection_warning",
                "collection_degraded",
                format!(
                    "Watch row '{}' is missing its stored evidence record; baseline ({}) preserved.",
                    entry.row_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        };
        let rec: IntelRecord = serde_json::from_str(rjson)?;

        if matches!(
            rec.retrieval_state,
            RetrievalState::Unavailable | RetrievalState::Deferred | RetrievalState::Partial
        ) {
            baseline_preserved_count += 1;
            let sig = format!("retrieval_{}", rec.retrieval_state.as_str());
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("outage:{rk}"),
                sig.clone(),
                rk,
                &entry.row_id,
                "collection_warning",
                "collection_degraded",
                format!(
                    "Watch row '{}' retrieval is {sig}; prior good baseline ({}) preserved.",
                    entry.row_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        }
        // Only clear outage condition once row is done AND RetrievalState::Complete.
        wf.active_conditions.remove(&format!("outage:{rk}"));

        // Non-accepted identity states.
        if rec.identity_state == IdentityState::Conflict {
            baseline_preserved_count += 1;
            let sig = rec.candidate_set_fingerprint.clone();
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("conflict:{rk}"),
                sig,
                rk,
                &entry.row_id,
                "critical_identity",
                "new_conflict",
                format!(
                    "Conflict detected for watched row '{}'; baseline ({}) preserved pending review.",
                    entry.row_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        }
        wf.active_conditions.remove(&format!("conflict:{rk}"));

        if !rec.identity_state.is_accepted() {
            baseline_preserved_count += 1;
            let state_str = rec.identity_state.as_str();
            emit_or_suppress(
                &mut wf,
                &mut new_alerts,
                &mut suppressed_duplicates,
                format!("state:{rk}"),
                state_str.to_string(),
                rk,
                &entry.row_id,
                "collection_warning",
                "identity_not_confirmed",
                format!(
                    "Watch row '{}' is in non-accepted state '{state_str}'; prior good baseline ({}) preserved.",
                    entry.row_id, entry.baseline_scoped_id
                ),
                now,
            );
            continue;
        }
        wf.active_conditions.remove(&format!("state:{rk}"));

        // Shared production accepted-ID comparison (matches `runs diff` & `bundle diff`).
        let new_ids = extract_accepted_ids(&rec);
        let new_sid = scoped_id_of(&rec)
            .or_else(|| new_ids.primary_display())
            .unwrap_or_else(|| "unknown".to_string());
        let (rel, reasons) = compare_accepted_ids(old_ids, &new_ids);

        match rel {
            "different" => {
                baseline_preserved_count += 1;
                let sig = format!("{}->{new_sid}", entry.baseline_scoped_id);
                emit_or_suppress(
                    &mut wf,
                    &mut new_alerts,
                    &mut suppressed_duplicates,
                    format!("reassigned:{rk}"),
                    sig,
                    rk,
                    &entry.row_id,
                    "critical_identity",
                    "identity_reassigned",
                    format!(
                        "Identity changed for '{}': {} -> {} ({}); explicit review required before advancing baseline.",
                        entry.row_id,
                        entry.baseline_scoped_id,
                        new_sid,
                        reasons.join(",")
                    ),
                    now,
                );
                continue;
            }
            "conflict" => {
                baseline_preserved_count += 1;
                let sig = format!(
                    "{}->{new_sid}:{}",
                    entry.baseline_scoped_id,
                    reasons.join(",")
                );
                emit_or_suppress(
                    &mut wf,
                    &mut new_alerts,
                    &mut suppressed_duplicates,
                    format!("idconflict:{rk}"),
                    sig,
                    rk,
                    &entry.row_id,
                    "critical_identity",
                    "identity_conflict",
                    format!(
                        "Accepted identifiers conflict for '{}': {} vs {} ({}); baseline preserved pending review.",
                        entry.row_id,
                        entry.baseline_scoped_id,
                        new_sid,
                        reasons.join(",")
                    ),
                    now,
                );
                continue;
            }
            "unlinked" | "lost" => {
                baseline_preserved_count += 1;
                let sig = format!("{rel}:{}->{new_sid}", entry.baseline_scoped_id);
                emit_or_suppress(
                    &mut wf,
                    &mut new_alerts,
                    &mut suppressed_duplicates,
                    format!("unlinked:{rk}"),
                    sig,
                    rk,
                    &entry.row_id,
                    "collection_warning",
                    "identity_unlinked",
                    format!(
                        "Accepted identifiers cannot be proven equivalent for '{}' ({rel}: {} vs {}); baseline preserved.",
                        entry.row_id, entry.baseline_scoped_id, new_sid
                    ),
                    now,
                );
                continue;
            }
            _ => {
                // Proven same entity (adding or removing corroborating extra IDs stays "same"!).
                wf.active_conditions.remove(&format!("reassigned:{rk}"));
                wf.active_conditions.remove(&format!("idconflict:{rk}"));
                wf.active_conditions.remove(&format!("unlinked:{rk}"));
            }
        }

        let mut preserved_for_missing_field = false;

        // Observed job postings (never equate missing field with zero!).
        let new_jobs = rec
            .fields
            .get("open_postings")
            .and_then(|e| e.value.as_u64());
        let jobs_key = format!("jobs:{rk}");
        let jobs_missing_key = format!("jobs_missing:{rk}");
        match (entry.baseline_open_postings, new_jobs) {
            (Some(old_j), Some(new_j)) => {
                wf.active_conditions.remove(&jobs_missing_key);
                if old_j != new_j {
                    let sig = format!("{old_j}->{new_j}");
                    emit_or_suppress(
                        &mut wf,
                        &mut new_alerts,
                        &mut suppressed_duplicates,
                        jobs_key,
                        sig,
                        rk,
                        &entry.row_id,
                        "business_change",
                        "observed_jobs_changed",
                        format!(
                            "Observed job postings for '{}' changed from {old_j} to {new_j}.",
                            entry.row_id
                        ),
                        now,
                    );
                } else {
                    wf.active_conditions.remove(&jobs_key);
                }
            }
            (Some(old_j), None) => {
                preserved_for_missing_field = true;
                emit_or_suppress(
                    &mut wf,
                    &mut new_alerts,
                    &mut suppressed_duplicates,
                    jobs_missing_key,
                    "missing".to_string(),
                    rk,
                    &entry.row_id,
                    "collection_warning",
                    "observed_jobs_unavailable",
                    format!(
                        "Observed job postings missing for '{}' (baseline was {old_j}); missing is not treated as zero.",
                        entry.row_id
                    ),
                    now,
                );
            }
            (None, _) => {
                wf.active_conditions.remove(&jobs_missing_key);
            }
        }

        // Confirmed company status (never equate missing field with unchanged/empty!).
        let new_status = rec
            .fields
            .get("company_status")
            .and_then(|e| e.value.as_str())
            .map(str::to_string);
        let st_key = format!("status:{rk}");
        let st_missing_key = format!("status_missing:{rk}");
        match (&entry.baseline_company_status, &new_status) {
            (Some(old_s), Some(new_s)) => {
                wf.active_conditions.remove(&st_missing_key);
                if old_s != new_s {
                    let sig = format!("{old_s}->{new_s}");
                    emit_or_suppress(
                        &mut wf,
                        &mut new_alerts,
                        &mut suppressed_duplicates,
                        st_key,
                        sig,
                        rk,
                        &entry.row_id,
                        "business_change",
                        "company_status_changed",
                        format!(
                            "Confirmed company status for '{}' changed from '{old_s}' to '{new_s}'.",
                            entry.row_id
                        ),
                        now,
                    );
                } else {
                    wf.active_conditions.remove(&st_key);
                }
            }
            (Some(old_s), None) => {
                preserved_for_missing_field = true;
                emit_or_suppress(
                    &mut wf,
                    &mut new_alerts,
                    &mut suppressed_duplicates,
                    st_missing_key,
                    "missing".to_string(),
                    rk,
                    &entry.row_id,
                    "collection_warning",
                    "company_status_unavailable",
                    format!(
                        "Confirmed company status missing for '{}' (baseline was '{old_s}'); baseline preserved.",
                        entry.row_id
                    ),
                    now,
                );
            }
            (None, _) => {
                wf.active_conditions.remove(&st_missing_key);
            }
        }

        if preserved_for_missing_field {
            baseline_preserved_count += 1;
        }
    }

    save_atomic(&watch_path(data_dir, &wf.name), &wf)?;
    Ok(WatchCheckReport {
        watchlist: wf.name,
        run_id: run_id.to_string(),
        checked_entries,
        new_alerts,
        suppressed_duplicates,
        baseline_preserved_count,
        missing_entries,
        warnings,
    })
}

pub fn acknowledge_alert(
    data_dir: &Path,
    name: &str,
    event_key: &str,
    now: DateTime<Utc>,
) -> Result<WatchAlert> {
    let valid = validate_name(name)?;
    let _lock = acquire_lock(data_dir, &valid, true)?;
    let mut wf = load_watchlist_unlocked(data_dir, &valid)?;
    let matches: Vec<usize> = wf
        .alerts
        .iter()
        .enumerate()
        .filter(|(_, a)| a.event_key == event_key)
        .map(|(i, _)| i)
        .collect();
    if matches.is_empty() {
        return Err(IntelError::NotFound(format!(
            "alert '{event_key}' not found"
        )));
    }
    if matches.len() > 1 {
        return Err(IntelError::InvalidInput(format!(
            "alert event_key '{event_key}' matches {} stored alerts from a legacy file; refusing to acknowledge ambiguously",
            matches.len()
        )));
    }
    let alert = &mut wf.alerts[matches[0]];
    alert.acknowledged = true;
    alert.acknowledged_at = Some(now.to_rfc3339());
    let cloned = alert.clone();
    save_atomic(&watch_path(data_dir, &wf.name), &wf)?;
    Ok(cloned)
}
