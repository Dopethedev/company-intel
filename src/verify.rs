use crate::config::RECORD_SCHEMA_VERSION;
use crate::enrich::{
    ADDED_COLUMN_SUFFIXES, ENVELOPE_VERSION, OriginFlags, deferred_origin_flags, project_row,
    record_origin_flags,
};
use crate::error::{IntelError, Result};
use crate::model::{DeferredDiagnostics, IntelRecord};
use crate::security::{decode_row_key, encode_row_key, safe_archive_join};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REPORTED_ITEMS: usize = 25;
const MAX_CELL_PREVIEW_CHARS: usize = 60;

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub complete: bool,
    pub legacy_inference: bool,
    pub source_kind: &'static str,
    pub manifest_path: String,
    pub run_id: Option<String>,
    pub run_status: Option<String>,
    pub output_version: Option<u64>,
    pub schema_version: Option<String>,
    pub envelope_version: Option<String>,
    pub dataset_namespace: Option<String>,
    pub sample_data_present: Option<bool>,
    pub replay_data_present: Option<bool>,
    pub sample_dataset_configured: Option<bool>,
    pub replay_configured: Option<bool>,
    pub declared_row_count: Option<u64>,
    pub completed_rows: Option<u64>,
    pub pending_rows: Option<u64>,
    pub deferred_rows: Option<u64>,
    pub csv_row_count: u64,
    pub jsonl_row_count: u64,
    pub csv_sha256_match: bool,
    pub jsonl_sha256_match: bool,
    pub row_id_order_match: bool,
    pub semantic_parity_ok: bool,
    pub duplicate_row_ids: Vec<String>,
    pub mismatched_rows: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    pub integrity_note: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedBundleFiles {
    pub manifest_name: String,
    pub manifest_path: PathBuf,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha256: String,
    pub csv_rel: String,
    pub csv_path: PathBuf,
    pub csv_sha256: String,
    pub ev_rel: String,
    pub ev_path: PathBuf,
    pub ev_sha256: String,
}

/// Stream-verify an exported Company Intel bundle (manifest + CSV + evidence JSONL)
/// with ZERO database access, ZERO network access, and bounded memory.
///
/// File integrity and semantic projection verify internal consistency against the manifest;
/// they do NOT independently authenticate underlying registry or user-supplied source claims.
pub fn verify_manifest_bundle(manifest_path: &Path) -> Result<VerifyReport> {
    let (rep, _) = verify_manifest_bundle_detailed(manifest_path, "manifest")?;
    Ok(rep)
}

pub(crate) fn verify_manifest_bundle_detailed(
    manifest_path: &Path,
    source_kind: &'static str,
) -> Result<(VerifyReport, Option<VerifiedBundleFiles>)> {
    let mut rep = VerifyReport {
        ok: false,
        complete: false,
        legacy_inference: false,
        source_kind,
        manifest_path: manifest_path.display().to_string(),
        run_id: None,
        run_status: None,
        output_version: None,
        schema_version: None,
        envelope_version: None,
        dataset_namespace: None,
        sample_data_present: None,
        replay_data_present: None,
        sample_dataset_configured: None,
        replay_configured: None,
        declared_row_count: None,
        completed_rows: None,
        pending_rows: None,
        deferred_rows: None,
        csv_row_count: 0,
        jsonl_row_count: 0,
        csv_sha256_match: false,
        jsonl_sha256_match: false,
        row_id_order_match: false,
        semantic_parity_ok: false,
        duplicate_row_ids: Vec::new(),
        mismatched_rows: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
        next_step: None,
        integrity_note: "Bundle integrity verifies internal file hashes, envelope alignment, and generated CSV-to-evidence consistency only; it does not independently authenticate external source truth or verify pinned dataset rows against an archived snapshot. On the originating SQLite state, run `intel runs audit-tickers <RUN_ID>` to audit ticker-driven rows against pinned sec-tickers data.",
    };

    if !manifest_path.exists() {
        rep.errors.push(format!(
            "manifest file not found: '{}'",
            manifest_path.display()
        ));
        return Ok((rep, None));
    }
    let man_meta = std::fs::symlink_metadata(manifest_path)?;
    if !man_meta.is_file() {
        rep.errors.push(format!(
            "manifest path is not a regular file: '{}'",
            manifest_path.display()
        ));
        return Ok((rep, None));
    }
    if man_meta.len() > MAX_MANIFEST_BYTES {
        rep.errors.push(format!(
            "manifest file exceeds safe limit ({} > {MAX_MANIFEST_BYTES} bytes)",
            man_meta.len()
        ));
        return Ok((rep, None));
    }

    let raw = std::fs::read(manifest_path)?;
    let manifest_sha256 = hex::encode(Sha256::digest(&raw));
    let man: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            rep.errors.push(format!("invalid manifest JSON: {e}"));
            return Ok((rep, None));
        }
    };
    let Some(man_obj) = man.as_object() else {
        rep.errors
            .push("manifest root must be a JSON object".to_string());
        return Ok((rep, None));
    };

    let base_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    rep.run_id = man_obj
        .get("run_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    rep.run_status = man_obj
        .get("run_status")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    rep.output_version = man_obj.get("output_version").and_then(|v| v.as_u64());
    rep.schema_version = man_obj
        .get("schema_version")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    rep.envelope_version = man_obj
        .get("envelope_version")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    rep.dataset_namespace = man_obj
        .get("dataset_namespace")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    rep.sample_data_present = man_obj.get("sample_data_present").and_then(|v| v.as_bool());
    rep.replay_data_present = man_obj.get("replay_data_present").and_then(|v| v.as_bool());
    rep.sample_dataset_configured = man_obj
        .get("sample_dataset_configured")
        .and_then(|v| v.as_bool());
    rep.replay_configured = man_obj.get("replay_configured").and_then(|v| v.as_bool());
    rep.declared_row_count = man_obj.get("row_count").and_then(|v| v.as_u64());
    rep.completed_rows = man_obj.get("completed_rows").and_then(|v| v.as_u64());
    rep.pending_rows = man_obj.get("pending_rows").and_then(|v| v.as_u64());
    rep.deferred_rows = man_obj.get("deferred_rows").and_then(|v| v.as_u64());

    let is_v2 = match rep.envelope_version.as_deref() {
        Some(ENVELOPE_VERSION) => true,
        Some(other) => {
            rep.errors.push(format!(
                "unsupported envelope_version '{other}' (expected '{ENVELOPE_VERSION}')"
            ));
            return Ok((rep, None));
        }
        None => {
            rep.legacy_inference = true;
            rep.warnings.push(
                "Legacy manifest without 'envelope_version'/'run_status'; completion is inferred strictly from row envelopes. Re-export from SQLite via `intel runs export <run_id> --output <path>` to upgrade."
                    .to_string(),
            );
            false
        }
    };

    if let Some(ref sv) = rep.schema_version {
        if sv != RECORD_SCHEMA_VERSION {
            rep.errors.push(format!(
                "incompatible schema_version '{sv}' (expected '{RECORD_SCHEMA_VERSION}')"
            ));
        }
    } else {
        rep.errors
            .push("manifest missing required field 'schema_version'".to_string());
    }

    if rep.declared_row_count.is_none() {
        rep.errors
            .push("manifest missing required non-negative integer field 'row_count'".to_string());
    }

    if is_v2 {
        if rep.run_id.is_none() {
            rep.errors
                .push("manifest missing required non-empty field 'run_id'".to_string());
        }
        match rep.run_status.as_deref() {
            Some("completed" | "paused" | "running") => {}
            Some(other) => rep.errors.push(format!(
                "manifest has invalid run_status '{other}' (expected 'completed', 'paused', or 'running')"
            )),
            None => rep
                .errors
                .push("manifest missing required field 'run_status'".to_string()),
        }
        for (name, val) in [
            ("completed_rows", rep.completed_rows),
            ("pending_rows", rep.pending_rows),
            ("deferred_rows", rep.deferred_rows),
        ] {
            if val.is_none() {
                rep.errors.push(format!(
                    "manifest missing required non-negative integer field '{name}'"
                ));
            }
        }
        if let (Some(total), Some(done), Some(pend), Some(def)) = (
            rep.declared_row_count,
            rep.completed_rows,
            rep.pending_rows,
            rep.deferred_rows,
        ) {
            let sum = done.saturating_add(pend).saturating_add(def);
            if sum != total {
                rep.errors.push(format!(
                    "manifest status counters do not add up to row_count ({done} + {pend} + {def} = {sum} != {total})"
                ));
            }
            if rep.run_status.as_deref() == Some("completed")
                && (done != total || pend != 0 || def != 0)
            {
                rep.errors.push(format!(
                    "manifest claims run_status='completed' with incomplete counters (completed={done}/{total}, deferred={def}, pending={pend})"
                ));
            }
            if matches!(rep.run_status.as_deref(), Some("paused" | "running")) && done == total {
                rep.errors.push(format!(
                    "manifest claims run_status='{}' even though all {total} rows are completed",
                    rep.run_status.as_deref().unwrap_or("")
                ));
            }
        }
        if rep.sample_data_present.is_none() {
            rep.errors
                .push("manifest missing required boolean field 'sample_data_present'".to_string());
        }
        if rep.replay_data_present.is_none() {
            rep.errors
                .push("manifest missing required boolean field 'replay_data_present'".to_string());
        }
        if man_obj
            .get("column_prefix")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.is_empty())
        {
            rep.errors
                .push("manifest missing required non-empty field 'column_prefix'".to_string());
        }
        if man_obj
            .get("row_key_column")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.is_empty())
        {
            rep.errors
                .push("manifest missing required non-empty field 'row_key_column'".to_string());
        }
        if man_obj.get("row_key_format").and_then(|v| v.as_str()) != Some("rk1:hex-utf8") {
            rep.errors.push(
                "manifest missing or unsupported 'row_key_format' (expected 'rk1:hex-utf8')"
                    .to_string(),
            );
        }
        if !man_obj
            .get("spreadsheet_safe_csv")
            .is_some_and(|v| v.is_boolean())
        {
            rep.errors
                .push("manifest missing required boolean field 'spreadsheet_safe_csv'".to_string());
        }
        if rep.dataset_namespace.as_deref() == Some("sample")
            && rep.sample_dataset_configured == Some(false)
        {
            rep.errors.push(
                "manifest dataset_namespace='sample' contradicts sample_dataset_configured=false"
                    .to_string(),
            );
        }
        if rep.dataset_namespace.as_deref() == Some("normal")
            && rep.sample_dataset_configured == Some(true)
        {
            rep.errors.push(
                "manifest dataset_namespace='normal' contradicts sample_dataset_configured=true"
                    .to_string(),
            );
        }
    }

    let csv_rel = man
        .pointer("/files/csv/path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let csv_expected_sha = man
        .pointer("/files/csv/sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ev_rel = man
        .pointer("/files/evidence_jsonl/path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ev_expected_sha = man
        .pointer("/files/evidence_jsonl/sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if csv_rel.is_empty() || csv_expected_sha.is_empty() {
        rep.errors
            .push("manifest missing files.csv.path or files.csv.sha256".to_string());
        return Ok((rep, None));
    }
    if ev_rel.is_empty() || ev_expected_sha.is_empty() {
        rep.errors.push(
            "manifest missing files.evidence_jsonl.path or files.evidence_jsonl.sha256".to_string(),
        );
        return Ok((rep, None));
    }
    if !is_valid_hex64(csv_expected_sha) {
        rep.errors
            .push("manifest files.csv.sha256 is not a valid 64-character hex digest".to_string());
    }
    if !is_valid_hex64(ev_expected_sha) {
        rep.errors.push(
            "manifest files.evidence_jsonl.sha256 is not a valid 64-character hex digest"
                .to_string(),
        );
    }

    let csv_path = match safe_bundle_path(base_dir, csv_rel) {
        Ok(p) => p,
        Err(e) => {
            rep.errors
                .push(format!("unsafe CSV companion path '{csv_rel}': {e}"));
            return Ok((rep, None));
        }
    };
    let ev_path = match safe_bundle_path(base_dir, ev_rel) {
        Ok(p) => p,
        Err(e) => {
            rep.errors
                .push(format!("unsafe JSONL companion path '{ev_rel}': {e}"));
            return Ok((rep, None));
        }
    };

    // Reject symlinks anywhere along the path (leaf or intermediate directory) before reading.
    let check_no_symlink =
        |base: &Path, target: &Path, label: &str| -> std::result::Result<(), String> {
            let Ok(rel_tail) = target.strip_prefix(base) else {
                return Err(format!("{label} escaped bundle root"));
            };
            let mut cur = base.to_path_buf();
            for comp in rel_tail.components() {
                cur.push(comp);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "{label} uses disallowed symlink '{}'",
                                cur.display()
                            ));
                        }
                    }
                    Err(_) => {
                        return Err(format!(
                            "missing companion {label} file '{}'",
                            target.display()
                        ));
                    }
                }
            }
            match std::fs::symlink_metadata(target) {
                Ok(meta) if meta.is_file() => Ok(()),
                Ok(_) => Err(format!(
                    "companion {label} path '{}' is not a regular file",
                    target.display()
                )),
                Err(_) => Err(format!(
                    "missing companion {label} file '{}'",
                    target.display()
                )),
            }
        };
    let csv_ok = match check_no_symlink(base_dir, &csv_path, "CSV") {
        Ok(()) => true,
        Err(msg) => {
            rep.errors.push(msg);
            false
        }
    };
    let ev_ok = match check_no_symlink(base_dir, &ev_path, "evidence JSONL") {
        Ok(()) => true,
        Err(msg) => {
            rep.errors.push(msg);
            false
        }
    };
    if !csv_ok || !ev_ok {
        return Ok((rep, None));
    }

    // 1. Streaming SHA-256 verification.
    let actual_csv_sha = stream_sha256(&csv_path)?;
    rep.csv_sha256_match = actual_csv_sha.eq_ignore_ascii_case(csv_expected_sha);
    if !rep.csv_sha256_match {
        rep.errors.push(format!(
            "CSV SHA-256 mismatch (manifest={csv_expected_sha}, actual={actual_csv_sha})"
        ));
    }

    let actual_ev_sha = stream_sha256(&ev_path)?;
    rep.jsonl_sha256_match = actual_ev_sha.eq_ignore_ascii_case(ev_expected_sha);
    if !rep.jsonl_sha256_match {
        rep.errors.push(format!(
            "evidence JSONL SHA-256 mismatch (manifest={ev_expected_sha}, actual={actual_ev_sha})"
        ));
    }

    // 2. Stream CSV and JSONL side-by-side in lockstep, validating alignment AND semantic projection.
    let prefix = man
        .get("column_prefix")
        .and_then(|v| v.as_str())
        .unwrap_or("ci_");
    let row_id_header = format!("{prefix}row_id");
    let row_key_header = man
        .get("row_key_column")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{prefix}row_key"));

    let mut csv_rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(BufReader::new(File::open(&csv_path)?));
    let headers = match csv_rdr.headers() {
        Ok(h) => h.clone(),
        Err(e) => {
            rep.errors.push(format!("failed to read CSV headers: {e}"));
            return Ok((rep, None));
        }
    };
    let mut header_seen: HashSet<String> = HashSet::new();
    for (idx, h) in headers.iter().enumerate() {
        if !header_seen.insert(h.to_string()) {
            rep.errors.push(format!(
                "CSV contains duplicate header '{h}' (column {})",
                idx + 1
            ));
        }
    }
    let find_unique_col = |target: &str| -> std::result::Result<Option<usize>, String> {
        let matches: Vec<usize> = headers
            .iter()
            .enumerate()
            .filter(|(_, h)| *h == target)
            .map(|(i, _)| i)
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches[0])),
            _ => Err(format!(
                "CSV has duplicate column '{target}' at positions {matches:?}"
            )),
        }
    };

    let rid_col = match find_unique_col(&row_id_header) {
        Ok(Some(i)) => i,
        Ok(None) => {
            rep.errors.push(format!(
                "CSV missing expected logical ID column '{row_id_header}'"
            ));
            return Ok((rep, None));
        }
        Err(e) => {
            rep.errors.push(e);
            return Ok((rep, None));
        }
    };
    let rkey_col = match find_unique_col(&row_key_header) {
        Ok(Some(i)) => Some(i),
        Ok(None) => {
            if is_v2 || man.get("row_key_column").is_some() {
                rep.errors.push(format!(
                    "CSV missing declared canonical row_key column '{row_key_header}'"
                ));
                return Ok((rep, None));
            }
            None
        }
        Err(e) => {
            rep.errors.push(e);
            return Ok((rep, None));
        }
    };

    // Map all 15 generated CSV columns under the manifest's declared `column_prefix`.
    let mut gen_col_indices: [Option<usize>; 15] = [None; 15];
    let mut missing_gen_cols = Vec::new();
    for (i, sfx) in ADDED_COLUMN_SUFFIXES.iter().enumerate() {
        let col_name = if *sfx == "row_key" {
            row_key_header.as_str()
        } else {
            ""
        };
        let target_name = if !col_name.is_empty() {
            col_name.to_string()
        } else {
            format!("{prefix}{sfx}")
        };
        match find_unique_col(&target_name) {
            Ok(Some(pos)) => gen_col_indices[i] = Some(pos),
            Ok(None) => {
                missing_gen_cols.push(target_name);
            }
            Err(e) => {
                rep.errors.push(e);
                return Ok((rep, None));
            }
        }
    }
    if is_v2 && !missing_gen_cols.is_empty() {
        rep.errors.push(format!(
            "CSV missing required generated column(s) for prefix '{prefix}': {missing_gen_cols:?}"
        ));
    }
    let check_all_semantic_cols = is_v2 || missing_gen_cols.is_empty();
    let gen_col_set: HashSet<usize> = gen_col_indices.iter().flatten().copied().collect();
    let orig_cols: Vec<(usize, String)> = headers
        .iter()
        .enumerate()
        .filter(|(i, _)| !gen_col_set.contains(i))
        .map(|(i, h)| (i, h.to_string()))
        .collect();
    let orig_col_names: HashSet<&str> = orig_cols.iter().map(|(_, h)| h.as_str()).collect();

    let safe_csv = man
        .get("spreadsheet_safe_csv")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let mut ev_lines = BufReader::new(File::open(&ev_path)?).lines();
    let mut csv_iter = csv_rdr.records();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut order_ok = true;
    let mut semantic_ok = missing_gen_cols.is_empty() || !is_v2;
    let mut semantic_errors = 0u64;
    let mut count_done = 0u64;
    let mut count_pending = 0u64;
    let mut count_deferred = 0u64;
    let mut agg_flags = OriginFlags::default();
    let mut line_no = 0u64;

    let push_mismatch = |mismatched: &mut Vec<String>, msg: String| {
        if mismatched.len() < MAX_REPORTED_ITEMS {
            mismatched.push(msg);
        }
    };

    loop {
        let next_csv = csv_iter.next();
        let next_ev = loop {
            match ev_lines.next() {
                Some(Ok(s)) if s.trim().is_empty() => continue,
                other => break other,
            }
        };

        match (next_csv, next_ev) {
            (None, None) => break,
            (Some(c_res), None) => {
                rep.csv_row_count += 1;
                order_ok = false;
                if let Err(e) = c_res {
                    rep.errors.push(format!(
                        "CSV decode error at row {}: {e}",
                        rep.csv_row_count
                    ));
                }
                for extra_c in csv_iter.by_ref() {
                    rep.csv_row_count += 1;
                    if let Err(e) = extra_c {
                        rep.errors.push(format!(
                            "CSV decode error at row {}: {e}",
                            rep.csv_row_count
                        ));
                    }
                }
                rep.errors.push(format!(
                    "CSV has more rows ({}) than evidence JSONL ({})",
                    rep.csv_row_count, rep.jsonl_row_count
                ));
                break;
            }
            (None, Some(e_res)) => {
                rep.jsonl_row_count += 1;
                order_ok = false;
                if let Err(e) = e_res {
                    rep.errors.push(format!(
                        "JSONL read error at row {}: {e}",
                        rep.jsonl_row_count
                    ));
                }
                for extra_e in ev_lines.by_ref() {
                    match extra_e {
                        Ok(s) if s.trim().is_empty() => continue,
                        Ok(_) => rep.jsonl_row_count += 1,
                        Err(e) => {
                            rep.jsonl_row_count += 1;
                            rep.errors.push(format!(
                                "JSONL read error at row {}: {e}",
                                rep.jsonl_row_count
                            ));
                        }
                    }
                }
                rep.errors.push(format!(
                    "evidence JSONL has more rows ({}) than CSV ({})",
                    rep.jsonl_row_count, rep.csv_row_count
                ));
                break;
            }
            (Some(c_res), Some(e_res)) => {
                line_no += 1;
                rep.csv_row_count += 1;
                rep.jsonl_row_count += 1;

                let csv_rec = match c_res {
                    Ok(r) => r,
                    Err(e) => {
                        order_ok = false;
                        rep.errors
                            .push(format!("CSV decode error at row {line_no}: {e}"));
                        continue;
                    }
                };
                let ev_str = match e_res {
                    Ok(s) => s,
                    Err(e) => {
                        order_ok = false;
                        rep.errors
                            .push(format!("JSONL read error at row {line_no}: {e}"));
                        continue;
                    }
                };
                let ev_val: Value = match serde_json::from_str(&ev_str) {
                    Ok(v) => v,
                    Err(e) => {
                        order_ok = false;
                        rep.errors.push(format!(
                            "truncated or malformed JSONL at row {line_no}: {e}"
                        ));
                        continue;
                    }
                };
                let Some(ev_obj) = ev_val.as_object() else {
                    order_ok = false;
                    semantic_ok = false;
                    semantic_errors += 1;
                    push_mismatch(
                        &mut rep.mismatched_rows,
                        format!("row {line_no}: JSONL envelope must be a JSON object"),
                    );
                    continue;
                };

                // Block downgrade attacks where manifest omits `envelope_version` while envelopes are v2.
                if !is_v2 && ev_obj.get("envelope_version").is_some() {
                    semantic_ok = false;
                    semantic_errors += 1;
                    push_mismatch(
                        &mut rep.mismatched_rows,
                        format!(
                            "row {line_no}: envelope declares envelope_version, but manifest omits 'envelope_version' (possible manifest downgrade)"
                        ),
                    );
                }
                if is_v2 {
                    match ev_obj.get("envelope_version").and_then(|v| v.as_str()) {
                        Some(ENVELOPE_VERSION) => {}
                        other => {
                            semantic_ok = false;
                            semantic_errors += 1;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: invalid or missing envelope_version {other:?} (expected '{ENVELOPE_VERSION}')"
                                ),
                            );
                        }
                    }
                }

                // Check row_index (required in v2, validated when present in legacy).
                match ev_obj.get("row_index").and_then(|v| v.as_u64()) {
                    Some(ev_idx) if ev_idx == line_no => {}
                    Some(ev_idx) => {
                        order_ok = false;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!("row {line_no}: jsonl row_index={ev_idx} (expected {line_no})"),
                        );
                    }
                    None if is_v2 => {
                        order_ok = false;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!("row {line_no}: jsonl missing required integer 'row_index'"),
                        );
                    }
                    None => {}
                }

                // Check row_id (required in v2 & non-empty string).
                let ev_rid = match ev_obj.get("row_id").and_then(|v| v.as_str()) {
                    Some(s) if !s.is_empty() => s,
                    _ if is_v2 => {
                        order_ok = false;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!("row {line_no}: jsonl missing required non-empty 'row_id'"),
                        );
                        continue;
                    }
                    _ => ev_obj.get("row_id").and_then(|v| v.as_str()).unwrap_or(""),
                };

                let csv_rid = csv_rec.get(rid_col).unwrap_or("");
                if let Some(kc) = rkey_col {
                    let csv_rkey = csv_rec.get(kc).unwrap_or("").trim();
                    let ev_rkey_opt = ev_obj.get("row_key").and_then(|v| v.as_str());
                    let expected_rkey = encode_row_key(ev_rid);

                    if !seen_keys.insert(csv_rkey.to_string()) {
                        order_ok = false;
                        if rep.duplicate_row_ids.len() < MAX_REPORTED_ITEMS {
                            rep.duplicate_row_ids.push(truncate_preview(csv_rkey));
                        }
                    }

                    let decoded_ok = match decode_row_key(csv_rkey) {
                        Ok(d) => Some(d),
                        Err(e) => {
                            order_ok = false;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: invalid csv row_key '{}' ({e})",
                                    truncate_preview(csv_rkey)
                                ),
                            );
                            None
                        }
                    };
                    if csv_rkey != expected_rkey {
                        order_ok = false;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!(
                                "row {line_no}: csv_row_key='{}' expected='{}'",
                                truncate_preview(csv_rkey),
                                truncate_preview(&expected_rkey)
                            ),
                        );
                    }
                    match ev_rkey_opt {
                        Some(ev_rk) if ev_rk == expected_rkey => {}
                        Some(ev_rk) => {
                            order_ok = false;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: jsonl_row_key='{}' expected='{}'",
                                    truncate_preview(ev_rk),
                                    truncate_preview(&expected_rkey)
                                ),
                            );
                        }
                        None if is_v2 => {
                            order_ok = false;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!("row {line_no}: jsonl missing required 'row_key'"),
                            );
                        }
                        None => {}
                    }
                    if let Some(decoded) = decoded_ok {
                        let expected_disp = if safe_csv {
                            crate::security::csv_formula_safe(&decoded)
                        } else {
                            decoded.clone()
                        };
                        if csv_rid != expected_disp {
                            order_ok = false;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: csv_row_id='{}' disagrees with row_key (expected '{}')",
                                    truncate_preview(csv_rid),
                                    truncate_preview(&expected_disp)
                                ),
                            );
                        }
                    }
                } else {
                    // Legacy bundle without canonical row_key column.
                    if !seen_keys.insert(csv_rid.to_string()) {
                        order_ok = false;
                        if rep.duplicate_row_ids.len() < MAX_REPORTED_ITEMS {
                            rep.duplicate_row_ids.push(truncate_preview(csv_rid));
                        }
                    }
                    let expected_disp = if safe_csv {
                        crate::security::csv_formula_safe(ev_rid)
                    } else {
                        ev_rid.to_string()
                    };
                    if csv_rid != ev_rid && csv_rid != expected_disp {
                        order_ok = false;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!(
                                "row {line_no}: csv='{}' jsonl='{}'",
                                truncate_preview(csv_rid),
                                truncate_preview(ev_rid)
                            ),
                        );
                    }
                }

                // Validate durable status and envelope payload contract.
                let row_status = match ev_obj.get("status").and_then(|v| v.as_str()) {
                    Some(s) if !s.is_empty() => s,
                    None if !is_v2 => "done",
                    _ => {
                        semantic_ok = false;
                        semantic_errors += 1;
                        push_mismatch(
                            &mut rep.mismatched_rows,
                            format!("row {line_no}: missing required envelope 'status'"),
                        );
                        continue;
                    }
                };
                if !matches!(row_status, "done" | "pending" | "deferred") {
                    semantic_ok = false;
                    semantic_errors += 1;
                    push_mismatch(
                        &mut rep.mismatched_rows,
                        format!(
                            "row {line_no}: unsupported envelope status '{}' (expected done, pending, or deferred)",
                            truncate_preview(row_status)
                        ),
                    );
                    continue;
                }

                let mut decoded_rec: Option<IntelRecord> = None;
                let mut decoded_diag: Option<DeferredDiagnostics> = None;

                match row_status {
                    "done" => {
                        count_done += 1;
                        let Some(rec_val) = ev_obj.get("record").filter(|v| v.is_object()) else {
                            semantic_ok = false;
                            semantic_errors += 1;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: completed ('done') envelope is missing required 'record' object"
                                ),
                            );
                            continue;
                        };
                        match serde_json::from_value::<IntelRecord>(rec_val.clone()) {
                            Ok(r) => {
                                if r.schema_version != RECORD_SCHEMA_VERSION {
                                    semantic_ok = false;
                                    semantic_errors += 1;
                                    push_mismatch(
                                        &mut rep.mismatched_rows,
                                        format!(
                                            "row {line_no}: record schema_version '{}' != '{RECORD_SCHEMA_VERSION}'",
                                            truncate_preview(&r.schema_version)
                                        ),
                                    );
                                }
                                if r.pause_reason.is_some() {
                                    semantic_ok = false;
                                    semantic_errors += 1;
                                    push_mismatch(
                                        &mut rep.mismatched_rows,
                                        format!(
                                            "row {line_no}: completed ('done') record still carries pause_reason"
                                        ),
                                    );
                                }
                                // Verify nested `record.input.row_id` matches the canonical envelope `row_id`.
                                match r.input.row_id.as_deref() {
                                    Some(nested_rid) if nested_rid == ev_rid => {}
                                    Some(nested_rid) => {
                                        semantic_ok = false;
                                        semantic_errors += 1;
                                        push_mismatch(
                                            &mut rep.mismatched_rows,
                                            format!(
                                                "row {line_no}: record.input.row_id '{}' disagrees with envelope row_id '{}'",
                                                truncate_preview(nested_rid),
                                                truncate_preview(ev_rid)
                                            ),
                                        );
                                    }
                                    None if is_v2 => {
                                        semantic_ok = false;
                                        semantic_errors += 1;
                                        push_mismatch(
                                            &mut rep.mismatched_rows,
                                            format!(
                                                "row {line_no}: completed v2 record is missing required record.input.row_id"
                                            ),
                                        );
                                    }
                                    None => {}
                                }
                                // Reconcile original CSV cells against `record.input.extra` using manifest
                                // prefix, original column order, and the same spreadsheet-safety transform.
                                // For legacy pre-v2 exports where `extra` is genuinely absent, skip missing-key
                                // errors while still rejecting any contradictory values when `extra` is present.
                                if is_v2 || !r.input.extra.is_empty() {
                                    for (col_idx, col_name) in &orig_cols {
                                        let actual = csv_rec.get(*col_idx).unwrap_or("");
                                        let expected_raw = r
                                            .input
                                            .extra
                                            .get(col_name)
                                            .map(String::as_str)
                                            .unwrap_or("");
                                        let expected = if safe_csv {
                                            crate::security::csv_formula_safe(expected_raw)
                                        } else {
                                            expected_raw.to_string()
                                        };
                                        if actual != expected {
                                            semantic_ok = false;
                                            semantic_errors += 1;
                                            push_mismatch(
                                                &mut rep.mismatched_rows,
                                                format!(
                                                    "row {line_no}: original column '{}' disagrees between CSV and record.input.extra",
                                                    truncate_preview(col_name)
                                                ),
                                            );
                                        }
                                    }
                                    for extra_key in r.input.extra.keys() {
                                        if !orig_col_names.contains(extra_key.as_str()) {
                                            semantic_ok = false;
                                            semantic_errors += 1;
                                            push_mismatch(
                                                &mut rep.mismatched_rows,
                                                format!(
                                                    "row {line_no}: record.input.extra contains column '{}' absent from original CSV headers",
                                                    truncate_preview(extra_key)
                                                ),
                                            );
                                        }
                                    }
                                }
                                decoded_rec = Some(r);
                            }
                            Err(e) => {
                                semantic_ok = false;
                                semantic_errors += 1;
                                push_mismatch(
                                    &mut rep.mismatched_rows,
                                    format!(
                                        "row {line_no}: malformed 'record' object: {}",
                                        truncate_preview(&e.to_string())
                                    ),
                                );
                                continue;
                            }
                        }
                    }
                    "pending" => {
                        count_pending += 1;
                        if ev_obj.get("record").is_some_and(|v| !v.is_null()) {
                            semantic_ok = false;
                            semantic_errors += 1;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: 'pending' envelope must have record=null (found populated record)"
                                ),
                            );
                        }
                    }
                    "deferred" => {
                        count_deferred += 1;
                        if is_v2 && ev_obj.get("record").is_some_and(|v| !v.is_null()) {
                            semantic_ok = false;
                            semantic_errors += 1;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: 'deferred' envelope must have record=null; store partial info in 'deferred_diagnostics'"
                                ),
                            );
                        }
                        if let Some(dv) = ev_obj.get("deferred_diagnostics") {
                            if dv.is_object() {
                                match serde_json::from_value::<DeferredDiagnostics>(dv.clone()) {
                                    Ok(d) => decoded_diag = Some(d),
                                    Err(e) => {
                                        semantic_ok = false;
                                        semantic_errors += 1;
                                        push_mismatch(
                                            &mut rep.mismatched_rows,
                                            format!(
                                                "row {line_no}: malformed 'deferred_diagnostics': {}",
                                                truncate_preview(&e.to_string())
                                            ),
                                        );
                                    }
                                }
                            } else if !dv.is_null() {
                                semantic_ok = false;
                                semantic_errors += 1;
                                push_mismatch(
                                    &mut rep.mismatched_rows,
                                    format!(
                                        "row {line_no}: 'deferred_diagnostics' must be an object"
                                    ),
                                );
                            }
                        } else if is_v2 {
                            semantic_ok = false;
                            semantic_errors += 1;
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: 'deferred' envelope missing required 'deferred_diagnostics' object"
                                ),
                            );
                        }
                    }
                    _ => unreachable!(),
                }

                // Project expected generated CSV cells via the single shared exporter projection!
                let (proj, row_flags) = project_row(
                    ev_rid,
                    row_status,
                    decoded_rec.as_ref(),
                    decoded_diag.as_ref(),
                    rep.replay_configured,
                );
                agg_flags.merge(&row_flags);

                // In legacy mode, track raw source modes on deferred rows if `record` was present.
                if !is_v2 && row_status == "deferred" && decoded_diag.is_none() {
                    if let Some(rec_val) = ev_obj.get("record").filter(|v| v.is_object()) {
                        if let Ok(r) = serde_json::from_value::<IntelRecord>(rec_val.clone()) {
                            agg_flags.merge(&record_origin_flags(&r, rep.replay_configured));
                        }
                    }
                }

                if check_all_semantic_cols {
                    let expected_cells = proj.into_csv_cells(safe_csv);
                    for (ci, sfx) in ADDED_COLUMN_SUFFIXES.iter().enumerate() {
                        let Some(pos) = gen_col_indices[ci] else {
                            continue;
                        };
                        let actual = csv_rec.get(pos).unwrap_or("");
                        let expected = expected_cells[ci].as_str();
                        let col_label = if *sfx == "row_key" {
                            row_key_header.as_str()
                        } else {
                            sfx
                        };
                        // Legacy exports before v2 wrote `mixed_includes_sample_fixture` when both sample and replay appeared.
                        let legacy_origin_alias_ok = !is_v2
                            && *sfx == "data_origin"
                            && expected == "mixed_sample_and_replay_fixture"
                            && actual == "mixed_includes_sample_fixture";
                        if actual != expected && !legacy_origin_alias_ok {
                            semantic_ok = false;
                            semantic_errors += 1;
                            let hdr_label = if *sfx == "row_key" {
                                col_label.to_string()
                            } else {
                                format!("{prefix}{sfx}")
                            };
                            push_mismatch(
                                &mut rep.mismatched_rows,
                                format!(
                                    "row {line_no}: column '{hdr_label}' mismatch (csv='{}', expected='{}')",
                                    truncate_preview(actual),
                                    truncate_preview(expected)
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    rep.row_id_order_match = order_ok;
    rep.semantic_parity_ok = semantic_ok;

    if is_v2 {
        if let (Some(decl_done), Some(decl_pend), Some(decl_def)) =
            (rep.completed_rows, rep.pending_rows, rep.deferred_rows)
        {
            if count_done != decl_done || count_pending != decl_pend || count_deferred != decl_def {
                rep.errors.push(format!(
                    "manifest status counters disagree with JSONL envelopes (manifest done={decl_done} pending={decl_pend} deferred={decl_def}; envelopes done={count_done} pending={count_pending} deferred={count_deferred})"
                ));
            }
        }
        // Reject manifests that downgrade observed sample or replay provenance.
        if agg_flags.sample && rep.sample_data_present == Some(false) {
            rep.errors.push(
                "manifest downgrades sample_data_present=false, but row evidence contains fixture_synthetic data"
                    .to_string(),
            );
        }
        if agg_flags.replay && rep.replay_data_present == Some(false) {
            rep.errors.push(
                "manifest downgrades replay_data_present=false, but row evidence contains offline_replay data"
                    .to_string(),
            );
        }
    } else {
        // Populate inferred counts transparently for legacy manifests.
        rep.completed_rows = Some(count_done);
        rep.pending_rows = Some(count_pending);
        rep.deferred_rows = Some(count_deferred);
        if agg_flags.sample && rep.sample_data_present == Some(false) {
            rep.errors.push(
                "manifest downgrades sample_data_present=false, but row evidence contains fixture_synthetic data"
                    .to_string(),
            );
        }
        if agg_flags.replay && rep.replay_data_present == Some(false) {
            rep.errors.push(
                "manifest downgrades replay_data_present=false, but row evidence contains offline_replay data"
                    .to_string(),
            );
        }
    }

    if !rep.duplicate_row_ids.is_empty() {
        rep.errors.push(format!(
            "duplicate logical row_ids detected: {:?}",
            rep.duplicate_row_ids
        ));
    }
    if !rep.mismatched_rows.is_empty() {
        rep.errors.push(format!(
            "CSV/JSONL alignment or semantic projection mismatch ({} issue(s); showing up to {}): {:?}",
            rep.mismatched_rows.len().max(semantic_errors as usize),
            MAX_REPORTED_ITEMS,
            rep.mismatched_rows
        ));
    }
    if let Some(decl) = rep.declared_row_count {
        if rep.csv_row_count != decl || rep.jsonl_row_count != decl {
            rep.errors.push(format!(
                "row count mismatch (manifest={decl}, csv={}, jsonl={})",
                rep.csv_row_count, rep.jsonl_row_count
            ));
        }
    }

    rep.ok = rep.errors.is_empty()
        && rep.csv_sha256_match
        && rep.jsonl_sha256_match
        && rep.row_id_order_match
        && rep.semantic_parity_ok;

    let count_matches_decl = rep
        .declared_row_count
        .is_some_and(|d| d == rep.csv_row_count && d == rep.jsonl_row_count);
    let all_rows_done = count_matches_decl
        && count_done == rep.jsonl_row_count
        && count_pending == 0
        && count_deferred == 0;
    rep.complete = if is_v2 {
        rep.ok && all_rows_done && rep.run_status.as_deref() == Some("completed")
    } else {
        rep.ok && all_rows_done
    };

    if rep.replay_data_present == Some(true)
        || rep.replay_configured == Some(true)
        || rep.sample_data_present == Some(true)
        || rep.sample_dataset_configured == Some(true)
    {
        rep.warnings.push(
            "bundle involves synthetic/replay/sample fixture data or mode — not live production data."
                .to_string(),
        );
    }

    if rep.ok && !rep.complete {
        let rid = rep.run_id.as_deref().unwrap_or("<run_id>");
        rep.next_step = Some(format!(
            "Paused snapshot ({count_done}/{} completed, {count_deferred} deferred, {count_pending} pending). Only the originating SQLite run state can resume (`intel enrich --resume {rid}`).",
            rep.csv_row_count
        ));
    }

    let verified_files = if rep.ok {
        let manifest_name = manifest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("results.manifest.json")
            .to_string();
        Some(VerifiedBundleFiles {
            manifest_name,
            manifest_path: manifest_path.to_path_buf(),
            manifest_bytes: raw,
            manifest_sha256,
            csv_rel: csv_rel.to_string(),
            csv_path,
            csv_sha256: actual_csv_sha,
            ev_rel: ev_rel.to_string(),
            ev_path,
            ev_sha256: actual_ev_sha,
        })
    } else {
        None
    };

    let _ = deferred_origin_flags; // re-exported via enrich::project_row
    Ok((rep, verified_files))
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn truncate_preview(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= MAX_CELL_PREVIEW_CHARS {
            out.push('…');
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn safe_bundle_path(base_dir: &Path, rel: &str) -> Result<PathBuf> {
    if Path::new(rel).is_absolute() {
        return Err(IntelError::InvalidInput(
            "absolute paths are forbidden inside bundle manifests".to_string(),
        ));
    }
    safe_archive_join(base_dir, rel)
}

pub(crate) fn stream_sha256(path: &Path) -> Result<String> {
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
