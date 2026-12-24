use crate::config::DEFAULT_MAX_DISK_BYTES;
use crate::enrich::{deferred_origin_flags, record_origin_flags};
use crate::error::{IntelError, Result};
use crate::explain::{
    CellExplanation, RowSelector, build_explanation_portable, build_unfinished_explanation,
};
use crate::model::BundleEnvelope;
use crate::security::decode_row_key;
use crate::verify::{VerifyReport, verify_manifest_bundle_detailed};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path};
use tempfile::NamedTempFile;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

pub const PRIVACY_NOTE: &str = "Portable ZIP archives contain original input spreadsheet columns and evidence records in ordinary readable form; do not upload or share publicly without review.";

#[derive(Debug, Clone, Serialize)]
pub struct PackReport {
    pub ok: bool,
    pub output_path: String,
    pub archive_sha256: String,
    pub members: Vec<String>,
    pub original_bytes: u64,
    pub packed_bytes: u64,
    pub saved_bytes: i64,
    pub saved_percent: f64,
    pub run_id: Option<String>,
    pub output_version: Option<u64>,
    pub run_status: Option<String>,
    pub complete: bool,
    pub row_count: u64,
    pub completed_rows: Option<u64>,
    pub pending_rows: Option<u64>,
    pub deferred_rows: Option<u64>,
    pub sample_data_present: Option<bool>,
    pub replay_data_present: Option<bool>,
    pub sample_dataset_configured: Option<bool>,
    pub replay_configured: Option<bool>,
    pub privacy_note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnpackReport {
    pub ok: bool,
    pub archive_path: String,
    pub output_dir: String,
    pub manifest_path: String,
    pub members: Vec<String>,
    pub restored_bytes: u64,
    pub verify: VerifyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub ok: bool,
    pub complete: bool,
    pub source_kind: &'static str,
    pub path: String,
    pub run_id: Option<String>,
    pub run_status: Option<String>,
    pub output_version: Option<u64>,
    pub schema_version: Option<String>,
    pub envelope_version: Option<String>,
    pub legacy_inference: bool,
    pub dataset_namespace: Option<String>,
    pub sample_data_present: Option<bool>,
    pub replay_data_present: Option<bool>,
    pub sample_dataset_configured: Option<bool>,
    pub replay_configured: Option<bool>,
    pub row_count: u64,
    pub completion_totals: BTreeMap<String, u64>,
    pub identity_totals: BTreeMap<String, u64>,
    pub origin_totals: BTreeMap<String, u64>,
    pub available_fields: Vec<String>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
    pub privacy_note: &'static str,
}

/// Detect whether `path` is a ZIP archive by extension or magic header bytes (`PK\x03\x04` etc.).
pub fn is_zip_path_or_magic(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    let Ok(n) = f.read(&mut magic) else {
        return false;
    };
    n == 4
        && matches!(
            magic,
            [0x50, 0x4B, 0x03, 0x04] | [0x50, 0x4B, 0x05, 0x06] | [0x50, 0x4B, 0x07, 0x08]
        )
}

/// Verify either a loose `.manifest.json` bundle or a portable `.zip` archive (zero DB, zero network).
pub fn verify_bundle_path(path: &Path, max_disk_bytes: u64) -> Result<VerifyReport> {
    if is_zip_path_or_magic(path) {
        verify_zip_bundle(path, max_disk_bytes)
    } else {
        crate::verify::verify_manifest_bundle(path)
    }
}

/// Verify a portable `.zip` archive by streaming validated members into a bounded private tempdir
/// and running the exact same `verify_manifest_bundle_detailed` verifier used for loose bundles.
pub fn verify_zip_bundle(zip_path: &Path, max_disk_bytes: u64) -> Result<VerifyReport> {
    let limit = effective_archive_limit(max_disk_bytes);
    match stage_and_verify_zip(zip_path, None, limit) {
        Ok(staged) => {
            let mut rep = staged.report;
            rep.source_kind = "zip";
            rep.manifest_path = format!("{}::{}", zip_path.display(), staged.manifest_name);
            Ok(rep)
        }
        Err(IntelError::DiskBudgetExhausted { .. }) => Err(IntelError::DiskBudgetExhausted {
            used_bytes: limit.saturating_add(1),
            limit_bytes: limit,
            reason: "archive uncompressed size exceeds configured --max-disk budget".to_string(),
        }),
        Err(e) => Ok(failed_zip_report(zip_path, e.to_string())),
    }
}

/// Pack a verified loose bundle (exact manifest + CSV + evidence JSONL) into a deterministic portable ZIP.
pub fn pack_bundle(
    manifest_path: &Path,
    output_zip: &Path,
    max_disk_bytes: u64,
) -> Result<PackReport> {
    // 1. Refuse existing destination immediately (never clobber!).
    if std::fs::symlink_metadata(output_zip).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "destination archive '{}' already exists; refusing to overwrite",
            output_zip.display()
        )));
    }
    if output_zip.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "destination archive path is empty".to_string(),
        ));
    }

    // 2. Validate source manifest is a regular non-symlink file.
    let man_meta = std::fs::symlink_metadata(manifest_path).map_err(|e| {
        IntelError::InvalidInput(format!(
            "cannot access manifest '{}': {e}",
            manifest_path.display()
        ))
    })?;
    if !man_meta.is_file() {
        return Err(IntelError::InvalidInput(format!(
            "manifest path '{}' must be a regular file (not a directory or symlink)",
            manifest_path.display()
        )));
    }

    // 3. Fully verify the source bundle BEFORE creating any output or temp file.
    let (rep, verified_opt) = verify_manifest_bundle_detailed(manifest_path, "manifest")?;
    if !rep.ok {
        let preview: Vec<&str> = rep.errors.iter().take(5).map(String::as_str).collect();
        return Err(IntelError::InvalidInput(format!(
            "refusing to pack inconsistent bundle '{}': {}",
            manifest_path.display(),
            preview.join("; ")
        )));
    }
    let verified = verified_opt.ok_or_else(|| {
        IntelError::InvalidInput("bundle verification did not return verified file metadata".into())
    })?;

    // 4. Require exact bare, safe, distinct regular filenames at archive root.
    validate_safe_bare_filename(&verified.manifest_name, "manifest")?;
    validate_safe_bare_filename(&verified.csv_rel, "csv companion")?;
    validate_safe_bare_filename(&verified.ev_rel, "evidence_jsonl companion")?;
    if !verified
        .manifest_name
        .to_ascii_lowercase()
        .ends_with(".manifest.json")
    {
        return Err(IntelError::UnsafeArchive(format!(
            "manifest filename '{}' must end with '.manifest.json' for unambiguous archive discovery",
            verified.manifest_name
        )));
    }

    let mut seen_lower = HashSet::new();
    for name in [&verified.manifest_name, &verified.csv_rel, &verified.ev_rel] {
        if !seen_lower.insert(name.to_ascii_lowercase()) {
            return Err(IntelError::UnsafeArchive(format!(
                "duplicate or case-colliding bundle member filename '{name}'"
            )));
        }
    }

    for (label, p) in [
        ("csv companion", &verified.csv_path),
        ("evidence_jsonl companion", &verified.ev_path),
    ] {
        let m = std::fs::symlink_metadata(p)?;
        if !m.is_file() {
            return Err(IntelError::UnsafeArchive(format!(
                "{label} '{}' must be a regular file (not a directory or symlink)",
                p.display()
            )));
        }
    }

    // 5. Refuse targeting ANY of the three source files as destination archive.
    let out_parent_raw = output_zip.parent().unwrap_or_else(|| Path::new("."));
    let out_parent = if out_parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        out_parent_raw
    };
    let out_file_name = output_zip.file_name().ok_or_else(|| {
        IntelError::InvalidInput(format!(
            "invalid destination archive path '{}'",
            output_zip.display()
        ))
    })?;
    if out_parent.exists() {
        let out_canon = std::fs::canonicalize(out_parent)?.join(out_file_name);
        for src in [
            &verified.manifest_path,
            &verified.csv_path,
            &verified.ev_path,
        ] {
            if let Ok(sc) = std::fs::canonicalize(src) {
                if sc == out_canon {
                    return Err(IntelError::InvalidInput(format!(
                        "destination '{}' matches source bundle file '{}'; refusing",
                        output_zip.display(),
                        src.display()
                    )));
                }
            }
        }
    } else {
        std::fs::create_dir_all(out_parent)?;
    }

    // 6. Stream members in deterministic sorted order into a temp file adjacent to destination.
    enum SourceData<'a> {
        Memory(&'a [u8]),
        FilePath(&'a Path),
    }
    let mut entries = [
        (
            verified.csv_rel.clone(),
            SourceData::FilePath(&verified.csv_path),
            verified.csv_sha256.clone(),
        ),
        (
            verified.ev_rel.clone(),
            SourceData::FilePath(&verified.ev_path),
            verified.ev_sha256.clone(),
        ),
        (
            verified.manifest_name.clone(),
            SourceData::Memory(&verified.manifest_bytes),
            verified.manifest_sha256.clone(),
        ),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let tmp_zip = NamedTempFile::new_in(out_parent)?;
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(6))
        .last_modified_time(
            zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
                .unwrap_or_else(|_| zip::DateTime::default_for_write()),
        )
        .unix_permissions(0o644);

    let mut original_bytes = 0u64;
    let mut members = Vec::with_capacity(3);
    {
        let writer = BufWriter::new(tmp_zip.as_file().try_clone()?);
        let mut zw = ZipWriter::new(writer);
        let mut buf = vec![0u8; STREAM_BUF_BYTES];

        for (name, src, expected_sha) in &entries {
            zw.start_file(name.as_str(), opts).map_err(|e| {
                IntelError::UnsafeArchive(format!("failed to start ZIP member '{name}': {e}"))
            })?;
            let mut hasher = Sha256::new();
            match src {
                SourceData::Memory(bytes) => {
                    zw.write_all(bytes)?;
                    hasher.update(bytes);
                    original_bytes = original_bytes.saturating_add(bytes.len() as u64);
                }
                SourceData::FilePath(path) => {
                    let mut f = File::open(path)?;
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        zw.write_all(&buf[..n])?;
                        hasher.update(&buf[..n]);
                        original_bytes = original_bytes.saturating_add(n as u64);
                    }
                }
            }
            let actual_sha = hex::encode(hasher.finalize());
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(IntelError::InvalidInput(format!(
                    "source member '{name}' changed during packing (expected sha256={expected_sha}, streamed={actual_sha}); aborting without publishing"
                )));
            }
            members.push(name.clone());
        }
        let mut inner = zw
            .finish()
            .map_err(|e| IntelError::Io(std::io::Error::other(format!("zip finish error: {e}"))))?;
        inner.flush()?;
    }

    // 7. Verify the staged archive itself before publishing!
    let self_check = verify_zip_bundle(tmp_zip.path(), max_disk_bytes)?;
    if !self_check.ok {
        return Err(IntelError::InvalidInput(format!(
            "staged archive failed self-verification; aborting without publishing: {}",
            self_check.errors.join("; ")
        )));
    }

    let packed_bytes = std::fs::metadata(tmp_zip.path())?.len();
    let archive_sha256 = crate::verify::stream_sha256(tmp_zip.path())?;

    // 8. Atomic no-clobber publication.
    tmp_zip.persist_noclobber(output_zip).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            IntelError::InvalidInput(format!(
                "destination archive '{}' already exists; refusing to overwrite",
                output_zip.display()
            ))
        } else {
            IntelError::Io(e.error)
        }
    })?;

    let saved_bytes = original_bytes as i64 - packed_bytes as i64;
    let saved_percent = if original_bytes > 0 {
        ((saved_bytes as f64 / original_bytes as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    Ok(PackReport {
        ok: true,
        output_path: output_zip.display().to_string(),
        archive_sha256,
        members,
        original_bytes,
        packed_bytes,
        saved_bytes,
        saved_percent,
        run_id: rep.run_id,
        output_version: rep.output_version,
        run_status: rep.run_status,
        complete: rep.complete,
        row_count: rep.csv_row_count,
        completed_rows: rep.completed_rows,
        pending_rows: rep.pending_rows,
        deferred_rows: rep.deferred_rows,
        sample_data_present: rep.sample_data_present,
        replay_data_present: rep.replay_data_present,
        sample_dataset_configured: rep.sample_dataset_configured,
        replay_configured: rep.replay_configured,
        privacy_note: PRIVACY_NOTE,
    })
}

/// Verify a portable `.zip` archive and atomically publish its three exact files into a fresh directory.
pub fn unpack_bundle(
    zip_path: &Path,
    output_dir: &Path,
    max_disk_bytes: u64,
) -> Result<UnpackReport> {
    if std::fs::symlink_metadata(output_dir).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "destination directory '{}' already exists; refusing to extract into an existing path",
            output_dir.display()
        )));
    }
    if output_dir.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "destination directory path is empty".to_string(),
        ));
    }
    let out_parent_raw = output_dir.parent().unwrap_or_else(|| Path::new("."));
    let out_parent = if out_parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        out_parent_raw
    };

    let limit = effective_archive_limit(max_disk_bytes);
    // Validate archive metadata BEFORE creating any parent directory.
    validate_zip_file_basic(zip_path)?;
    if !out_parent.exists() {
        std::fs::create_dir_all(out_parent)?;
    }

    let staged = stage_and_verify_zip(zip_path, Some(out_parent), limit)?;
    if !staged.report.ok {
        return Err(IntelError::InvalidInput(format!(
            "archive '{}' failed verification; nothing extracted: {}",
            zip_path.display(),
            staged.report.errors.join("; ")
        )));
    }

    // Double-check destination didn't appear concurrently right before rename.
    if std::fs::symlink_metadata(output_dir).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "destination directory '{}' appeared concurrently; aborting without overwriting",
            output_dir.display()
        )));
    }

    let stage_path = staged.temp_dir.keep();
    if let Err(e) = std::fs::rename(&stage_path, output_dir) {
        let _ = std::fs::remove_dir_all(&stage_path);
        return Err(IntelError::Io(e));
    }

    let final_manifest = output_dir.join(&staged.manifest_name);
    let mut verify = staged.report;
    verify.source_kind = "zip";
    verify.manifest_path = final_manifest.display().to_string();

    Ok(UnpackReport {
        ok: true,
        archive_path: zip_path.display().to_string(),
        output_dir: output_dir.display().to_string(),
        manifest_path: final_manifest.display().to_string(),
        members: staged.members,
        restored_bytes: staged.total_bytes,
        verify,
    })
}

/// Explain a single cell from either a loose `.manifest.json` bundle or a portable `.zip` archive.
/// Always verifies the ENTIRE artifact (including rows after the target!) before answering.
pub fn explain_bundle_cell(
    path: &Path,
    selector: RowSelector<'_>,
    field: &str,
    max_disk_bytes: u64,
) -> Result<CellExplanation> {
    let limit = effective_archive_limit(max_disk_bytes);
    let (_keep_temp, verified_rep, verified_files) = open_verified_bundle(path, limit)?;
    if !verified_rep.ok {
        return Err(IntelError::InvalidInput(format!(
            "bundle '{}' failed verification: {}",
            path.display(),
            verified_rep.errors.join("; ")
        )));
    }
    let vf = verified_files.ok_or_else(|| {
        IntelError::InvalidInput("verified bundle metadata unexpectedly missing".to_string())
    })?;

    let (target_idx, target_rid, sel_label) = match selector {
        RowSelector::RowIndex(idx) => {
            if idx == 0 {
                return Err(IntelError::InvalidInput(
                    "row_index is 1-based; 0 is invalid".to_string(),
                ));
            }
            (Some(idx), None, format!("row_index {idx}"))
        }
        RowSelector::RowId(rid) => (None, Some(rid.to_string()), format!("row_id '{rid}'")),
        RowSelector::RowKey(rk) => {
            let rid = decode_row_key(rk)?;
            (None, Some(rid), format!("row_key '{rk}'"))
        }
        RowSelector::Auto(_) => {
            return Err(IntelError::InvalidInput(
                "specify --row-id, --row-index, or --row-key for portable bundle explanations"
                    .to_string(),
            ));
        }
    };

    let run_id = verified_rep
        .run_id
        .clone()
        .unwrap_or_else(|| "portable".to_string());
    let reader = BufReader::new(File::open(&vf.ev_path)?).lines();
    let mut line_no = 0u64;

    for line_res in reader {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        line_no += 1;
        let val: Value = serde_json::from_str(&line)?;
        let row_idx = val
            .get("row_index")
            .and_then(|v| v.as_u64())
            .unwrap_or(line_no);
        let row_id = val.get("row_id").and_then(|v| v.as_str()).unwrap_or("");
        let matched = match (target_idx, target_rid.as_deref()) {
            (Some(ti), _) => row_idx == ti,
            (None, Some(tr)) => row_id == tr,
            _ => false,
        };
        if !matched {
            continue;
        }

        let row_status = val.get("status").and_then(|v| v.as_str()).unwrap_or("done");
        if row_status != "done" {
            let diag = val
                .get("deferred_diagnostics")
                .filter(|v| v.is_object())
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?;
            let synth = verified_rep.replay_data_present == Some(true)
                || verified_rep.replay_configured == Some(true)
                || verified_rep.sample_data_present == Some(true)
                || verified_rep.sample_dataset_configured == Some(true);
            return Ok(build_unfinished_explanation(
                &run_id,
                Some(row_idx),
                row_id,
                row_status,
                diag.as_ref(),
                field,
                synth,
                false,
                true,
            ));
        }
        let env: BundleEnvelope = match serde_json::from_value(val.clone()) {
            Ok(e) => e,
            Err(_) => {
                // Legacy envelope without `envelope_version`.
                let rec_val = val
                    .get("record")
                    .ok_or_else(|| IntelError::InvalidInput("missing record object".to_string()))?;
                let rec = serde_json::from_value(rec_val.clone())?;
                return Ok(build_explanation_portable(
                    &run_id,
                    Some(row_idx),
                    row_id,
                    &rec,
                    field,
                ));
            }
        };
        let Some(rec) = env.record else {
            return Err(IntelError::InvalidInput(format!(
                "completed row {line_no} is missing its evidence record"
            )));
        };
        return Ok(build_explanation_portable(
            &run_id,
            Some(row_idx),
            row_id,
            &rec,
            field,
        ));
    }

    Err(IntelError::NotFound(format!(
        "{sel_label} not found in bundle '{}'",
        path.display()
    )))
}

/// Inspect a portable `.zip` or loose `.manifest.json` bundle and report privacy-safe verified totals.
pub fn inspect_bundle(path: &Path, max_disk_bytes: u64) -> Result<InspectReport> {
    let limit = effective_archive_limit(max_disk_bytes);
    let (_keep_temp, rep, verified_files) = open_verified_bundle(path, limit)?;
    if !rep.ok {
        return Err(IntelError::InvalidInput(format!(
            "bundle '{}' failed verification: {}",
            path.display(),
            rep.errors.join("; ")
        )));
    }
    let vf = verified_files.ok_or_else(|| {
        IntelError::InvalidInput("verified bundle metadata unexpectedly missing".to_string())
    })?;

    let mut completion_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut identity_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut origin_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut fields_set: BTreeSet<String> = BTreeSet::new();
    let mut sample_row_id: Option<String> = None;

    let lines = BufReader::new(File::open(&vf.ev_path)?).lines();
    for line_res in lines {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(&line)?;
        let st = val.get("status").and_then(|v| v.as_str()).unwrap_or("done");
        *completion_totals.entry(st.to_string()).or_insert(0) += 1;
        if sample_row_id.is_none() {
            if let Some(idx) = val.get("row_index").and_then(|v| v.as_u64()) {
                sample_row_id = Some(idx.to_string());
            }
        }
        if st == "done" {
            if let Some(rec_v) = val.get("record").filter(|v| v.is_object()) {
                let rec: crate::model::IntelRecord = serde_json::from_value(rec_v.clone())?;
                *identity_totals
                    .entry(rec.identity_state.as_str().to_string())
                    .or_insert(0) += 1;
                let flags = record_origin_flags(&rec, rep.replay_configured);
                *origin_totals
                    .entry(flags.label("done").to_string())
                    .or_insert(0) += 1;
                for k in rec.fields.keys() {
                    fields_set.insert(k.clone());
                }
            }
        } else if st == "deferred" {
            *identity_totals.entry("deferred".to_string()).or_insert(0) += 1;
            let flags = val
                .get("deferred_diagnostics")
                .filter(|v| v.is_object())
                .and_then(|v| {
                    serde_json::from_value::<crate::model::DeferredDiagnostics>(v.clone()).ok()
                })
                .map(|d| deferred_origin_flags(&d))
                .unwrap_or_default();
            *origin_totals
                .entry(flags.label("deferred").to_string())
                .or_insert(0) += 1;
        } else {
            *identity_totals.entry(st.to_string()).or_insert(0) += 1;
            *origin_totals.entry("none".to_string()).or_insert(0) += 1;
        }
    }

    let first_idx = sample_row_id.unwrap_or_else(|| "1".to_string());
    let mut next_steps = vec![
        format!(
            "intel bundle explain {} --row-index {first_idx} --field legal_name",
            path.display()
        ),
        format!("intel verify {}", path.display()),
    ];
    if rep.source_kind == "zip" {
        next_steps.push(format!(
            "intel bundle unpack {} --output-dir restored",
            path.display()
        ));
    }
    if !rep.complete {
        let rid = rep.run_id.as_deref().unwrap_or("<run_id>");
        next_steps.push(format!(
            "Paused snapshot: only the sender's originating SQLite run state can resume (`intel enrich --resume {rid}`)."
        ));
    }

    Ok(InspectReport {
        ok: true,
        complete: rep.complete,
        source_kind: rep.source_kind,
        path: path.display().to_string(),
        run_id: rep.run_id,
        run_status: rep.run_status,
        output_version: rep.output_version,
        schema_version: rep.schema_version,
        envelope_version: rep.envelope_version,
        legacy_inference: rep.legacy_inference,
        dataset_namespace: rep.dataset_namespace,
        sample_data_present: rep.sample_data_present,
        replay_data_present: rep.replay_data_present,
        sample_dataset_configured: rep.sample_dataset_configured,
        replay_configured: rep.replay_configured,
        row_count: rep.csv_row_count,
        completion_totals,
        identity_totals,
        origin_totals,
        available_fields: fields_set.into_iter().collect(),
        warnings: rep.warnings,
        next_steps,
        privacy_note: "Summary excludes raw input spreadsheet rows. Underlying bundle still contains sensitive input columns and evidence.",
    })
}

struct StagedZip {
    temp_dir: tempfile::TempDir,
    manifest_name: String,
    members: Vec<String>,
    total_bytes: u64,
    report: VerifyReport,
    verified_files: Option<crate::verify::VerifiedBundleFiles>,
}

pub(crate) fn open_verified_bundle_with_remaining(
    path: &Path,
    limit: u64,
) -> Result<(
    Option<tempfile::TempDir>,
    VerifyReport,
    Option<crate::verify::VerifiedBundleFiles>,
    u64,
)> {
    if is_zip_path_or_magic(path) {
        let staged = stage_and_verify_zip(path, None, limit)?;
        let mut rep = staged.report;
        rep.source_kind = "zip";
        rep.manifest_path = format!("{}::{}", path.display(), staged.manifest_name);
        Ok((
            Some(staged.temp_dir),
            rep,
            staged.verified_files,
            staged.total_bytes,
        ))
    } else {
        let (rep, vf) = verify_manifest_bundle_detailed(path, "manifest")?;
        Ok((None, rep, vf, 0))
    }
}

fn open_verified_bundle(
    path: &Path,
    limit: u64,
) -> Result<(
    Option<tempfile::TempDir>,
    VerifyReport,
    Option<crate::verify::VerifiedBundleFiles>,
)> {
    let (guard, rep, vf, _) = open_verified_bundle_with_remaining(path, limit)?;
    Ok((guard, rep, vf))
}

pub(crate) fn effective_archive_limit(max_disk_bytes: u64) -> u64 {
    if max_disk_bytes == 0 {
        DEFAULT_MAX_DISK_BYTES
    } else {
        max_disk_bytes
    }
}

fn validate_zip_file_basic(zip_path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(zip_path).map_err(|e| {
        IntelError::InvalidInput(format!(
            "cannot access archive '{}': {e}",
            zip_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(IntelError::UnsafeArchive(format!(
            "archive path '{}' is not a regular file",
            zip_path.display()
        )));
    }
    Ok(())
}

fn stage_and_verify_zip(
    zip_path: &Path,
    stage_parent: Option<&Path>,
    max_uncompressed_bytes: u64,
) -> Result<StagedZip> {
    validate_zip_file_basic(zip_path)?;
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(|e| {
        IntelError::UnsafeArchive(format!("malformed or truncated ZIP archive: {e}"))
    })?;

    if archive.len() != 3 {
        return Err(IntelError::UnsafeArchive(format!(
            "expected exactly 3 root files in portable bundle archive (manifest, CSV, evidence JSONL), found {}",
            archive.len()
        )));
    }

    // Pass 1: inspect ALL archive entry headers before extracting a single byte.
    let mut member_names = Vec::with_capacity(3);
    let mut seen_lower = HashSet::new();
    let mut manifest_candidates = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| {
            IntelError::UnsafeArchive(format!("failed to inspect ZIP entry {i}: {e}"))
        })?;
        let raw_name = entry.name().to_string();
        validate_safe_bare_filename(&raw_name, "ZIP member")?;
        if entry.enclosed_name().is_none_or(|p| {
            let comps: Vec<Component<'_>> = p.components().collect();
            comps.len() != 1 || !matches!(comps[0], Component::Normal(_))
        }) {
            return Err(IntelError::UnsafeArchive(format!(
                "ZIP member '{raw_name}' is not a safe root-level filename"
            )));
        }
        if entry.is_dir() {
            return Err(IntelError::UnsafeArchive(format!(
                "ZIP member '{raw_name}' is a directory; only 3 regular files are allowed"
            )));
        }
        if entry.is_symlink() {
            return Err(IntelError::UnsafeArchive(format!(
                "ZIP member '{raw_name}' is a symlink; symlinks are forbidden"
            )));
        }
        if let Some(mode) = entry.unix_mode() {
            let file_type = mode & 0o170000;
            if file_type != 0 && file_type != 0o100000 {
                return Err(IntelError::UnsafeArchive(format!(
                    "ZIP member '{raw_name}' has disallowed file type mode {mode:#o}; only regular files are allowed"
                )));
            }
        }
        if entry.encrypted() {
            return Err(IntelError::UnsafeArchive(format!(
                "ZIP member '{raw_name}' is encrypted; unsupported"
            )));
        }
        if !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(IntelError::UnsafeArchive(format!(
                "ZIP member '{raw_name}' uses unsupported compression method {:?}",
                entry.compression()
            )));
        }
        if !seen_lower.insert(raw_name.to_ascii_lowercase()) {
            return Err(IntelError::UnsafeArchive(format!(
                "duplicate or case-colliding ZIP member name '{raw_name}'"
            )));
        }
        if raw_name.to_ascii_lowercase().ends_with(".manifest.json") {
            manifest_candidates.push(raw_name.clone());
        }
        member_names.push(raw_name);
    }

    if manifest_candidates.len() != 1 {
        return Err(IntelError::UnsafeArchive(format!(
            "expected exactly 1 '*.manifest.json' member in ZIP archive, found {}",
            manifest_candidates.len()
        )));
    }
    let manifest_name = manifest_candidates.remove(0);

    // Pass 2: stream-extract into private temp dir with strict actual-byte budget enforcement.
    let temp_dir = match stage_parent {
        Some(parent) => tempfile::Builder::new()
            .prefix(".intel-unpack-")
            .tempdir_in(parent)?,
        None => tempfile::Builder::new().prefix("intel-bundle-").tempdir()?,
    };

    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; STREAM_BUF_BYTES];

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| IntelError::UnsafeArchive(format!("failed to open ZIP entry {i}: {e}")))?;
        let name = entry.name().to_string();
        let dest = temp_dir.path().join(&name);
        let remaining = max_uncompressed_bytes.saturating_sub(total_bytes);
        let member_limit = if name == manifest_name {
            remaining.min(MAX_MANIFEST_BYTES)
        } else {
            remaining
        };
        let mut limited = entry.take(member_limit.saturating_add(1));
        let mut out_f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)?;
        let mut written_member = 0u64;
        loop {
            let n = limited.read(&mut buf).map_err(|e| {
                IntelError::UnsafeArchive(format!(
                    "malformed or truncated ZIP stream in '{name}': {e}"
                ))
            })?;
            if n == 0 {
                break;
            }
            written_member = written_member.saturating_add(n as u64);
            if written_member > member_limit {
                if name == manifest_name && written_member > MAX_MANIFEST_BYTES {
                    return Err(IntelError::UnsafeArchive(format!(
                        "manifest member '{name}' exceeds {MAX_MANIFEST_BYTES} byte safety cap"
                    )));
                }
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: total_bytes.saturating_add(written_member),
                    limit_bytes: max_uncompressed_bytes,
                    reason: format!(
                        "uncompressed archive content exceeds configured budget while extracting '{name}'"
                    ),
                });
            }
            out_f.write_all(&buf[..n])?;
        }
        out_f.flush()?;
        total_bytes = total_bytes.saturating_add(written_member);
    }

    // Confirm exact 1-to-1 membership between the manifest's declared companion names and the ZIP members.
    let manifest_path = temp_dir.path().join(&manifest_name);
    let man_raw = std::fs::read(&manifest_path)?;
    let man_val: Value = serde_json::from_slice(&man_raw).map_err(|e| {
        IntelError::UnsafeArchive(format!(
            "invalid JSON in archive manifest '{manifest_name}': {e}"
        ))
    })?;
    let csv_rel = man_val
        .pointer("/files/csv/path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ev_rel = man_val
        .pointer("/files/evidence_jsonl/path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    validate_safe_bare_filename(csv_rel, "manifest files.csv.path")?;
    validate_safe_bare_filename(ev_rel, "manifest files.evidence_jsonl.path")?;

    let mut expected_set: BTreeSet<&str> = BTreeSet::new();
    expected_set.insert(manifest_name.as_str());
    expected_set.insert(csv_rel);
    expected_set.insert(ev_rel);
    let actual_set: BTreeSet<&str> = member_names.iter().map(String::as_str).collect();
    if expected_set != actual_set {
        return Err(IntelError::UnsafeArchive(format!(
            "archive members {:?} do not match manifest companions ({csv_rel}, {ev_rel})",
            actual_set
        )));
    }

    let (report, verified_files) = verify_manifest_bundle_detailed(&manifest_path, "zip")?;
    member_names.sort();

    Ok(StagedZip {
        temp_dir,
        manifest_name,
        members: member_names,
        total_bytes,
        report,
        verified_files,
    })
}

fn validate_safe_bare_filename(name: &str, label: &str) -> Result<()> {
    if name.is_empty() {
        return Err(IntelError::UnsafeArchive(format!("{label} is empty")));
    }
    if name == "." || name == ".." {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' is not a valid filename"
        )));
    }
    if name.trim() != name {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' has leading or trailing whitespace"
        )));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' must be a bare root filename without path separators"
        )));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' contains control characters"
        )));
    }
    // Reject Windows drive prefix or reserved device names for cross-platform safety.
    if name.contains(':') {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' contains ':' which is unsafe cross-platform"
        )));
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(IntelError::UnsafeArchive(format!(
            "{label} '{name}' uses a reserved device name"
        )));
    }
    Ok(())
}

fn failed_zip_report(zip_path: &Path, err: String) -> VerifyReport {
    VerifyReport {
        ok: false,
        complete: false,
        legacy_inference: false,
        source_kind: "zip",
        manifest_path: zip_path.display().to_string(),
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
        errors: vec![err],
        next_step: None,
        integrity_note: "Bundle integrity verifies internal file hashes, envelope alignment, and generated CSV-to-evidence consistency only; it does not independently authenticate external source truth or verify pinned dataset rows against an archived snapshot. On the originating SQLite state, run `intel runs audit-tickers <RUN_ID>` to audit ticker-driven rows against pinned sec-tickers data.",
    }
}
