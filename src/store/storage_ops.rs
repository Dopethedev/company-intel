use crate::error::{IntelError, Result};
use crate::model::IntelRecord;
use crate::store::compaction::{
    CompactedTableKind, compact_inline_done_rows_bounded, inspect_compacted_table,
    restore_compacted_rows_to_v6_bounded,
};
use crate::store::dir_size;
use crate::store::migrations::{COMPACT_SCHEMA_VERSION, MAX_SUPPORTED_SCHEMA_VERSION};
use crate::store::row_validator::{PayloadSource, RawLedgerRow, validate_stored_row_detailed};
use crate::watchlist::WatchlistFile;
use chrono::Utc;
use fs2::FileExt;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const AUDIT_PAGE_SIZE: usize = 256;
const MAX_REPORTED_ISSUES: usize = 50;
const MAX_INTEGRITY_CHECK_LINES: usize = 25;

#[derive(Debug, Clone, Serialize)]
pub struct StorageAuditIssue {
    pub code: String,
    pub category: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_index: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StorageByteStats {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub watchlists_bytes: u64,
    pub inline_record_bytes: u64,
    pub compacted_blob_bytes: u64,
    pub compacted_raw_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageAuditReport {
    pub ok: bool,
    pub sqlite_integrity_ok: bool,
    pub logical_consistency_ok: bool,
    pub schema_version: i64,
    pub storage_format: String,
    pub rows_checked: u64,
    pub run_count: u64,
    pub run_status_counts: BTreeMap<String, u64>,
    pub row_status_counts: BTreeMap<String, u64>,
    pub inline_payload_rows: u64,
    pub compacted_payload_rows: u64,
    pub watchlist_count: u64,
    pub bytes: StorageByteStats,
    pub total_issues: u64,
    pub issues_truncated: bool,
    pub issue_counts_by_code: BTreeMap<String, u64>,
    pub issues: Vec<StorageAuditIssue>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageCopyReport {
    pub ok: bool,
    pub action: &'static str,
    pub source_schema_version: i64,
    pub output_schema_version: i64,
    pub source_storage_format: String,
    pub output_storage_format: String,
    pub rows_validated: u64,
    pub rows_transformed: u64,
    pub inline_payload_rows: u64,
    pub compacted_payload_rows: u64,
    pub raw_record_bytes: u64,
    pub compressed_blob_bytes: u64,
    pub blob_savings_bytes: i64,
    pub blob_savings_percent: f64,
    pub source_db_bytes: u64,
    pub source_wal_bytes: u64,
    pub output_db_bytes: u64,
    pub output_wal_bytes: u64,
    pub db_savings_bytes: i64,
    pub db_savings_percent: f64,
    pub watchlists_copied: u64,
    pub staging_peak_bytes: u64,
    pub audit_ok: bool,
    pub source_untouched: bool,
    pub working_copy_note: String,
}

struct IssueCollector {
    total: u64,
    truncated: bool,
    by_code: BTreeMap<String, u64>,
    samples: Vec<StorageAuditIssue>,
}

impl IssueCollector {
    fn new() -> Self {
        Self {
            total: 0,
            truncated: false,
            by_code: BTreeMap::new(),
            samples: Vec::new(),
        }
    }

    fn push(
        &mut self,
        code: impl Into<String>,
        category: &'static str,
        run_id: Option<String>,
        row_index: Option<u64>,
        message: impl Into<String>,
    ) {
        let code_s = code.into();
        self.total = self.total.saturating_add(1);
        *self.by_code.entry(code_s.clone()).or_insert(0) += 1;
        if self.samples.len() < MAX_REPORTED_ISSUES {
            self.samples.push(StorageAuditIssue {
                code: code_s,
                category,
                run_id,
                row_index,
                message: message.into(),
            });
        } else {
            self.truncated = true;
        }
    }
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn is_valid_watchlist_stem(stem: &str) -> bool {
    !stem.is_empty()
        && stem.len() <= 64
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strictly read-only audit of an explicit Company Intel data directory.
/// Never creates directories, never creates a DB, never runs migrations, never checkpoints WAL,
/// and never modifies source settings or files.
///
/// Missing or unreadable source returns `Err(IntelError::NotFound / Io)` (exit 4).
/// Readable SQLite files with structural or logical problems return `Ok(report)` with `ok=false`
/// (caller exits 3 with valid JSON on stdout).
pub fn audit_storage_dir(source_dir: &Path) -> Result<StorageAuditReport> {
    if source_dir.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "source --data-dir path cannot be empty".to_string(),
        ));
    }
    let dir_meta = match std::fs::metadata(source_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::NotFound(
                "supplied storage source directory does not exist".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !dir_meta.is_dir() {
        return Err(IntelError::NotFound(
            "supplied storage source path is not a directory".to_string(),
        ));
    }
    // Check directory readability upfront so permission failures return exit 4 cleanly.
    let _ = std::fs::read_dir(source_dir)?;

    let db_path = source_dir.join("intel.db");
    let db_meta = match std::fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::NotFound(
                "supplied storage directory does not contain an intel.db ledger".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if db_meta.file_type().is_symlink() {
        return Err(IntelError::InvalidInput(
            "storage source intel.db must be a regular file, not a symlink".to_string(),
        ));
    }
    if !db_meta.is_file() {
        return Err(IntelError::NotFound(
            "storage source intel.db is not a regular file".to_string(),
        ));
    }
    // Verify OS read permission before handing to SQLite so EACCES surfaces cleanly as IO error (exit 4).
    let _probe_file = File::open(&db_path)?;
    drop(_probe_file);

    let mut bytes = StorageByteStats {
        db_bytes: file_len(&db_path),
        wal_bytes: file_len(&source_dir.join("intel.db-wal")),
        shm_bytes: file_len(&source_dir.join("intel.db-shm")),
        ..Default::default()
    };

    let mut issues = IssueCollector::new();
    let mut sqlite_integrity_ok = true;
    let mut logical_consistency_ok = true;
    let mut schema_version = 0i64;
    let mut storage_format = "unknown".to_string();
    let mut rows_checked = 0u64;
    let mut run_count = 0u64;
    let mut run_status_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut row_status_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut inline_payload_rows = 0u64;
    let mut compacted_payload_rows = 0u64;

    // Inspect watchlists read-only (non-destructive, privacy-safe).
    let watchlist_count = audit_watchlists_readonly(source_dir, &mut bytes, &mut issues)?;

    // Open SQLite strictly READ-ONLY without immutable=1 so committed WAL frames are observed.
    let conn = match Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => {
            sqlite_integrity_ok = false;
            logical_consistency_ok = false;
            issues.push(
                "sqlite_open_failed",
                "structural",
                None,
                None,
                format!(
                    "SQLite could not open ledger read-only ({})",
                    sanitize_sqlite_err(&e)
                ),
            );
            return Ok(finalize_audit_report(
                sqlite_integrity_ok,
                logical_consistency_ok,
                schema_version,
                "unreadable".to_string(),
                rows_checked,
                run_count,
                run_status_counts,
                row_status_counts,
                inline_payload_rows,
                compacted_payload_rows,
                watchlist_count,
                bytes,
                issues,
            ));
        }
    };
    let _ = conn.busy_timeout(Duration::from_secs(10));
    if let Err(e) = conn.pragma_update(None, "query_only", "ON") {
        sqlite_integrity_ok = false;
        logical_consistency_ok = false;
        issues.push(
            "sqlite_query_only_failed",
            "structural",
            None,
            None,
            format!(
                "failed to enforce read-only SQLite session ({})",
                sanitize_sqlite_err(&e)
            ),
        );
        return Ok(finalize_audit_report(
            sqlite_integrity_ok,
            logical_consistency_ok,
            schema_version,
            "unreadable".to_string(),
            rows_checked,
            run_count,
            run_status_counts,
            row_status_counts,
            inline_payload_rows,
            compacted_payload_rows,
            watchlist_count,
            bytes,
            issues,
        ));
    }

    // Begin a single consistent read transaction observing committed WAL contents.
    if let Err(e) = conn.execute_batch("BEGIN DEFERRED;") {
        sqlite_integrity_ok = false;
        logical_consistency_ok = false;
        issues.push(
            "sqlite_transaction_failed",
            "structural",
            None,
            None,
            format!(
                "failed to begin read snapshot ({})",
                sanitize_sqlite_err(&e)
            ),
        );
        return Ok(finalize_audit_report(
            sqlite_integrity_ok,
            logical_consistency_ok,
            schema_version,
            "unreadable".to_string(),
            rows_checked,
            run_count,
            run_status_counts,
            row_status_counts,
            inline_payload_rows,
            compacted_payload_rows,
            watchlist_count,
            bytes,
            issues,
        ));
    }

    // Ensure transaction is always rolled back cleanly (read-only).
    let audit_result = (|| -> Result<()> {
        // 1. Structural SQLite physical integrity check (bounded lines).
        let ic_res = conn
            .prepare(&format!(
                "PRAGMA integrity_check({MAX_INTEGRITY_CHECK_LINES})"
            ))
            .and_then(|mut s| {
                s.query_map([], |r| r.get::<_, String>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()
            });
        match ic_res {
            Ok(lines) => {
                if lines.len() != 1 || lines[0] != "ok" {
                    sqlite_integrity_ok = false;
                    for line in lines.into_iter().take(10) {
                        issues.push(
                            "sqlite_integrity_failed",
                            "structural",
                            None,
                            None,
                            format!("SQLite integrity_check reported: {line}"),
                        );
                    }
                }
            }
            Err(e) => {
                sqlite_integrity_ok = false;
                logical_consistency_ok = false;
                issues.push(
                    "sqlite_integrity_error",
                    "structural",
                    None,
                    None,
                    format!(
                        "SQLite integrity_check could not complete ({})",
                        sanitize_sqlite_err(&e)
                    ),
                );
                return Ok(());
            }
        }

        // 2. Verify schema_migrations and core tables exist.
        let has_table = |name: &str| -> Result<bool> {
            Ok(conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
                    params![name],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false))
        };

        if !has_table("schema_migrations")? {
            sqlite_integrity_ok = false;
            logical_consistency_ok = false;
            storage_format = "unsupported".to_string();
            issues.push(
                "missing_schema_migrations",
                "structural",
                None,
                None,
                "database is missing required table 'schema_migrations'",
            );
            return Ok(());
        }

        schema_version = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;
        if !(1..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&schema_version) {
            logical_consistency_ok = false;
            storage_format = "unsupported".to_string();
            issues.push(
                "unsupported_schema_version",
                "structural",
                None,
                None,
                format!(
                    "unsupported schema version {schema_version} (supported versions: 1..={MAX_SUPPORTED_SCHEMA_VERSION})"
                ),
            );
            return Ok(());
        }

        let required_tables = [
            "runs",
            "run_rows",
            "review_decisions",
            "http_cache",
            "provider_state",
        ];
        let mut missing_core = false;
        for tbl in required_tables {
            if !has_table(tbl)? {
                missing_core = true;
                sqlite_integrity_ok = false;
                logical_consistency_ok = false;
                issues.push(
                    "missing_core_table",
                    "structural",
                    None,
                    None,
                    format!("database is missing required core table '{tbl}'"),
                );
            }
        }
        if missing_core {
            storage_format = "unsupported".to_string();
            return Ok(());
        }

        // 3. Inspect optional compacted side table without suppressing SQLite errors.
        let table_kind = match inspect_compacted_table(&conn) {
            Ok(k) => k,
            Err(e) => {
                logical_consistency_ok = false;
                storage_format = "malformed_compacted".to_string();
                issues.push(
                    "malformed_compacted_table",
                    "structural",
                    None,
                    None,
                    format!("compacted side table check failed: {e}"),
                );
                return Ok(());
            }
        };
        storage_format = match (schema_version, table_kind) {
            (v, CompactedTableKind::None) => format!("v{v}_inline"),
            (v, CompactedTableKind::LegacyPrototypeV1) => format!("v{v}_prototype_compacted"),
            (COMPACT_SCHEMA_VERSION, CompactedTableKind::BoundV2) => "v7_compact_copy".to_string(),
            (v, CompactedTableKind::BoundV2) => format!("v{v}_bound_compacted"),
        };

        // 4. Orphan run_rows (rows without parent run in `runs`).
        {
            let orphan_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM run_rows r LEFT JOIN runs u ON u.run_id = r.run_id WHERE u.run_id IS NULL",
                [],
                |r| r.get(0),
            )?;
            if orphan_count > 0 {
                logical_consistency_ok = false;
                let mut stmt = conn.prepare(
                    "SELECT r.run_id, r.row_index FROM run_rows r
                     LEFT JOIN runs u ON u.run_id = r.run_id
                     WHERE u.run_id IS NULL
                     ORDER BY r.run_id, r.row_index LIMIT 25",
                )?;
                let samples = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (rid, ridx) in samples {
                    issues.push(
                        "orphan_run_row",
                        "logical",
                        Some(rid),
                        Some(ridx.max(0) as u64),
                        "run_rows entry references a run_id that does not exist in runs",
                    );
                }
                for _ in 25..orphan_count {
                    issues.push(
                        "orphan_run_row",
                        "logical",
                        None,
                        None,
                        "additional orphan run_rows entry",
                    );
                }
            }
        }

        // 5. Orphan compacted rows (`run_rows_compacted_v7` without matching `run_rows`).
        if table_kind != CompactedTableKind::None {
            let orphan_c: i64 = conn.query_row(
                "SELECT COUNT(*) FROM run_rows_compacted_v7 c
                 LEFT JOIN run_rows r ON r.run_id = c.run_id AND r.row_index = c.row_index
                 WHERE r.run_id IS NULL",
                [],
                |r| r.get(0),
            )?;
            if orphan_c > 0 {
                logical_consistency_ok = false;
                let mut stmt = conn.prepare(
                    "SELECT c.run_id, c.row_index FROM run_rows_compacted_v7 c
                     LEFT JOIN run_rows r ON r.run_id = c.run_id AND r.row_index = c.row_index
                     WHERE r.run_id IS NULL
                     ORDER BY c.run_id, c.row_index LIMIT 25",
                )?;
                let samples = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (rid, ridx) in samples {
                    issues.push(
                        "orphan_compacted_row",
                        "logical",
                        Some(rid),
                        Some(ridx.max(0) as u64),
                        "run_rows_compacted_v7 entry has no matching row in run_rows",
                    );
                }
                for _ in 25..orphan_c {
                    issues.push(
                        "orphan_compacted_row",
                        "logical",
                        None,
                        None,
                        "additional orphan compacted entry",
                    );
                }
            }
        }

        // 6. Verify uniqueness of canonical (run_id, row_id) pairs even if index is missing.
        {
            let mut stmt = conn.prepare(
                "SELECT run_id, COUNT(*) FROM run_rows
                 GROUP BY run_id, row_id HAVING COUNT(*) > 1
                 LIMIT 25",
            )?;
            let dups = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for (rid, cnt) in dups {
                logical_consistency_ok = false;
                issues.push(
                    "duplicate_canonical_row_id",
                    "logical",
                    Some(rid),
                    None,
                    format!("duplicate canonical row_id detected ({cnt} rows share one key)"),
                );
            }
        }

        // 7. Stream every run and validate every row ONCE in bounded keyset pages.
        struct AuditRunHeader {
            run_id: String,
            status: String,
            total_rows: i64,
            completed_rows: i64,
            verified_rows: i64,
            review_rows: i64,
            conflict_rows: i64,
            unresolved_rows: i64,
        }
        let mut run_cursor: Option<String> = None;
        let has_v3_counters = schema_version >= 3;
        loop {
            let runs_batch: Vec<AuditRunHeader> = {
                let mut stmt = match (&run_cursor, has_v3_counters) {
                    (None, true) => conn.prepare(
                        "SELECT run_id, status, total_rows, completed_rows, verified_rows,
                                review_rows, conflict_rows, unresolved_rows
                         FROM runs ORDER BY run_id ASC LIMIT 128",
                    )?,
                    (Some(_), true) => conn.prepare(
                        "SELECT run_id, status, total_rows, completed_rows, verified_rows,
                                review_rows, conflict_rows, unresolved_rows
                         FROM runs WHERE run_id > ?1 ORDER BY run_id ASC LIMIT 128",
                    )?,
                    (None, false) => conn.prepare(
                        "SELECT run_id, status, total_rows, completed_rows, 0, 0, 0, 0
                         FROM runs ORDER BY run_id ASC LIMIT 128",
                    )?,
                    (Some(_), false) => conn.prepare(
                        "SELECT run_id, status, total_rows, completed_rows, 0, 0, 0, 0
                         FROM runs WHERE run_id > ?1 ORDER BY run_id ASC LIMIT 128",
                    )?,
                };
                let map_run = |r: &rusqlite::Row<'_>| -> rusqlite::Result<AuditRunHeader> {
                    Ok(AuditRunHeader {
                        run_id: r.get(0)?,
                        status: r.get(1)?,
                        total_rows: r.get(2)?,
                        completed_rows: r.get(3)?,
                        verified_rows: r.get(4)?,
                        review_rows: r.get(5)?,
                        conflict_rows: r.get(6)?,
                        unresolved_rows: r.get(7)?,
                    })
                };
                match &run_cursor {
                    None => stmt
                        .query_map([], map_run)?
                        .collect::<std::result::Result<Vec<_>, _>>()?,
                    Some(last) => stmt
                        .query_map(params![last], map_run)?
                        .collect::<std::result::Result<Vec<_>, _>>()?,
                }
            };
            if runs_batch.is_empty() {
                break;
            }

            for AuditRunHeader {
                run_id: rid,
                status: run_status,
                total_rows: decl_total,
                completed_rows: decl_done,
                verified_rows: decl_ver,
                review_rows: decl_rev,
                conflict_rows: decl_conf,
                unresolved_rows: decl_unres,
            } in runs_batch
            {
                run_cursor = Some(rid.clone());
                run_count += 1;
                *run_status_counts.entry(run_status.clone()).or_insert(0) += 1;

                let mut expected_idx = 1u64;
                let mut actual_total = 0u64;
                let mut actual_done = 0u64;
                let mut actual_pending = 0u64;
                let mut actual_deferred = 0u64;
                let mut actual_verified = 0u64;
                let mut actual_review = 0u64;
                let mut actual_conflict = 0u64;
                let mut actual_unresolved = 0u64;

                let mut last_idx_i: i64 = i64::MIN;
                loop {
                    let page: Vec<(i64, RawLedgerRow)> = {
                        let mut stmt = conn.prepare(
                            "SELECT row_index, row_id, input_json, status, identity_state,
                                    retrieval_state, record_json, error_detail
                             FROM run_rows
                             WHERE run_id = ?1 AND row_index > ?2
                             ORDER BY row_index ASC
                             LIMIT ?3",
                        )?;
                        let mapped = stmt.query_map(
                            params![&rid, last_idx_i, AUDIT_PAGE_SIZE as i64],
                            |r| {
                                let idx_i: i64 = r.get(0)?;
                                Ok((
                                    idx_i,
                                    RawLedgerRow {
                                        run_id: rid.clone(),
                                        row_index: idx_i.max(0) as u64,
                                        row_id: r.get(1)?,
                                        input_json: r.get(2)?,
                                        status: r.get(3)?,
                                        identity_state: r.get(4)?,
                                        retrieval_state: r.get(5)?,
                                        inline_record_json: r.get(6)?,
                                        error_detail: r.get(7)?,
                                    },
                                ))
                            },
                        )?;
                        mapped.collect::<std::result::Result<Vec<_>, _>>()?
                    };
                    if page.is_empty() {
                        break;
                    }

                    for (idx_i, raw) in page {
                        last_idx_i = idx_i;
                        rows_checked += 1;
                        actual_total += 1;
                        *row_status_counts.entry(raw.status.clone()).or_insert(0) += 1;

                        if idx_i <= 0 || idx_i as u64 != expected_idx {
                            logical_consistency_ok = false;
                            issues.push(
                                "row_index_continuity_gap",
                                "logical",
                                Some(rid.clone()),
                                Some(idx_i.max(0) as u64),
                                format!(
                                    "row_index {idx_i} breaks 1-based contiguous sequence (expected {expected_idx})"
                                ),
                            );
                            if idx_i > 0 {
                                expected_idx = (idx_i as u64).saturating_add(1);
                            }
                        } else {
                            expected_idx = expected_idx.saturating_add(1);
                        }

                        match raw.status.as_str() {
                            "done" => actual_done += 1,
                            "pending" => actual_pending += 1,
                            "deferred" => actual_deferred += 1,
                            _ => {}
                        }
                        if raw.status == "done" {
                            match raw.identity_state.as_deref() {
                                Some("verified" | "user_selected") => actual_verified += 1,
                                Some("review") => actual_review += 1,
                                Some("conflict") => actual_conflict += 1,
                                Some("unresolved") => actual_unresolved += 1,
                                _ => {}
                            }
                        }

                        match validate_stored_row_detailed(&conn, table_kind, raw)? {
                            Ok(v) => match v.payload_source {
                                PayloadSource::None => {}
                                PayloadSource::Inline { raw_bytes } => {
                                    inline_payload_rows += 1;
                                    bytes.inline_record_bytes =
                                        bytes.inline_record_bytes.saturating_add(raw_bytes);
                                }
                                PayloadSource::Compacted {
                                    raw_bytes,
                                    blob_bytes,
                                    ..
                                } => {
                                    compacted_payload_rows += 1;
                                    bytes.compacted_raw_bytes =
                                        bytes.compacted_raw_bytes.saturating_add(raw_bytes);
                                    bytes.compacted_blob_bytes =
                                        bytes.compacted_blob_bytes.saturating_add(blob_bytes);
                                }
                            },
                            Err(failure) => {
                                logical_consistency_ok = false;
                                issues.push(
                                    failure.code,
                                    "logical",
                                    Some(failure.run_id),
                                    Some(failure.row_index),
                                    failure.message,
                                );
                            }
                        }
                    }
                }

                // Reconcile run summary counters against exact row aggregates.
                if decl_total < 0
                    || decl_done < 0
                    || decl_ver < 0
                    || decl_rev < 0
                    || decl_conf < 0
                    || decl_unres < 0
                    || decl_total as u64 != actual_total
                    || decl_done as u64 != actual_done
                    || decl_ver as u64 != actual_verified
                    || decl_rev as u64 != actual_review
                    || decl_conf as u64 != actual_conflict
                    || decl_unres as u64 != actual_unresolved
                {
                    logical_consistency_ok = false;
                    issues.push(
                        "run_counter_mismatch",
                        "logical",
                        Some(rid.clone()),
                        None,
                        format!(
                            "runs summary counters (total={decl_total}, done={decl_done}, verified={decl_ver}, review={decl_rev}, conflict={decl_conf}, unresolved={decl_unres}) disagree with actual run_rows (total={actual_total}, done={actual_done}, verified={actual_verified}, review={actual_review}, conflict={actual_conflict}, unresolved={actual_unresolved})"
                        ),
                    );
                }

                if run_status == "completed"
                    && (actual_pending > 0 || actual_deferred > 0 || actual_done != actual_total)
                {
                    logical_consistency_ok = false;
                    issues.push(
                        "run_status_mismatch",
                        "logical",
                        Some(rid.clone()),
                        None,
                        format!(
                            "run status is 'completed' but {actual_deferred} deferred and {actual_pending} pending rows remain"
                        ),
                    );
                }
            }
        }

        // 8. Validate review_decisions references and payload integrity in bounded pages.
        {
            let orphan_rev: i64 = conn.query_row(
                "SELECT COUNT(*) FROM review_decisions d
                 LEFT JOIN run_rows r ON r.run_id = d.run_id AND r.row_id = d.row_id
                 WHERE r.run_id IS NULL",
                [],
                |r| r.get(0),
            )?;
            if orphan_rev > 0 {
                logical_consistency_ok = false;
                let mut stmt = conn.prepare(
                    "SELECT d.id, d.run_id FROM review_decisions d
                     LEFT JOIN run_rows r ON r.run_id = d.run_id AND r.row_id = d.row_id
                     WHERE r.run_id IS NULL
                     ORDER BY d.id ASC LIMIT 25",
                )?;
                let samples = stmt
                    .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for (did, rid) in samples {
                    issues.push(
                        "orphan_review_decision",
                        "logical",
                        Some(rid),
                        None,
                        format!(
                            "review_decisions entry id={did} references a row missing from run_rows"
                        ),
                    );
                }
                for _ in 25..orphan_rev {
                    issues.push(
                        "orphan_review_decision",
                        "logical",
                        None,
                        None,
                        "additional orphan review_decisions entry",
                    );
                }
            }

            let mut last_dec_id = 0i64;
            loop {
                let page: Vec<(i64, String, String, String, Option<String>)> = {
                    let mut stmt = conn.prepare(
                        "SELECT id, run_id, row_id, action, previous_record_json
                         FROM review_decisions
                         WHERE id > ?1
                         ORDER BY id ASC
                         LIMIT ?2",
                    )?;
                    let mapped = stmt
                        .query_map(params![last_dec_id, AUDIT_PAGE_SIZE as i64], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                        })?;
                    mapped.collect::<std::result::Result<Vec<_>, _>>()?
                };
                if page.is_empty() {
                    break;
                }
                for (did, rid, row_id, action, prev_json_opt) in page {
                    last_dec_id = did;
                    if !matches!(action.as_str(), "SELECT" | "REJECT" | "REVERT") {
                        logical_consistency_ok = false;
                        issues.push(
                            "invalid_review_action",
                            "logical",
                            Some(rid.clone()),
                            None,
                            format!("review_decisions entry id={did} has unsupported action"),
                        );
                    }
                    if let Some(prev_s) = prev_json_opt {
                        match serde_json::from_str::<IntelRecord>(&prev_s) {
                            Ok(rec) => {
                                if let Some(ref inp_rid) = rec.input.row_id {
                                    if inp_rid != &row_id {
                                        logical_consistency_ok = false;
                                        issues.push(
                                            "review_previous_row_id_mismatch",
                                            "logical",
                                            Some(rid.clone()),
                                            None,
                                            format!(
                                                "review_decisions entry id={did} previous_record_json row_id disagrees with review target row"
                                            ),
                                        );
                                    }
                                }
                            }
                            Err(_) => {
                                logical_consistency_ok = false;
                                issues.push(
                                    "corrupt_review_previous_record",
                                    "logical",
                                    Some(rid.clone()),
                                    None,
                                    format!(
                                        "review_decisions entry id={did} previous_record_json is malformed JSON"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    })();

    let _ = conn.execute_batch("ROLLBACK;");
    audit_result?;

    Ok(finalize_audit_report(
        sqlite_integrity_ok,
        logical_consistency_ok,
        schema_version,
        storage_format,
        rows_checked,
        run_count,
        run_status_counts,
        row_status_counts,
        inline_payload_rows,
        compacted_payload_rows,
        watchlist_count,
        bytes,
        issues,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finalize_audit_report(
    sqlite_integrity_ok: bool,
    logical_consistency_ok: bool,
    schema_version: i64,
    storage_format: String,
    rows_checked: u64,
    run_count: u64,
    run_status_counts: BTreeMap<String, u64>,
    row_status_counts: BTreeMap<String, u64>,
    inline_payload_rows: u64,
    compacted_payload_rows: u64,
    watchlist_count: u64,
    bytes: StorageByteStats,
    issues: IssueCollector,
) -> StorageAuditReport {
    let ok = sqlite_integrity_ok && logical_consistency_ok && issues.total == 0;
    let recommendation = if ok {
        "Storage passed both SQLite structural integrity and row-level logical consistency checks. Safe to read or copy into a fresh working directory.".to_string()
    } else if !sqlite_integrity_ok {
        "Structural database damage detected. Preserve the original directory untouched, do not run destructive cleanup or auto-repair, and verify against an independent earlier backup or verified export bundle.".to_string()
    } else {
        "Row-level logical inconsistency detected (even though SQLite file structure passed). Preserve the original directory untouched without running auto-repair, stop publishing exports from it, and compare against an independent earlier copy or verified bundle.".to_string()
    };

    StorageAuditReport {
        ok,
        sqlite_integrity_ok,
        logical_consistency_ok: logical_consistency_ok && issues.total == 0,
        schema_version,
        storage_format,
        rows_checked,
        run_count,
        run_status_counts,
        row_status_counts,
        inline_payload_rows,
        compacted_payload_rows,
        watchlist_count,
        bytes,
        total_issues: issues.total,
        issues_truncated: issues.truncated,
        issue_counts_by_code: issues.by_code,
        issues: issues.samples,
        recommendation,
    }
}

fn audit_watchlists_readonly(
    source_dir: &Path,
    bytes: &mut StorageByteStats,
    issues: &mut IssueCollector,
) -> Result<u64> {
    let wdir = source_dir.join("watchlists");
    let meta = match std::fs::symlink_metadata(&wdir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(IntelError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        issues.push(
            "invalid_watchlists_dir",
            "structural",
            None,
            None,
            "watchlists entry is not a regular directory",
        );
        return Ok(0);
    }
    let mut count = 0u64;
    for entry_res in std::fs::read_dir(&wdir)? {
        let entry = entry_res?;
        let path = entry.path();
        let fname = entry.file_name();
        let Some(fname_s) = fname.to_str() else {
            continue;
        };
        if !fname_s.ends_with(".json") {
            continue;
        }
        let stem = &fname_s[..fname_s.len() - 5];
        if !is_valid_watchlist_stem(stem) {
            continue;
        }
        let fmeta = std::fs::symlink_metadata(&path)?;
        if fmeta.file_type().is_symlink() || !fmeta.is_file() {
            issues.push(
                "invalid_watchlist_entry",
                "logical",
                None,
                None,
                "a watchlist JSON entry is a symlink or non-regular file",
            );
            continue;
        }
        let _lock = try_shared_watchlist_lock_readonly(&wdir, stem);
        let raw = std::fs::read(&path)?;
        bytes.watchlists_bytes = bytes.watchlists_bytes.saturating_add(raw.len() as u64);
        count += 1;
        if serde_json::from_slice::<WatchlistFile>(&raw).is_err() {
            issues.push(
                "corrupt_watchlist_json",
                "logical",
                None,
                None,
                "a watchlist JSON file failed schema parsing",
            );
        }
    }
    Ok(count)
}

/// Acquire a shared advisory lock on an *already existing* watchlist `.lock` file without ever
/// creating or modifying any file in the source directory.
fn try_shared_watchlist_lock_readonly(watch_dir: &Path, stem: &str) -> Option<File> {
    let lock_path = watch_dir.join(format!("{stem}.lock"));
    let meta = std::fs::symlink_metadata(&lock_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let f = OpenOptions::new().read(true).open(&lock_path).ok()?;
    if FileExt::lock_shared(&f).is_ok() {
        Some(f)
    } else {
        None
    }
}

fn sanitize_sqlite_err(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(err, _) => {
            format!("{:?} (extended={})", err.code, err.extended_code)
        }
        _ => "SQLite error".to_string(),
    }
}

/// Create a fresh compacted v7 local working copy from `source_dir` without modifying `source_dir`.
pub fn compact_copy_storage(
    source_dir: &Path,
    output_dir: &Path,
    max_disk_bytes: u64,
) -> Result<StorageCopyReport> {
    run_storage_copy(source_dir, output_dir, max_disk_bytes, CopyMode::CompactV7)
}

/// Restore a compacted or v6 source directory into a fresh ordinary v6 local working copy
/// with exact original inline `record_json` strings and zero compact-only tables.
pub fn restore_copy_storage(
    source_dir: &Path,
    output_dir: &Path,
    max_disk_bytes: u64,
) -> Result<StorageCopyReport> {
    run_storage_copy(source_dir, output_dir, max_disk_bytes, CopyMode::RestoreV6)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyMode {
    CompactV7,
    RestoreV6,
}

fn validate_copy_paths(source_dir: &Path, output_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    if source_dir.as_os_str().is_empty() || output_dir.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "both --data-dir and --output-dir must be non-empty paths".to_string(),
        ));
    }

    // Validate source exists, is a directory, and contains a regular non-symlink intel.db.
    let src_meta = std::fs::metadata(source_dir).map_err(|e| {
        IntelError::InvalidInput(format!(
            "source storage directory is missing or unreadable ({})",
            e.kind()
        ))
    })?;
    if !src_meta.is_dir() {
        return Err(IntelError::InvalidInput(
            "source --data-dir must be an existing directory".to_string(),
        ));
    }
    let src_db = source_dir.join("intel.db");
    let src_db_meta = std::fs::symlink_metadata(&src_db).map_err(|e| {
        IntelError::InvalidInput(format!(
            "source storage directory does not contain intel.db ({})",
            e.kind()
        ))
    })?;
    if src_db_meta.file_type().is_symlink() || !src_db_meta.is_file() {
        return Err(IntelError::InvalidInput(
            "source intel.db must be a regular non-symlink file".to_string(),
        ));
    }

    // Destination MUST NOT exist (even an empty directory or broken symlink).
    if std::fs::symlink_metadata(output_dir).is_ok() {
        return Err(IntelError::InvalidInput(
            "destination --output-dir already exists; refusing to overwrite or merge into an existing path"
                .to_string(),
        ));
    }

    // Reject parent-dir traversal in the output leaf or non-existent components and detect symlink escapes.
    let abs_out = if output_dir.is_absolute() {
        output_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(output_dir)
    };
    let out_parent = abs_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            IntelError::InvalidInput(
                "destination --output-dir must have a valid parent directory".to_string(),
            )
        })?
        .to_path_buf();

    // Check symlink escape on output_dir's parent (if it already exists).
    if let Ok(pm) = std::fs::symlink_metadata(&out_parent) {
        if pm.file_type().is_symlink() {
            return Err(IntelError::InvalidInput(
                "destination parent path is a symlink; refusing potential symlink escape"
                    .to_string(),
            ));
        }
        if !pm.is_dir() {
            return Err(IntelError::InvalidInput(
                "destination parent path exists but is not a directory".to_string(),
            ));
        }
    }

    // Resolve canonical source and logical destination (via nearest existing ancestor) to block aliases & nesting.
    let src_canon = std::fs::canonicalize(source_dir)?;
    let dst_resolved = resolve_nonexistent_target(&abs_out)?;
    if dst_resolved == src_canon {
        return Err(IntelError::InvalidInput(
            "destination --output-dir aliases source --data-dir".to_string(),
        ));
    }
    if dst_resolved.starts_with(&src_canon) {
        return Err(IntelError::InvalidInput(
            "destination --output-dir cannot be nested inside source --data-dir".to_string(),
        ));
    }
    if src_canon.starts_with(&dst_resolved) {
        return Err(IntelError::InvalidInput(
            "destination --output-dir cannot be an ancestor of source --data-dir".to_string(),
        ));
    }

    Ok((src_canon, out_parent))
}

fn resolve_nonexistent_target(abs_path: &Path) -> Result<PathBuf> {
    let mut existing = abs_path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while std::fs::symlink_metadata(&existing).is_err() {
        let Some(name) = existing.file_name() else {
            return Err(IntelError::InvalidInput(
                "destination path has no existing filesystem ancestor".to_string(),
            ));
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return Err(IntelError::InvalidInput(
                "destination path has no valid parent".to_string(),
            ));
        };
        existing = parent.to_path_buf();
    }

    // Reject symlink escapes on the deepest existing ancestor (excluding standard OS root aliases).
    if let Ok(m) = std::fs::symlink_metadata(&existing) {
        if m.file_type().is_symlink() {
            let is_os_root_alias = matches!(existing.to_str(), Some("/tmp" | "/var" | "/etc"));
            if !is_os_root_alias {
                return Err(IntelError::InvalidInput(
                    "destination ancestor is a symlink; refusing potential symlink escape"
                        .to_string(),
                ));
            }
        }
    }

    // Walk tail in reverse, rejecting any `..` or root components.
    let mut resolved = std::fs::canonicalize(&existing)?;
    for seg in tail.into_iter().rev() {
        let comp = Path::new(&seg).components().next();
        match comp {
            Some(Component::Normal(n)) => resolved.push(n),
            _ => {
                return Err(IntelError::InvalidInput(
                    "destination path contains invalid or traversal components".to_string(),
                ));
            }
        }
    }
    Ok(resolved)
}

fn measure_source_watchlists_bytes(source_dir: &Path) -> u64 {
    let wdir = source_dir.join("watchlists");
    let Ok(rd) = std::fs::read_dir(&wdir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
        if !s.ends_with(".json") {
            continue;
        }
        let stem = &s[..s.len() - 5];
        if !is_valid_watchlist_stem(stem) {
            continue;
        }
        if let Ok(m) = std::fs::symlink_metadata(entry.path()) {
            if !m.file_type().is_symlink() && m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

fn copy_watchlists_validated(
    source_dir: &Path,
    stage_dir: &Path,
    max_disk_bytes: u64,
    peak_bytes: &mut u64,
) -> Result<u64> {
    let src_wdir = source_dir.join("watchlists");
    let meta = match std::fs::symlink_metadata(&src_wdir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(IntelError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(IntelError::InvalidInput(
            "source watchlists entry is not a regular directory".to_string(),
        ));
    }

    let mut copied = 0u64;
    let mut dst_wdir_created = false;
    let dst_wdir = stage_dir.join("watchlists");

    for entry_res in std::fs::read_dir(&src_wdir)? {
        let entry = entry_res?;
        let path = entry.path();
        let fname = entry.file_name();
        let Some(fname_s) = fname.to_str() else {
            continue;
        };
        if !fname_s.ends_with(".json") {
            // Skip transient `.lock` files and non-watchlist files.
            continue;
        }
        let stem = &fname_s[..fname_s.len() - 5];
        if !is_valid_watchlist_stem(stem) {
            continue;
        }
        let fmeta = std::fs::symlink_metadata(&path)?;
        if fmeta.file_type().is_symlink() || !fmeta.is_file() {
            return Err(IntelError::InvalidInput(
                "source watchlists contains a symlink or non-regular JSON entry".to_string(),
            ));
        }

        let _lock = try_shared_watchlist_lock_readonly(&src_wdir, stem);
        let raw = std::fs::read(&path)?;
        // Validate JSON schema before copying into stage.
        let _: WatchlistFile = serde_json::from_slice(&raw).map_err(|_| {
            IntelError::InvalidInput(
                "source contains a malformed watchlist JSON file; refusing to copy".to_string(),
            )
        })?;

        if !dst_wdir_created {
            std::fs::create_dir_all(&dst_wdir)?;
            dst_wdir_created = true;
        }
        std::fs::write(dst_wdir.join(fname_s), &raw)?;
        copied += 1;
        check_stage_budget(stage_dir, max_disk_bytes, peak_bytes, "copying watchlists")?;
    }
    Ok(copied)
}

fn check_stage_budget(
    stage_dir: &Path,
    max_disk_bytes: u64,
    peak_bytes: &mut u64,
    phase: &str,
) -> Result<u64> {
    let cur = dir_size(stage_dir);
    if cur > *peak_bytes {
        *peak_bytes = cur;
    }
    if cur > max_disk_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: cur,
            limit_bytes: max_disk_bytes,
            reason: format!("staging directory exceeded --max-disk while {phase}"),
        });
    }
    Ok(cur)
}

fn run_storage_copy(
    source_dir: &Path,
    output_dir: &Path,
    max_disk_bytes: u64,
    mode: CopyMode,
) -> Result<StorageCopyReport> {
    let (src_canon, out_parent) = validate_copy_paths(source_dir, output_dir)?;
    let src_db = src_canon.join("intel.db");
    let source_db_bytes = file_len(&src_db);
    let source_wal_bytes = file_len(&src_canon.join("intel.db-wal"));
    let source_wl_bytes = measure_source_watchlists_bytes(&src_canon);

    // Pre-check tiny disk budgets BEFORE creating any parent/staging directory or copying data.
    let min_required = source_db_bytes.saturating_add(source_wl_bytes).max(4096);
    if max_disk_bytes < min_required {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: min_required,
            limit_bytes: max_disk_bytes,
            reason: "configured --max-disk budget is smaller than minimum required copy footprint"
                .to_string(),
        });
    }

    // Ensure output parent exists (only after source, destination, and disk budget pre-checks pass).
    if !out_parent.exists() {
        std::fs::create_dir_all(&out_parent)?;
    }

    // Create private staging directory beside destination; Drop removes ONLY our own stage on failure.
    let stage_dir = tempfile::Builder::new()
        .prefix(".intel-storage-stage-")
        .tempdir_in(&out_parent)?;
    let stage_db = stage_dir.path().join("intel.db");
    let mut staging_peak_bytes = 0u64;

    // 1. Capture a consistent read-only SQLite snapshot observing committed WAL frames via VACUUM INTO.
    {
        let src_conn = Connection::open_with_flags(
            &src_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            IntelError::InvalidInput(format!(
                "failed to open source database read-only ({})",
                sanitize_sqlite_err(&e)
            ))
        })?;
        src_conn.busy_timeout(Duration::from_secs(10))?;
        let dst_str = stage_db
            .to_str()
            .ok_or_else(|| IntelError::InvalidInput("non-UTF-8 staging path".to_string()))?;
        src_conn
            .execute("VACUUM INTO ?1", params![dst_str])
            .map_err(|e| {
                IntelError::InvalidInput(format!(
                    "failed to capture consistent source SQLite snapshot ({})",
                    sanitize_sqlite_err(&e)
                ))
            })?;
    }
    check_stage_budget(
        stage_dir.path(),
        max_disk_bytes,
        &mut staging_peak_bytes,
        "snapshotting SQLite database",
    )?;

    // 2. Copy application-managed watchlists into stage (excluding locks and unrelated files).
    let watchlists_copied = copy_watchlists_validated(
        &src_canon,
        stage_dir.path(),
        max_disk_bytes,
        &mut staging_peak_bytes,
    )?;

    // 3. Audit the staged snapshot BEFORE performing any transformation (aborts on any corruption!).
    let pre_audit = audit_storage_dir(stage_dir.path())?;
    if !pre_audit.ok {
        let codes: Vec<&str> = pre_audit
            .issue_counts_by_code
            .keys()
            .take(5)
            .map(String::as_str)
            .collect();
        return Err(IntelError::InvalidInput(format!(
            "refusing to copy inconsistent source storage ({} issue(s): {}); source was not modified",
            pre_audit.total_issues,
            codes.join(", ")
        )));
    }

    // 4. Transform the staged database in bounded transactions.
    let (rows_transformed, raw_record_bytes, compressed_blob_bytes) = {
        let conn = Connection::open(&stage_db)?;
        conn.busy_timeout(Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let (tx_rows, tx_raw, tx_blob) = match mode {
            CopyMode::CompactV7 => {
                // Ensure older v1..v5 working copies are migrated cleanly through v6 before stamping v7.
                crate::store::migrations::migrate(&conn)?;
                let st = compact_inline_done_rows_bounded(&conn, None, || {
                    check_stage_budget(
                        stage_dir.path(),
                        max_disk_bytes,
                        &mut staging_peak_bytes,
                        "compacting rows",
                    )?;
                    Ok(())
                })?;
                let now_s = Utc::now().to_rfc3339();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations (version, applied_at, description)
                     VALUES (?1, ?2, 'compact working copy with bound compressed row payloads')",
                    params![COMPACT_SCHEMA_VERSION, now_s],
                )?;
                (st.rows_compacted, st.raw_bytes, st.blob_bytes)
            }
            CopyMode::RestoreV6 => {
                let st = restore_compacted_rows_to_v6_bounded(&conn, || {
                    check_stage_budget(
                        stage_dir.path(),
                        max_disk_bytes,
                        &mut staging_peak_bytes,
                        "restoring rows",
                    )?;
                    Ok(())
                })?;
                (st.rows_restored, st.raw_bytes, st.blob_bytes)
            }
        };

        // Checkpoint WAL and reclaim freed pages cleanly while respecting --max-disk.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")?;
        let pre_vac_bytes = check_stage_budget(
            stage_dir.path(),
            max_disk_bytes,
            &mut staging_peak_bytes,
            "checkpointing before VACUUM",
        )?;
        // Account for SQLite VACUUM temporary copy overhead against --max-disk.
        let estimated_vac_peak =
            pre_vac_bytes.saturating_add(tx_blob.max(tx_raw).min(pre_vac_bytes));
        if estimated_vac_peak > max_disk_bytes && pre_vac_bytes.saturating_mul(2) > max_disk_bytes {
            // Conservative check: if VACUUM temp copy would exceed max_disk_bytes, abort before writing.
            let min_vac_extra = file_len(&stage_db) / 2;
            if pre_vac_bytes.saturating_add(min_vac_extra) > max_disk_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: pre_vac_bytes.saturating_add(min_vac_extra),
                    limit_bytes: max_disk_bytes,
                    reason: "insufficient --max-disk headroom for SQLite VACUUM".to_string(),
                });
            }
        }
        conn.execute_batch("VACUUM;")?;
        let post_vac_bytes = check_stage_budget(
            stage_dir.path(),
            max_disk_bytes,
            &mut staging_peak_bytes,
            "finalizing VACUUM",
        )?;
        staging_peak_bytes = staging_peak_bytes.max(pre_vac_bytes).max(post_vac_bytes);
        (tx_rows, tx_raw, tx_blob)
    };

    // 5. Re-open and audit the final staged copy strictly read-only BEFORE publishing.
    let post_audit = audit_storage_dir(stage_dir.path())?;
    if !post_audit.ok {
        return Err(IntelError::Fatal(format!(
            "staged storage copy failed post-transform audit ({} issue(s)); aborting without publishing",
            post_audit.total_issues
        )));
    }
    match mode {
        CopyMode::CompactV7 => {
            if post_audit.schema_version != COMPACT_SCHEMA_VERSION {
                return Err(IntelError::Fatal(format!(
                    "staged compact copy has unexpected schema_version={} (expected {COMPACT_SCHEMA_VERSION})",
                    post_audit.schema_version
                )));
            }
            // Confirm zero `done` rows remain inline.
            let rem_inline: i64 = {
                let c = Connection::open_with_flags(
                    &stage_db,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                c.query_row(
                    "SELECT COUNT(*) FROM run_rows WHERE status = 'done' AND record_json IS NOT NULL",
                    [],
                    |r| r.get(0),
                )?
            };
            if rem_inline != 0 {
                return Err(IntelError::Fatal(format!(
                    "staged compact copy still has {rem_inline} inline done row(s); aborting"
                )));
            }
        }
        CopyMode::RestoreV6 => {
            if post_audit.schema_version != crate::store::migrations::LATEST_SCHEMA_VERSION {
                return Err(IntelError::Fatal(format!(
                    "staged restored copy has unexpected schema_version={} (expected 6)",
                    post_audit.schema_version
                )));
            }
            if post_audit.compacted_payload_rows != 0 {
                return Err(IntelError::Fatal(
                    "staged restored copy still contains compacted payload rows; aborting"
                        .to_string(),
                ));
            }
        }
    }

    let output_db_bytes = file_len(&stage_db);
    let output_wal_bytes = file_len(&stage_dir.path().join("intel.db-wal"));
    check_stage_budget(
        stage_dir.path(),
        max_disk_bytes,
        &mut staging_peak_bytes,
        "final pre-publish check",
    )?;

    // 6. Atomic no-clobber publication (re-check destination did not appear concurrently).
    if std::fs::symlink_metadata(output_dir).is_ok() {
        return Err(IntelError::InvalidInput(
            "destination --output-dir appeared concurrently; aborting without overwriting"
                .to_string(),
        ));
    }
    let stage_path = stage_dir.keep();
    if let Err(e) = std::fs::rename(&stage_path, output_dir) {
        let _ = std::fs::remove_dir_all(&stage_path);
        return Err(IntelError::Io(e));
    }

    let (total_raw, total_blob) = match mode {
        CopyMode::CompactV7 => (
            post_audit.bytes.compacted_raw_bytes,
            post_audit.bytes.compacted_blob_bytes,
        ),
        CopyMode::RestoreV6 => (
            raw_record_bytes.max(post_audit.bytes.inline_record_bytes),
            compressed_blob_bytes,
        ),
    };
    let blob_savings_bytes = total_raw as i64 - total_blob as i64;
    let blob_savings_percent = if total_raw > 0 {
        ((blob_savings_bytes as f64 / total_raw as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    let src_total_db = source_db_bytes.saturating_add(source_wal_bytes);
    let out_total_db = output_db_bytes.saturating_add(output_wal_bytes);
    let db_savings_bytes = src_total_db as i64 - out_total_db as i64;
    let db_savings_percent = if src_total_db > 0 {
        ((db_savings_bytes as f64 / src_total_db as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    let (action, note) = match mode {
        CopyMode::CompactV7 => (
            "compact_copy",
            "Personal local working copy (v7 compact). Original source directory was left untouched. Not a shareable export — use `intel runs export` + `intel bundle pack` to share bundles. Resuming paused runs still requires original input CSV and replay fixture files at their recorded paths."
                .to_string(),
        ),
        CopyMode::RestoreV6 => (
            "restore_copy",
            "Personal local working copy restored to ordinary v6 inline format. Original source directory was left untouched. Not a shareable export — use `intel runs export` + `intel bundle pack` to share bundles."
                .to_string(),
        ),
    };

    Ok(StorageCopyReport {
        ok: true,
        action,
        source_schema_version: pre_audit.schema_version,
        output_schema_version: post_audit.schema_version,
        source_storage_format: pre_audit.storage_format,
        output_storage_format: post_audit.storage_format,
        rows_validated: post_audit.rows_checked,
        rows_transformed,
        inline_payload_rows: post_audit.inline_payload_rows,
        compacted_payload_rows: post_audit.compacted_payload_rows,
        raw_record_bytes: total_raw,
        compressed_blob_bytes: total_blob,
        blob_savings_bytes,
        blob_savings_percent,
        source_db_bytes,
        source_wal_bytes,
        output_db_bytes,
        output_wal_bytes,
        db_savings_bytes,
        db_savings_percent,
        watchlists_copied,
        staging_peak_bytes,
        audit_ok: post_audit.ok,
        source_untouched: true,
        working_copy_note: note,
    })
}
