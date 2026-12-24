use crate::enrich::export_run_outputs;
use crate::error::{IntelError, Result};
use crate::model::LookupInput;
use crate::store::Store;
use crate::store::migrations::{COMPACT_SCHEMA_VERSION, LATEST_SCHEMA_VERSION};
use crate::store::row_validator::{RawLedgerRow, validate_stored_row_conn};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Legacy 4-column prototype table format (`run_id, row_index, raw_sha256, compressed_blob`).
pub const COMPACT_FORMAT_LEGACY_PROTOTYPE: i64 = 1;
/// Bound v2 compact table format adding `format_version, raw_byte_len, row_binding_sha256`.
pub const COMPACT_FORMAT_BOUND_V2: i64 = 2;

/// Hard upper bound on compressed blob input before opening ZIP archive (16 MiB).
pub const MAX_COMPACTED_BLOB_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound on actual decompressed JSON bytes per row (64 MiB).
pub const MAX_DECOMPRESSED_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// Bounded keyset page size for compaction / restoration transactions.
pub const COMPACTION_BATCH_ROWS: usize = 128;
/// Bounded raw-payload byte limit per compaction / restoration transaction (4 MiB).
pub const COMPACTION_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactedTableKind {
    None,
    LegacyPrototypeV1,
    BoundV2,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompactionRehearsalReport {
    pub baseline_db_bytes: u64,
    pub baseline_wal_bytes: u64,
    pub compacted_db_bytes: u64,
    pub compacted_wal_bytes: u64,
    pub restored_db_bytes: u64,
    pub raw_record_json_bytes: u64,
    pub compressed_blob_bytes: u64,
    pub blob_savings_pct: f64,
    pub db_savings_pct: f64,
    pub rows_compacted: u64,
    pub rows_resumed_after_interrupt: u64,
    pub rows_restored: u64,
    pub all_row_digests_matched: bool,
    pub baseline_csv_sha256: String,
    pub restored_csv_sha256: String,
    pub csv_byte_identical: bool,
    pub integrity_check: String,
}

pub fn deflate_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() as u64 > MAX_DECOMPRESSED_RECORD_BYTES {
        return Err(IntelError::SizeLimitExceeded {
            actual: raw.len() as u64,
            limit: MAX_DECOMPRESSED_RECORD_BYTES,
        });
    }
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(
                zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
                    .unwrap_or_else(|_| zip::DateTime::default_for_write()),
            );
        zw.start_file("r", opts)
            .map_err(|e| IntelError::Fatal(format!("compaction zip start failed: {e}")))?;
        zw.write_all(raw)?;
        zw.finish()
            .map_err(|e| IntelError::Fatal(format!("compaction zip finish failed: {e}")))?;
    }
    let out = cur.into_inner();
    if out.len() > MAX_COMPACTED_BLOB_BYTES {
        return Err(IntelError::SizeLimitExceeded {
            actual: out.len() as u64,
            limit: MAX_COMPACTED_BLOB_BYTES as u64,
        });
    }
    Ok(out)
}

/// Inflate a single-entry compacted ZIP blob with strict compressed and actual-decoded byte limits
/// plus incremental SHA-256 verification.
/// Returns `Ok((decoded_bytes, actual_len))` or `Err((reason_code, privacy_safe_message))`.
pub fn inflate_bytes_bounded(
    blob: &[u8],
    expected_sha256: &str,
    expected_len: Option<u64>,
) -> std::result::Result<(Vec<u8>, u64), (&'static str, String)> {
    if !is_valid_hex64(expected_sha256) {
        return Err((
            "invalid_compacted_digest",
            "compacted row raw_sha256 is not a valid 64-character hex digest".to_string(),
        ));
    }
    if blob.is_empty() {
        return Err((
            "corrupt_compacted_blob",
            "compacted blob is empty".to_string(),
        ));
    }
    if blob.len() > MAX_COMPACTED_BLOB_BYTES {
        return Err((
            "compacted_blob_too_large",
            format!(
                "compacted blob exceeds maximum allowed compressed size ({} > {} bytes)",
                blob.len(),
                MAX_COMPACTED_BLOB_BYTES
            ),
        ));
    }
    if let Some(exp) = expected_len {
        if exp > MAX_DECOMPRESSED_RECORD_BYTES {
            return Err((
                "decompressed_size_limit",
                format!(
                    "compacted row declared raw_byte_len exceeds limit ({exp} > {MAX_DECOMPRESSED_RECORD_BYTES} bytes)"
                ),
            ));
        }
    }

    let cur = Cursor::new(blob);
    let mut za = ZipArchive::new(cur).map_err(|_| {
        (
            "corrupt_compacted_blob",
            "compacted payload is not a valid ZIP container".to_string(),
        )
    })?;
    if za.len() != 1 {
        return Err((
            "invalid_compacted_archive",
            format!(
                "compacted blob must contain exactly 1 entry (found {})",
                za.len()
            ),
        ));
    }
    let entry = za.by_index(0).map_err(|_| {
        (
            "corrupt_compacted_blob",
            "compacted ZIP entry could not be opened".to_string(),
        )
    })?;
    if entry.is_dir() {
        return Err((
            "invalid_compacted_archive",
            "compacted ZIP entry must be a regular file, not a directory".to_string(),
        ));
    }
    if entry.size() > MAX_DECOMPRESSED_RECORD_BYTES {
        return Err((
            "decompressed_size_limit",
            format!(
                "compacted entry declared size exceeds limit ({} > {MAX_DECOMPRESSED_RECORD_BYTES} bytes)",
                entry.size()
            ),
        ));
    }

    let prealloc = (entry.size().min(256 * 1024)) as usize;
    let mut out = Vec::with_capacity(prealloc);
    let mut hasher = Sha256::new();
    let mut limited = entry.take(MAX_DECOMPRESSED_RECORD_BYTES.saturating_add(1));
    let mut buf = [0u8; 16 * 1024];
    let mut total_read = 0u64;

    loop {
        let n = limited.read(&mut buf).map_err(|_| {
            (
                "decompression_error",
                "failed while inflating compacted payload stream".to_string(),
            )
        })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_DECOMPRESSED_RECORD_BYTES {
            return Err((
                "decompressed_size_limit",
                format!(
                    "inflated payload exceeded maximum allowed size ({MAX_DECOMPRESSED_RECORD_BYTES} bytes)"
                ),
            ));
        }
        hasher.update(&buf[..n]);
        out.extend_from_slice(&buf[..n]);
    }

    if let Some(exp) = expected_len {
        if total_read != exp {
            return Err((
                "compacted_length_mismatch",
                format!(
                    "inflated payload byte length ({total_read}) disagrees with declared raw_byte_len ({exp})"
                ),
            ));
        }
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err((
            "compacted_digest_mismatch",
            "inflated payload SHA-256 disagrees with stored raw_sha256".to_string(),
        ));
    }

    Ok((out, total_read))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Deterministic SHA-256 of canonicalized `LookupInput` JSON (independent of stored key order).
pub fn canonical_input_sha256(input: &LookupInput) -> Result<String> {
    let bytes = serde_json::to_vec(input)?;
    Ok(sha256_hex(&bytes))
}

/// Domain-separated SHA-256 binding a compacted v2 row payload to its run, position, canonical row ID,
/// canonical input digest, raw payload digest, and raw payload byte length.
///
/// Note: This detects accidental inconsistency or cross-row transposition; it is a checksum,
/// not a cryptographic MAC against an attacker who rewrites the entire database consistently.
pub fn compute_row_binding_sha256(
    run_id: &str,
    row_index: u64,
    row_id: &str,
    canonical_input_sha: &str,
    raw_sha256: &str,
    raw_byte_len: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(b"company-intel:compact-row:v2\0");
    h.update((run_id.len() as u64).to_be_bytes());
    h.update(run_id.as_bytes());
    h.update(row_index.to_be_bytes());
    h.update((row_id.len() as u64).to_be_bytes());
    h.update(row_id.as_bytes());
    h.update((canonical_input_sha.len() as u64).to_be_bytes());
    h.update(canonical_input_sha.as_bytes());
    h.update((raw_sha256.len() as u64).to_be_bytes());
    h.update(raw_sha256.as_bytes());
    h.update(raw_byte_len.to_be_bytes());
    hex::encode(h.finalize())
}

fn file_size_or_zero(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// Inspect `run_rows_compacted_v7` without suppressing SQLite errors.
/// Rejects malformed side-table schemas and schema_migrations/table contradictions.
pub fn inspect_compacted_table(conn: &Connection) -> Result<CompactedTableKind> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'run_rows_compacted_v7' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        // Check if schema_migrations declares version 7 without the table!
        let has_migrations: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if has_migrations.is_some() {
            let max_ver: i64 = conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |r| r.get(0),
            )?;
            if max_ver >= COMPACT_SCHEMA_VERSION {
                return Err(IntelError::Fatal(
                    "database declares compact schema version 7 but 'run_rows_compacted_v7' table is missing"
                        .to_string(),
                ));
            }
        }
        return Ok(CompactedTableKind::None);
    }

    let mut stmt = conn.prepare("PRAGMA table_info(run_rows_compacted_v7)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let col_refs: Vec<&str> = cols.iter().map(String::as_str).collect();
    if col_refs == ["run_id", "row_index", "raw_sha256", "compressed_blob"] {
        Ok(CompactedTableKind::LegacyPrototypeV1)
    } else if col_refs
        == [
            "run_id",
            "row_index",
            "raw_sha256",
            "compressed_blob",
            "format_version",
            "raw_byte_len",
            "row_binding_sha256",
        ]
    {
        Ok(CompactedTableKind::BoundV2)
    } else {
        Err(IntelError::Fatal(
            "malformed 'run_rows_compacted_v7' side table schema (unexpected column set)"
                .to_string(),
        ))
    }
}

/// True when the optional `run_rows_compacted_v7` side table exists in this database.
/// Prefer `inspect_compacted_table` directly so SQLite errors are never masked.
pub fn has_compacted_table(conn: &Connection) -> bool {
    matches!(
        inspect_compacted_table(conn),
        Ok(CompactedTableKind::LegacyPrototypeV1 | CompactedTableKind::BoundV2)
    )
}

/// Compatibility helper retained for existing unit tests; enforces no-both-copies and bounded inflation.
/// Production read paths should use `crate::store::row_validator::validate_stored_row_conn`.
pub fn resolve_record_json(
    conn: &Connection,
    compacted_table_present: bool,
    run_id: &str,
    row_index: u64,
    inline: Option<String>,
) -> Result<Option<String>> {
    if !compacted_table_present {
        return Ok(inline);
    }
    let kind = inspect_compacted_table(conn)?;
    if kind == CompactedTableKind::None {
        return Ok(inline);
    }
    let found: Option<(String, Vec<u8>)> = conn
        .query_row(
            "SELECT raw_sha256, compressed_blob
             FROM run_rows_compacted_v7
             WHERE run_id = ?1 AND row_index = ?2",
            params![run_id, row_index as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match (inline, found) {
        (Some(_), Some(_)) => Err(IntelError::Fatal(format!(
            "stored row integrity error [conflicting_payload_representations] (run={run_id}, row_index={row_index}): both inline record_json and compacted blob exist"
        ))),
        (Some(s), None) => Ok(Some(s)),
        (None, None) => Ok(None),
        (None, Some((exp_sha, blob))) => {
            let (raw, _) = inflate_bytes_bounded(&blob, &exp_sha, None).map_err(|(code, msg)| {
                IntelError::Fatal(format!(
                    "stored row integrity error [{code}] (run={run_id}, row_index={row_index}): {msg}"
                ))
            })?;
            let text = String::from_utf8(raw).map_err(|_| {
                IntelError::Fatal(format!(
                    "stored row integrity error [invalid_utf8_payload] (run={run_id}, row_index={row_index}): compacted payload is not valid UTF-8"
                ))
            })?;
            Ok(Some(text))
        }
    }
}

/// Remove any stale compacted blob for a row that just received updated inline `record_json`.
pub fn delete_compacted_row_if_present(
    conn: &Connection,
    table_kind: CompactedTableKind,
    run_id: &str,
    row_index: u64,
) -> Result<()> {
    if table_kind == CompactedTableKind::None {
        return Ok(());
    }
    conn.execute(
        "DELETE FROM run_rows_compacted_v7 WHERE run_id = ?1 AND row_index = ?2",
        params![run_id, row_index as i64],
    )?;
    Ok(())
}

/// Create the versioned bound-v2 compact side table.
pub fn create_bound_v2_compacted_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS run_rows_compacted_v7 (
            run_id TEXT NOT NULL,
            row_index INTEGER NOT NULL,
            raw_sha256 TEXT NOT NULL,
            compressed_blob BLOB NOT NULL,
            format_version INTEGER NOT NULL,
            raw_byte_len INTEGER NOT NULL,
            row_binding_sha256 TEXT NOT NULL,
            PRIMARY KEY (run_id, row_index)
        );",
    )?;
    Ok(())
}

/// Bounded keyset batch compaction of all remaining inline `done` rows into `BoundV2` format.
/// Validates every row before compacting it. Calls `on_batch` after each committed transaction
/// (used by `storage compact-copy` to enforce `--max-disk` incrementally).
pub struct CompactBatchStats {
    pub rows_compacted: u64,
    pub raw_bytes: u64,
    pub blob_bytes: u64,
}

pub fn compact_inline_done_rows_bounded<F>(
    conn: &Connection,
    max_rows_this_call: Option<usize>,
    mut on_batch: F,
) -> Result<CompactBatchStats>
where
    F: FnMut() -> Result<()>,
{
    let table_kind = inspect_compacted_table(conn)?;
    match table_kind {
        CompactedTableKind::None => {
            create_bound_v2_compacted_table(conn)?;
        }
        CompactedTableKind::BoundV2 => {}
        CompactedTableKind::LegacyPrototypeV1 => {
            upgrade_legacy_prototype_to_bound_v2(conn, &mut on_batch)?;
        }
    }

    let mut stats = CompactBatchStats {
        rows_compacted: 0,
        raw_bytes: 0,
        blob_bytes: 0,
    };
    let mut cursor: Option<(String, i64)> = None;
    let mut remaining_budget = max_rows_this_call;

    loop {
        let batch_row_cap = match remaining_budget {
            Some(0) => break,
            Some(rem) => rem.min(COMPACTION_BATCH_ROWS),
            None => COMPACTION_BATCH_ROWS,
        };

        let tx = conn.unchecked_transaction()?;
        let mut batch: Vec<RawLedgerRow> = Vec::new();
        let mut batch_bytes = 0usize;
        {
            let mut stmt = match &cursor {
                None => tx.prepare(
                    "SELECT run_id, row_index, row_id, input_json, status, identity_state,
                            retrieval_state, record_json, error_detail
                     FROM run_rows
                     WHERE status = 'done' AND record_json IS NOT NULL
                     ORDER BY run_id ASC, row_index ASC
                     LIMIT ?1",
                )?,
                Some(_) => tx.prepare(
                    "SELECT run_id, row_index, row_id, input_json, status, identity_state,
                            retrieval_state, record_json, error_detail
                     FROM run_rows
                     WHERE status = 'done' AND record_json IS NOT NULL
                       AND (run_id > ?1 OR (run_id = ?1 AND row_index > ?2))
                     ORDER BY run_id ASC, row_index ASC
                     LIMIT ?3",
                )?,
            };

            let mut rows = match &cursor {
                None => stmt.query(params![batch_row_cap as i64])?,
                Some((last_rid, last_idx)) => {
                    stmt.query(params![last_rid, *last_idx, batch_row_cap as i64])?
                }
            };
            while let Some(r) = rows.next()? {
                let run_id: String = r.get(0)?;
                let idx: i64 = r.get(1)?;
                let rec_j: Option<String> = r.get(7)?;
                let rec_len = rec_j.as_ref().map_or(0, String::len);
                if !batch.is_empty()
                    && batch_bytes.saturating_add(rec_len) > COMPACTION_BATCH_MAX_BYTES
                {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(rec_len);
                batch.push(RawLedgerRow {
                    run_id,
                    row_index: idx.max(0) as u64,
                    row_id: r.get(2)?,
                    input_json: r.get(3)?,
                    status: r.get(4)?,
                    identity_state: r.get(5)?,
                    retrieval_state: r.get(6)?,
                    inline_record_json: rec_j,
                    error_detail: r.get(8)?,
                });
            }
        }

        if batch.is_empty() {
            tx.commit()?;
            break;
        }

        {
            let mut ins = tx.prepare(
                "INSERT INTO run_rows_compacted_v7 (
                    run_id, row_index, raw_sha256, compressed_blob,
                    format_version, raw_byte_len, row_binding_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            let mut nul = tx.prepare(
                "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = ?2",
            )?;

            for raw in batch {
                let run_id = raw.run_id.clone();
                let row_index = raw.row_index;
                let validated = validate_stored_row_conn(&tx, CompactedTableKind::BoundV2, raw)?;
                let rec_json = validated.raw_record_json.ok_or_else(|| {
                    IntelError::Fatal(format!(
                        "stored row integrity error [missing_done_payload] (run={run_id}, row_index={row_index}): missing inline payload during compaction"
                    ))
                })?;
                let raw_bytes = rec_json.as_bytes();
                let raw_len = raw_bytes.len() as u64;
                let raw_sha = sha256_hex(raw_bytes);
                let canon_inp_sha = canonical_input_sha256(&validated.row.input)?;
                let binding = compute_row_binding_sha256(
                    &run_id,
                    row_index,
                    &validated.row.row_id,
                    &canon_inp_sha,
                    &raw_sha,
                    raw_len,
                );
                let blob = deflate_bytes(raw_bytes)?;
                let blob_len = blob.len() as u64;

                ins.execute(params![
                    run_id,
                    row_index as i64,
                    raw_sha,
                    blob,
                    COMPACT_FORMAT_BOUND_V2,
                    raw_len as i64,
                    binding,
                ])?;
                nul.execute(params![run_id, row_index as i64])?;

                stats.rows_compacted += 1;
                stats.raw_bytes = stats.raw_bytes.saturating_add(raw_len);
                stats.blob_bytes = stats.blob_bytes.saturating_add(blob_len);
                cursor = Some((run_id, row_index as i64));
                if let Some(ref mut rem) = remaining_budget {
                    *rem = rem.saturating_sub(1);
                }
            }
        }
        tx.commit()?;
        on_batch()?;
    }

    Ok(stats)
}

/// Upgrade an existing legacy 4-column `run_rows_compacted_v7` table into the bound v2 table
/// in bounded keyset batches while validating every row.
fn upgrade_legacy_prototype_to_bound_v2<F>(conn: &Connection, on_batch: &mut F) -> Result<()>
where
    F: FnMut() -> Result<()>,
{
    conn.execute_batch(
        "DROP TABLE IF EXISTS run_rows_compacted_v7_new;
        CREATE TABLE run_rows_compacted_v7_new (
            run_id TEXT NOT NULL,
            row_index INTEGER NOT NULL,
            raw_sha256 TEXT NOT NULL,
            compressed_blob BLOB NOT NULL,
            format_version INTEGER NOT NULL,
            raw_byte_len INTEGER NOT NULL,
            row_binding_sha256 TEXT NOT NULL,
            PRIMARY KEY (run_id, row_index)
        );",
    )?;

    let mut cursor: Option<(String, i64)> = None;
    loop {
        let tx = conn.unchecked_transaction()?;
        let mut keys: Vec<(String, i64, Vec<u8>)> = Vec::new();
        {
            let mut stmt = match &cursor {
                None => tx.prepare(
                    "SELECT run_id, row_index, compressed_blob
                     FROM run_rows_compacted_v7
                     ORDER BY run_id ASC, row_index ASC
                     LIMIT ?1",
                )?,
                Some(_) => tx.prepare(
                    "SELECT run_id, row_index, compressed_blob
                     FROM run_rows_compacted_v7
                     WHERE run_id > ?1 OR (run_id = ?1 AND row_index > ?2)
                     ORDER BY run_id ASC, row_index ASC
                     LIMIT ?3",
                )?,
            };
            let mut rows = match &cursor {
                None => stmt.query(params![COMPACTION_BATCH_ROWS as i64])?,
                Some((last_rid, last_idx)) => {
                    stmt.query(params![last_rid, *last_idx, COMPACTION_BATCH_ROWS as i64])?
                }
            };
            while let Some(r) = rows.next()? {
                keys.push((r.get(0)?, r.get(1)?, r.get(2)?));
            }
        }
        if keys.is_empty() {
            tx.commit()?;
            break;
        }
        {
            let mut ins = tx.prepare(
                "INSERT INTO run_rows_compacted_v7_new (
                    run_id, row_index, raw_sha256, compressed_blob,
                    format_version, raw_byte_len, row_binding_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (run_id, row_index_i, orig_blob) in keys {
                let row_index = row_index_i.max(0) as u64;
                let validated = crate::store::row_validator::load_validated_row_by_index_conn(
                    &tx,
                    CompactedTableKind::LegacyPrototypeV1,
                    &run_id,
                    row_index,
                )?
                .ok_or_else(|| {
                    IntelError::Fatal(format!(
                        "stored row integrity error [orphan_compacted_row] (run={run_id}, row_index={row_index}): compacted entry has no matching run_rows row"
                    ))
                })?;
                let rec_json = validated.raw_record_json.ok_or_else(|| {
                    IntelError::Fatal(format!(
                        "stored row integrity error [missing_done_payload] (run={run_id}, row_index={row_index}): missing payload"
                    ))
                })?;
                let raw_bytes = rec_json.as_bytes();
                let raw_len = raw_bytes.len() as u64;
                let raw_sha = sha256_hex(raw_bytes);
                let canon_inp_sha = canonical_input_sha256(&validated.row.input)?;
                let binding = compute_row_binding_sha256(
                    &run_id,
                    row_index,
                    &validated.row.row_id,
                    &canon_inp_sha,
                    &raw_sha,
                    raw_len,
                );
                ins.execute(params![
                    run_id,
                    row_index_i,
                    raw_sha,
                    orig_blob,
                    COMPACT_FORMAT_BOUND_V2,
                    raw_len as i64,
                    binding,
                ])?;
                cursor = Some((run_id, row_index_i));
            }
        }
        tx.commit()?;
        on_batch()?;
    }

    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "DROP TABLE run_rows_compacted_v7;
         ALTER TABLE run_rows_compacted_v7_new RENAME TO run_rows_compacted_v7;",
    )?;
    tx.commit()?;
    on_batch()?;
    Ok(())
}

/// Bounded keyset restoration of all rows in `run_rows_compacted_v7` back into `run_rows.record_json`,
/// verifying digest, binding (for v2), UTF-8, and logical row consistency before dropping the compact
/// table and returning `schema_migrations` to v6.
pub struct RestoreBatchStats {
    pub rows_restored: u64,
    pub raw_bytes: u64,
    pub blob_bytes: u64,
}

pub fn restore_compacted_rows_to_v6_bounded<F>(
    conn: &Connection,
    mut on_batch: F,
) -> Result<RestoreBatchStats>
where
    F: FnMut() -> Result<()>,
{
    let table_kind = inspect_compacted_table(conn)?;
    let mut stats = RestoreBatchStats {
        rows_restored: 0,
        raw_bytes: 0,
        blob_bytes: 0,
    };

    if table_kind != CompactedTableKind::None {
        loop {
            let tx = conn.unchecked_transaction()?;
            let mut keys: Vec<(String, i64, usize)> = Vec::new();
            let mut batch_bytes = 0usize;
            {
                let mut stmt = tx.prepare(
                    "SELECT run_id, row_index, LENGTH(compressed_blob)
                     FROM run_rows_compacted_v7
                     ORDER BY run_id ASC, row_index ASC
                     LIMIT ?1",
                )?;
                let mut rows = stmt.query(params![COMPACTION_BATCH_ROWS as i64])?;
                while let Some(r) = rows.next()? {
                    let rid: String = r.get(0)?;
                    let ridx: i64 = r.get(1)?;
                    let blen: i64 = r.get(2)?;
                    let est = (blen.max(0) as usize).saturating_mul(4);
                    if !keys.is_empty()
                        && batch_bytes.saturating_add(est) > COMPACTION_BATCH_MAX_BYTES
                    {
                        break;
                    }
                    batch_bytes = batch_bytes.saturating_add(est);
                    keys.push((rid, ridx, blen.max(0) as usize));
                }
            }
            if keys.is_empty() {
                tx.commit()?;
                break;
            }
            {
                let mut upd = tx.prepare(
                    "UPDATE run_rows SET record_json = ?3 WHERE run_id = ?1 AND row_index = ?2",
                )?;
                let mut del = tx.prepare(
                    "DELETE FROM run_rows_compacted_v7 WHERE run_id = ?1 AND row_index = ?2",
                )?;
                for (run_id, row_index_i, blob_len) in keys {
                    let row_index = row_index_i.max(0) as u64;
                    let validated = crate::store::row_validator::load_validated_row_by_index_conn(
                        &tx, table_kind, &run_id, row_index,
                    )?
                    .ok_or_else(|| {
                        IntelError::Fatal(format!(
                            "stored row integrity error [orphan_compacted_row] (run={run_id}, row_index={row_index}): compacted entry has no matching run_rows row"
                        ))
                    })?;
                    let rec_json = validated.raw_record_json.ok_or_else(|| {
                        IntelError::Fatal(format!(
                            "stored row integrity error [missing_done_payload] (run={run_id}, row_index={row_index}): missing payload during restore"
                        ))
                    })?;
                    let raw_len = rec_json.len() as u64;
                    upd.execute(params![run_id, row_index_i, rec_json])?;
                    del.execute(params![run_id, row_index_i])?;
                    stats.rows_restored += 1;
                    stats.raw_bytes = stats.raw_bytes.saturating_add(raw_len);
                    stats.blob_bytes = stats.blob_bytes.saturating_add(blob_len as u64);
                }
            }
            tx.commit()?;
            on_batch()?;
        }

        let tx = conn.unchecked_transaction()?;
        tx.execute("DROP TABLE run_rows_compacted_v7", [])?;
        tx.execute(
            "DELETE FROM schema_migrations WHERE version > ?1",
            params![LATEST_SCHEMA_VERSION],
        )?;
        tx.commit()?;
    } else {
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM schema_migrations WHERE version > ?1",
            params![LATEST_SCHEMA_VERSION],
        )?;
        tx.commit()?;
    }
    on_batch()?;
    Ok(stats)
}

/// Compact a **disposable** SQLite store's `run_rows.record_json` into `run_rows_compacted_v7`
/// WITHOUT rolling back, so callers can test live read-through operations (`search`, `explain`,
/// `history`, `diff`, `watch`, `review`, `resume`, `export`). Never run on active user DBs automatically.
pub fn compact_store_in_place(
    store: &Store,
    interrupt_after_rows: usize,
) -> Result<(u64, u64, u64, u64)> {
    store.with_conn(|conn| {
        let mut raw_bytes = 0u64;
        let mut blob_bytes = 0u64;
        let mut compacted = 0u64;

        if interrupt_after_rows > 0 {
            let s1 = compact_inline_done_rows_bounded(conn, Some(interrupt_after_rows), || Ok(()))?;
            compacted += s1.rows_compacted;
            raw_bytes += s1.raw_bytes;
            blob_bytes += s1.blob_bytes;
        }
        let s2 = compact_inline_done_rows_bounded(conn, None, || Ok(()))?;
        let resumed = s2.rows_compacted;
        compacted += resumed;
        raw_bytes += s2.raw_bytes;
        blob_bytes += s2.blob_bytes;

        let now_s = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at, description)
             VALUES (?1, ?2, 'compact working copy with bound compressed row payloads')",
            params![COMPACT_SCHEMA_VERSION, now_s],
        )?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok((compacted, resumed, raw_bytes, blob_bytes))
    })
}

/// Rehearse reversible per-row SQLite payload compaction on a **disposable copy** only.
/// NEVER modifies `src_data_dir/intel.db`.
pub fn rehearse_reversible_compaction(
    src_data_dir: &Path,
    work_dir: &Path,
    run_id: &str,
    interrupt_after_rows: usize,
) -> Result<CompactionRehearsalReport> {
    let src_db = src_data_dir.join("intel.db");
    if !src_db.exists() {
        return Err(IntelError::NotFound(format!(
            "source database '{}' not found",
            src_db.display()
        )));
    }
    let copy_dir = work_dir.join("rehearsal");
    if copy_dir.exists() {
        return Err(IntelError::InvalidInput(format!(
            "rehearsal directory '{}' already exists; refusing to overwrite",
            copy_dir.display()
        )));
    }
    std::fs::create_dir_all(&copy_dir)?;
    let dst_db = copy_dir.join("intel.db");

    // Safe read-only snapshot using SQLite VACUUM INTO (captures committed WAL without modifying source).
    {
        let src_conn = Connection::open_with_flags(
            &src_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        src_conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let dst_str = dst_db
            .to_str()
            .ok_or_else(|| IntelError::InvalidInput("non-UTF-8 rehearsal path".to_string()))?;
        src_conn.execute("VACUUM INTO ?1", params![dst_str])?;
    }

    let baseline_db_bytes = file_size_or_zero(&dst_db);
    let baseline_wal_bytes = file_size_or_zero(&copy_dir.join("intel.db-wal"));

    let now = Utc::now();
    let baseline_csv = work_dir.join("baseline_export.csv");
    {
        let store = Store::open(&copy_dir)?;
        export_run_outputs(&store, run_id, &baseline_csv, false, false, now)?;
    }
    let baseline_csv_sha256 = sha256_hex(&std::fs::read(&baseline_csv)?);

    // Phase 1: compact in bounded batches.
    let (
        rows_compacted,
        rows_resumed_after_interrupt,
        raw_record_json_bytes,
        compressed_blob_bytes,
    ) = {
        let store = Store::open(&copy_dir)?;
        compact_store_in_place(&store, interrupt_after_rows)?
    };

    let compacted_db_bytes = file_size_or_zero(&dst_db);
    let compacted_wal_bytes = file_size_or_zero(&copy_dir.join("intel.db-wal"));

    // Phase 2: full rollback back to v6 raw JSON & bit-for-bit SHA-256 + logical verification.
    let (rows_restored, integrity_check) = {
        let conn = Connection::open(&dst_db)?;
        let st = restore_compacted_rows_to_v6_bounded(&conn, || Ok(()))?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        let ic: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        (st.rows_restored, ic)
    };

    let restored_db_bytes = file_size_or_zero(&dst_db);
    let restored_csv = work_dir.join("restored_export.csv");
    {
        let store = Store::open(&copy_dir)?;
        export_run_outputs(&store, run_id, &restored_csv, false, false, now)?;
    }
    let restored_csv_sha256 = sha256_hex(&std::fs::read(&restored_csv)?);

    let blob_savings_pct = if raw_record_json_bytes > 0 {
        (1.0 - (compressed_blob_bytes as f64 / raw_record_json_bytes as f64)) * 100.0
    } else {
        0.0
    };
    let db_savings_pct = if baseline_db_bytes > 0 {
        (1.0 - (compacted_db_bytes as f64 / baseline_db_bytes as f64)) * 100.0
    } else {
        0.0
    };

    Ok(CompactionRehearsalReport {
        baseline_db_bytes,
        baseline_wal_bytes,
        compacted_db_bytes,
        compacted_wal_bytes,
        restored_db_bytes,
        raw_record_json_bytes,
        compressed_blob_bytes,
        blob_savings_pct,
        db_savings_pct,
        rows_compacted,
        rows_resumed_after_interrupt,
        rows_restored,
        all_row_digests_matched: true,
        baseline_csv_sha256: baseline_csv_sha256.clone(),
        restored_csv_sha256: restored_csv_sha256.clone(),
        csv_byte_identical: baseline_csv_sha256 == restored_csv_sha256,
        integrity_check,
    })
}
