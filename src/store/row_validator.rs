use crate::config::RECORD_SCHEMA_VERSION;
use crate::error::{IntelError, Result};
use crate::model::{IntelRecord, LookupInput};
use crate::store::compaction::{
    COMPACT_FORMAT_BOUND_V2, COMPACT_FORMAT_LEGACY_PROTOTYPE, CompactedTableKind,
    canonical_input_sha256, compute_row_binding_sha256, inflate_bytes_bounded,
    inspect_compacted_table,
};
use crate::store::ledger::StoredRow;
use rusqlite::{Connection, OptionalExtension, params};

/// Authoritative raw row snapshot from `run_rows`.
#[derive(Debug, Clone)]
pub struct RawLedgerRow {
    pub run_id: String,
    pub row_index: u64,
    pub row_id: String,
    pub input_json: String,
    pub status: String,
    pub identity_state: Option<String>,
    pub retrieval_state: Option<String>,
    pub inline_record_json: Option<String>,
    pub error_detail: Option<String>,
}

/// Where a row's payload came from (used by audit and compaction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadSource {
    None,
    Inline {
        raw_bytes: u64,
    },
    Compacted {
        raw_bytes: u64,
        blob_bytes: u64,
        format_version: i64,
    },
}

/// Decoded and consistency-validated stored row.
#[derive(Debug, Clone)]
pub struct ValidatedStoredRow {
    pub row: StoredRow,
    pub raw_record_json: Option<String>,
    pub payload_source: PayloadSource,
}

/// Structured integrity failure with privacy-safe reason code (no raw user data or private paths).
#[derive(Debug, Clone)]
pub struct RowIntegrityFailure {
    pub code: &'static str,
    pub run_id: String,
    pub row_index: u64,
    pub message: String,
}

impl RowIntegrityFailure {
    pub fn into_error(self) -> IntelError {
        IntelError::Fatal(format!(
            "stored row integrity error [{}] (run={}, row_index={}): {}",
            self.code, self.run_id, self.row_index, self.message
        ))
    }
}

fn fail(
    code: &'static str,
    run_id: &str,
    row_index: u64,
    message: impl Into<String>,
) -> RowIntegrityFailure {
    RowIntegrityFailure {
        code,
        run_id: run_id.to_string(),
        row_index,
        message: message.into(),
    }
}

/// Fetch and validate one row by `(run_id, row_id)` inside an existing connection/transaction.
pub fn load_validated_row_by_id_conn(
    conn: &Connection,
    table_kind: CompactedTableKind,
    run_id: &str,
    row_id: &str,
) -> Result<Option<ValidatedStoredRow>> {
    let found = conn
        .query_row(
            "SELECT row_index, row_id, input_json, status, identity_state, retrieval_state, record_json, error_detail
             FROM run_rows WHERE run_id = ?1 AND row_id = ?2",
            params![run_id, row_id],
            |r| {
                let idx: i64 = r.get(0)?;
                Ok((
                    idx,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((idx, rid, inp, st, id_st, ret_st, rec_j, err_d)) = found else {
        return Ok(None);
    };
    if idx < 1 {
        return Err(fail(
            "invalid_row_index",
            run_id,
            0,
            "stored row_index must be a positive 1-based integer",
        )
        .into_error());
    }
    let raw = RawLedgerRow {
        run_id: run_id.to_string(),
        row_index: idx as u64,
        row_id: rid,
        input_json: inp,
        status: st,
        identity_state: id_st,
        retrieval_state: ret_st,
        inline_record_json: rec_j,
        error_detail: err_d,
    };
    validate_stored_row_conn(conn, table_kind, raw).map(Some)
}

/// Fetch and validate one row by `(run_id, row_index)` inside an existing connection/transaction.
pub fn load_validated_row_by_index_conn(
    conn: &Connection,
    table_kind: CompactedTableKind,
    run_id: &str,
    row_index: u64,
) -> Result<Option<ValidatedStoredRow>> {
    let found = conn
        .query_row(
            "SELECT row_index, row_id, input_json, status, identity_state, retrieval_state, record_json, error_detail
             FROM run_rows WHERE run_id = ?1 AND row_index = ?2",
            params![run_id, row_index as i64],
            |r| {
                let idx: i64 = r.get(0)?;
                Ok((
                    idx,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((idx, rid, inp, st, id_st, ret_st, rec_j, err_d)) = found else {
        return Ok(None);
    };
    if idx < 1 {
        return Err(fail(
            "invalid_row_index",
            run_id,
            0,
            "stored row_index must be a positive 1-based integer",
        )
        .into_error());
    }
    let raw = RawLedgerRow {
        run_id: run_id.to_string(),
        row_index: idx as u64,
        row_id: rid,
        input_json: inp,
        status: st,
        identity_state: id_st,
        retrieval_state: ret_st,
        inline_record_json: rec_j,
        error_detail: err_d,
    };
    validate_stored_row_conn(conn, table_kind, raw).map(Some)
}

/// Check for orphaned rows in `run_rows_compacted_v7` belonging to a specific run (or any run when `run_id` is None).
pub fn ensure_no_orphan_compacted_rows_conn(
    conn: &Connection,
    table_kind: CompactedTableKind,
    run_id: Option<&str>,
) -> Result<()> {
    if table_kind == CompactedTableKind::None {
        return Ok(());
    }
    let orphan: Option<(String, i64)> = match run_id {
        Some(rid) => conn
            .query_row(
                "SELECT c.run_id, c.row_index
                 FROM run_rows_compacted_v7 c
                 LEFT JOIN run_rows r ON r.run_id = c.run_id AND r.row_index = c.row_index
                 WHERE c.run_id = ?1 AND r.run_id IS NULL
                 LIMIT 1",
                params![rid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?,
        None => conn
            .query_row(
                "SELECT c.run_id, c.row_index
                 FROM run_rows_compacted_v7 c
                 LEFT JOIN run_rows r ON r.run_id = c.run_id AND r.row_index = c.row_index
                 WHERE r.run_id IS NULL
                 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?,
    };
    if let Some((orid, oidx)) = orphan {
        return Err(fail(
            "orphan_compacted_row",
            &orid,
            oidx.max(0) as u64,
            "compacted side table contains an entry with no matching row in run_rows",
        )
        .into_error());
    }
    Ok(())
}

/// Shared stored-row decoder and consistency validator.
/// Returns `Ok(ValidatedStoredRow)` or a privacy-safe `IntelError`.
pub fn validate_stored_row_conn(
    conn: &Connection,
    table_kind: CompactedTableKind,
    raw: RawLedgerRow,
) -> Result<ValidatedStoredRow> {
    match validate_stored_row_detailed(conn, table_kind, raw)? {
        Ok(v) => Ok(v),
        Err(f) => Err(f.into_error()),
    }
}

/// Detailed variant used by `storage audit` to collect structured issues without stopping early.
/// Outer `Err` is only for unrecoverable SQLite/IO failures; inner `Err` is a logical/payload integrity failure.
pub fn validate_stored_row_detailed(
    conn: &Connection,
    table_kind: CompactedTableKind,
    raw: RawLedgerRow,
) -> Result<std::result::Result<ValidatedStoredRow, RowIntegrityFailure>> {
    if raw.row_index == 0 {
        return Ok(Err(fail(
            "invalid_row_index",
            &raw.run_id,
            0,
            "row_index must be >= 1",
        )));
    }
    if raw.row_id.is_empty() {
        return Ok(Err(fail(
            "empty_row_id",
            &raw.run_id,
            raw.row_index,
            "row_id in run_rows cannot be empty",
        )));
    }
    if !matches!(raw.status.as_str(), "done" | "deferred" | "pending") {
        return Ok(Err(fail(
            "invalid_row_status",
            &raw.run_id,
            raw.row_index,
            "unsupported row status (expected done, deferred, or pending)",
        )));
    }

    let input: LookupInput = match serde_json::from_str(&raw.input_json) {
        Ok(i) => i,
        Err(_) => {
            return Ok(Err(fail(
                "malformed_input_json",
                &raw.run_id,
                raw.row_index,
                "run_rows.input_json is not valid LookupInput JSON",
            )));
        }
    };
    if let Some(ref inp_rid) = input.row_id {
        if inp_rid != &raw.row_id {
            return Ok(Err(fail(
                "input_row_id_mismatch",
                &raw.run_id,
                raw.row_index,
                "run_rows.input_json row_id disagrees with run_rows.row_id",
            )));
        }
    }

    // Fetch compacted representation (if side table exists).
    enum CompactEntry {
        Legacy {
            raw_sha256: String,
            blob: Vec<u8>,
        },
        BoundV2 {
            raw_sha256: String,
            blob: Vec<u8>,
            format_version: i64,
            raw_byte_len: i64,
            row_binding_sha256: String,
        },
    }

    let compact_entry: Option<CompactEntry> = match table_kind {
        CompactedTableKind::None => None,
        CompactedTableKind::LegacyPrototypeV1 => conn
            .query_row(
                "SELECT raw_sha256, compressed_blob
                 FROM run_rows_compacted_v7
                 WHERE run_id = ?1 AND row_index = ?2",
                params![raw.run_id, raw.row_index as i64],
                |r| {
                    Ok(CompactEntry::Legacy {
                        raw_sha256: r.get(0)?,
                        blob: r.get(1)?,
                    })
                },
            )
            .optional()?,
        CompactedTableKind::BoundV2 => conn
            .query_row(
                "SELECT raw_sha256, compressed_blob, format_version, raw_byte_len, row_binding_sha256
                 FROM run_rows_compacted_v7
                 WHERE run_id = ?1 AND row_index = ?2",
                params![raw.run_id, raw.row_index as i64],
                |r| {
                    Ok(CompactEntry::BoundV2 {
                        raw_sha256: r.get(0)?,
                        blob: r.get(1)?,
                        format_version: r.get(2)?,
                        raw_byte_len: r.get(3)?,
                        row_binding_sha256: r.get(4)?,
                    })
                },
            )
            .optional()?,
    };

    // Never allow BOTH inline and compacted representations simultaneously.
    if raw.inline_record_json.is_some() && compact_entry.is_some() {
        return Ok(Err(fail(
            "conflicting_payload_representations",
            &raw.run_id,
            raw.row_index,
            "row has both inline record_json and a compacted payload entry",
        )));
    }

    // Status-specific payload presence checks.
    if raw.status == "pending" {
        if raw.inline_record_json.is_some() || compact_entry.is_some() {
            return Ok(Err(fail(
                "unexpected_pending_payload",
                &raw.run_id,
                raw.row_index,
                "pending row must not carry a stored payload",
            )));
        }
        if raw.identity_state.is_some() || raw.retrieval_state.is_some() {
            return Ok(Err(fail(
                "unexpected_pending_states",
                &raw.run_id,
                raw.row_index,
                "pending row must not carry identity_state or retrieval_state",
            )));
        }
        return Ok(Ok(ValidatedStoredRow {
            row: StoredRow {
                row_index: raw.row_index,
                row_id: raw.row_id,
                input,
                status: raw.status,
                record: None,
                error_detail: raw.error_detail,
            },
            raw_record_json: None,
            payload_source: PayloadSource::None,
        }));
    }

    if raw.status == "done" && raw.inline_record_json.is_none() && compact_entry.is_none() {
        return Ok(Err(fail(
            "missing_done_payload",
            &raw.run_id,
            raw.row_index,
            "completed ('done') row is missing both inline and compacted record payload",
        )));
    }

    // Resolve payload JSON text and payload metrics.
    let (resolved_json, payload_source): (Option<String>, PayloadSource) = if let Some(inline_s) =
        raw.inline_record_json
    {
        let byte_len = inline_s.len() as u64;
        (
            Some(inline_s),
            PayloadSource::Inline {
                raw_bytes: byte_len,
            },
        )
    } else if let Some(entry) = compact_entry {
        match entry {
            CompactEntry::Legacy { raw_sha256, blob } => {
                let blob_bytes = blob.len() as u64;
                let (raw_bytes, actual_len) = match inflate_bytes_bounded(&blob, &raw_sha256, None)
                {
                    Ok(v) => v,
                    Err(code_msg) => {
                        return Ok(Err(fail(
                            code_msg.0,
                            &raw.run_id,
                            raw.row_index,
                            code_msg.1,
                        )));
                    }
                };
                let text = match String::from_utf8(raw_bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        return Ok(Err(fail(
                            "invalid_utf8_payload",
                            &raw.run_id,
                            raw.row_index,
                            "compacted payload is not valid UTF-8",
                        )));
                    }
                };
                (
                    Some(text),
                    PayloadSource::Compacted {
                        raw_bytes: actual_len,
                        blob_bytes,
                        format_version: COMPACT_FORMAT_LEGACY_PROTOTYPE,
                    },
                )
            }
            CompactEntry::BoundV2 {
                raw_sha256,
                blob,
                format_version,
                raw_byte_len,
                row_binding_sha256,
            } => {
                if format_version != COMPACT_FORMAT_BOUND_V2 {
                    return Ok(Err(fail(
                        "unsupported_compact_format",
                        &raw.run_id,
                        raw.row_index,
                        format!(
                            "unsupported compacted row format_version={format_version} (expected {COMPACT_FORMAT_BOUND_V2})"
                        ),
                    )));
                }
                if raw_byte_len < 0 {
                    return Ok(Err(fail(
                        "invalid_compact_length",
                        &raw.run_id,
                        raw.row_index,
                        "compacted row declares a negative raw_byte_len",
                    )));
                }
                let declared_len = raw_byte_len as u64;
                let canon_inp_sha = canonical_input_sha256(&input)?;
                let expected_binding = compute_row_binding_sha256(
                    &raw.run_id,
                    raw.row_index,
                    &raw.row_id,
                    &canon_inp_sha,
                    &raw_sha256,
                    declared_len,
                );
                if !row_binding_sha256.eq_ignore_ascii_case(&expected_binding) {
                    return Ok(Err(fail(
                        "row_binding_mismatch",
                        &raw.run_id,
                        raw.row_index,
                        "compacted row binding digest disagrees with ledger run, position, row ID, or canonical input",
                    )));
                }
                let blob_bytes = blob.len() as u64;
                let (raw_bytes, actual_len) =
                    match inflate_bytes_bounded(&blob, &raw_sha256, Some(declared_len)) {
                        Ok(v) => v,
                        Err(code_msg) => {
                            return Ok(Err(fail(
                                code_msg.0,
                                &raw.run_id,
                                raw.row_index,
                                code_msg.1,
                            )));
                        }
                    };
                let text = match String::from_utf8(raw_bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        return Ok(Err(fail(
                            "invalid_utf8_payload",
                            &raw.run_id,
                            raw.row_index,
                            "compacted payload is not valid UTF-8",
                        )));
                    }
                };
                (
                    Some(text),
                    PayloadSource::Compacted {
                        raw_bytes: actual_len,
                        blob_bytes,
                        format_version,
                    },
                )
            }
        }
    } else {
        (None, PayloadSource::None)
    };

    let decoded_record: Option<IntelRecord> = if let Some(ref rec_s) = resolved_json {
        let rec: IntelRecord = match serde_json::from_str(rec_s) {
            Ok(r) => r,
            Err(_) => {
                return Ok(Err(fail(
                    "malformed_record_json",
                    &raw.run_id,
                    raw.row_index,
                    "stored record payload is not valid IntelRecord JSON",
                )));
            }
        };
        if let Err(failure) = validate_record_against_ledger(
            &raw.run_id,
            raw.row_index,
            &raw.row_id,
            &input,
            &raw.status,
            raw.identity_state.as_deref(),
            raw.retrieval_state.as_deref(),
            &rec,
        ) {
            return Ok(Err(failure));
        }
        Some(rec)
    } else {
        None
    };

    Ok(Ok(ValidatedStoredRow {
        row: StoredRow {
            row_index: raw.row_index,
            row_id: raw.row_id,
            input,
            status: raw.status,
            record: decoded_record,
            error_detail: raw.error_detail,
        },
        raw_record_json: resolved_json,
        payload_source,
    }))
}

/// Validate a decoded `IntelRecord` against its authoritative ledger row metadata and input.
/// Also called before writes (`checkpoint_row`, `defer_row`, review updates/reverts).
#[allow(clippy::too_many_arguments)]
pub fn validate_record_against_ledger(
    run_id: &str,
    row_index: u64,
    ledger_row_id: &str,
    ledger_input: &LookupInput,
    status: &str,
    ledger_identity_state: Option<&str>,
    ledger_retrieval_state: Option<&str>,
    record: &IntelRecord,
) -> std::result::Result<(), RowIntegrityFailure> {
    if record.schema_version != RECORD_SCHEMA_VERSION {
        return Err(fail(
            "unsupported_record_schema",
            run_id,
            row_index,
            "stored record schema_version does not match supported schema",
        ));
    }

    if status == "done" {
        if record.pause_reason.is_some() {
            return Err(fail(
                "done_row_has_pause_reason",
                run_id,
                row_index,
                "completed ('done') record still carries a pause_reason",
            ));
        }
        if ledger_identity_state != Some(record.identity_state.as_str()) {
            return Err(fail(
                "identity_state_mismatch",
                run_id,
                row_index,
                "ledger identity_state disagrees with stored record identity_state",
            ));
        }
        if ledger_retrieval_state != Some(record.retrieval_state.as_str()) {
            return Err(fail(
                "retrieval_state_mismatch",
                run_id,
                row_index,
                "ledger retrieval_state disagrees with stored record retrieval_state",
            ));
        }
    } else if status == "deferred" {
        if let Some(id_st) = ledger_identity_state {
            if id_st != record.identity_state.as_str() {
                return Err(fail(
                    "identity_state_mismatch",
                    run_id,
                    row_index,
                    "deferred row ledger identity_state disagrees with stored record",
                ));
            }
        }
        if let Some(ret_st) = ledger_retrieval_state {
            if ret_st != record.retrieval_state.as_str() {
                return Err(fail(
                    "retrieval_state_mismatch",
                    run_id,
                    row_index,
                    "deferred row ledger retrieval_state disagrees with stored record",
                ));
            }
        }
    }

    validate_record_input_matches(
        run_id,
        row_index,
        ledger_row_id,
        ledger_input,
        &record.input,
    )
}

/// Validate `record.input` against authoritative `(ledger_row_id, ledger_input)`.
/// Accounts for documented `raw_query` -> `domain`/`name` derivation in `pipeline::run_lookup`,
/// mapped headers, generated/collision-resolved row IDs, preserved original `extra` cells,
/// and legacy records where `input.row_id` was omitted in both places.
pub fn validate_record_input_matches(
    run_id: &str,
    row_index: u64,
    ledger_row_id: &str,
    ledger_input: &LookupInput,
    record_input: &LookupInput,
) -> std::result::Result<(), RowIntegrityFailure> {
    // 1. Canonical row ID correspondence.
    match (&ledger_input.row_id, &record_input.row_id) {
        (Some(lrid), Some(rrid)) => {
            if lrid != ledger_row_id || rrid != ledger_row_id {
                return Err(fail(
                    "record_row_id_mismatch",
                    run_id,
                    row_index,
                    "record.input.row_id disagrees with authoritative ledger row_id",
                ));
            }
        }
        (Some(_), None) => {
            return Err(fail(
                "record_row_id_missing",
                run_id,
                row_index,
                "record.input.row_id is missing while authoritative ledger input declares one",
            ));
        }
        (None, Some(rrid)) => {
            if rrid != ledger_row_id {
                return Err(fail(
                    "record_row_id_mismatch",
                    run_id,
                    row_index,
                    "record.input.row_id disagrees with authoritative ledger row_id",
                ));
            }
        }
        (None, None) => {}
    }

    // 2. Compare all lookup fields, job_board_urls, and preserved original `extra` cells
    // against both exact ledger_input and the deterministic raw_query-derived form.
    let derived = derive_expected_record_input(ledger_input);
    if !inputs_logically_equal(record_input, ledger_input)
        && !inputs_logically_equal(record_input, &derived)
    {
        return Err(fail(
            "record_input_mismatch",
            run_id,
            row_index,
            "stored record input fields or original CSV cells disagree with authoritative ledger input",
        ));
    }

    Ok(())
}

fn derive_expected_record_input(ledger_input: &LookupInput) -> LookupInput {
    let mut expected = ledger_input.clone();
    if let Some(raw) = expected.raw_query.clone() {
        let trimmed = raw.trim();
        if expected.domain.is_none() && crate::normalize::looks_like_domain(trimmed) {
            expected.domain = Some(trimmed.to_string());
        } else if expected.name.is_none()
            && expected.lei.is_none()
            && expected.cik.is_none()
            && expected.number.is_none()
            && !trimmed.is_empty()
        {
            expected.name = Some(trimmed.to_string());
        }
    }
    expected
}

fn opt_trimmed(o: &Option<String>) -> Option<&str> {
    o.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn inputs_logically_equal(a: &LookupInput, b: &LookupInput) -> bool {
    opt_trimmed(&a.raw_query) == opt_trimmed(&b.raw_query)
        && opt_trimmed(&a.name) == opt_trimmed(&b.name)
        && opt_trimmed(&a.domain) == opt_trimmed(&b.domain)
        && opt_trimmed(&a.country) == opt_trimmed(&b.country)
        && opt_trimmed(&a.registry) == opt_trimmed(&b.registry)
        && opt_trimmed(&a.number) == opt_trimmed(&b.number)
        && opt_trimmed(&a.lei) == opt_trimmed(&b.lei)
        && opt_trimmed(&a.cik) == opt_trimmed(&b.cik)
        && opt_trimmed(&a.ticker) == opt_trimmed(&b.ticker)
        && a.job_board_urls == b.job_board_urls
        && a.extra == b.extra
}

/// Convenience helper for callers holding a `Connection` to inspect compacted table kind safely.
pub fn inspect_compacted_table_checked(conn: &Connection) -> Result<CompactedTableKind> {
    inspect_compacted_table(conn)
}
