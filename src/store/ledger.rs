use crate::error::{IntelError, Result};
use crate::model::{IdentityState, IntelRecord, LookupInput};
use crate::store::Store;
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMetadata {
    pub run_id: String,
    pub input_path: String,
    pub input_sha256: String,
    pub options_json: String,
    pub schema_version: String,
    pub resolver_version: String,
    pub dataset_versions_json: String,
    pub total_rows: u64,
    pub completed_rows: u64,
    pub verified_rows: u64,
    pub review_rows: u64,
    pub conflict_rows: u64,
    pub unresolved_rows: u64,
    pub requests_used: u64,
    pub max_requests: Option<u64>,
    pub status: String,
    pub output_version: u64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub dataset_namespace: Option<String>,
    #[serde(default)]
    pub dataset_pins_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCounts {
    pub total_rows: u64,
    pub completed_rows: u64,
    pub pending_rows: u64,
    pub deferred_rows: u64,
    pub verified_rows: u64,
    pub review_rows: u64,
    pub conflict_rows: u64,
    pub unresolved_rows: u64,
}

#[derive(Debug, Clone)]
pub struct StoredRow {
    pub row_index: u64,
    pub row_id: String,
    pub input: LookupInput,
    pub status: String,
    pub record: Option<IntelRecord>,
    pub error_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewAuditEntry {
    pub id: i64,
    pub run_id: String,
    pub row_id: String,
    pub candidate_set_fingerprint: String,
    pub action: String,
    pub selected_candidate_id: Option<String>,
    pub note: Option<String>,
    pub applied_at: String,
    pub reverted_at: Option<String>,
}

use crate::store::compaction::{
    CompactedTableKind, delete_compacted_row_if_present, inspect_compacted_table,
};
use crate::store::row_validator::{
    RawLedgerRow, ensure_no_orphan_compacted_rows_conn, load_validated_row_by_id_conn,
    load_validated_row_by_index_conn, validate_record_against_ledger, validate_stored_row_conn,
};

impl Store {
    pub fn create_run_header(&self, meta: &RunMetadata) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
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
            Ok(())
        })
    }

    pub fn create_run(
        &self,
        meta: &RunMetadata,
        rows: &[(u64, String, LookupInput)],
    ) -> Result<()> {
        self.with_conn(|conn| {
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
                for (idx, row_id, input) in rows {
                    let input_json = serde_json::to_string(input)?;
                    stmt.execute(params![
                        meta.run_id,
                        *idx as i64,
                        row_id,
                        input_json,
                        meta.created_at,
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn get_run(&self, run_id: &str) -> Result<Option<RunMetadata>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT run_id, input_path, input_sha256, options_json,
                        schema_version, resolver_version, dataset_versions_json,
                        total_rows, completed_rows, verified_rows, review_rows,
                        conflict_rows, unresolved_rows, requests_used, max_requests,
                        status, output_version, created_at, updated_at,
                        dataset_namespace, dataset_pins_json
                 FROM runs WHERE run_id = ?1",
                params![run_id],
                map_run_metadata,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunMetadata>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT run_id, input_path, input_sha256, options_json,
                        schema_version, resolver_version, dataset_versions_json,
                        total_rows, completed_rows, verified_rows, review_rows,
                        conflict_rows, unresolved_rows, requests_used, max_requests,
                        status, output_version, created_at, updated_at,
                        dataset_namespace, dataset_pins_json
                 FROM runs
                 ORDER BY updated_at DESC, created_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit.max(1) as i64], map_run_metadata)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn latest_active_decision_id(&self, run_id: &str, row_id: &str) -> Result<Option<i64>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id FROM review_decisions
                 WHERE run_id = ?1 AND row_id = ?2 AND reverted_at IS NULL
                 ORDER BY id DESC LIMIT 1",
                params![run_id, row_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(Into::into)
        })
    }

    /// Return the row's latest deferred error detail (pause reason), if any.
    pub fn latest_pause_reason(&self, run_id: &str) -> Result<Option<String>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT error_detail FROM run_rows
                 WHERE run_id = ?1 AND status = 'deferred' AND error_detail IS NOT NULL
                 ORDER BY row_index ASC LIMIT 1",
                params![run_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
        })
    }

    /// Bounded keyset page of unfinished rows (`pending` or `deferred`), ordered by `row_index ASC`.
    pub fn pending_rows_page(
        &self,
        run_id: &str,
        after_row_index: u64,
        limit: usize,
    ) -> Result<Vec<StoredRow>> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            let mut stmt = tx.prepare(
                "SELECT row_index, row_id, input_json, status, identity_state, retrieval_state, record_json, error_detail
                 FROM run_rows
                 WHERE run_id = ?1 AND row_index > ?2 AND status IN ('pending', 'deferred')
                 ORDER BY row_index ASC
                 LIMIT ?3",
            )?;
            let after_i64 = i64::try_from(after_row_index).unwrap_or(i64::MAX);
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let raw_rows: Vec<RawLedgerRow> = stmt
                .query_map(params![run_id, after_i64, limit_i64], |r| {
                    let idx: i64 = r.get(0)?;
                    Ok(RawLedgerRow {
                        run_id: run_id.to_string(),
                        row_index: idx.max(0) as u64,
                        row_id: r.get(1)?,
                        input_json: r.get(2)?,
                        status: r.get(3)?,
                        identity_state: r.get(4)?,
                        retrieval_state: r.get(5)?,
                        inline_record_json: r.get(6)?,
                        error_detail: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            let mut out = Vec::with_capacity(raw_rows.len());
            for raw in raw_rows {
                out.push(validate_stored_row_conn(&tx, table_kind, raw)?.row);
            }
            tx.commit()?;
            Ok(out)
        })
    }

    /// Bounded keyset page of all rows in order (`row_index ASC`).
    pub fn all_rows_page(
        &self,
        run_id: &str,
        after_row_index: u64,
        limit: usize,
    ) -> Result<Vec<StoredRow>> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            if after_row_index == 0 {
                let table_kind = inspect_compacted_table(&tx)?;
                ensure_no_orphan_compacted_rows_conn(&tx, table_kind, Some(run_id))?;
            }
            let page = all_rows_page_conn(&tx, run_id, after_row_index, limit)?;
            tx.commit()?;
            Ok(page)
        })
    }

    pub fn pending_rows(&self, run_id: &str) -> Result<Vec<StoredRow>> {
        let mut out = Vec::new();
        let mut cursor = 0u64;
        loop {
            let page = self.pending_rows_page(run_id, cursor, 256)?;
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|r| r.row_index).unwrap_or(cursor);
            out.extend(page);
        }
        Ok(out)
    }

    pub fn all_rows(&self, run_id: &str) -> Result<Vec<StoredRow>> {
        let mut out = Vec::new();
        let mut cursor = 0u64;
        loop {
            let page = self.all_rows_page(run_id, cursor, 256)?;
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|r| r.row_index).unwrap_or(cursor);
            out.extend(page);
        }
        Ok(out)
    }

    pub fn get_row_by_id(&self, run_id: &str, row_id: &str) -> Result<Option<StoredRow>> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            ensure_no_orphan_compacted_rows_conn(&tx, table_kind, Some(run_id))?;
            let found =
                load_validated_row_by_id_conn(&tx, table_kind, run_id, row_id)?.map(|v| v.row);
            tx.commit()?;
            Ok(found)
        })
    }

    pub fn get_row_by_index(&self, run_id: &str, row_index: u64) -> Result<Option<StoredRow>> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            ensure_no_orphan_compacted_rows_conn(&tx, table_kind, Some(run_id))?;
            let found = load_validated_row_by_index_conn(&tx, table_kind, run_id, row_index)?
                .map(|v| v.row);
            tx.commit()?;
            Ok(found)
        })
    }

    /// Persist a deferred/interrupted row WITHOUT counting it as completed (`done`).
    pub fn defer_row(
        &self,
        run_id: &str,
        row_index: u64,
        record: &IntelRecord,
        reason: &str,
        requests_used: u64,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let rec_json = serde_json::to_string(record)?;
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            let prev: Option<(String, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT row_id, input_json, status, identity_state
                     FROM run_rows WHERE run_id = ?1 AND row_index = ?2",
                    params![run_id, row_index as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((ledger_row_id, input_json, prev_status, prev_id)) = prev else {
                return Err(IntelError::NotFound(format!(
                    "row_index {row_index} not found in run '{run_id}'"
                )));
            };
            let ledger_input: LookupInput = serde_json::from_str(&input_json)?;
            validate_record_against_ledger(
                run_id,
                row_index,
                &ledger_row_id,
                &ledger_input,
                "deferred",
                Some(record.identity_state.as_str()),
                Some(record.retrieval_state.as_str()),
                record,
            )
            .map_err(|f| f.into_error())?;

            tx.execute(
                "UPDATE run_rows
                 SET status = 'deferred',
                     identity_state = ?3,
                     retrieval_state = ?4,
                     record_json = ?5,
                     error_detail = ?6,
                     updated_at = ?7
                 WHERE run_id = ?1 AND row_index = ?2",
                params![
                    run_id,
                    row_index as i64,
                    record.identity_state.as_str(),
                    record.retrieval_state.as_str(),
                    rec_json,
                    reason,
                    now.to_rfc3339(),
                ],
            )?;
            delete_compacted_row_if_present(&tx, table_kind, run_id, row_index)?;
            if prev_status == "done" {
                let (dv, dr, dc, du) = state_deltas(prev_id.as_deref(), -1);
                tx.execute(
                    "UPDATE runs SET completed_rows = MAX(0, completed_rows - 1),
                     verified_rows = MAX(0, verified_rows + ?2),
                     review_rows = MAX(0, review_rows + ?3),
                     conflict_rows = MAX(0, conflict_rows + ?4),
                     unresolved_rows = MAX(0, unresolved_rows + ?5),
                     requests_used = MAX(requests_used, ?6), updated_at = ?7 WHERE run_id = ?1",
                    params![
                        run_id,
                        dv,
                        dr,
                        dc,
                        du,
                        requests_used as i64,
                        now.to_rfc3339()
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE runs SET requests_used = MAX(requests_used, ?2), updated_at = ?3 WHERE run_id = ?1",
                    params![run_id, requests_used as i64, now.to_rfc3339()],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Transactionally persist a completed row result with O(1) idempotent summary counters.
    pub fn checkpoint_row(
        &self,
        run_id: &str,
        row_index: u64,
        record: &IntelRecord,
        requests_used: u64,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let rec_json = serde_json::to_string(record)?;
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            let prev: Option<(String, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT row_id, input_json, status, identity_state
                     FROM run_rows WHERE run_id = ?1 AND row_index = ?2",
                    params![run_id, row_index as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((ledger_row_id, input_json, prev_status, prev_id)) = prev else {
                return Err(IntelError::NotFound(format!(
                    "row_index {row_index} not found in run '{run_id}'"
                )));
            };
            let ledger_input: LookupInput = serde_json::from_str(&input_json)?;
            let new_state = record.identity_state.as_str();
            validate_record_against_ledger(
                run_id,
                row_index,
                &ledger_row_id,
                &ledger_input,
                "done",
                Some(new_state),
                Some(record.retrieval_state.as_str()),
                record,
            )
            .map_err(|f| f.into_error())?;

            tx.execute(
                "UPDATE run_rows
                 SET status = 'done',
                     identity_state = ?3,
                     retrieval_state = ?4,
                     record_json = ?5,
                     error_detail = NULL,
                     updated_at = ?6
                 WHERE run_id = ?1 AND row_index = ?2",
                params![
                    run_id,
                    row_index as i64,
                    new_state,
                    record.retrieval_state.as_str(),
                    rec_json,
                    now.to_rfc3339(),
                ],
            )?;
            delete_compacted_row_if_present(&tx, table_kind, run_id, row_index)?;

            let mut d_completed = 0i64;
            let (mut dv, mut dr, mut dc, mut du) = state_deltas(Some(new_state), 1);
            if prev_status == "done" {
                let (pv, pr, pc, pu) = state_deltas(prev_id.as_deref(), -1);
                dv += pv;
                dr += pr;
                dc += pc;
                du += pu;
            } else {
                d_completed = 1;
            }

            tx.execute(
                "UPDATE runs
                 SET completed_rows = completed_rows + ?2,
                     verified_rows = verified_rows + ?3,
                     review_rows = review_rows + ?4,
                     conflict_rows = conflict_rows + ?5,
                     unresolved_rows = unresolved_rows + ?6,
                     requests_used = MAX(requests_used, ?7),
                     updated_at = ?8
                 WHERE run_id = ?1",
                params![
                    run_id,
                    d_completed,
                    dv,
                    dr,
                    dc,
                    du,
                    requests_used as i64,
                    now.to_rfc3339(),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Reconcile materialized counters on `runs` against exact SQL aggregates.
    pub fn reconcile_run_counts(&self, run_id: &str) -> Result<RunCounts> {
        self.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            let counts = query_run_counts_conn(&tx, run_id)?;
            tx.execute(
                "UPDATE runs
                 SET total_rows = ?2, completed_rows = ?3, verified_rows = ?4,
                     review_rows = ?5, conflict_rows = ?6, unresolved_rows = ?7
                 WHERE run_id = ?1",
                params![
                    run_id,
                    counts.total_rows as i64,
                    counts.completed_rows as i64,
                    counts.verified_rows as i64,
                    counts.review_rows as i64,
                    counts.conflict_rows as i64,
                    counts.unresolved_rows as i64,
                ],
            )?;
            tx.commit()?;
            Ok(counts)
        })
    }

    pub fn update_run_status(
        &self,
        run_id: &str,
        status: &str,
        requests_used: u64,
        bump_output_version: bool,
        now: DateTime<Utc>,
    ) -> Result<u64> {
        self.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
            if bump_output_version {
                tx.execute(
                    "UPDATE runs SET status = ?2, requests_used = MAX(requests_used, ?3),
                     output_version = output_version + 1, updated_at = ?4
                     WHERE run_id = ?1",
                    params![run_id, status, requests_used as i64, now.to_rfc3339()],
                )?;
            } else {
                tx.execute(
                    "UPDATE runs SET status = ?2, requests_used = MAX(requests_used, ?3), updated_at = ?4
                     WHERE run_id = ?1",
                    params![run_id, status, requests_used as i64, now.to_rfc3339()],
                )?;
            }
            let ver: i64 = tx.query_row(
                "SELECT output_version FROM runs WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )?;
            tx.commit()?;
            Ok(ver as u64)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_review_update(
        &self,
        run_id: &str,
        row_id: &str,
        fingerprint: &str,
        action: &str,
        selected_candidate_id: Option<&str>,
        previous_record_json: &str,
        new_record: &IntelRecord,
        note: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let new_json = serde_json::to_string(new_record)?;
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            let existing = load_validated_row_by_id_conn(&tx, table_kind, run_id, row_id)?
                .ok_or_else(|| {
                    IntelError::NotFound(format!("row '{row_id}' not found in run '{run_id}'"))
                })?;
            if existing.row.status != "done" {
                return Err(IntelError::ReviewValidation(format!(
                    "row '{row_id}' in run '{run_id}' is not completed (status='{}')",
                    existing.row.status
                )));
            }
            validate_record_against_ledger(
                run_id,
                existing.row.row_index,
                &existing.row.row_id,
                &existing.row.input,
                "done",
                Some(new_record.identity_state.as_str()),
                Some(new_record.retrieval_state.as_str()),
                new_record,
            )
            .map_err(|f| f.into_error())?;

            tx.execute(
                "INSERT INTO review_decisions (
                    run_id, row_id, candidate_set_fingerprint, action,
                    selected_candidate_id, previous_record_json, note, applied_at
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    run_id,
                    row_id,
                    fingerprint,
                    action,
                    selected_candidate_id,
                    previous_record_json,
                    note,
                    now.to_rfc3339(),
                ],
            )?;
            tx.execute(
                "UPDATE run_rows
                 SET identity_state = ?3, retrieval_state = ?4, record_json = ?5, updated_at = ?6
                 WHERE run_id = ?1 AND row_id = ?2",
                params![
                    run_id,
                    row_id,
                    new_record.identity_state.as_str(),
                    new_record.retrieval_state.as_str(),
                    new_json,
                    now.to_rfc3339(),
                ],
            )?;
            delete_compacted_row_if_present(&tx, table_kind, run_id, existing.row.row_index)?;
            let counts = query_run_counts_conn(&tx, run_id)?;
            tx.execute(
                "UPDATE runs
                 SET total_rows = ?2, completed_rows = ?3, verified_rows = ?4,
                     review_rows = ?5, conflict_rows = ?6, unresolved_rows = ?7,
                     output_version = output_version + 1, updated_at = ?8
                 WHERE run_id = ?1",
                params![
                    run_id,
                    counts.total_rows as i64,
                    counts.completed_rows as i64,
                    counts.verified_rows as i64,
                    counts.review_rows as i64,
                    counts.conflict_rows as i64,
                    counts.unresolved_rows as i64,
                    now.to_rfc3339(),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Reverse the latest un-reverted review decision for a row while keeping audit history.
    pub fn revert_latest_review(
        &self,
        run_id: &str,
        row_id: &str,
        now: DateTime<Utc>,
    ) -> Result<IntelRecord> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let table_kind = inspect_compacted_table(&tx)?;
            let existing = load_validated_row_by_id_conn(&tx, table_kind, run_id, row_id)?
                .ok_or_else(|| {
                    IntelError::NotFound(format!("row '{row_id}' not found in run '{run_id}'"))
                })?;
            let found: Option<(i64, String)> = tx
                .query_row(
                    "SELECT id, previous_record_json FROM review_decisions
                     WHERE run_id = ?1 AND row_id = ?2 AND reverted_at IS NULL
                     ORDER BY id DESC LIMIT 1",
                    params![run_id, row_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((decision_id, prev_json)) = found else {
                return Err(IntelError::ReviewValidation(format!(
                    "no active review decision found to revert for run {run_id}, row {row_id}"
                )));
            };
            let prev: IntelRecord = serde_json::from_str(&prev_json)?;
            validate_record_against_ledger(
                run_id,
                existing.row.row_index,
                &existing.row.row_id,
                &existing.row.input,
                "done",
                Some(prev.identity_state.as_str()),
                Some(prev.retrieval_state.as_str()),
                &prev,
            )
            .map_err(|f| f.into_error())?;

            tx.execute(
                "UPDATE review_decisions SET reverted_at = ?2 WHERE id = ?1",
                params![decision_id, now.to_rfc3339()],
            )?;
            tx.execute(
                "UPDATE run_rows
                 SET identity_state = ?3, retrieval_state = ?4, record_json = ?5, updated_at = ?6
                 WHERE run_id = ?1 AND row_id = ?2",
                params![
                    run_id,
                    row_id,
                    prev.identity_state.as_str(),
                    prev.retrieval_state.as_str(),
                    prev_json,
                    now.to_rfc3339(),
                ],
            )?;
            delete_compacted_row_if_present(&tx, table_kind, run_id, existing.row.row_index)?;
            let counts = query_run_counts_conn(&tx, run_id)?;
            tx.execute(
                "UPDATE runs
                 SET total_rows = ?2, completed_rows = ?3, verified_rows = ?4,
                     review_rows = ?5, conflict_rows = ?6, unresolved_rows = ?7,
                     output_version = output_version + 1, updated_at = ?8
                 WHERE run_id = ?1",
                params![
                    run_id,
                    counts.total_rows as i64,
                    counts.completed_rows as i64,
                    counts.verified_rows as i64,
                    counts.review_rows as i64,
                    counts.conflict_rows as i64,
                    counts.unresolved_rows as i64,
                    now.to_rfc3339(),
                ],
            )?;
            tx.commit()?;
            Ok(prev)
        })
    }

    pub fn review_history(&self, run_id: &str, row_id: &str) -> Result<Vec<ReviewAuditEntry>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, run_id, row_id, candidate_set_fingerprint, action,
                        selected_candidate_id, note, applied_at, reverted_at
                 FROM review_decisions
                 WHERE run_id = ?1 AND row_id = ?2
                 ORDER BY id ASC",
            )?;
            let rows = stmt
                .query_map(params![run_id, row_id], |r| {
                    Ok(ReviewAuditEntry {
                        id: r.get(0)?,
                        run_id: r.get(1)?,
                        row_id: r.get(2)?,
                        candidate_set_fingerprint: r.get(3)?,
                        action: r.get(4)?,
                        selected_candidate_id: r.get(5)?,
                        note: r.get(6)?,
                        applied_at: r.get(7)?,
                        reverted_at: r.get(8)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

pub(crate) fn query_run_counts_conn(
    conn: &rusqlite::Connection,
    run_id: &str,
) -> Result<RunCounts> {
    conn.query_row(
        "SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'deferred' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'done' AND identity_state IN ('verified','user_selected') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'done' AND identity_state = 'review' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'done' AND identity_state = 'conflict' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'done' AND identity_state = 'unresolved' THEN 1 ELSE 0 END), 0)
         FROM run_rows WHERE run_id = ?1",
        params![run_id],
        |r| {
            Ok(RunCounts {
                total_rows: r.get::<_, i64>(0)? as u64,
                completed_rows: r.get::<_, i64>(1)? as u64,
                pending_rows: r.get::<_, i64>(2)? as u64,
                deferred_rows: r.get::<_, i64>(3)? as u64,
                verified_rows: r.get::<_, i64>(4)? as u64,
                review_rows: r.get::<_, i64>(5)? as u64,
                conflict_rows: r.get::<_, i64>(6)? as u64,
                unresolved_rows: r.get::<_, i64>(7)? as u64,
            })
        },
    )
    .map_err(Into::into)
}

pub(crate) fn all_rows_page_conn(
    conn: &rusqlite::Connection,
    run_id: &str,
    after_row_index: u64,
    limit: usize,
) -> Result<Vec<StoredRow>> {
    let table_kind: CompactedTableKind = inspect_compacted_table(conn)?;
    let mut stmt = conn.prepare(
        "SELECT row_index, row_id, input_json, status, identity_state, retrieval_state, record_json, error_detail
         FROM run_rows
         WHERE run_id = ?1 AND row_index > ?2
         ORDER BY row_index ASC
         LIMIT ?3",
    )?;
    let after_i64 = i64::try_from(after_row_index).unwrap_or(i64::MAX);
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let raw_rows: Vec<RawLedgerRow> = stmt
        .query_map(params![run_id, after_i64, limit_i64], |r| {
            let idx: i64 = r.get(0)?;
            Ok(RawLedgerRow {
                run_id: run_id.to_string(),
                row_index: idx.max(0) as u64,
                row_id: r.get(1)?,
                input_json: r.get(2)?,
                status: r.get(3)?,
                identity_state: r.get(4)?,
                retrieval_state: r.get(5)?,
                inline_record_json: r.get(6)?,
                error_detail: r.get(7)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut out = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        out.push(validate_stored_row_conn(conn, table_kind, raw)?.row);
    }
    Ok(out)
}

fn map_run_metadata(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunMetadata> {
    Ok(RunMetadata {
        run_id: r.get(0)?,
        input_path: r.get(1)?,
        input_sha256: r.get(2)?,
        options_json: r.get(3)?,
        schema_version: r.get(4)?,
        resolver_version: r.get(5)?,
        dataset_versions_json: r.get(6)?,
        total_rows: r.get::<_, i64>(7)? as u64,
        completed_rows: r.get::<_, i64>(8)? as u64,
        verified_rows: r.get::<_, i64>(9)? as u64,
        review_rows: r.get::<_, i64>(10)? as u64,
        conflict_rows: r.get::<_, i64>(11)? as u64,
        unresolved_rows: r.get::<_, i64>(12)? as u64,
        requests_used: r.get::<_, i64>(13)? as u64,
        max_requests: r.get::<_, Option<i64>>(14)?.map(|v| v as u64),
        status: r.get(15)?,
        output_version: r.get::<_, i64>(16)? as u64,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
        dataset_namespace: r.get(19)?,
        dataset_pins_json: r.get(20)?,
    })
}

pub(crate) fn state_deltas(state: Option<&str>, sign: i64) -> (i64, i64, i64, i64) {
    match state {
        Some(s)
            if s == IdentityState::Verified.as_str()
                || s == IdentityState::UserSelected.as_str() =>
        {
            (sign, 0, 0, 0)
        }
        Some(s) if s == IdentityState::Review.as_str() => (0, sign, 0, 0),
        Some(s) if s == IdentityState::Conflict.as_str() => (0, 0, sign, 0),
        Some(s) if s == IdentityState::Unresolved.as_str() => (0, 0, 0, sign),
        _ => (0, 0, 0, 0),
    }
}
