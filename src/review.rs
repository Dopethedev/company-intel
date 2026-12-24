use crate::clock::Clock;
use crate::error::{IntelError, Result};
use crate::model::{IdentityState, IntelRecord};
use crate::resolver::apply_candidate_selection;
use crate::security::{csv_formula_safe, decode_row_key, encode_row_key};
use crate::store::Store;
use crate::store::ledger::state_deltas;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::io::BufWriter;
use std::path::Path;
use tempfile::NamedTempFile;

const MAX_PREVIEW_CHANGES: usize = 25;

/// Export all rows in `review` or `conflict` to a review queue CSV.
/// Safe by default: refuses to overwrite an existing file unless `force_overwrite` is true.
pub fn export_review_queue(store: &Store, run_id: &str, output: &Path) -> Result<u64> {
    export_review_queue_with_options(store, run_id, output, false, false)
}

pub fn export_review_queue_opt(
    store: &Store,
    run_id: &str,
    output: &Path,
    force_overwrite: bool,
) -> Result<u64> {
    export_review_queue_with_options(store, run_id, output, force_overwrite, false)
}

/// Export review queue CSV, optionally including rows that already have an active review decision
/// so callers can safely inspect and `REVERT` them with a current `active_decision_id`.
pub fn export_review_queue_with_options(
    store: &Store,
    run_id: &str,
    output: &Path,
    force_overwrite: bool,
    include_decided: bool,
) -> Result<u64> {
    let _ = store
        .get_run(run_id)?
        .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

    if std::fs::symlink_metadata(output).is_ok() && !force_overwrite {
        return Err(IntelError::InvalidInput(format!(
            "review queue output path '{}' already exists; refusing to overwrite silently (choose a new path or pass --overwrite)",
            output.display()
        )));
    }

    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }

    let stage_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let tmp = NamedTempFile::new_in(stage_dir)?;
    let mut wtr = csv::Writer::from_writer(BufWriter::new(tmp.as_file().try_clone()?));

    wtr.write_record([
        "run_id",
        "row_id",
        "row_index",
        "row_key",
        "identity_state",
        "input_name",
        "input_domain",
        "input_country",
        "candidate_set_fingerprint",
        "candidate_id",
        "candidate_name",
        "candidate_scope",
        "candidate_score",
        "reason",
        "action",
        "note",
        "active_decision_id",
        "next_step",
        "source_summary",
    ])?;

    let mut exported = 0u64;
    let mut cursor = 0u64;
    loop {
        let page = store.all_rows_page(run_id, cursor, 128)?;
        if page.is_empty() {
            break;
        }
        for row in page {
            cursor = row.row_index;
            if row.status != "done" {
                continue;
            }
            let Some(rec) = row.record else { continue };
            let active_dec_opt = store.latest_active_decision_id(run_id, &row.row_id)?;
            let needs_review = matches!(
                rec.identity_state,
                IdentityState::Review | IdentityState::Conflict
            );
            let is_decided = active_dec_opt.is_some();
            if !needs_review && !(include_decided && is_decided) {
                continue;
            }
            let active_dec = active_dec_opt.map(|id| id.to_string()).unwrap_or_default();
            let row_key = encode_row_key(&row.row_id);
            let top_cand = rec.candidates.first();
            let runner_cand = rec.candidates.get(1);
            let site_note = rec
                .website
                .as_ref()
                .map(|w| {
                    let mut parts: Vec<String> = Vec::new();
                    if let Some(op) = w.stated_operators.first() {
                        parts.push(format!(
                            "operator='{}' ({} {})",
                            crate::sources::site::sanitize_excerpt(&op.entity_name, 60),
                            op.source_url,
                            op.block_ref
                        ));
                    }
                    if let Some(rn) = w.rejected_notes.first() {
                        parts.push(crate::sources::site::sanitize_excerpt(rn, 120));
                    }
                    parts.join("; ")
                })
                .filter(|s| !s.is_empty());
            let next_step = if is_decided {
                format!("active decision #{active_dec}; set action=REVERT to undo this decision")
            } else if rec.identity_state == IdentityState::Review {
                if let Some(top) = top_cand {
                    let top_scope = crate::render::candidate_scope_label(top);
                    let tied = runner_cand.is_some_and(|r| r.score == top.score);
                    let needed = rec
                        .missing_information
                        .as_deref()
                        .unwrap_or("Confirm independently via official register or legal notice.");
                    let site_suffix = site_note
                        .as_deref()
                        .map(|s| format!(" Site: {s}."))
                        .unwrap_or_default();
                    if tied {
                        let r = runner_cand.unwrap();
                        format!(
                            "TIED top score ({}/100): '{}' ({}) vs '{}' ({}).{site_suffix} {} (Do not copy suggested ID as independent proof.)",
                            top.score,
                            top.display_name,
                            top_scope,
                            r.display_name,
                            crate::render::candidate_scope_label(r),
                            needed
                        )
                    } else {
                        let runner_info = runner_cand
                            .map(|r| {
                                format!(
                                    " runner-up: '{}' ({}, {}/100);",
                                    r.display_name,
                                    crate::render::candidate_scope_label(r),
                                    r.score
                                )
                            })
                            .unwrap_or_default();
                        format!(
                            "Leading unverified: '{}' ({}, source={}, {}/100);{}{site_suffix} {} (Do not copy suggested ID as independent proof.)",
                            top.display_name,
                            top_scope,
                            top.source_name,
                            top.score,
                            runner_info,
                            needed
                        )
                    }
                } else {
                    rec.missing_information.as_deref().unwrap_or("").to_string()
                }
            } else {
                match site_note {
                    Some(sn) => format!(
                        "{} Site: {sn}.",
                        rec.missing_information.as_deref().unwrap_or("")
                    )
                    .trim()
                    .to_string(),
                    None => rec.missing_information.as_deref().unwrap_or("").to_string(),
                }
            };

            let source_summary = rec
                .source_comparison
                .as_ref()
                .map(|c| c.headline.clone())
                .unwrap_or_else(|| crate::resolver::build_source_comparison(&rec).headline);
            if is_decided && rec.selected_candidate_id.is_none() {
                // e.g. user previously REJECTed all candidates -> emit an undoable row with empty candidate_id.
                wtr.write_record([
                    csv_formula_safe(run_id),
                    csv_formula_safe(&row.row_id),
                    row.row_index.to_string(),
                    row_key,
                    rec.identity_state.as_str().to_string(),
                    csv_formula_safe(rec.input.name.as_deref().unwrap_or("")),
                    csv_formula_safe(rec.input.domain.as_deref().unwrap_or("")),
                    csv_formula_safe(rec.input.country.as_deref().unwrap_or("")),
                    rec.candidate_set_fingerprint.clone(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    csv_formula_safe(&rec.summary),
                    String::new(),
                    String::new(),
                    active_dec,
                    csv_formula_safe(&next_step),
                    csv_formula_safe(&source_summary),
                ])?;
                exported += 1;
                continue;
            }

            let candidates_to_emit: Vec<&crate::model::Candidate> = if is_decided && !needs_review {
                // For already-selected rows, emit only the currently selected candidate so REVERT is unambiguous.
                let sel_id = rec.selected_candidate_id.as_deref();
                rec.candidates
                    .iter()
                    .filter(|c| sel_id == Some(c.candidate_id.as_str()))
                    .collect()
            } else {
                rec.candidates.iter().collect()
            };

            for cand in candidates_to_emit {
                let scope = cand
                    .lei
                    .as_deref()
                    .map(|l| format!("LEI:{l}"))
                    .or_else(|| {
                        cand.registry
                            .as_deref()
                            .zip(cand.registry_number.as_deref())
                            .map(|(r, n)| format!("{r}:{n}"))
                    })
                    .or_else(|| cand.cik.as_deref().map(|c| format!("CIK:{c}")))
                    .unwrap_or_default();
                wtr.write_record([
                    csv_formula_safe(run_id),
                    csv_formula_safe(&row.row_id),
                    row.row_index.to_string(),
                    row_key.clone(),
                    rec.identity_state.as_str().to_string(),
                    csv_formula_safe(rec.input.name.as_deref().unwrap_or("")),
                    csv_formula_safe(rec.input.domain.as_deref().unwrap_or("")),
                    csv_formula_safe(rec.input.country.as_deref().unwrap_or("")),
                    rec.candidate_set_fingerprint.clone(),
                    csv_formula_safe(&cand.candidate_id),
                    csv_formula_safe(&cand.display_name),
                    csv_formula_safe(&scope),
                    cand.score.to_string(),
                    csv_formula_safe(&rec.summary),
                    String::new(), // user fills: SELECT | REJECT | REVERT
                    String::new(), // optional note
                    active_dec.clone(),
                    csv_formula_safe(&next_step),
                    csv_formula_safe(&source_summary),
                ])?;
                exported += 1;
            }
        }
    }
    wtr.flush()?;
    drop(wtr);
    tmp.persist(output).map_err(|e| IntelError::Io(e.error))?;
    Ok(exported)
}

#[derive(Debug, Clone, Serialize)]
pub struct PreviewRowChange {
    pub row_id: String,
    pub row_key: String,
    pub row_index: u64,
    pub action: String,
    pub from_state: String,
    pub to_state: String,
    pub affected_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyDecisionsReport {
    pub preview: bool,
    pub run_id: String,
    pub output_version: u64,
    pub total_actions: u64,
    pub applied: u64,
    pub reverted: u64,
    pub rejected: u64,
    pub blank_lines_ignored: u64,
    pub affected_row_ids: Vec<String>,
    pub sample_changes: Vec<PreviewRowChange>,
    pub changes_truncated: bool,
    pub validation_problems: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedAction {
    line_no: usize,
    row_id_display: Option<String>,
    row_key: Option<String>,
    canonical_row_id: Option<String>,
    row_index: Option<u64>,
    fingerprint: String,
    candidate_id: String,
    action: String,
    note: Option<String>,
    active_decision_id: Option<String>,
}

enum PlannedMutation {
    Apply {
        row_id: String,
        fingerprint: String,
        action: String,
        selected_candidate_id: Option<String>,
        prev_json: String,
        prev_state: String,
        updated: IntelRecord,
        note: Option<String>,
        change: PreviewRowChange,
    },
    Revert {
        row_id: String,
        decision_id: i64,
        prev_json: String,
        prev_state: String,
        restored: IntelRecord,
        change: PreviewRowChange,
    },
}

/// Preview what a decisions CSV would change without mutating the database or writing any files.
pub fn preview_decisions_csv(
    store: &Store,
    run_id: &str,
    decisions_path: &Path,
    clock: &dyn Clock,
) -> Result<ApplyDecisionsReport> {
    process_decisions_csv(store, run_id, decisions_path, clock, true)
}

/// Strictly validate and atomically apply review decisions in a SINGLE SQLite transaction.
/// If any line is invalid, stale, contradictory, or fails mid-batch, zero changes persist.
///
/// Output version policy: bumps `runs.output_version` by +1 once per non-empty applied batch.
/// An all-blank (no-action) CSV leaves `output_version` unchanged.
pub fn apply_decisions_csv(
    store: &Store,
    run_id: &str,
    decisions_path: &Path,
    clock: &dyn Clock,
) -> Result<ApplyDecisionsReport> {
    process_decisions_csv(store, run_id, decisions_path, clock, false)
}

fn process_decisions_csv(
    store: &Store,
    run_id: &str,
    decisions_path: &Path,
    clock: &dyn Clock,
    preview: bool,
) -> Result<ApplyDecisionsReport> {
    let raw_file = std::fs::File::open(decisions_path)?;
    let mut rdr = csv::ReaderBuilder::new().has_headers(true).from_reader(
        crate::enrich::bom_stripping_reader(std::io::BufReader::new(raw_file)),
    );
    let headers = rdr.headers()?.clone();

    let find_unique = |name: &str| -> Result<Option<usize>> {
        let matches: Vec<usize> = headers
            .iter()
            .enumerate()
            .filter(|(_, h)| h.trim().eq_ignore_ascii_case(name))
            .map(|(i, _)| i + 1)
            .collect();
        if matches.len() > 1 {
            return Err(IntelError::ReviewValidation(format!(
                "decisions CSV has duplicate header '{name}' at 1-based column positions {matches:?}"
            )));
        }
        Ok(matches.first().map(|p| p - 1))
    };

    let run_i = find_unique("run_id")?
        .ok_or_else(|| IntelError::ReviewValidation("decisions CSV missing 'run_id'".into()))?;
    let row_i = find_unique("row_id")?;
    let row_key_i = find_unique("row_key")?;
    let row_idx_i = find_unique("row_index")?;
    if row_i.is_none() && row_key_i.is_none() {
        return Err(IntelError::ReviewValidation(
            "decisions CSV missing 'row_key' and 'row_id'".into(),
        ));
    }
    let fp_i = find_unique("candidate_set_fingerprint")?.ok_or_else(|| {
        IntelError::ReviewValidation("decisions CSV missing 'candidate_set_fingerprint'".into())
    })?;
    let cand_i = find_unique("candidate_id")?.ok_or_else(|| {
        IntelError::ReviewValidation("decisions CSV missing 'candidate_id'".into())
    })?;
    let act_i = find_unique("action")?
        .ok_or_else(|| IntelError::ReviewValidation("decisions CSV missing 'action'".into()))?;
    let note_i = find_unique("note")?;
    let dec_id_i = find_unique("active_decision_id")?;

    // Phase 1: parse the ENTIRE CSV up front (catches late CSV truncation/decoding errors before DB tx).
    let mut parsed_actions: Vec<ParsedAction> = Vec::new();
    let mut blank_lines_ignored = 0u64;

    for (idx, res) in rdr.records().enumerate() {
        let line_no = idx + 2;
        let rec = res.map_err(|e| {
            IntelError::ReviewValidation(format!("line {line_no}: malformed CSV record ({e})"))
        })?;
        let action = rec.get(act_i).unwrap_or("").trim().to_ascii_uppercase();
        if action.is_empty() {
            blank_lines_ignored += 1;
            continue;
        }
        let d_run = rec.get(run_i).unwrap_or("").trim();
        let d_row_opt = row_i.and_then(|i| rec.get(i)).map(|s| s.to_string());
        let d_row_key_opt = row_key_i
            .and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string());
        let d_row_idx_opt = match row_idx_i.and_then(|i| rec.get(i)).map(str::trim) {
            Some(s) if !s.is_empty() => {
                let parsed = s.parse::<u64>().map_err(|_| {
                    IntelError::ReviewValidation(format!(
                        "line {line_no}: invalid row_index '{s}' (expected positive integer)"
                    ))
                })?;
                if parsed == 0 {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {line_no}: row_index must be >= 1"
                    )));
                }
                Some(parsed)
            }
            _ => None,
        };
        let d_fp = rec.get(fp_i).unwrap_or("").trim().to_string();
        let d_cand = rec.get(cand_i).unwrap_or("").trim().to_string();
        let d_note = note_i
            .and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let d_dec_id = dec_id_i
            .and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string());

        if d_run != run_id {
            return Err(IntelError::ReviewValidation(format!(
                "line {line_no}: decision run_id '{d_run}' does not match target run '{run_id}'"
            )));
        }
        if !matches!(action.as_str(), "SELECT" | "REJECT" | "REVERT") {
            return Err(IntelError::ReviewValidation(format!(
                "line {line_no}: unknown review action '{action}' (expected SELECT, REJECT, or REVERT)"
            )));
        }

        // Decode canonical row_key if column is present (and reject empty key when column exists!).
        let canonical_from_key = match &d_row_key_opt {
            Some(rk) => {
                if rk.is_empty() {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {line_no}: empty row_key for action '{action}'; re-export the review queue"
                    )));
                }
                let decoded = decode_row_key(rk).map_err(|e| {
                    IntelError::ReviewValidation(format!(
                        "line {line_no}: invalid row_key '{rk}' ({e}); re-export the review queue"
                    ))
                })?;
                if let Some(disp) = &d_row_opt {
                    let expected_safe = csv_formula_safe(&decoded);
                    if disp != &decoded && disp != &expected_safe {
                        return Err(IntelError::ReviewValidation(format!(
                            "line {line_no}: row_id '{disp}' disagrees with row_key '{rk}' (decoded '{decoded}'); refusing tampered decision row"
                        )));
                    }
                }
                Some(decoded)
            }
            None => None,
        };

        if canonical_from_key.is_none() && d_row_opt.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(IntelError::ReviewValidation(format!(
                "line {line_no}: empty row_id/row_key for action '{action}'"
            )));
        }

        // Require explicit current active_decision_id for EVERY REVERT — never allow an omitted
        // column to bypass revision safety and undo a newer decision!
        if action == "REVERT" {
            match d_dec_id.as_deref() {
                Some(s) if !s.is_empty() => {}
                _ => {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {line_no}: REVERT requires a current non-empty 'active_decision_id' column value (export decided rows with: intel review {run_id} --export <file> --include-decided)"
                    )));
                }
            }
        }

        parsed_actions.push(ParsedAction {
            line_no,
            row_id_display: d_row_opt,
            row_key: d_row_key_opt,
            canonical_row_id: canonical_from_key,
            row_index: d_row_idx_opt,
            fingerprint: d_fp,
            candidate_id: d_cand,
            action,
            note: d_note,
            active_decision_id: d_dec_id,
        });
    }

    let now = clock.now();
    let now_s = now.to_rfc3339();

    // Phase 2: validate EVERY action against one consistent SQLite snapshot and commit atomically (unless preview).
    store.with_conn(|conn| {
        let tx = if preview {
            Some(conn.unchecked_transaction()?)
        } else {
            Some(rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?)
        };
        let reader: &rusqlite::Connection = tx.as_deref().unwrap_or(conn);

        let table_kind = crate::store::compaction::inspect_compacted_table(reader)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            reader,
            table_kind,
            Some(run_id),
        )?;
        let cur_output_ver: i64 = reader
            .query_row(
                "SELECT output_version FROM runs WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

        let mut plans: Vec<PlannedMutation> = Vec::with_capacity(parsed_actions.len());
        let mut seen_canonical_rows: HashMap<String, usize> = HashMap::new();
        let mut applied = 0u64;
        let mut rejected = 0u64;
        let mut reverted = 0u64;

        for pa in &parsed_actions {
            // Resolve target row unambiguously using canonical row_key (preferred) or legacy rules,
            // validating stored-row integrity through the shared validator.
            let validated_row = if let Some(ref canon_rid) = pa.canonical_row_id {
                let Some(v) = crate::store::row_validator::load_validated_row_by_id_conn(
                    reader, table_kind, run_id, canon_rid,
                )?
                else {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {}: row_key '{}' (row_id '{canon_rid}') does not exist in run '{run_id}'",
                        pa.line_no,
                        pa.row_key.as_deref().unwrap_or("")
                    )));
                };
                if let Some(exp_idx) = pa.row_index {
                    if v.row.row_index != exp_idx {
                        return Err(IntelError::ReviewValidation(format!(
                            "line {}: row_index '{exp_idx}' disagrees with row_key '{}' (which belongs to row_index={}, row_id='{}'); refusing tampered decision row",
                            pa.line_no,
                            pa.row_key.as_deref().unwrap_or(""),
                            v.row.row_index,
                            v.row.row_id
                        )));
                    }
                }
                v
            } else {
                // Legacy CSV without `row_key` column: fail closed on any ambiguity!
                let disp = pa.row_id_display.as_deref().unwrap_or("");
                if let Some(exp_idx) = pa.row_index {
                    let Some(v) = crate::store::row_validator::load_validated_row_by_index_conn(
                        reader, table_kind, run_id, exp_idx,
                    )?
                    else {
                        return Err(IntelError::ReviewValidation(format!(
                            "line {}: legacy decision references row_index '{exp_idx}' which does not exist in run '{run_id}'",
                            pa.line_no
                        )));
                    };
                    let db_rid = &v.row.row_id;
                    let expected_safe = csv_formula_safe(db_rid);
                    if disp != db_rid && disp != expected_safe {
                        return Err(IntelError::ReviewValidation(format!(
                            "line {}: legacy decision row_id '{disp}' disagrees with row_index '{exp_idx}' (row_id '{db_rid}'); re-export the review queue",
                            pa.line_no
                        )));
                    }
                    // Refuse legacy decisions when display escaping collides with another row in the run.
                    if let Some(unescaped) = disp.strip_prefix('\'') {
                        if unescaped != db_rid && csv_formula_safe(unescaped) == disp {
                            let other: Option<i64> = reader
                                .query_row(
                                    "SELECT row_index FROM run_rows WHERE run_id = ?1 AND row_id = ?2",
                                    params![run_id, unescaped],
                                    |r| r.get(0),
                                )
                                .optional()?;
                            if other.is_some() {
                                return Err(IntelError::ReviewValidation(format!(
                                    "line {}: ambiguous legacy row_id '{disp}' collides between escaped and literal IDs; re-export the review queue to get canonical row_key values",
                                    pa.line_no
                                )));
                            }
                        } else if db_rid == unescaped {
                            let literal: Option<i64> = reader
                                .query_row(
                                    "SELECT row_index FROM run_rows WHERE run_id = ?1 AND row_id = ?2",
                                    params![run_id, disp],
                                    |r| r.get(0),
                                )
                                .optional()?;
                            if literal.is_some() {
                                return Err(IntelError::ReviewValidation(format!(
                                    "line {}: ambiguous legacy row_id '{disp}' collides between escaped and literal IDs; re-export the review queue to get canonical row_key values",
                                    pa.line_no
                                )));
                            }
                        }
                    }
                    v
                } else {
                    // Legacy CSV without `row_key` OR `row_index`.
                    let exact = crate::store::row_validator::load_validated_row_by_id_conn(
                        reader, table_kind, run_id, disp,
                    )?;
                    let unesc = if let Some(stripped) = disp.strip_prefix('\'') {
                        if csv_formula_safe(stripped) == disp {
                            crate::store::row_validator::load_validated_row_by_id_conn(
                                reader, table_kind, run_id, stripped,
                            )?
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    match (exact, unesc) {
                        (Some(_), Some(_)) => {
                            return Err(IntelError::ReviewValidation(format!(
                                "line {}: ambiguous legacy row_id '{disp}' matches both literal and formula-escaped rows; re-export the review queue to get canonical row_key values",
                                pa.line_no
                            )));
                        }
                        (Some(v), None) | (None, Some(v)) => v,
                        (None, None) => {
                            return Err(IntelError::ReviewValidation(format!(
                                "line {}: row_id '{disp}' does not exist in run '{run_id}'",
                                pa.line_no
                            )));
                        }
                    }
                }
            };

            let row_index = validated_row.row.row_index;
            let row_id = validated_row.row.row_id;
            let row_status = validated_row.row.status;
            let ledger_input = validated_row.row.input;

            if let Some(prev_line) = seen_canonical_rows.insert(row_id.clone(), pa.line_no) {
                return Err(IntelError::ReviewValidation(format!(
                    "line {}: duplicate or contradictory action for row_id '{row_id}' (already acted on at line {prev_line})",
                    pa.line_no
                )));
            }

            if row_status != "done" {
                return Err(IntelError::ReviewValidation(format!(
                    "line {}: row_id '{row_id}' is not completed yet (status='{row_status}')",
                    pa.line_no
                )));
            }
            let (Some(prev_json), Some(prev_record)) =
                (validated_row.raw_record_json, validated_row.row.record)
            else {
                return Err(IntelError::Fatal(format!(
                    "stored row integrity error [missing_done_payload] (run={run_id}, row_index={row_index}): completed row has no record payload"
                )));
            };
            let prev_state = prev_record.identity_state.as_str().to_string();

            // Always enforce candidate_set_fingerprint for SELECT, REJECT, AND REVERT!
            if pa.fingerprint != prev_record.candidate_set_fingerprint {
                return Err(IntelError::ReviewValidation(format!(
                    "line {}: stale candidate_set_fingerprint '{}' (expected '{}')",
                    pa.line_no, pa.fingerprint, prev_record.candidate_set_fingerprint
                )));
            }

            let active_dec: Option<(i64, String)> = reader
                .query_row(
                    "SELECT id, previous_record_json FROM review_decisions
                     WHERE run_id = ?1 AND row_id = ?2 AND reverted_at IS NULL
                     ORDER BY id DESC LIMIT 1",
                    params![run_id, row_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            // Enforce active_decision_id whenever supplied, AND never allow an omitted column to
            // bypass safety on a row that already has an active decision!
            let actual_dec_s = active_dec
                .as_ref()
                .map(|(id, _)| id.to_string())
                .unwrap_or_default();
            if let Some(expected_dec_s) = &pa.active_decision_id {
                if expected_dec_s != &actual_dec_s {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {}: stale active_decision_id '{expected_dec_s}' for row '{row_id}' (current active decision is '{}'); re-export the review queue",
                        pa.line_no,
                        if actual_dec_s.is_empty() { "none" } else { &actual_dec_s }
                    )));
                }
            } else if !actual_dec_s.is_empty() {
                return Err(IntelError::ReviewValidation(format!(
                    "line {}: row '{row_id}' already has active decision '{actual_dec_s}', but CSV omits 'active_decision_id'; re-export with `intel review {run_id} --export <file> --include-decided`",
                    pa.line_no
                )));
            }

            let canon_row_key = encode_row_key(&row_id);

            match pa.action.as_str() {
                "REVERT" => {
                    let Some((decision_id, revert_to_json)) = active_dec else {
                        return Err(IntelError::ReviewValidation(format!(
                            "line {}: no active review decision found to revert for run '{run_id}', row '{row_id}'",
                            pa.line_no
                        )));
                    };
                    let restored: IntelRecord = serde_json::from_str(&revert_to_json)?;
                    crate::store::row_validator::validate_record_against_ledger(
                        run_id,
                        row_index,
                        &row_id,
                        &ledger_input,
                        "done",
                        Some(restored.identity_state.as_str()),
                        Some(restored.retrieval_state.as_str()),
                        &restored,
                    )
                    .map_err(|f| f.into_error())?;
                    let affected_fields = diff_record_fields(&prev_record, &restored);
                    let change = PreviewRowChange {
                        row_id: row_id.clone(),
                        row_key: canon_row_key,
                        row_index,
                        action: "REVERT".to_string(),
                        from_state: prev_state.clone(),
                        to_state: restored.identity_state.as_str().to_string(),
                        affected_fields,
                    };
                    reverted += 1;
                    plans.push(PlannedMutation::Revert {
                        row_id,
                        decision_id,
                        prev_json: revert_to_json,
                        prev_state,
                        restored,
                        change,
                    });
                }
                "REJECT" => {
                    let preserved_site: Vec<crate::model::Evidence> = prev_record
                        .fields
                        .values()
                        .filter(|e| e.subject_kind == crate::model::SubjectKind::Website)
                        .cloned()
                        .collect();
                    let mut updated = prev_record.clone();
                    updated.identity_state = IdentityState::Unresolved;
                    updated.selected_candidate_id = None;
                    updated.acceptance_rule = "user_rejected_candidates".to_string();
                    updated.summary =
                        "User rejected proposed candidates; row remains unresolved.".to_string();
                    updated.review_note = pa.note.clone();
                    updated.fields.clear();
                    updated.competing_fields.clear();
                    updated.conflicts.clear();
                    for jb in &mut updated.job_boards {
                        jb.ownership_verified = false;
                        jb.board_scope_note = Some(
                            "Candidate rejected during review; board ownership is unverified."
                                .to_string(),
                        );
                    }
                    for wf in preserved_site {
                        updated.fields.entry(wf.field_name.clone()).or_insert(wf);
                    }
                    updated.generated_at = now;
                    updated.source_comparison =
                        Some(crate::resolver::build_source_comparison(&updated));
                    let affected_fields = diff_record_fields(&prev_record, &updated);
                    let change = PreviewRowChange {
                        row_id: row_id.clone(),
                        row_key: canon_row_key,
                        row_index,
                        action: "REJECT".to_string(),
                        from_state: prev_state.clone(),
                        to_state: updated.identity_state.as_str().to_string(),
                        affected_fields,
                    };
                    rejected += 1;
                    plans.push(PlannedMutation::Apply {
                        row_id,
                        fingerprint: pa.fingerprint.clone(),
                        action: "REJECT".to_string(),
                        selected_candidate_id: None,
                        prev_json,
                        prev_state,
                        updated,
                        note: pa.note.clone(),
                        change,
                    });
                }
                "SELECT" => {
                    let updated =
                        apply_candidate_selection(&prev_record, &pa.candidate_id, pa.note.clone(), now)
                            .ok_or_else(|| {
                                IntelError::ReviewValidation(format!(
                                    "line {}: candidate_id '{}' is not in row '{row_id}' (rejecting cross-row or unknown ID)",
                                    pa.line_no, pa.candidate_id
                                ))
                            })?;
                    let affected_fields = diff_record_fields(&prev_record, &updated);
                    let change = PreviewRowChange {
                        row_id: row_id.clone(),
                        row_key: canon_row_key,
                        row_index,
                        action: "SELECT".to_string(),
                        from_state: prev_state.clone(),
                        to_state: updated.identity_state.as_str().to_string(),
                        affected_fields,
                    };
                    applied += 1;
                    plans.push(PlannedMutation::Apply {
                        row_id,
                        fingerprint: pa.fingerprint.clone(),
                        action: "SELECT".to_string(),
                        selected_candidate_id: Some(pa.candidate_id.clone()),
                        prev_json,
                        prev_state,
                        updated,
                        note: pa.note.clone(),
                        change,
                    });
                }
                other => {
                    return Err(IntelError::ReviewValidation(format!(
                        "line {}: unknown review action '{other}' (expected SELECT, REJECT, or REVERT)",
                        pa.line_no
                    )));
                }
            }
        }

        let affected_row_ids: Vec<String> = plans
            .iter()
            .map(|p| match p {
                PlannedMutation::Apply { row_id, .. } | PlannedMutation::Revert { row_id, .. } => {
                    row_id.clone()
                }
            })
            .collect();
        let changes_truncated = plans.len() > MAX_PREVIEW_CHANGES;
        let sample_changes: Vec<PreviewRowChange> = plans
            .iter()
            .take(MAX_PREVIEW_CHANGES)
            .map(|p| match p {
                PlannedMutation::Apply { change, .. } | PlannedMutation::Revert { change, .. } => {
                    change.clone()
                }
            })
            .collect();

        let mut final_output_ver = cur_output_ver as u64;

        if !preview {
            if let Some(tx) = tx {
            if !plans.is_empty() {
                let mut dv = 0i64;
                let mut dr = 0i64;
                let mut dc = 0i64;
                let mut du = 0i64;

                for plan in &plans {
                    match plan {
                        PlannedMutation::Apply {
                            row_id,
                            fingerprint,
                            action,
                            selected_candidate_id,
                            prev_json,
                            prev_state,
                            updated,
                            note,
                            change,
                        } => {
                            let new_json = serde_json::to_string(updated)?;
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
                                    prev_json,
                                    note,
                                    now_s,
                                ],
                            )?;
                            tx.execute(
                                "UPDATE run_rows
                                 SET identity_state = ?3, retrieval_state = ?4, record_json = ?5, updated_at = ?6
                                 WHERE run_id = ?1 AND row_id = ?2",
                                params![
                                    run_id,
                                    row_id,
                                    updated.identity_state.as_str(),
                                    updated.retrieval_state.as_str(),
                                    new_json,
                                    now_s,
                                ],
                            )?;
                            crate::store::compaction::delete_compacted_row_if_present(
                                &tx,
                                table_kind,
                                run_id,
                                change.row_index,
                            )?;
                            let (pv, pr, pc, pu) = state_deltas(Some(prev_state.as_str()), -1);
                            let (nv, nr, nc, nu) =
                                state_deltas(Some(updated.identity_state.as_str()), 1);
                            dv += pv + nv;
                            dr += pr + nr;
                            dc += pc + nc;
                            du += pu + nu;
                        }
                        PlannedMutation::Revert {
                            row_id,
                            decision_id,
                            prev_json,
                            prev_state,
                            restored,
                            change,
                        } => {
                            tx.execute(
                                "UPDATE review_decisions SET reverted_at = ?2 WHERE id = ?1",
                                params![decision_id, now_s],
                            )?;
                            tx.execute(
                                "UPDATE run_rows
                                 SET identity_state = ?3, retrieval_state = ?4, record_json = ?5, updated_at = ?6
                                 WHERE run_id = ?1 AND row_id = ?2",
                                params![
                                    run_id,
                                    row_id,
                                    restored.identity_state.as_str(),
                                    restored.retrieval_state.as_str(),
                                    prev_json,
                                    now_s,
                                ],
                            )?;
                            crate::store::compaction::delete_compacted_row_if_present(
                                &tx,
                                table_kind,
                                run_id,
                                change.row_index,
                            )?;
                            let (pv, pr, pc, pu) = state_deltas(Some(prev_state.as_str()), -1);
                            let (nv, nr, nc, nu) =
                                state_deltas(Some(restored.identity_state.as_str()), 1);
                            dv += pv + nv;
                            dr += pr + nr;
                            dc += pc + nc;
                            du += pu + nu;
                        }
                    }
                }

                // O(1) materialized counter update + single output_version bump for the batch.
                tx.execute(
                    "UPDATE runs
                     SET verified_rows = MAX(0, verified_rows + ?2),
                         review_rows = MAX(0, review_rows + ?3),
                         conflict_rows = MAX(0, conflict_rows + ?4),
                         unresolved_rows = MAX(0, unresolved_rows + ?5),
                         output_version = output_version + 1,
                         updated_at = ?6
                     WHERE run_id = ?1",
                    params![run_id, dv, dr, dc, du, now_s],
                )?;
                final_output_ver = (cur_output_ver + 1) as u64;
            }
            tx.commit()?;
            }
        }

        Ok(ApplyDecisionsReport {
            preview,
            run_id: run_id.to_string(),
            output_version: final_output_ver,
            total_actions: plans.len() as u64,
            applied,
            reverted,
            rejected,
            blank_lines_ignored,
            affected_row_ids,
            sample_changes,
            changes_truncated,
            validation_problems: Vec::new(),
        })
    })
}

fn diff_record_fields(before: &IntelRecord, after: &IntelRecord) -> Vec<String> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for k in before.fields.keys() {
        keys.insert(k.clone());
    }
    for k in after.fields.keys() {
        keys.insert(k.clone());
    }
    keys.into_iter()
        .filter(|k| {
            let bv = before.fields.get(k).map(|e| &e.value);
            let av = after.fields.get(k).map(|e| &e.value);
            bv != av
        })
        .collect()
}
