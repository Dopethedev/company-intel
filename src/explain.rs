use crate::error::{IntelError, Result};
use crate::model::{DeferredDiagnostics, Evidence, IntelRecord};
use crate::security::{decode_row_key, encode_row_key};
use crate::store::Store;
use crate::store::ledger::ReviewAuditEntry;
use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub enum RowSelector<'a> {
    /// Legacy selector: accepts either 1-based index or row_id, failing if both match different rows.
    Auto(&'a str),
    /// Exact canonical string `row_id` (never interpreted as a position).
    RowId(&'a str),
    /// Strict 1-based `row_index` (never interpreted as a `row_id`).
    RowIndex(u64),
    /// Canonical versioned `rk1:<hex>` machine key.
    RowKey(&'a str),
}

#[derive(Debug, Clone, Serialize)]
pub struct CellExplanation {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_index: Option<u64>,
    pub row_id: String,
    pub row_key: String,
    pub row_status: String,
    pub field: String,
    pub identity_state: String,
    pub retrieval_state: String,
    pub acceptance_rule: String,
    pub selected_value: Option<serde_json::Value>,
    pub selected_evidence: Option<Evidence>,
    pub competing_evidence: Vec<Evidence>,
    pub rejected_candidates: Vec<RejectedCandidateSummary>,
    pub conflicts: Vec<crate::model::ConflictDetail>,
    pub missing_information: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_field_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    pub review_history: Vec<ReviewAuditEntry>,
    pub decision_history_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_history_note: Option<String>,
    pub original_content_retained: bool,
    pub source_payload_included: bool,
    pub synthetic_demo: bool,
    pub offline_note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_comparison: Option<crate::model::SourceComparison>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RejectedCandidateSummary {
    pub candidate_id: String,
    pub display_name: String,
    pub score: i32,
    pub disqualifiers: Vec<String>,
    pub contributions: Vec<crate::model::ScoreContribution>,
}

/// Explain a disputed or populated cell completely offline from the durable ledger.
pub fn explain_cell(
    store: &Store,
    run_id: &str,
    row_selector: &str,
    field: &str,
) -> Result<CellExplanation> {
    explain_cell_selected(store, run_id, RowSelector::Auto(row_selector), field)
}

/// Explain a cell using an explicit or legacy row selector, refusing ambiguous lookups.
pub fn explain_cell_selected(
    store: &Store,
    run_id: &str,
    selector: RowSelector<'_>,
    field: &str,
) -> Result<CellExplanation> {
    if store.get_run(run_id)?.is_none() {
        return Err(IntelError::NotFound(format!("run '{run_id}' not found")));
    }
    let (stored, label) = match selector {
        RowSelector::RowId(rid) => (store.get_row_by_id(run_id, rid)?, format!("row_id '{rid}'")),
        RowSelector::RowIndex(idx) => {
            if idx == 0 {
                return Err(IntelError::InvalidInput(
                    "row_index is 1-based; 0 is invalid".to_string(),
                ));
            }
            (
                store.get_row_by_index(run_id, idx)?,
                format!("row_index {idx}"),
            )
        }
        RowSelector::RowKey(rk) => {
            let rid = decode_row_key(rk)?;
            (
                store.get_row_by_id(run_id, &rid)?,
                format!("row_key '{rk}' (row_id '{rid}')"),
            )
        }
        RowSelector::Auto(raw) => {
            let by_id = store.get_row_by_id(run_id, raw)?;
            let by_idx = if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
                raw.parse::<u64>()
                    .ok()
                    .filter(|&n| n >= 1 && n.to_string() == raw)
                    .map(|idx| store.get_row_by_index(run_id, idx))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            match (by_idx, by_id) {
                (Some(ri), Some(rid)) if ri.row_index != rid.row_index => {
                    return Err(IntelError::InvalidInput(format!(
                        "ambiguous --row '{raw}' in run '{run_id}': matches row_index={} (row_id='{}') AND row_id='{}' (row_index={}). Use --row-index {} or --row-id '{}' instead.",
                        ri.row_index,
                        ri.row_id,
                        rid.row_id,
                        rid.row_index,
                        ri.row_index,
                        rid.row_id
                    )));
                }
                (Some(ri), _) => (Some(ri), format!("row '{raw}'")),
                (None, Some(rid)) => (Some(rid), format!("row '{raw}'")),
                (None, None) => (None, format!("row '{raw}'")),
            }
        }
    };
    let Some(row) = stored else {
        return Err(IntelError::NotFound(format!(
            "{label} not found in run '{run_id}'"
        )));
    };
    if row.status != "done" {
        let diag = row
            .record
            .as_ref()
            .map(|r| crate::enrich::build_deferred_diagnostics(r, row.error_detail.as_deref()));
        let synth = row.record.as_ref().is_some_and(|r| r.synthetic_demo);
        return Ok(build_unfinished_explanation(
            run_id,
            Some(row.row_index),
            &row.row_id,
            &row.status,
            diag.as_ref(),
            field,
            synth,
            true,
            false,
        ));
    }
    let Some(rec) = row.record else {
        return Err(IntelError::NotFound(format!(
            "{label} in run '{run_id}' is marked done but has no stored record"
        )));
    };
    let history = store.review_history(run_id, &row.row_id)?;
    let mut exp = build_explanation(run_id, &row.row_id, &rec, field, history);
    exp.row_index = Some(row.row_index);
    Ok(exp)
}

/// Build an explanation for a `pending` or `deferred` row WITHOUT promoting provisional legal facts.
/// Used by both database-backed `intel explain` and portable `intel bundle explain`.
#[allow(clippy::too_many_arguments)]
pub fn build_unfinished_explanation(
    run_id: &str,
    row_index: Option<u64>,
    row_id: &str,
    row_status: &str,
    diag: Option<&DeferredDiagnostics>,
    field: &str,
    synthetic_demo: bool,
    originating_store_available: bool,
    portable_bundle: bool,
) -> CellExplanation {
    let pause_reason = diag.and_then(|d| d.pause_reason.clone());
    let synth = synthetic_demo || diag.is_some_and(|d| d.synthetic_demo);
    let safe_website_ev = if field == "website_title" && row_status == "deferred" {
        diag.and_then(|d| d.website_title_evidence.clone())
            .filter(|ev| ev.subject_kind == crate::model::SubjectKind::Website)
    } else {
        None
    };

    let resume_hint = if originating_store_available {
        format!(
            "Only the originating run state can resume this run: `intel enrich --resume {run_id}`."
        )
    } else {
        "This portable export is a read-only snapshot; only the sender's originating SQLite run state can resume this run.".to_string()
    };

    let base_next = if let Some(d) = diag {
        format!("{} {resume_hint}", d.next_step)
    } else if row_status == "pending" {
        format!("Row has not started yet because the run paused earlier. {resume_hint}")
    } else {
        format!("Row paused before finishing. {resume_hint}")
    };

    let (selected_value, selected_evidence, missing_field_reason, offline_note) = if let Some(ev) =
        safe_website_ev
    {
        (
            Some(ev.value.clone()),
            Some(ev),
            None,
            format!(
                "Independent completed website observation preserved; legal identity for this row remains '{row_status}'. {resume_hint}"
            ),
        )
    } else {
        let reason = if row_status == "pending" {
            "row_pending: row has not started yet; no lookup result or legal claim exists"
                .to_string()
        } else {
            let pr = pause_reason.as_deref().unwrap_or("paused");
            format!(
                "row_deferred: row paused before finishing ({pr}); provisional identity and legal claims are withheld until the run completes"
            )
        };
        let note = if portable_bundle {
            format!(
                "Portable snapshot does not include an active database or sender HTTP bodies. {resume_hint}"
            )
        } else {
            format!(
                "Raw checkpoint progress is retained locally for resume, but provisional claims are withheld. {resume_hint}"
            )
        };
        (None, None, Some(reason), note)
    };

    CellExplanation {
        run_id: run_id.to_string(),
        row_index,
        row_id: row_id.to_string(),
        row_key: encode_row_key(row_id),
        row_status: row_status.to_string(),
        field: field.to_string(),
        identity_state: row_status.to_string(),
        retrieval_state: "deferred".to_string(),
        acceptance_rule: format!("row_{row_status}"),
        selected_value,
        selected_evidence,
        competing_evidence: Vec::new(),
        rejected_candidates: Vec::new(),
        conflicts: Vec::new(),
        missing_information: if row_status == "done" {
            Some(base_next.clone())
        } else {
            None
        },
        missing_field_reason,
        pause_reason,
        next_step: Some(base_next),
        review_history: Vec::new(),
        decision_history_present: !portable_bundle,
        decision_history_note: if portable_bundle {
            Some(
                "Detailed review audit history is not stored inside unfinished portable envelopes."
                    .to_string(),
            )
        } else {
            None
        },
        original_content_retained: false,
        source_payload_included: false,
        synthetic_demo: synth,
        offline_note,
        source_comparison: None,
    }
}

pub fn build_explanation(
    run_id: &str,
    row_id: &str,
    rec: &IntelRecord,
    field: &str,
    review_history: Vec<ReviewAuditEntry>,
) -> CellExplanation {
    build_explanation_with_mode(run_id, row_id, rec, field, review_history, false)
}

pub fn build_explanation_portable(
    run_id: &str,
    row_index: Option<u64>,
    row_id: &str,
    rec: &IntelRecord,
    field: &str,
) -> CellExplanation {
    let mut exp = build_explanation_with_mode(run_id, row_id, rec, field, Vec::new(), true);
    exp.row_index = row_index;
    exp
}

fn build_explanation_with_mode(
    run_id: &str,
    row_id: &str,
    rec: &IntelRecord,
    field: &str,
    review_history: Vec<ReviewAuditEntry>,
    portable_bundle: bool,
) -> CellExplanation {
    let selected_ev = rec.fields.get(field).cloned();
    let competing = rec.competing_fields.get(field).cloned().unwrap_or_default();
    let rejected: Vec<RejectedCandidateSummary> = rec
        .candidates
        .iter()
        .filter(|c| rec.selected_candidate_id.as_deref() != Some(&c.candidate_id))
        .map(|c| RejectedCandidateSummary {
            candidate_id: c.candidate_id.clone(),
            display_name: c.display_name.clone(),
            score: c.score,
            disqualifiers: c.disqualifiers.clone(),
            contributions: c.contributions.clone(),
        })
        .collect();

    let retained = if portable_bundle {
        false
    } else {
        selected_ev
            .as_ref()
            .map(|e| e.content_retained)
            .unwrap_or(false)
    };
    let is_manual = rec.identity_state == crate::model::IdentityState::UserSelected;
    let decision_history_present = !portable_bundle || !review_history.is_empty();
    let decision_history_note = if portable_bundle && is_manual && review_history.is_empty() {
        Some(match rec.review_note.as_deref() {
            Some(note) => format!(
                "Manual selection recorded (acceptance_rule='{}', review_note='{note}'); full audit log remains in the sender's SQLite database and is not included in this portable bundle.",
                rec.acceptance_rule
            ),
            None => format!(
                "Manual selection recorded (acceptance_rule='{}'); full audit log remains in the sender's SQLite database and is not included in this portable bundle.",
                rec.acceptance_rule
            ),
        })
    } else if portable_bundle && !review_history.is_empty() {
        None
    } else if portable_bundle {
        Some("Portable bundle contains exported evidence records only; sender review audit logs are not included.".to_string())
    } else {
        None
    };

    let offline_note = if selected_ev.is_none() {
        if portable_bundle {
            "Field is withheld or absent in this portable snapshot; no sender payload or network access required."
                .to_string()
        } else {
            "Field is withheld or absent; no remote content required.".to_string()
        }
    } else if portable_bundle {
        let sender_retained = selected_ev.as_ref().is_some_and(|e| e.content_retained);
        if sender_retained {
            "Portable bundle stores the source reference and evidence metadata; the original HTTP body retained by the sender is NOT included in this package."
                .to_string()
        } else {
            "Portable bundle stores the source reference and evidence metadata; no original HTTP body is included in this package."
                .to_string()
        }
    } else if retained {
        "Evidence metadata is durable; original remote payload was retained locally when fetched."
            .to_string()
    } else {
        "Evidence metadata is durable, but original remote payload is no longer retained locally."
            .to_string()
    };

    let missing_field_reason = if selected_ev.is_some() {
        None
    } else if !rec.identity_state.is_accepted() {
        Some(format!(
            "disputed_or_unaccepted_identity: row is '{}'; legal fields are withheld until resolved",
            rec.identity_state.as_str()
        ))
    } else if field == "open_postings"
        && rec.job_boards.iter().any(|jb| {
            !jb.ownership_verified && jb.outcome != crate::model::JobBoardOutcome::NoBoardLinked
        })
    {
        let reasons: Vec<String> = rec
            .job_boards
            .iter()
            .filter(|jb| {
                !jb.ownership_verified && jb.outcome != crate::model::JobBoardOutcome::NoBoardLinked
            })
            .map(|jb| {
                let reason = jb
                    .attribution_reason
                    .as_deref()
                    .or(jb.board_scope_note.as_deref())
                    .unwrap_or("unverified_ownership");
                format!("{}:{} ({reason})", jb.provider.as_str(), jb.board_token)
            })
            .collect();
        Some(format!(
            "unverified_ownership: job board link(s) withheld from open_postings — {}",
            reasons.join("; ")
        ))
    } else if rec.sources.iter().any(|s| {
        matches!(
            s.status.as_str(),
            "unavailable" | "budget_exhausted" | "disk_budget_exhausted"
        )
    }) {
        Some(
            "source_unavailable: one or more sources failed or paused during retrieval".to_string(),
        )
    } else if rec
        .sources
        .iter()
        .any(|s| s.status == "prerequisite_missing")
    {
        Some(
            "missing_prerequisite: a required local dataset or contact header was absent"
                .to_string(),
        )
    } else {
        Some("no_supporting_evidence: accepted sources did not supply this field".to_string())
    };

    let next_step = if selected_ev.is_none() {
        missing_field_reason.as_deref().map(|_| {
            if !rec.identity_state.is_accepted() {
                "Inspect candidates and resolve via `intel review` in the originating run state if independent evidence confirms an entity."
                    .to_string()
            } else {
                "Check missing_field_reason; empty values are never invented or treated as zero."
                    .to_string()
            }
        })
    } else {
        None
    };

    CellExplanation {
        run_id: run_id.to_string(),
        row_index: None,
        row_id: row_id.to_string(),
        row_key: encode_row_key(row_id),
        row_status: "done".to_string(),
        field: field.to_string(),
        identity_state: rec.identity_state.as_str().to_string(),
        retrieval_state: rec.retrieval_state.as_str().to_string(),
        acceptance_rule: rec.acceptance_rule.clone(),
        selected_value: selected_ev.as_ref().map(|e| e.value.clone()),
        selected_evidence: selected_ev,
        competing_evidence: competing,
        rejected_candidates: rejected,
        conflicts: rec.conflicts.clone(),
        missing_information: rec.missing_information.clone(),
        missing_field_reason,
        pause_reason: None,
        next_step,
        review_history,
        decision_history_present,
        decision_history_note,
        original_content_retained: retained,
        source_payload_included: false,
        synthetic_demo: rec.synthetic_demo,
        offline_note,
        source_comparison: Some(
            rec.source_comparison
                .clone()
                .unwrap_or_else(|| crate::resolver::build_source_comparison(rec)),
        ),
    }
}

pub fn render_explanation_human(exp: &CellExplanation) -> String {
    let mut out = String::new();
    if exp.synthetic_demo {
        out.push_str("[SYNTHETIC/SAMPLE FIXTURE — not live production data]\n");
    }
    let idx_label = exp
        .row_index
        .map(|i| format!("  row_index={i}"))
        .unwrap_or_default();
    out.push_str(&format!(
        "Explain  run={}  row={}{idx_label}  row_key={}  field={}\n",
        exp.run_id, exp.row_id, exp.row_key, exp.field
    ));
    out.push_str(&format!(
        "State    row_status={}  identity={}  retrieval={}  rule={}\n",
        exp.row_status, exp.identity_state, exp.retrieval_state, exp.acceptance_rule
    ));
    if let Some(pr) = &exp.pause_reason {
        out.push_str(&format!("Paused   reason={pr}\n"));
    }
    if let Some(ev) = &exp.selected_evidence {
        out.push_str(&format!(
            "Value    {}\nSource   {}  ref={}\nLocator  {}  observed={}  freshness={:?}\nReason   {}\n",
            crate::render::val_to_plain(&ev.value),
            ev.source_name,
            ev.record_ref,
            ev.locator,
            ev.observed_at.to_rfc3339(),
            ev.freshness,
            ev.selection_reason,
        ));
    } else {
        out.push_str("Value    (withheld / absent)\n");
    }
    if !exp.competing_evidence.is_empty() {
        out.push_str("Competing claims\n");
        for ce in &exp.competing_evidence {
            out.push_str(&format!(
                "  {} = {} (ref: {})\n",
                ce.source_name,
                crate::render::val_to_plain(&ce.value),
                ce.record_ref
            ));
        }
    }
    if !exp.rejected_candidates.is_empty() {
        out.push_str("Other / rejected candidates\n");
        for rc in &exp.rejected_candidates {
            out.push_str(&format!(
                "  {}  {}  {}/100\n",
                rc.candidate_id, rc.display_name, rc.score
            ));
        }
    }
    if let Some(missing) = &exp.missing_information {
        out.push_str(&format!("Missing  {missing}\n"));
    }
    if let Some(reason) = &exp.missing_field_reason {
        out.push_str(&format!("Why empty {reason}\n"));
    }
    if let Some(next) = &exp.next_step {
        out.push_str(&format!("Next     {next}\n"));
    }
    if !exp.review_history.is_empty() {
        out.push_str("Review history\n");
        for h in &exp.review_history {
            let rev = h
                .reverted_at
                .as_deref()
                .map(|t| format!(" [reverted at {t}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  #{} {} -> {:?} ({}){rev}\n",
                h.id, h.action, h.selected_candidate_id, h.applied_at
            ));
        }
    } else if let Some(note) = &exp.decision_history_note {
        out.push_str(&format!("History  {note}\n"));
    }
    if let Some(cmp) = &exp.source_comparison {
        out.push_str(&format!(
            "Summary  {}\n",
            crate::sources::site::sanitize_excerpt(&cmp.headline, 360)
        ));
        if !cmp.entity_link_basis.is_empty() {
            out.push_str(&format!(
                "Links    {} (sources: {})\n",
                cmp.entity_link_basis.join(", "),
                cmp.member_sources.join(" + ")
            ));
        }
        if !cmp.excluded_job_boards.is_empty() {
            out.push_str(&format!(
                "Excluded {}\n",
                cmp.excluded_job_boards.join("; ")
            ));
        }
    }
    out.push_str(&format!("Note     {}\n", exp.offline_note));
    out
}
