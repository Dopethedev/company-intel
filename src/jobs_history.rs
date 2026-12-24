use crate::diff::{
    AlignmentKind, compare_accepted_ids, compute_sqlite_alignment, extract_accepted_ids,
    load_run_meta_tx, same_input_proven, scoped_id_of,
};
use crate::error::Result;
use crate::model::{IntelRecord, JobBoardOutcome, JobBoardSummary};
use crate::security::encode_row_key;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobPostingDelta {
    pub newly_observed: Vec<String>,
    pub still_open: Vec<String>,
    pub changed: Vec<String>,
    pub no_longer_listed: Vec<String>,
    pub status: String,
    pub note: String,
}

/// Compare two dated snapshots of the SAME owned job board keyed by `(provider, board_token, posting_id)`.
/// Hard safeguard: if either snapshot is partial, unavailable, not_found, lower-bound, or unowned,
/// NEVER emit `no_longer_listed` (prevents false hiring collapse alerts!).
pub fn compare_job_snapshots(old: &JobBoardSummary, new: &JobBoardSummary) -> JobPostingDelta {
    if old.provider != new.provider || old.board_token != new.board_token {
        return JobPostingDelta {
            newly_observed: Vec::new(),
            still_open: Vec::new(),
            changed: Vec::new(),
            no_longer_listed: Vec::new(),
            status: "mismatched_board".to_string(),
            note: "snapshots refer to different provider/board_token pairs".to_string(),
        };
    }

    let old_complete = old.ownership_verified
        && old.partial_reason.is_none()
        && old
            .diagnostics
            .as_ref()
            .is_none_or(|d| d.rejected_count == 0 && d.conflicting_id_count == 0)
        && matches!(
            old.outcome,
            JobBoardOutcome::ListingsObserved | JobBoardOutcome::ZeroObserved
        );
    let new_complete = new.ownership_verified
        && new.partial_reason.is_none()
        && new
            .diagnostics
            .as_ref()
            .is_none_or(|d| d.rejected_count == 0 && d.conflicting_id_count == 0)
        && matches!(
            new.outcome,
            JobBoardOutcome::ListingsObserved | JobBoardOutcome::ZeroObserved
        );

    if !old_complete || !new_complete {
        return JobPostingDelta {
            newly_observed: Vec::new(),
            still_open: Vec::new(),
            changed: Vec::new(),
            no_longer_listed: Vec::new(),
            status: "unavailable".to_string(),
            note: "one or both snapshots are incomplete, unavailable, or lack verified board ownership; removed postings are withheld to avoid false hiring-collapse signals.".to_string(),
        };
    }

    let index = |s: &JobBoardSummary| -> BTreeMap<String, (String, Option<String>, String)> {
        let mut map = BTreeMap::new();
        for p in &s.postings {
            let key = format!(
                "{}::{}::{}",
                s.provider.as_str(),
                s.board_token,
                p.posting_id
            );
            map.insert(
                key,
                (p.title.clone(), p.location.clone(), p.public_url.clone()),
            );
        }
        map
    };
    let old_map = index(old);
    let new_map = index(new);

    let mut newly_observed = Vec::new();
    let mut still_open = Vec::new();
    let mut changed = Vec::new();
    let mut no_longer_listed = Vec::new();

    for (k, nv) in &new_map {
        match old_map.get(k) {
            None => newly_observed.push(k.clone()),
            Some(ov) if ov == nv => still_open.push(k.clone()),
            Some(_) => changed.push(k.clone()),
        }
    }
    for k in old_map.keys() {
        if !new_map.contains_key(k) {
            no_longer_listed.push(k.clone());
        }
    }

    let note = if !old_map.is_empty()
        && new_map.is_empty()
        && new.outcome == JobBoardOutcome::ZeroObserved
    {
        "Confirmed owned board dropped to 0 observed listings; absence does NOT prove completed hires.".to_string()
    } else {
        "A listing no longer appearing does NOT prove a completed hire.".to_string()
    };

    JobPostingDelta {
        newly_observed,
        still_open,
        changed,
        no_longer_listed,
        status: "compared".to_string(),
        note,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub event_date: String,
    /// `"regulatory_filing"`, `"incorporation"`, or `"company_announcement"`.
    pub event_kind: String,
    pub publisher: String,
    pub headline: String,
    pub reference_url: String,
    pub subject_id: String,
    pub observed_at: String,
    pub attribution_note: String,
    #[serde(default)]
    pub synthetic_demo: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_tags: Vec<String>,
}

fn parse_strict_iso_date(raw: &str) -> Option<chrono::NaiveDate> {
    let s = raw.trim();
    if s.len() != 10 {
        return None;
    }
    let d = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    if d.format("%Y-%m-%d").to_string() == s {
        Some(d)
    } else {
        None
    }
}

/// Strictly parse UK Companies House `DD/MM/YYYY` dates (never guesses US `MM/DD/YYYY`!).
pub fn parse_uk_dmy_date(raw: &str) -> Option<chrono::NaiveDate> {
    let s = raw.trim();
    let mut parts = s.split('/');
    let day_s = parts.next()?;
    let month_s = parts.next()?;
    let year_s = parts.next()?;
    if parts.next().is_some()
        || day_s.len() != 2
        || month_s.len() != 2
        || year_s.len() != 4
        || !day_s.bytes().all(|b| b.is_ascii_digit())
        || !month_s.bytes().all(|b| b.is_ascii_digit())
        || !year_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let d: u32 = day_s.parse().ok()?;
    let m: u32 = month_s.parse().ok()?;
    let y: i32 = year_s.parse().ok()?;
    chrono::NaiveDate::from_ymd_opt(y, m, d)
}

fn collect_origin_tags(
    rec: &IntelRecord,
    replay_configured: Option<bool>,
    sample_configured: Option<bool>,
    dataset_namespace: Option<&str>,
) -> (bool, Vec<String>) {
    let mut tags = BTreeSet::new();
    let mut synthetic = rec.synthetic_demo;
    if replay_configured == Some(true)
        || rec
            .fields
            .values()
            .any(|e| e.retrieval_mode == crate::model::RetrievalMode::OfflineReplay)
        || rec
            .sources
            .iter()
            .any(|s| s.retrieval_mode == Some(crate::model::RetrievalMode::OfflineReplay))
    {
        tags.insert("offline_replay".to_string());
        synthetic = true;
    }
    if sample_configured == Some(true)
        || dataset_namespace == Some("sample")
        || rec
            .fields
            .values()
            .any(|e| e.retrieval_mode == crate::model::RetrievalMode::FixtureSynthetic)
        || rec
            .sources
            .iter()
            .any(|s| s.retrieval_mode == Some(crate::model::RetrievalMode::FixtureSynthetic))
    {
        tags.insert("sample_fixture".to_string());
        synthetic = true;
    }
    if synthetic && tags.is_empty() {
        tags.insert("synthetic_demo".to_string());
    }
    (synthetic, tags.into_iter().collect())
}

/// Normalize a URL for repeat deduplication per RFC 3986:
/// lowercase scheme and host, strip default ports, preserve path/query/fragment case verbatim!
pub fn normalize_event_url(raw: &str) -> String {
    let trimmed = raw.trim();
    match url::Url::parse(trimmed) {
        Ok(u) => {
            // `url::Url` lowercases scheme/host and omits default ports while keeping path/query/fragment case!
            u.to_string()
        }
        Err(_) => trimmed.to_string(),
    }
}

/// Merge supported filings and linked first-party announcements into a dated, deduplicated timeline.
/// Copies no full article text, invents no sentiment, preserves case-sensitive URL paths,
/// and rejects events belonging to another company.
pub fn build_event_timeline(
    expected_subject_id: &str,
    candidates: Vec<TimelineEvent>,
) -> Vec<TimelineEvent> {
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for ev in candidates {
        if ev.subject_id != expected_subject_id {
            continue;
        }
        let dedup_key = (
            ev.event_kind.clone(),
            normalize_event_url(&ev.reference_url),
            ev.event_date.clone(),
        );
        if seen.insert(dedup_key) {
            out.push(ev);
        }
    }
    out.sort_by(|a, b| {
        b.event_date
            .cmp(&a.event_date)
            .then_with(|| a.event_kind.cmp(&b.event_kind))
            .then_with(|| a.reference_url.cmp(&b.reference_url))
    });
    out
}

pub struct ExtractedTimeline {
    pub subject_id: Option<String>,
    pub events: Vec<TimelineEvent>,
    pub note: String,
    pub synthetic_demo: bool,
    pub origin_tags: Vec<String>,
    pub limited_coverage: bool,
}

/// Extract dated, attributed timeline events strictly from a confirmed `IntelRecord`'s
/// local evidence (never fabricates history where only the latest filing exists).
pub fn extract_record_timeline(rec: &IntelRecord) -> (Option<String>, Vec<TimelineEvent>, String) {
    let t = extract_record_timeline_with_origin(rec, None, None, None);
    (t.subject_id, t.events, t.note)
}

pub fn extract_record_timeline_with_origin(
    rec: &IntelRecord,
    replay_configured: Option<bool>,
    sample_configured: Option<bool>,
    dataset_namespace: Option<&str>,
) -> ExtractedTimeline {
    let (synthetic_demo, origin_tags) =
        collect_origin_tags(rec, replay_configured, sample_configured, dataset_namespace);

    if !rec.identity_state.is_accepted() {
        return ExtractedTimeline {
            subject_id: None,
            events: Vec::new(),
            note: "Identity not accepted; timeline events are withheld.".to_string(),
            synthetic_demo,
            origin_tags,
            limited_coverage: false,
        };
    }
    let subject_id = crate::diff::scoped_id_of(rec).or_else(|| {
        let ids = extract_accepted_ids(rec);
        ids.primary_display()
    });
    let Some(sid) = subject_id else {
        return ExtractedTimeline {
            subject_id: None,
            events: Vec::new(),
            note: "No authoritative scoped identifier available for timeline attribution."
                .to_string(),
            synthetic_demo,
            origin_tags,
            limited_coverage: false,
        };
    };

    let mut raw = Vec::new();
    let mut skipped_dates = 0usize;
    let mut limited_coverage = false;

    // 1. Attributed SEC latest filing (only when CIK is accepted AND date is a valid calendar date).
    if let (Some(cik_ev), Some(filing_ev)) =
        (rec.fields.get("cik"), rec.fields.get("latest_filing"))
    {
        if let Some(cik) = cik_ev.value.as_str() {
            let form = filing_ev
                .value
                .get("form")
                .and_then(|v| v.as_str())
                .unwrap_or("filing");
            let date_raw = filing_ev
                .value
                .get("filing_date")
                .and_then(|v| v.as_str())
                .or(filing_ev.effective_date.as_deref())
                .unwrap_or("");
            let url = filing_ev
                .value
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or(&filing_ev.record_ref);
            if !date_raw.is_empty() && !url.is_empty() {
                if let Some(d) = parse_strict_iso_date(date_raw) {
                    limited_coverage = true;
                    raw.push(TimelineEvent {
                        event_date: d.format("%Y-%m-%d").to_string(),
                        event_kind: "regulatory_filing".to_string(),
                        publisher: "SEC EDGAR".to_string(),
                        headline: format!("Form {form} (CIK {cik})"),
                        reference_url: url.to_string(),
                        subject_id: sid.clone(),
                        observed_at: filing_ev.observed_at.to_rfc3339(),
                        attribution_note: "Limited coverage: latest filing reference present in local record only; not full filing history.".to_string(),
                        synthetic_demo,
                        origin_tags: origin_tags.clone(),
                    });
                } else {
                    skipped_dates += 1;
                }
            }
        }
    }

    // 2. Dated incorporation date if present as an authoritative registry fact.
    // Normalize UK DD/MM/YYYY ONLY for Companies House; never guess locale for unknown sources.
    if let Some(inc_ev) = rec.fields.get("incorporation_date") {
        if let Some(raw_date) = inc_ev
            .value
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parsed = if let Some(d) = parse_strict_iso_date(raw_date) {
                Some((d, false))
            } else if inc_ev.source_name == "companies-house-basic" {
                parse_uk_dmy_date(raw_date).map(|d| (d, true))
            } else {
                None
            };
            if let Some((d, was_uk_dmy)) = parsed {
                let iso = d.format("%Y-%m-%d").to_string();
                let attr_note = if was_uk_dmy {
                    format!(
                        "Authoritative registry date normalized from UK Companies House DD/MM/YYYY (raw source value: '{raw_date}')."
                    )
                } else {
                    "Authoritative registry incorporation date from local evidence.".to_string()
                };
                raw.push(TimelineEvent {
                    event_date: iso,
                    event_kind: "incorporation".to_string(),
                    publisher: inc_ev.source_name.clone(),
                    headline: "Entity incorporation recorded".to_string(),
                    reference_url: inc_ev.record_ref.clone(),
                    subject_id: sid.clone(),
                    observed_at: inc_ev.observed_at.to_rfc3339(),
                    attribution_note: attr_note,
                    synthetic_demo,
                    origin_tags: origin_tags.clone(),
                });
            } else {
                skipped_dates += 1;
            }
        }
    }

    let events = build_event_timeline(&sid, raw);
    let mut note = if events.is_empty() {
        "No valid dated filings or incorporation events present in this local record.".to_string()
    } else if limited_coverage {
        "Limited coverage: built strictly from latest-filing/registry evidence already stored in this local record; full historical archives are not fabricated.".to_string()
    } else {
        "Built strictly from attributed observations already stored in this local record; full historical archives are not fabricated.".to_string()
    };
    if skipped_dates > 0 {
        note.push_str(&format!(
            " ({skipped_dates} invalid or locale-ambiguous date(s) withheld)"
        ));
    }
    ExtractedTimeline {
        subject_id: Some(sid),
        events,
        note,
        synthetic_demo,
        origin_tags,
        limited_coverage,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardHistoryComparison {
    pub provider: String,
    pub board_token: String,
    pub old_outcome: Option<String>,
    pub new_outcome: Option<String>,
    pub old_ownership_verified: Option<bool>,
    pub new_ownership_verified: Option<bool>,
    pub delta: JobPostingDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowJobsHistoryReport {
    pub old_run_id: String,
    pub new_run_id: String,
    pub row_id: String,
    pub row_key: String,
    pub status: String,
    pub identity_relation: Option<String>,
    pub old_scoped_id: Option<String>,
    pub new_scoped_id: Option<String>,
    pub boards: Vec<BoardHistoryComparison>,
    pub warnings: Vec<String>,
    pub note: String,
}

/// Compare job-board snapshots across two saved SQLite runs for one aligned row.
/// Reuses `diff.rs` alignment & accepted-ID primitives and refuses to compare across
/// paused/incomplete rows, uncertain alignment, unconfirmed identities, or switched companies.
pub fn compare_runs_jobs_history(
    store: &Store,
    old_run_id: &str,
    new_run_id: &str,
    row_id: &str,
) -> Result<RowJobsHistoryReport> {
    let rk = encode_row_key(row_id);
    let (old_meta, new_meta, old_align, new_align, old_row, new_row) = store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let om = load_run_meta_tx(&tx, old_run_id)?;
        let nm = load_run_meta_tx(&tx, new_run_id)?;
        let oa =
            compute_sqlite_alignment(&tx, old_run_id, om.mapping_known, om.mapping_col.as_deref())?;
        let na =
            compute_sqlite_alignment(&tx, new_run_id, nm.mapping_known, nm.mapping_col.as_deref())?;
        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(old_run_id),
        )?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(new_run_id),
        )?;
        let old_r = crate::store::row_validator::load_validated_row_by_id_conn(
            &tx, table_kind, old_run_id, row_id,
        )?
        .map(|v| {
            let rj = if v.row.status == "done" {
                v.raw_record_json
            } else {
                None
            };
            (v.row.row_index, v.row.status, rj)
        });
        let new_r = crate::store::row_validator::load_validated_row_by_id_conn(
            &tx, table_kind, new_run_id, row_id,
        )?
        .map(|v| {
            let rj = if v.row.status == "done" {
                v.raw_record_json
            } else {
                None
            };
            (v.row.row_index, v.row.status, rj)
        });
        tx.commit()?;
        Ok((
            om,
            nm,
            oa.kind_for(row_id),
            na.kind_for(row_id),
            old_r,
            new_r,
        ))
    })?;

    let mut warnings = Vec::new();
    if old_meta.replay_configured == Some(true)
        || new_meta.replay_configured == Some(true)
        || old_meta.sample_configured == Some(true)
        || new_meta.sample_configured == Some(true)
    {
        warnings.push(
            "one or both runs use synthetic/replay/sample data — not live production data."
                .to_string(),
        );
    }
    if old_meta.dataset_namespace != new_meta.dataset_namespace {
        warnings.push(format!(
            "dataset namespaces differ ({:?} vs {:?})",
            old_meta.dataset_namespace, new_meta.dataset_namespace
        ));
    }

    let make_empty = |status: &str,
                      rel: Option<String>,
                      old_sid: Option<String>,
                      new_sid: Option<String>,
                      note: String,
                      warnings: Vec<String>| RowJobsHistoryReport {
        old_run_id: old_run_id.to_string(),
        new_run_id: new_run_id.to_string(),
        row_id: row_id.to_string(),
        row_key: rk.clone(),
        status: status.to_string(),
        identity_relation: rel,
        old_scoped_id: old_sid,
        new_scoped_id: new_sid,
        boards: Vec::new(),
        warnings,
        note,
    };

    let (Some((oi, os, oj)), Some((ni, ns, nj))) = (old_row, new_row) else {
        return Ok(make_empty(
            "missing_row",
            None,
            None,
            None,
            "row is missing in one or both runs; job history cannot be compared.".to_string(),
            warnings,
        ));
    };

    if os != "done" || ns != "done" {
        return Ok(make_empty(
            "incomplete",
            None,
            None,
            None,
            format!(
                "one or both rows are unfinished (old={os}, new={ns}); provisional data withheld."
            ),
            warnings,
        ));
    }

    let same_inp = same_input_proven(&old_meta, &new_meta, Some(oi), Some(ni), row_id, row_id);
    if !same_inp
        && (old_align != AlignmentKind::ExplicitUnique
            || new_align != AlignmentKind::ExplicitUnique)
    {
        return Ok(make_empty(
            "alignment_uncertain",
            None,
            None,
            None,
            format!(
                "row alignment is uncertain across changed inputs ({} vs {}); refusing to compare boards.",
                old_align.as_str(),
                new_align.as_str()
            ),
            warnings,
        ));
    }

    let (Some(old_json), Some(new_json)) = (oj, nj) else {
        return Ok(make_empty(
            "insufficient_evidence",
            None,
            None,
            None,
            "missing stored record JSON on one or both sides.".to_string(),
            warnings,
        ));
    };
    let old_rec: IntelRecord = serde_json::from_str(&old_json)?;
    let new_rec: IntelRecord = serde_json::from_str(&new_json)?;

    if !old_rec.identity_state.is_accepted() || !new_rec.identity_state.is_accepted() {
        return Ok(make_empty(
            "identity_not_confirmed",
            None,
            None,
            None,
            "both snapshots must have confirmed accepted legal identities before comparing job history.".to_string(),
            warnings,
        ));
    }

    let old_ids = extract_accepted_ids(&old_rec);
    let new_ids = extract_accepted_ids(&new_rec);
    let old_sid = scoped_id_of(&old_rec).or_else(|| old_ids.primary_display());
    let new_sid = scoped_id_of(&new_rec).or_else(|| new_ids.primary_display());
    let (rel, _) = compare_accepted_ids(&old_ids, &new_ids);
    if matches!(rel, "different" | "conflict") {
        return Ok(make_empty(
            "identity_changed",
            Some(rel.to_string()),
            old_sid,
            new_sid,
            "accepted legal identity changed between runs; the new company cannot inherit prior job observations.".to_string(),
            warnings,
        ));
    }
    if rel != "same" {
        return Ok(make_empty(
            "identity_unlinked",
            Some(rel.to_string()),
            old_sid,
            new_sid,
            "accepted identifiers lack an authoritative bridge proving the same entity; job history withheld.".to_string(),
            warnings,
        ));
    }

    let mut old_boards: BTreeMap<(String, String), &JobBoardSummary> = BTreeMap::new();
    for b in &old_rec.job_boards {
        old_boards.insert((b.provider.as_str().to_string(), b.board_token.clone()), b);
    }
    let mut new_boards: BTreeMap<(String, String), &JobBoardSummary> = BTreeMap::new();
    for b in &new_rec.job_boards {
        new_boards.insert((b.provider.as_str().to_string(), b.board_token.clone()), b);
    }

    let mut keys: BTreeSet<(String, String)> = BTreeSet::new();
    keys.extend(old_boards.keys().cloned());
    keys.extend(new_boards.keys().cloned());

    let mut boards = Vec::new();
    for (prov, tok) in keys {
        match (
            old_boards.get(&(prov.clone(), tok.clone())),
            new_boards.get(&(prov.clone(), tok.clone())),
        ) {
            (Some(ob), Some(nb)) => {
                let delta = compare_job_snapshots(ob, nb);
                boards.push(BoardHistoryComparison {
                    provider: prov,
                    board_token: tok,
                    old_outcome: Some(format!("{:?}", ob.outcome)),
                    new_outcome: Some(format!("{:?}", nb.outcome)),
                    old_ownership_verified: Some(ob.ownership_verified),
                    new_ownership_verified: Some(nb.ownership_verified),
                    delta,
                });
            }
            (Some(ob), None) => {
                boards.push(BoardHistoryComparison {
                    provider: prov,
                    board_token: tok,
                    old_outcome: Some(format!("{:?}", ob.outcome)),
                    new_outcome: None,
                    old_ownership_verified: Some(ob.ownership_verified),
                    new_ownership_verified: None,
                    delta: JobPostingDelta {
                        newly_observed: Vec::new(),
                        still_open: Vec::new(),
                        changed: Vec::new(),
                        no_longer_listed: Vec::new(),
                        status: "removed_board".to_string(),
                        note: "board not observed in the newer run; individual postings are not marked removed without a complete owned snapshot.".to_string(),
                    },
                });
            }
            (None, Some(nb)) => {
                boards.push(BoardHistoryComparison {
                    provider: prov,
                    board_token: tok,
                    old_outcome: None,
                    new_outcome: Some(format!("{:?}", nb.outcome)),
                    old_ownership_verified: None,
                    new_ownership_verified: Some(nb.ownership_verified),
                    delta: JobPostingDelta {
                        newly_observed: Vec::new(),
                        still_open: Vec::new(),
                        changed: Vec::new(),
                        no_longer_listed: Vec::new(),
                        status: "added_board".to_string(),
                        note: "board newly observed in the newer run; no baseline exists for prior postings.".to_string(),
                    },
                });
            }
            (None, None) => {}
        }
    }

    let overall_status = if boards.is_empty() {
        "insufficient_evidence"
    } else if boards.iter().any(|b| b.delta.status == "compared") {
        "compared"
    } else {
        "insufficient_evidence"
    };

    Ok(RowJobsHistoryReport {
        old_run_id: old_run_id.to_string(),
        new_run_id: new_run_id.to_string(),
        row_id: row_id.to_string(),
        row_key: rk,
        status: overall_status.to_string(),
        identity_relation: Some(rel.to_string()),
        old_scoped_id: old_sid,
        new_scoped_id: new_sid,
        boards,
        warnings,
        note: "Job board comparisons never infer completed hires from removed listings."
            .to_string(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowTimelineReport {
    pub run_id: String,
    pub row_id: String,
    pub row_key: String,
    pub subject_id: Option<String>,
    pub events: Vec<TimelineEvent>,
    pub note: String,
    #[serde(default)]
    pub synthetic_demo: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub limited_coverage: bool,
}

pub fn build_run_row_timeline(
    store: &Store,
    run_id: &str,
    row_id: &str,
) -> Result<RowTimelineReport> {
    let meta = store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let m = load_run_meta_tx(&tx, run_id)?;
        tx.commit()?;
        Ok(m)
    })?;
    let row = store.get_row_by_id(run_id, row_id)?.ok_or_else(|| {
        crate::error::IntelError::NotFound(format!("row '{row_id}' not found in run '{run_id}'"))
    })?;
    let rk = encode_row_key(row_id);
    let mut base_tags = BTreeSet::new();
    let mut base_synth = false;
    if meta.replay_configured == Some(true) {
        base_tags.insert("offline_replay".to_string());
        base_synth = true;
    }
    if meta.sample_configured == Some(true) || meta.dataset_namespace.as_deref() == Some("sample") {
        base_tags.insert("sample_fixture".to_string());
        base_synth = true;
    }
    let make_warnings = |synth: bool, tags: &[String]| -> Vec<String> {
        if synth {
            vec![format!(
                "SYNTHETIC/DEMO DATA ({}): timeline originates from offline replay or sample fixture, not live production records.",
                tags.join(", ")
            )]
        } else {
            Vec::new()
        }
    };

    if row.status != "done" {
        let origin_tags: Vec<String> = base_tags.into_iter().collect();
        let warnings = make_warnings(base_synth, &origin_tags);
        return Ok(RowTimelineReport {
            run_id: run_id.to_string(),
            row_id: row_id.to_string(),
            row_key: rk,
            subject_id: None,
            events: Vec::new(),
            note: format!(
                "row is incomplete (status={}); timeline withheld.",
                row.status
            ),
            synthetic_demo: base_synth,
            origin_tags,
            warnings,
            limited_coverage: false,
        });
    }
    let Some(rec) = row.record else {
        let origin_tags: Vec<String> = base_tags.into_iter().collect();
        let warnings = make_warnings(base_synth, &origin_tags);
        return Ok(RowTimelineReport {
            run_id: run_id.to_string(),
            row_id: row_id.to_string(),
            row_key: rk,
            subject_id: None,
            events: Vec::new(),
            note: "missing stored record.".to_string(),
            synthetic_demo: base_synth,
            origin_tags,
            warnings,
            limited_coverage: false,
        });
    };
    let tl = extract_record_timeline_with_origin(
        &rec,
        meta.replay_configured,
        meta.sample_configured,
        meta.dataset_namespace.as_deref(),
    );
    let warnings = make_warnings(tl.synthetic_demo, &tl.origin_tags);
    Ok(RowTimelineReport {
        run_id: run_id.to_string(),
        row_id: row_id.to_string(),
        row_key: rk,
        subject_id: tl.subject_id,
        events: tl.events,
        note: tl.note,
        synthetic_demo: tl.synthetic_demo,
        origin_tags: tl.origin_tags,
        warnings,
        limited_coverage: tl.limited_coverage,
    })
}
