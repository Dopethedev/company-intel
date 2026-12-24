use crate::enrich::{DatasetPin, RunOptionsSnapshot};
use crate::error::{IntelError, Result};
use crate::model::{IdentityState, RetrievalMode};
use crate::normalize::{normalize_cik, normalize_ticker};
use crate::security::encode_row_key;
use crate::store::Store;
use crate::store::datasets::{get_dataset_conn, load_sec_ticker_map_conn};
use crate::store::ledger::all_rows_page_conn;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const LEDGER_PAGE_SIZE: usize = 128;
const MAX_FINDINGS: usize = 50;

#[derive(Debug, Clone, Serialize)]
pub struct TickerAuditFinding {
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    /// `"ticker_cik_mismatch"`, `"unverifiable_pin_unavailable"`, `"unverifiable_unfinished_row"`,
    /// `"unverifiable_ambiguous_mapping"`, `"unverifiable_provider_failure"`, `"unverifiable_malformed_ticker"`,
    /// or `"unverifiable_missing_evidence"`.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_ticker: Option<String>,
    pub expected_ciks: Vec<String>,
    pub observed_ciks: Vec<String>,
    pub observed_sources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_sha256: Option<String>,
    pub reason: String,
    pub next_action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TickerAuditReport {
    pub ok: bool,
    /// `"clean"`, `"no_ticker_rows"`, `"mismatch_detected"`, or `"inconclusive"`.
    pub status: String,
    pub run_id: String,
    pub checked_rows: u64,
    pub mismatched_rows: u64,
    pub unverifiable_rows: u64,
    pub skipped_other_route_rows: u64,
    pub manual_decision_rows: u64,
    pub dataset_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_effective_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_namespace: Option<String>,
    /// `"ok"`, `"not_pinned"`, `"missing"`, `"quarantined"`, `"namespace_mismatch"`, `"sha256_mismatch"`, or `"legacy_unpinned"`.
    pub pin_status: String,
    pub synthetic_demo: bool,
    pub origin_tags: Vec<String>,
    pub total_findings: u64,
    pub findings_truncated: bool,
    pub findings: Vec<TickerAuditFinding>,
    pub scope_note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

/// Strictly read-only audit of persisted ticker-driven rows in a saved run (including pre-fix runs).
/// Reads run metadata, dataset pin, exact pinned `sec-tickers` rows (NEVER the active snapshot),
/// review override state, and bounded keyset pages of `run_rows` (including compacted `v7` blobs)
/// in ONE consistent read transaction. Makes zero edits and zero network calls.
pub fn audit_run_tickers(store: &Store, run_id: &str) -> Result<TickerAuditReport> {
    if run_id.trim().is_empty() {
        return Err(IntelError::InvalidInput(
            "run_id cannot be empty or whitespace-only".to_string(),
        ));
    }

    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let meta = tx
            .query_row(
                "SELECT run_id, input_path, input_sha256, options_json,
                        schema_version, resolver_version, dataset_versions_json,
                        total_rows, completed_rows, verified_rows, review_rows,
                        conflict_rows, unresolved_rows, requests_used, max_requests,
                        status, output_version, created_at, updated_at,
                        dataset_namespace, dataset_pins_json
                 FROM runs WHERE run_id = ?1",
                params![run_id],
                |r| {
                    Ok((
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(19)?,
                        r.get::<_, Option<String>>(20)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

        let (options_json, meta_ds_ns, meta_pins_json) = meta;
        let snap: Option<RunOptionsSnapshot> = serde_json::from_str(&options_json).ok();
        let pins_map: Option<BTreeMap<String, DatasetPin>> = meta_pins_json
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .or_else(|| snap.as_ref().and_then(|s| s.dataset_pins.clone()));
        let sec_pin = pins_map.as_ref().and_then(|m| m.get("sec-tickers"));

        let mut origin_set: BTreeSet<String> = BTreeSet::new();
        let mut synthetic_demo = false;
        if snap.as_ref().is_some_and(|s| s.is_synthetic) {
            synthetic_demo = true;
            origin_set.insert("offline_replay".to_string());
        }
        if meta_ds_ns.as_deref() == Some("sample")
            || sec_pin.is_some_and(|p| {
                p.namespace == "sample" || p.origin_kind == "known_sample_fixture"
            })
        {
            synthetic_demo = true;
            origin_set.insert("sample_fixture".to_string());
        }

        let mut dataset_version = sec_pin.map(|p| p.version.clone());
        let mut dataset_sha256 = sec_pin.and_then(|p| p.sha256.clone());
        let mut dataset_namespace = sec_pin
            .map(|p| p.namespace.clone())
            .or_else(|| meta_ds_ns.clone());
        let mut dataset_effective_date: Option<String> = None;

        // Reconstruct exact pinned mapping ONLY (never query `is_active = 1`).
        let (pin_status, ticker_map, pin_detail) = match (&pins_map, sec_pin) {
            (None, _) => (
                "legacy_unpinned".to_string(),
                None,
                "run has no persisted dataset_pins metadata; historical ticker mapping cannot be reconstructed safely".to_string(),
            ),
            (Some(_), None) => (
                "not_pinned".to_string(),
                None,
                "no sec-tickers dataset was pinned when this run started".to_string(),
            ),
            (Some(_), Some(pin)) => match get_dataset_conn(&tx, "sec-tickers", &pin.version)? {
                None => (
                    "missing".to_string(),
                    None,
                    format!(
                        "pinned dataset sec-tickers@{} is no longer present in SQLite; cannot verify historical expectations",
                        pin.version
                    ),
                ),
                Some(ds) => {
                    dataset_effective_date = ds.effective_date.clone();
                    if dataset_sha256.is_none() {
                        dataset_sha256 = ds.sha256.clone();
                    }
                    if ds.origin_kind == "known_sample_fixture"
                        || ds.dataset_namespace == "sample"
                    {
                        synthetic_demo = true;
                        origin_set.insert("sample_fixture".to_string());
                    }
                    if ds.quarantined {
                        (
                            "quarantined".to_string(),
                            None,
                            format!("pinned dataset sec-tickers@{} is quarantined", pin.version),
                        )
                    } else if ds.dataset_namespace != pin.namespace {
                        (
                            "namespace_mismatch".to_string(),
                            None,
                            format!(
                                "pinned dataset sec-tickers@{} namespace mismatch (pinned={}, stored={})",
                                pin.version, pin.namespace, ds.dataset_namespace
                            ),
                        )
                    } else if let Some(ref exp_sha) = pin.sha256 {
                        if ds.sha256.as_deref() != Some(exp_sha.as_str()) {
                            (
                                "sha256_mismatch".to_string(),
                                None,
                                format!(
                                    "pinned dataset sec-tickers@{} sha256 mismatch (pinned={exp_sha}, stored={:?})",
                                    pin.version, ds.sha256
                                ),
                            )
                        } else {
                            let map = load_sec_ticker_map_conn(&tx, &pin.version)?;
                            (
                                "ok".to_string(),
                                Some(map),
                                format!(
                                    "reconstructed pinned sec-tickers@{} (sha256={exp_sha})",
                                    pin.version
                                ),
                            )
                        }
                    } else {
                        let map = load_sec_ticker_map_conn(&tx, &pin.version)?;
                        (
                            "ok".to_string(),
                            Some(map),
                            format!("reconstructed pinned sec-tickers@{}", pin.version),
                        )
                    }
                }
            },
        };

        // Active manual decisions keyed by row_id (read once; bounded to reviewed rows).
        let mut manual_rows: BTreeSet<String> = BTreeSet::new();
        {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT row_id FROM review_decisions WHERE run_id = ?1 AND reverted_at IS NULL",
            )?;
            let iter = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
            for item in iter {
                manual_rows.insert(item?);
            }
        }

        let mut checked_rows = 0u64;
        let mut mismatched_rows = 0u64;
        let mut unverifiable_rows = 0u64;
        let mut skipped_other_route_rows = 0u64;
        let mut manual_decision_rows = 0u64;
        let mut total_findings = 0u64;
        let mut findings = Vec::new();
        let mut saw_any_ticker_row = false;

        let mut push_finding = |f: TickerAuditFinding| {
            total_findings += 1;
            if findings.len() < MAX_FINDINGS {
                findings.push(f);
            }
        };

        let rerun_advice = "Do not rewrite this historical run. Start a separate reviewed rerun (`intel enrich ...`) against the intended sec-tickers snapshot and compare results with `intel runs diff`.";

        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(run_id),
        )?;

        let mut cursor = 0u64;
        loop {
            let page = all_rows_page_conn(&tx, run_id, cursor, LEDGER_PAGE_SIZE)?;
            if page.is_empty() {
                break;
            }
            for row in page {
                cursor = row.row_index;
                let Some(ticker_raw) = row
                    .input
                    .ticker
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                saw_any_ticker_row = true;
                let row_key = encode_row_key(&row.row_id);

                // Never reveal deferred/pending candidates or claim mismatch on unfinished rows!
                if row.status != "done" {
                    unverifiable_rows += 1;
                    push_finding(TickerAuditFinding {
                        row_index: row.row_index,
                        row_id: row.row_id,
                        row_key,
                        kind: "unverifiable_unfinished_row".to_string(),
                        normalized_ticker: normalize_ticker(ticker_raw),
                        expected_ciks: Vec::new(),
                        observed_ciks: Vec::new(),
                        observed_sources: Vec::new(),
                        dataset_version: dataset_version.clone(),
                        dataset_sha256: dataset_sha256.clone(),
                        reason: format!(
                            "Row is '{}' (not completed); candidate data is intentionally withheld and cannot be audited yet.",
                            row.status
                        ),
                        next_action: format!(
                            "Resume this run if intended (`intel enrich --resume {run_id}`), or start a fresh run with the fixed binary."
                        ),
                    });
                    continue;
                }

                // Distinguish explicit CIK / LEI / registry+number / domain discovery routes from ticker-only lookups.
                let has_explicit_id = row.input.cik.is_some()
                    || row.input.lei.is_some()
                    || (row.input.registry.is_some() && row.input.number.is_some())
                    || row.input.domain.is_some();
                if has_explicit_id {
                    skipped_other_route_rows += 1;
                    continue;
                }

                let Some(rec) = row.record else {
                    unverifiable_rows += 1;
                    push_finding(TickerAuditFinding {
                        row_index: row.row_index,
                        row_id: row.row_id,
                        row_key,
                        kind: "unverifiable_missing_evidence".to_string(),
                        normalized_ticker: normalize_ticker(ticker_raw),
                        expected_ciks: Vec::new(),
                        observed_ciks: Vec::new(),
                        observed_sources: Vec::new(),
                        dataset_version: dataset_version.clone(),
                        dataset_sha256: dataset_sha256.clone(),
                        reason: "Completed row has no persisted evidence record.".to_string(),
                        next_action: rerun_advice.to_string(),
                    });
                    continue;
                };

                if rec.synthetic_demo {
                    synthetic_demo = true;
                }
                for sr in &rec.sources {
                    match sr.retrieval_mode {
                        Some(RetrievalMode::FixtureSynthetic) => {
                            synthetic_demo = true;
                            origin_set.insert("sample_fixture".to_string());
                        }
                        Some(RetrievalMode::OfflineReplay) => {
                            synthetic_demo = true;
                            origin_set.insert("offline_replay".to_string());
                        }
                        Some(RetrievalMode::LocalDataset) => {
                            origin_set.insert("local_dataset".to_string());
                        }
                        Some(
                            RetrievalMode::Live
                            | RetrievalMode::CacheFresh
                            | RetrievalMode::CacheStale,
                        ) => {
                            origin_set.insert("live_or_cached".to_string());
                        }
                        _ => {}
                    }
                }

                // Never treat a human review decision/rejection as a ticker drift mismatch.
                if rec.identity_state == IdentityState::UserSelected
                    || manual_rows.contains(&row.row_id)
                {
                    manual_decision_rows += 1;
                    continue;
                }

                let Some(norm_tk) = normalize_ticker(ticker_raw) else {
                    unverifiable_rows += 1;
                    push_finding(TickerAuditFinding {
                        row_index: row.row_index,
                        row_id: row.row_id,
                        row_key,
                        kind: "unverifiable_malformed_ticker".to_string(),
                        normalized_ticker: None,
                        expected_ciks: Vec::new(),
                        observed_ciks: Vec::new(),
                        observed_sources: Vec::new(),
                        dataset_version: dataset_version.clone(),
                        dataset_sha256: dataset_sha256.clone(),
                        reason: "Stored ticker input failed symbol normalization; cannot verify against sec-tickers."
                            .to_string(),
                        next_action: "Correct the ticker or supply an explicit CIK in a new run."
                            .to_string(),
                    });
                    continue;
                };

                let Some(ref tmap) = ticker_map else {
                    unverifiable_rows += 1;
                    push_finding(TickerAuditFinding {
                        row_index: row.row_index,
                        row_id: row.row_id,
                        row_key,
                        kind: "unverifiable_pin_unavailable".to_string(),
                        normalized_ticker: Some(norm_tk),
                        expected_ciks: Vec::new(),
                        observed_ciks: Vec::new(),
                        observed_sources: Vec::new(),
                        dataset_version: dataset_version.clone(),
                        dataset_sha256: dataset_sha256.clone(),
                        reason: pin_detail.clone(),
                        next_action:
                            "Restore the archived sec-tickers snapshot matching the recorded SHA-256, or inspect manually."
                                .to_string(),
                    });
                    continue;
                };

                // Collect observed SEC candidates (sorted distinct normalized CIKs).
                let mut observed_ciks_set: BTreeSet<String> = BTreeSet::new();
                let mut observed_sources_set: BTreeSet<String> = BTreeSet::new();
                for cand in &rec.candidates {
                    let is_sec = cand.source_name == "sec-edgar"
                        || cand.member_sources.iter().any(|s| s == "sec-edgar");
                    if is_sec {
                        if let Some(cik) = cand.cik.as_deref().and_then(normalize_cik) {
                            observed_ciks_set.insert(cik);
                            observed_sources_set.insert("sec-edgar".to_string());
                        }
                    }
                }
                let observed_ciks: Vec<String> = observed_ciks_set.into_iter().collect();
                let observed_sources: Vec<String> = observed_sources_set.into_iter().collect();

                let expected_ciks: Vec<String> = tmap
                    .get(&norm_tk)
                    .map(|set| {
                        set.iter()
                            .filter_map(|c| normalize_cik(c))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect()
                    })
                    .unwrap_or_default();

                // Provider failure / missing SEC response with no candidate is NOT a confirmed mismatch.
                let sec_failed = rec.sources.iter().any(|s| {
                    s.source_name == "sec-edgar"
                        && matches!(
                            s.status.as_str(),
                            "unavailable"
                                | "malformed"
                                | "issuer_mismatch"
                                | "prerequisite_missing"
                                | "not_found"
                                | "budget_exhausted"
                                | "disk_budget_exhausted"
                        )
                });

                if expected_ciks.len() > 1 {
                    if observed_ciks.is_empty() {
                        checked_rows += 1;
                    } else if row.input.name.is_some() {
                        // A supplied name could have triggered a non-ticker route; keep uncertain.
                        unverifiable_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "unverifiable_ambiguous_mapping".to_string(),
                            normalized_ticker: Some(norm_tk),
                            expected_ciks,
                            observed_ciks,
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: "Ticker maps to multiple CIKs and row also supplied a name; route is ambiguous.".to_string(),
                            next_action: "Supply an explicit CIK in a new reviewed run.".to_string(),
                        });
                    } else {
                        checked_rows += 1;
                        mismatched_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "ticker_cik_mismatch".to_string(),
                            normalized_ticker: Some(norm_tk.clone()),
                            expected_ciks: expected_ciks.clone(),
                            observed_ciks: observed_ciks.clone(),
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: format!(
                                "Ticker '{norm_tk}' is ambiguous in pinned sec-tickers@{} ({:?}) yet an SEC candidate ({:?}) was selected.",
                                dataset_version.as_deref().unwrap_or("?"),
                                expected_ciks,
                                observed_ciks
                            ),
                            next_action: rerun_advice.to_string(),
                        });
                    }
                    continue;
                }

                if expected_ciks.is_empty() {
                    if observed_ciks.is_empty() {
                        checked_rows += 1;
                    } else if row.input.name.is_some() {
                        unverifiable_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "unverifiable_missing_evidence".to_string(),
                            normalized_ticker: Some(norm_tk),
                            expected_ciks,
                            observed_ciks,
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: "Ticker was absent from pinned snapshot, and row also supplied a name; cannot isolate ticker route.".to_string(),
                            next_action: rerun_advice.to_string(),
                        });
                    } else {
                        checked_rows += 1;
                        mismatched_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "ticker_cik_mismatch".to_string(),
                            normalized_ticker: Some(norm_tk.clone()),
                            expected_ciks,
                            observed_ciks: observed_ciks.clone(),
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: format!(
                                "Ticker '{norm_tk}' is absent from pinned sec-tickers@{} yet SEC candidate(s) {:?} were saved.",
                                dataset_version.as_deref().unwrap_or("?"),
                                observed_ciks
                            ),
                            next_action: rerun_advice.to_string(),
                        });
                    }
                    continue;
                }

                // Single expected CIK from the pinned snapshot.
                if observed_ciks.is_empty() {
                    if sec_failed || rec.sources.is_empty() {
                        unverifiable_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "unverifiable_provider_failure".to_string(),
                            normalized_ticker: Some(norm_tk),
                            expected_ciks,
                            observed_ciks,
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: "No SEC candidate recorded due to provider unavailability, error, prerequisite gap, or not-found response (not treated as a confirmed ticker mismatch).".to_string(),
                            next_action: "Re-check source availability or run a separate fresh lookup with the intended snapshot.".to_string(),
                        });
                    } else {
                        unverifiable_rows += 1;
                        push_finding(TickerAuditFinding {
                            row_index: row.row_index,
                            row_id: row.row_id,
                            row_key,
                            kind: "unverifiable_missing_evidence".to_string(),
                            normalized_ticker: Some(norm_tk),
                            expected_ciks,
                            observed_ciks,
                            observed_sources,
                            dataset_version: dataset_version.clone(),
                            dataset_sha256: dataset_sha256.clone(),
                            reason: "No SEC candidate was persisted for this ticker-only row despite a unique pinned mapping.".to_string(),
                            next_action: rerun_advice.to_string(),
                        });
                    }
                    continue;
                }

                checked_rows += 1;
                if observed_ciks != expected_ciks {
                    mismatched_rows += 1;
                    push_finding(TickerAuditFinding {
                        row_index: row.row_index,
                        row_id: row.row_id,
                        row_key,
                        kind: "ticker_cik_mismatch".to_string(),
                        normalized_ticker: Some(norm_tk.clone()),
                        expected_ciks: expected_ciks.clone(),
                        observed_ciks: observed_ciks.clone(),
                        observed_sources,
                        dataset_version: dataset_version.clone(),
                        dataset_sha256: dataset_sha256.clone(),
                        reason: format!(
                            "Observed SEC candidate CIK(s) [{}] disagree with pinned sec-tickers@{} expectation [{}] for ticker '{norm_tk}' (consistent with mid-run snapshot drift across resume).",
                            observed_ciks.join(", "),
                            dataset_version.as_deref().unwrap_or("?"),
                            expected_ciks.join(", ")
                        ),
                        next_action: rerun_advice.to_string(),
                    });
                }
            }
        }

        // Release read transaction explicitly (no writes were performed).
        let _ = tx;

        let (ok, status, next_action) = if !saw_any_ticker_row {
            (true, "no_ticker_rows".to_string(), None)
        } else if mismatched_rows > 0 {
            (
                false,
                "mismatch_detected".to_string(),
                Some(rerun_advice.to_string()),
            )
        } else if unverifiable_rows > 0 {
            (
                false,
                "inconclusive".to_string(),
                Some(
                    "One or more ticker rows could not be verified from the pinned snapshot or completed evidence. Restore missing pinned metadata or run a separate fresh enrichment."
                        .to_string(),
                ),
            )
        } else {
            (true, "clean".to_string(), None)
        };

        // Never leave dataset_version blank if pin existed, keep None if no pin.
        let _ = &mut dataset_version;
        let _ = &mut dataset_namespace;

        Ok(TickerAuditReport {
            ok,
            status,
            run_id: run_id.to_string(),
            checked_rows,
            mismatched_rows,
            unverifiable_rows,
            skipped_other_route_rows,
            manual_decision_rows,
            dataset_id: "sec-tickers".to_string(),
            dataset_version,
            dataset_sha256,
            dataset_effective_date,
            dataset_namespace,
            pin_status,
            synthetic_demo,
            origin_tags: origin_set.into_iter().collect(),
            total_findings,
            findings_truncated: total_findings > findings.len() as u64,
            findings,
            scope_note: "Read-only historical audit comparing persisted ticker-only rows against the run's pinned SQLite sec-tickers snapshot (never the currently active snapshot). Does not modify runs/exports or authenticate external publishers.".to_string(),
            next_action,
        })
    })
}

pub fn render_ticker_audit_human(rep: &TickerAuditReport) -> String {
    let mut out = format!(
        "Ticker audit  run={}  status={}  ok={}  synthetic={}\n",
        rep.run_id, rep.status, rep.ok, rep.synthetic_demo
    );
    out.push_str(&format!(
        "  pin={}  version={}  namespace={}  sha256={}\n",
        rep.pin_status,
        rep.dataset_version.as_deref().unwrap_or("-"),
        rep.dataset_namespace.as_deref().unwrap_or("-"),
        rep.dataset_sha256.as_deref().unwrap_or("-")
    ));
    out.push_str(&format!(
        "  checked={}  mismatched={}  unverifiable={}  other_route={}  manual={}\n",
        rep.checked_rows,
        rep.mismatched_rows,
        rep.unverifiable_rows,
        rep.skipped_other_route_rows,
        rep.manual_decision_rows
    ));
    if !rep.origin_tags.is_empty() {
        out.push_str(&format!("  origins: {}\n", rep.origin_tags.join(", ")));
    }
    for f in &rep.findings {
        let exp = if f.expected_ciks.is_empty() {
            "-".to_string()
        } else {
            f.expected_ciks.join(",")
        };
        let obs = if f.observed_ciks.is_empty() {
            "-".to_string()
        } else {
            f.observed_ciks.join(",")
        };
        out.push_str(&format!(
            "  [{}] row={} ({}) ticker={} expected={} observed={} — {}\n",
            f.kind,
            f.row_id,
            f.row_key,
            f.normalized_ticker.as_deref().unwrap_or("-"),
            exp,
            obs,
            f.reason
        ));
    }
    if rep.findings_truncated {
        out.push_str(&format!(
            "  (showing {} of {} finding(s); summary totals remain exact)\n",
            rep.findings.len(),
            rep.total_findings
        ));
    }
    if let Some(ref next) = rep.next_action {
        out.push_str(&format!("  Next: {next}\n"));
    }
    out.push_str(&format!("  Scope: {}\n", rep.scope_note));
    out
}
