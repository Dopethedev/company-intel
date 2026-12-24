use assert_cmd::cargo::cargo_bin_cmd;
use chrono::Utc;
use company_intel::bundle::pack_bundle;
use company_intel::diff::{diff_bundles, diff_runs};
use company_intel::enrich::export_run_outputs;
use company_intel::financials::{parse_form_d_csv, parse_sec_company_facts};
use company_intel::jobs_history::{
    TimelineEvent, build_event_timeline, build_run_row_timeline, compare_runs_jobs_history,
};
use company_intel::model::{
    Evidence, Freshness, IdentityState, IntelRecord, JobBoardLinkSource, JobBoardOutcome,
    JobBoardProvider, JobBoardSummary, JobPosting, LookupInput, RetrievalMode, RetrievalState,
    SiteEntityRelation, SubjectKind,
};
use company_intel::sources::gleif_l2::parse_gleif_level2_csv;
use company_intel::sources::sirene::parse_sirene_legal_units_reader;
use company_intel::store::Store;
use company_intel::store::ledger::RunMetadata;
use company_intel::watchlist::{
    WatchAddOptions, acknowledge_alert, add_confirmed_watch, add_confirmed_watch_with_options,
    check_watchlist_against_run, create_watchlist, load_watchlist,
};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::thread;
use tempfile::TempDir;

fn ev(field: &str, subject: &str, value: Value, source: &str, ref_s: &str) -> Evidence {
    let now = Utc::now();
    Evidence {
        evidence_id: format!("ev_{field}_{source}"),
        subject_id: subject.to_string(),
        subject_kind: SubjectKind::LegalEntity,
        field_name: field.to_string(),
        value,
        source_name: source.to_string(),
        record_ref: ref_s.to_string(),
        locator: "/".to_string(),
        observed_at: now,
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: RetrievalMode::FixtureSynthetic,
        freshness: Freshness::Fresh,
        selection_reason: "synthetic test".to_string(),
        excerpt: None,
        rule_version: None,
        input_evidence_ids: Vec::new(),
        content_retained: false,
    }
}

fn make_input(row_id: &str) -> LookupInput {
    let mut inp = LookupInput {
        row_id: Some(row_id.to_string()),
        ..Default::default()
    };
    inp.extra.insert("row_id".to_string(), row_id.to_string());
    inp
}

fn options_explicit_row_id() -> String {
    let mapping = company_intel::enrich::ColumnMapping {
        row_id: Some("row_id".to_string()),
        ..Default::default()
    };
    let snap = company_intel::enrich::RunOptionsSnapshot {
        requested_fields: Vec::new(),
        enabled_sources: None,
        safe_csv: true,
        mapping,
        input_headers: vec!["row_id".to_string()],
        cache_namespace: "replay:test".to_string(),
        is_synthetic: true,
        dataset_namespace: Some("normal".to_string()),
        dataset_pins: Some(std::collections::BTreeMap::new()),
    };
    serde_json::to_string(&snap).unwrap()
}

fn seed_run(
    store: &Store,
    run_id: &str,
    input_sha: &str,
    options_json: &str,
    rows: Vec<(u64, String, LookupInput, &str, IntelRecord)>,
) {
    let now = Utc::now();
    let meta = RunMetadata {
        run_id: run_id.to_string(),
        input_path: "mem.csv".to_string(),
        input_sha256: input_sha.to_string(),
        options_json: options_json.to_string(),
        schema_version: "1.0.0".to_string(),
        resolver_version: "0.1.0".to_string(),
        dataset_versions_json: "{}".to_string(),
        total_rows: rows.len() as u64,
        completed_rows: 0,
        verified_rows: 0,
        review_rows: 0,
        conflict_rows: 0,
        unresolved_rows: 0,
        requests_used: 0,
        max_requests: None,
        status: if rows.iter().any(|r| r.3 != "done") {
            "paused".to_string()
        } else {
            "completed".to_string()
        },
        output_version: 1,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        dataset_namespace: Some("normal".to_string()),
        dataset_pins_json: Some("{}".to_string()),
    };
    let header_rows: Vec<(u64, String, LookupInput)> = rows
        .iter()
        .map(|r| (r.0, r.1.clone(), r.2.clone()))
        .collect();
    store.create_run(&meta, &header_rows).unwrap();
    for (idx, _rid, _inp, st, rec) in rows {
        if st == "done" {
            store.checkpoint_row(run_id, idx, &rec, 0, now).unwrap();
        } else {
            store
                .defer_row(run_id, idx, &rec, "budget_exhausted", 0, now)
                .unwrap();
        }
    }
}

fn make_board(
    provider: JobBoardProvider,
    token: &str,
    outcome: JobBoardOutcome,
    owned: bool,
    partial_reason: Option<&str>,
    postings: Vec<(&str, &str)>,
) -> JobBoardSummary {
    let now = Utc::now();
    JobBoardSummary {
        provider: provider.clone(),
        board_token: token.to_string(),
        outcome,
        observed_count: Some(postings.len() as u64),
        is_shared_board: false,
        link_source: JobBoardLinkSource::FirstPartySite,
        link_sources: vec![JobBoardLinkSource::FirstPartySite],
        ownership_verified: owned,
        board_scope_note: None,
        attribution: SiteEntityRelation::Operator,
        attribution_reason: Some("test".to_string()),
        attribution_entity_name: None,
        anchor_text: None,
        block_ref: None,
        discovered_on: None,
        context_excerpt: None,
        partial_reason: partial_reason.map(str::to_string),
        diagnostics: None,
        observed_at: now,
        freshness: Freshness::Fresh,
        postings: postings
            .into_iter()
            .map(|(id, title)| JobPosting {
                provider: provider.clone(),
                board_token: token.to_string(),
                posting_id: id.to_string(),
                title: title.to_string(),
                location: None,
                public_url: format!("https://boards.example/{token}/{id}"),
                updated_at: None,
            })
            .collect(),
    }
}

#[test]
fn watch_cross_workflow_runs_diff_bundle_diff_and_watch_check_agree() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();
    let opts = options_explicit_row_id();

    let inp = make_input("acct");
    let mut rec_base = IntelRecord::empty(inp.clone(), now, true);
    rec_base.identity_state = IdentityState::Verified;
    rec_base.retrieval_state = RetrievalState::Complete;
    rec_base.fields.insert(
        "registry_id".into(),
        ev(
            "registry_id",
            "GB:00445790",
            json!("GB:00445790"),
            "ch",
            "00445790",
        ),
    );

    let mut rec_plus_lei = rec_base.clone();
    rec_plus_lei.fields.insert(
        "registry_id".into(),
        ev(
            "registry_id",
            "RA000585:00445790",
            json!("RA000585:00445790"),
            "gleif",
            "LEI1",
        ),
    );
    rec_plus_lei.fields.insert(
        "lei".into(),
        ev(
            "lei",
            "549300DEMO0000000001",
            json!("549300DEMO0000000001"),
            "gleif",
            "LEI1",
        ),
    );

    let mut rec_other = IntelRecord::empty(inp.clone(), now, true);
    rec_other.identity_state = IdentityState::Verified;
    rec_other.retrieval_state = RetrievalState::Complete;
    rec_other.fields.insert(
        "registry_id".into(),
        ev(
            "registry_id",
            "GB:00123456",
            json!("GB:00123456"),
            "ch",
            "00123456",
        ),
    );

    seed_run(
        &store,
        "r1",
        &"1".repeat(64),
        &opts,
        vec![(1, "acct".into(), inp.clone(), "done", rec_base)],
    );
    seed_run(
        &store,
        "r2",
        &"2".repeat(64),
        &opts,
        vec![(1, "acct".into(), inp.clone(), "done", rec_plus_lei)],
    );
    seed_run(
        &store,
        "r3",
        &"3".repeat(64),
        &opts,
        vec![(1, "acct".into(), inp, "done", rec_other)],
    );

    // Export & pack all three runs to portable ZIP bundles for bundle diff parity!
    let bdir = tmp.path().join("bundles");
    std::fs::create_dir_all(&bdir).unwrap();
    let pack = |rid: &str| {
        let csv_p = bdir.join(format!("{rid}.csv"));
        let (_, man_p) = export_run_outputs(&store, rid, &csv_p, false, false, now).unwrap();
        let zip_p = bdir.join(format!("{rid}.zip"));
        pack_bundle(&man_p, &zip_p, 64 * 1024 * 1024).unwrap();
        zip_p
    };
    let z1 = pack("r1");
    let z2 = pack("r2");
    let z3 = pack("r3");

    // 1. Corroborated extra LEI: ALL THREE tools agree (same, zero identity change)!
    let rd_same = diff_runs(&store, "r1", "r2").unwrap();
    let bd_same = diff_bundles(&z1, &z2, None, 64 * 1024 * 1024).unwrap();
    assert_eq!(rd_same.counts.identity_changed, 0);
    assert_eq!(bd_same.counts.identity_changed, 0);
    assert_eq!(
        rd_same.sample_changes[0].identity_relation.as_deref(),
        Some("same")
    );
    assert_eq!(
        bd_same.sample_changes[0].identity_relation.as_deref(),
        Some("same")
    );

    create_watchlist(tmp.path(), "parity", now).unwrap();
    add_confirmed_watch(tmp.path(), &store, "parity", "r1", "acct", now).unwrap();
    let wc_same = check_watchlist_against_run(tmp.path(), &store, "parity", "r2", now).unwrap();
    assert!(
        wc_same
            .new_alerts
            .iter()
            .all(|a| a.class != "critical_identity")
    );
    assert!(!wc_same.warnings.is_empty()); // Labels synthetic/replay provenance!

    // 2. True switch: ALL THREE tools agree (different / identity_reassigned)!
    let rd_sw = diff_runs(&store, "r1", "r3").unwrap();
    let bd_sw = diff_bundles(&z1, &z3, None, 64 * 1024 * 1024).unwrap();
    assert_eq!(rd_sw.counts.identity_changed, 1);
    assert_eq!(bd_sw.counts.identity_changed, 1);
    let wc_sw = check_watchlist_against_run(tmp.path(), &store, "parity", "r3", now).unwrap();
    assert_eq!(wc_sw.new_alerts.len(), 1);
    assert_eq!(wc_sw.new_alerts[0].kind, "identity_reassigned");
}

#[test]
fn watch_immutable_rebaseline_legacy_missing_fields_partial_and_overlapping_conditions() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();
    let opts = options_explicit_row_id();
    let inp = make_input("acct");

    let mk_rec = |lei: &str, jobs: Option<u64>, status: Option<&str>, ret: RetrievalState| {
        let mut r = IntelRecord::empty(inp.clone(), now, true);
        r.identity_state = IdentityState::Verified;
        r.retrieval_state = ret;
        r.fields
            .insert("lei".into(), ev("lei", lei, json!(lei), "gleif", lei));
        if let Some(j) = jobs {
            r.fields.insert(
                "open_postings".into(),
                ev("open_postings", lei, json!(j), "jobs", "gh"),
            );
        }
        if let Some(s) = status {
            r.fields.insert(
                "company_status".into(),
                ev("company_status", lei, json!(s), "ch", "ch"),
            );
        }
        r
    };

    let lei_a = "549300AAAA0000000001";
    let lei_b = "549300BBBB0000000002";
    seed_run(
        &store,
        "base",
        &"a".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk_rec(lei_a, Some(3), Some("active"), RetrievalState::Complete),
        )],
    );
    seed_run(
        &store,
        "changed_b",
        &"b".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk_rec(lei_b, Some(3), Some("active"), RetrievalState::Complete),
        )],
    );
    seed_run(
        &store,
        "partial",
        &"c".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk_rec(lei_a, None, Some("active"), RetrievalState::Partial),
        )],
    );
    seed_run(
        &store,
        "missing_jobs",
        &"d".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk_rec(lei_a, None, Some("dissolved"), RetrievalState::Complete),
        )],
    );

    create_watchlist(tmp.path(), "w1", now).unwrap();
    create_watchlist(tmp.path(), "w2", now).unwrap();
    let e1 = add_confirmed_watch(tmp.path(), &store, "w1", "base", "acct", now).unwrap();
    // Adding identical baseline twice is harmless.
    let e1_again = add_confirmed_watch(tmp.path(), &store, "w1", "base", "acct", now).unwrap();
    assert_eq!(e1.baseline_run_id, e1_again.baseline_run_id);
    // Second watchlist sharing same row_id is isolated.
    add_confirmed_watch(tmp.path(), &store, "w2", "changed_b", "acct", now).unwrap();
    assert_eq!(
        load_watchlist(tmp.path(), "w2")
            .unwrap()
            .entries
            .values()
            .next()
            .unwrap()
            .baseline_scoped_id,
        format!("LEI:{lei_b}")
    );

    // Silent replacement refused!
    assert!(add_confirmed_watch(tmp.path(), &store, "w1", "changed_b", "acct", now).is_err());
    // Rebaseline with wrong expected baseline run refused!
    assert!(
        add_confirmed_watch_with_options(
            tmp.path(),
            &store,
            "w1",
            "changed_b",
            "acct",
            now,
            &WatchAddOptions {
                rebaseline: true,
                expect_baseline_run: Some("wrong_run".into()),
                expect_output_version: Some(1),
                reason: Some("test".into()),
            },
        )
        .is_err()
    );

    // Partial retrieval emits collection warning & preserves baseline.
    let p_res = check_watchlist_against_run(tmp.path(), &store, "w1", "partial", now).unwrap();
    assert_eq!(p_res.baseline_preserved_count, 1);
    assert_eq!(p_res.new_alerts[0].class, "collection_warning");

    // Reassignment -> transient partial outage -> reassignment again does NOT clear active reassigned condition!
    let sw1 = check_watchlist_against_run(tmp.path(), &store, "w1", "changed_b", now).unwrap();
    assert_eq!(sw1.new_alerts.len(), 1);
    assert_eq!(sw1.new_alerts[0].kind, "identity_reassigned");
    check_watchlist_against_run(tmp.path(), &store, "w1", "partial", now).unwrap();
    let sw2 = check_watchlist_against_run(tmp.path(), &store, "w1", "changed_b", now).unwrap();
    assert!(sw2.new_alerts.is_empty());
    assert_eq!(sw2.suppressed_duplicates, 1);

    // Missing jobs field on accepted same entity emits warning (NOT zero!) AND overlaps with status change!
    let ov = check_watchlist_against_run(tmp.path(), &store, "w1", "missing_jobs", now).unwrap();
    let kinds: Vec<&str> = ov.new_alerts.iter().map(|a| a.kind.as_str()).collect();
    assert!(kinds.contains(&"observed_jobs_unavailable"), "{kinds:?}");
    assert!(kinds.contains(&"company_status_changed"), "{kinds:?}");
    assert_eq!(ov.baseline_preserved_count, 1);

    // Explicit rebaseline succeeds and retains audit history.
    let rebased = add_confirmed_watch_with_options(
        tmp.path(),
        &store,
        "w1",
        "changed_b",
        "acct",
        now,
        &WatchAddOptions {
            rebaseline: true,
            expect_baseline_run: Some("base".into()),
            expect_output_version: Some(1),
            reason: Some("confirmed corporate demerger".into()),
        },
    )
    .unwrap();
    assert_eq!(rebased.baseline_run_id, "changed_b");
    assert_eq!(rebased.rebaseline_history.len(), 1);
    assert_eq!(rebased.rebaseline_history[0].previous_run_id, "base");

    // Legacy watchlist lacking baseline_accepted_ids requires reconfirmation (never guesses equivalence!).
    let legacy_path = tmp.path().join("watchlists").join("legacy.json");
    std::fs::write(
        &legacy_path,
        serde_json::to_vec(&json!({
            "name": "legacy",
            "created_at": now.to_rfc3339(),
            "entries": {
                "rk_legacy": {
                    "row_id": "acct",
                    "row_key": "rk_legacy",
                    "baseline_run_id": "base",
                    "baseline_scoped_id": format!("LEI:{lei_a}"),
                    "baseline_identity_state": "verified",
                    "baseline_open_postings": 3,
                    "baseline_company_status": "active",
                    "baseline_updated_at": now.to_rfc3339()
                }
            },
            "alerts": [
                {"event_key": "dup_key", "watchlist": "legacy", "row_key": "rk_legacy", "row_id": "acct", "class": "critical_identity", "kind": "identity_reassigned", "summary": "ep1", "detected_at": now.to_rfc3339(), "acknowledged": false, "acknowledged_at": null},
                {"event_key": "dup_key", "watchlist": "legacy", "row_key": "rk_legacy", "row_id": "acct", "class": "critical_identity", "kind": "identity_reassigned", "summary": "ep2", "detected_at": now.to_rfc3339(), "acknowledged": false, "acknowledged_at": null}
            ]
        })).unwrap(),
    ).unwrap();
    let leg_rep = check_watchlist_against_run(tmp.path(), &store, "legacy", "base", now).unwrap();
    assert_eq!(leg_rep.baseline_preserved_count, 1);
    assert_eq!(leg_rep.new_alerts[0].kind, "reconfirmation_required");
    // Ambiguous legacy duplicate event_key refused!
    assert!(acknowledge_alert(tmp.path(), "legacy", "dup_key", now).is_err());
}

#[test]
fn watch_cross_process_concurrent_writes_preserve_both_acks() {
    let tmp = TempDir::new().unwrap();
    let now = Utc::now();
    let bin = env!("CARGO_BIN_EXE_intel");
    let dd = tmp.path().to_str().unwrap();

    // Two concurrent `watch create` -> exactly one succeeds, one fails cleanly.
    let h1 = thread::spawn({
        let dd = dd.to_string();
        move || {
            Command::new(bin)
                .args(["--offline", "--data-dir", &dd, "watch", "create", "race"])
                .output()
                .unwrap()
        }
    });
    let h2 = thread::spawn({
        let dd = dd.to_string();
        move || {
            Command::new(bin)
                .args(["--offline", "--data-dir", &dd, "watch", "create", "race"])
                .output()
                .unwrap()
        }
    });
    let (o1, o2) = (h1.join().unwrap(), h2.join().unwrap());
    let successes = [o1.status.success(), o2.status.success()]
        .into_iter()
        .filter(|b| *b)
        .count();
    assert_eq!(successes, 1, "expected exactly 1 create success");

    // Seed two distinct alerts and ack both concurrently across two CLI processes.
    let wf_path = tmp.path().join("watchlists").join("race.json");
    let wf_json = json!({
        "name": "race",
        "created_at": now.to_rfc3339(),
        "entries": {},
        "alerts": [
            {"event_key": "k1", "watchlist": "race", "row_key": "r1", "row_id": "a", "class": "business_change", "kind": "observed_jobs_changed", "summary": "a", "detected_at": now.to_rfc3339(), "acknowledged": false, "acknowledged_at": null},
            {"event_key": "k2", "watchlist": "race", "row_key": "r2", "row_id": "b", "class": "business_change", "kind": "observed_jobs_changed", "summary": "b", "detected_at": now.to_rfc3339(), "acknowledged": false, "acknowledged_at": null}
        ]
    });
    std::fs::write(&wf_path, serde_json::to_vec(&wf_json).unwrap()).unwrap();

    let a1 = thread::spawn({
        let dd = dd.to_string();
        move || {
            Command::new(bin)
                .args([
                    "--offline",
                    "--data-dir",
                    &dd,
                    "watch",
                    "ack",
                    "race",
                    "--event-key",
                    "k1",
                ])
                .output()
                .unwrap()
        }
    });
    let a2 = thread::spawn({
        let dd = dd.to_string();
        move || {
            Command::new(bin)
                .args([
                    "--offline",
                    "--data-dir",
                    &dd,
                    "watch",
                    "ack",
                    "race",
                    "--event-key",
                    "k2",
                ])
                .output()
                .unwrap()
        }
    });
    assert!(a1.join().unwrap().status.success());
    assert!(a2.join().unwrap().status.success());

    let loaded = load_watchlist(tmp.path(), "race").unwrap();
    assert!(
        loaded.alerts.iter().all(|a| a.acknowledged),
        "lost concurrent acknowledgement!"
    );
}

#[test]
fn financials_validation_precision_shuffles_and_exact_decimal_growth() {
    let mk_payload = |unit: &str, rows_json: &str| {
        format!(
            r#"{{"cik":999001,"facts":{{"us-gaap":{{"Revenues":{{"units":{{"{unit}":[{rows_json}]}}}}}}}}}}"#
        )
    };
    let fact_s = |val: &str, yr: i32, filed: &str, end_d: &str| {
        format!(
            r#"{{"start":"{yr}-01-01","end":"{end_d}","form":"10-K","fp":"FY","fy":{yr},"filed":"{filed}","accn":"0000999001-{yr}-000010","val":{val}}}"#
        )
    };

    // Invalid types, units, strings, dates, chronologies.
    let bad_cases = [
        (
            "USD",
            fact_s("null", 2024, "2025-02-01", "2024-12-31"),
            "null_or_missing_value",
        ),
        (
            "USD",
            fact_s("true", 2024, "2025-02-01", "2024-12-31"),
            "boolean_value",
        ),
        (
            "USD",
            fact_s("[]", 2024, "2025-02-01", "2024-12-31"),
            "array_value",
        ),
        (
            "USD",
            fact_s("{}", 2024, "2025-02-01", "2024-12-31"),
            "object_value",
        ),
        (
            "USD",
            fact_s(r#""""#, 2024, "2025-02-01", "2024-12-31"),
            "empty_value",
        ),
        (
            "USD",
            fact_s(r#""NaN""#, 2024, "2025-02-01", "2024-12-31"),
            "non_numeric_or_nonfinite_value",
        ),
        (
            "USD",
            fact_s(r#""Infinity""#, 2024, "2025-02-01", "2024-12-31"),
            "non_numeric_or_nonfinite_value",
        ),
        (
            "USD",
            fact_s(r#""+10""#, 2024, "2025-02-01", "2024-12-31"),
            "invalid_numeric_syntax",
        ),
        (
            "shares",
            fact_s("10", 2024, "2025-02-01", "2024-12-31"),
            "incompatible_unit",
        ),
        (
            "USD/shares",
            fact_s("10", 2024, "2025-02-01", "2024-12-31"),
            "incompatible_unit",
        ),
        (
            "USD",
            fact_s("10", 2024, "2025-02-30", "2024-12-31"),
            "invalid_filed_date",
        ),
        (
            "USD",
            fact_s("10", 2024, "2024-11-01", "2024-12-31"),
            "filed_before_period_end",
        ),
    ];
    for (unit, row, reason) in bad_cases {
        let s = parse_sec_company_facts("999001", mk_payload(unit, &row).as_bytes()).unwrap();
        assert!(s.facts.is_empty(), "expected empty facts for {reason}");
        assert!(
            s.rejection_reasons.contains_key(reason),
            "missing {reason} in {:?}",
            s.rejection_reasons
        );
    }

    // Exact decimal preservation + exact growth + rounding boundary.
    let big = mk_payload(
        "USD",
        &format!(
            "{},{}",
            fact_s("123456789012345678.91", 2023, "2024-02-01", "2023-12-31"),
            fact_s("123456789012345678.91", 2024, "2025-02-01", "2024-12-31"),
        ),
    );
    let sb = parse_sec_company_facts("999001", big.as_bytes()).unwrap();
    assert_eq!(sb.facts[0].value, "123456789012345678.91");
    assert_eq!(sb.growth[0].growth_pct.as_deref(), Some("0.00"));

    let rnd = mk_payload(
        "USD",
        &format!(
            "{},{}",
            fact_s("100", 2023, "2024-02-01", "2023-12-31"),
            fact_s("100.005", 2024, "2025-02-01", "2024-12-31"),
        ),
    );
    let sr = parse_sec_company_facts("999001", rnd.as_bytes()).unwrap();
    assert_eq!(sr.growth[0].growth_pct.as_deref(), Some("0.01"));

    // True numeric duplicates collapse cleanly (100 vs 100.00).
    let dup = mk_payload(
        "USD",
        &format!(
            "{},{}",
            fact_s("100", 2024, "2025-02-01", "2024-12-31"),
            fact_s("100.00", 2024, "2025-02-01", "2024-12-31"),
        ),
    );
    assert_eq!(
        parse_sec_company_facts("999001", dup.as_bytes())
            .unwrap()
            .facts
            .len(),
        1
    );

    // Three-item shuffle of conflicting same-rank values -> ALWAYS withheld!
    for order in [
        ["5", "15", "5"],
        ["15", "5", "5"],
        ["5", "5", "15"],
        ["5", "15", "10"],
    ] {
        let joined = order
            .iter()
            .map(|v| fact_s(v, 2024, "2025-02-01", "2024-12-31"))
            .collect::<Vec<_>>()
            .join(",");
        let sc = parse_sec_company_facts("999001", mk_payload("USD", &joined).as_bytes()).unwrap();
        assert!(sc.facts.is_empty(), "order {order:?} should withhold");
        assert_eq!(sc.disputed_facts.len(), 1);
    }

    // Scientific notation accepted cleanly.
    let sci = mk_payload("USD", &fact_s("1.25e6", 2024, "2025-02-01", "2024-12-31"));
    assert_eq!(
        parse_sec_company_facts("999001", sci.as_bytes())
            .unwrap()
            .facts[0]
            .value,
        "1.25e6"
    );
}

#[test]
fn form_d_all_six_permutations_multilevel_cycles_conflicts_and_cross_issuer() {
    let hdr = "CIK,ENTITYNAME,SUBMISSIONTYPE,FILING_DATE,ACCESSIONNUMBER,PREVIOUSACCESSIONNUMBER,TOTALOFFERINGAMOUNT,TOTALAMOUNTSOLD,DATEOFFIRSTSALE\n";
    let a = "999001,Ex,D,2024-02-01,A1,,5000000,1000000,2024-01-01";
    let b = "999001,Ex,D,2024-02-02,B1,,7000000,2000000,2024-01-01";
    let c = "999001,Ex,D/A,2024-03-01,A2,A1,5000000,3000000,2024-01-01";

    let perms = [
        [a, b, c],
        [a, c, b],
        [b, a, c],
        [b, c, a],
        [c, a, b],
        [c, b, a],
    ];
    let expected = vec![
        ("A1".to_string(), Some("3000000".to_string()), 1usize),
        ("B1".to_string(), Some("2000000".to_string()), 0usize),
    ];
    for p in perms {
        let body = format!("{hdr}{}\n", p.join("\n"));
        let res = parse_form_d_csv(body.as_bytes()).unwrap();
        let summary: Vec<_> = res
            .into_iter()
            .map(|o| (o.offering_key, o.total_amount_sold, o.amendment_count))
            .collect();
        assert_eq!(summary, expected, "permutation {p:?} failed");
    }

    // Multilevel chain D -> D/A -> D/A + exact duplicate.
    let d3 = "999001,Ex,D/A,2024-04-01,A3,A2,5000000,4500000,2024-01-01";
    let multi = parse_form_d_csv(format!("{hdr}{a}\n{a}\n{c}\n{c}\n{d3}\n").as_bytes()).unwrap();
    assert_eq!(multi.len(), 1);
    assert_eq!(multi[0].amendment_count, 2);
    assert_eq!(multi[0].total_amount_sold.as_deref(), Some("4500000"));

    // Conflicting duplicate accession -> amounts withheld!
    let a_bad = "999001,Ex,D,2024-02-01,A1,,5000000,9999999,2024-01-01";
    let cd = parse_form_d_csv(format!("{hdr}{a}\n{a_bad}\n").as_bytes()).unwrap();
    assert_eq!(
        cd[0].linkage_status.as_deref(),
        Some("conflicting_duplicate")
    );
    assert!(cd[0].total_amount_sold.is_none());

    // Unlinked D/A without PREVIOUSACCESSIONNUMBER never merges into D on same first-sale date.
    let orphan = "999001,Ex,D/A,2024-03-01,ORPH,,5000000,1500000,2024-01-01";
    let orph_res = parse_form_d_csv(format!("{hdr}{a}\n{orphan}\n").as_bytes()).unwrap();
    assert_eq!(orph_res.len(), 2);
    assert!(
        orph_res
            .iter()
            .any(|o| o.linkage_status.as_deref() == Some("unlinked_missing_predecessor"))
    );

    // Cycle order-independent.
    let cy1 = "999001,Ex,D/A,2024-02-01,CY1,CY2,1000,100,2024-01-01";
    let cy2 = "999001,Ex,D/A,2024-02-02,CY2,CY1,1000,200,2024-01-01";
    let g1 = parse_form_d_csv(format!("{hdr}{cy1}\n{cy2}\n").as_bytes()).unwrap();
    let g2 = parse_form_d_csv(format!("{hdr}{cy2}\n{cy1}\n").as_bytes()).unwrap();
    assert_eq!(g1, g2);
    assert_eq!(g1[0].linkage_status.as_deref(), Some("cycle_detected"));

    // Cross-issuer predecessor blocked.
    let x = "999002,Other,D/A,2024-03-01,X1,A1,5000000,100000,2024-01-01";
    let xr = parse_form_d_csv(format!("{hdr}{a}\n{x}\n").as_bytes()).unwrap();
    assert_eq!(xr.len(), 2);
    assert!(xr.iter().any(|o| o.cik == "0000999002"
        && o.linkage_status.as_deref() == Some("cross_issuer_predecessor")));

    // Invalid schema rejected.
    assert!(parse_form_d_csv(b"foo,bar\n1,2\n").is_err());
}

#[test]
fn sirene_unicode_streaming_limit_and_groups_cycles_and_history() {
    // Composed (U+00E9) and decomposed (e + U+0301) both match uppercase ÉTOILE; restricted & SIRET excluded.
    let csv = "siren,denominationUniteLegale,statutDiffusionUniteLegale\n\
001234567,ÉTOILE SYNTHETIQUE,O\n\
001234568,e\u{0301}toile decomposée,O\n\
001234569,ÉTOILE HIDDEN,P\n";
    let r_nfc = parse_sirene_legal_units_reader(csv.as_bytes(), Some("étoile"), None).unwrap();
    let r_nfd =
        parse_sirene_legal_units_reader(csv.as_bytes(), Some("e\u{0301}toile"), None).unwrap();
    assert_eq!(r_nfc.records.len(), 2);
    assert_eq!(r_nfd.records.len(), 2);
    assert_eq!(r_nfc.records[0].legal_name, "ÉTOILE SYNTHETIQUE");
    // 14-digit SIRET query kept separate from 9-digit SIREN.
    let r_siret =
        parse_sirene_legal_units_reader(csv.as_bytes(), Some("00123456700012"), None).unwrap();
    assert!(r_siret.records.is_empty());

    // Streaming limit check on 200 synthetic rows.
    let mut big = String::from("siren,denominationUniteLegale,statutDiffusionUniteLegale\n");
    for i in 0..200u32 {
        big.push_str(&format!("{:09},ÉTOILE CO {i},O\n", 100000000 + i));
    }
    let lim = parse_sirene_legal_units_reader(big.as_bytes(), Some("étoile"), Some(5)).unwrap();
    assert_eq!(lim.records.len(), 5);
    assert_eq!(lim.total_matched, 200);
    assert!(lim.truncated);

    // 3-node active cycle order-independent (none promoted!).
    let a = "549300AAAA0000000001";
    let b = "549300BBBB0000000002";
    let c = "549300CCCC0000000003";
    let hdr = "child_lei,parent_lei,relationship_type,relationship_status,start_date,end_date\n";
    let e1 = format!("{a},{b},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01,");
    let e2 = format!("{b},{c},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01,");
    let e3 = format!("{c},{a},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01,");
    let g1 = parse_gleif_level2_csv(format!("{hdr}{e1}\n{e2}\n{e3}\n").as_bytes(), None).unwrap();
    let g2 = parse_gleif_level2_csv(format!("{hdr}{e2}\n{e3}\n{e1}\n").as_bytes(), None).unwrap();
    let g3 = parse_gleif_level2_csv(format!("{hdr}{e3}\n{e1}\n{e2}\n").as_bytes(), None).unwrap();
    assert_eq!(g1, g2);
    assert_eq!(g2, g3);
    assert!(g1.relationships.is_empty());
    assert_eq!(g1.disputed_relationships.len(), 3);
    assert_eq!(g1.cycle_edges_flagged.len(), 3);

    // Non-overlapping historical edge + active opposite edge is NOT a cycle!
    let hist = format!("{a},{b},IS_DIRECTLY_CONSOLIDATED_BY,INACTIVE,2018-01-01,2020-12-31");
    let act = format!("{b},{a},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2021-01-01,");
    let gh = parse_gleif_level2_csv(format!("{hdr}{hist}\n{act}\n").as_bytes(), None).unwrap();
    assert_eq!(gh.relationships.len(), 1);
    assert_eq!(gh.historical_relationships.len(), 1);
    assert!(gh.disputed_relationships.is_empty());
    assert!(gh.cycle_edges_flagged.is_empty());

    // Self-loop quarantined.
    let sl = format!("{a},{a},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01,");
    let gs = parse_gleif_level2_csv(format!("{hdr}{sl}\n").as_bytes(), None).unwrap();
    assert!(gs.relationships.is_empty());
    assert_eq!(gs.disputed_relationships.len(), 1);
}

#[test]
fn jobs_history_cli_timeline_case_sensitive_urls_and_identity_switch_isolation() {
    let now = Utc::now();
    // 1. Timeline URL dedup respects case-sensitive path while folding scheme/host case!
    let evs = vec![
        TimelineEvent {
            event_date: "2025-01-01".into(),
            event_kind: "company_announcement".into(),
            publisher: "Acme".into(),
            headline: "Upper path".into(),
            reference_url: "https://EXAMPLE.com/News/Alpha".into(),
            subject_id: "LEI:549300DEMO0000000001".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "test".into(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
        TimelineEvent {
            event_date: "2025-01-01".into(),
            event_kind: "company_announcement".into(),
            publisher: "Acme".into(),
            headline: "Duplicate upper path".into(),
            reference_url: "https://example.com/News/Alpha".into(),
            subject_id: "LEI:549300DEMO0000000001".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "test".into(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
        TimelineEvent {
            event_date: "2025-01-01".into(),
            event_kind: "company_announcement".into(),
            publisher: "Acme".into(),
            headline: "Distinct lower path".into(),
            reference_url: "https://example.com/News/alpha".into(),
            subject_id: "LEI:549300DEMO0000000001".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "test".into(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
    ];
    let tl = build_event_timeline("LEI:549300DEMO0000000001", evs);
    assert_eq!(tl.len(), 2, "case-sensitive URL path must remain distinct");

    // 2. Saved runs job history + timeline CLI end-to-end.
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let opts = options_explicit_row_id();
    let inp = make_input("acct");
    let lei_a = "549300AAAA0000000001";
    let lei_b = "549300BBBB0000000002";

    let mk = |lei: &str, board: JobBoardSummary| {
        let mut r = IntelRecord::empty(inp.clone(), now, true);
        r.identity_state = IdentityState::Verified;
        r.retrieval_state = RetrievalState::Complete;
        r.fields
            .insert("lei".into(), ev("lei", lei, json!(lei), "gleif", lei));
        r.fields.insert(
            "cik".into(),
            ev("cik", "0000999001", json!("0000999001"), "sec", "sec"),
        );
        r.fields.insert(
            "latest_filing".into(),
            ev(
                "latest_filing",
                "0000999001",
                json!({"form":"10-K","filing_date":"2025-02-14","url":"https://www.sec.gov/Archives/edgar/data/999001/10k.htm"}),
                "sec-edgar",
                "https://www.sec.gov/Archives/edgar/data/999001/10k.htm",
            ),
        );
        r.job_boards = vec![board];
        r
    };

    seed_run(
        &store,
        "jh1",
        &"1".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk(
                lei_a,
                make_board(
                    JobBoardProvider::LeverEu,
                    "acme",
                    JobBoardOutcome::ListingsObserved,
                    true,
                    None,
                    vec![("1", "Eng"), ("2", "Ops")],
                ),
            ),
        )],
    );
    seed_run(
        &store,
        "jh_zero",
        &"2".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk(
                lei_a,
                make_board(
                    JobBoardProvider::LeverEu,
                    "acme",
                    JobBoardOutcome::ZeroObserved,
                    true,
                    None,
                    vec![],
                ),
            ),
        )],
    );
    seed_run(
        &store,
        "jh_outage",
        &"3".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk(
                lei_a,
                make_board(
                    JobBoardProvider::LeverEu,
                    "acme",
                    JobBoardOutcome::Unavailable,
                    true,
                    Some("503"),
                    vec![],
                ),
            ),
        )],
    );
    seed_run(
        &store,
        "jh_switched",
        &"4".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp.clone(),
            "done",
            mk(
                lei_b,
                make_board(
                    JobBoardProvider::LeverEu,
                    "acme",
                    JobBoardOutcome::ZeroObserved,
                    true,
                    None,
                    vec![],
                ),
            ),
        )],
    );
    seed_run(
        &store,
        "jh_paused",
        &"5".repeat(64),
        &opts,
        vec![(
            1,
            "acct".into(),
            inp,
            "deferred",
            IntelRecord::empty(make_input("acct"), now, true),
        )],
    );

    // Genuine drop to zero.
    let drop_zero = compare_runs_jobs_history(&store, "jh1", "jh_zero", "acct").unwrap();
    assert_eq!(drop_zero.status, "compared");
    assert_eq!(drop_zero.boards[0].delta.no_longer_listed.len(), 2);
    assert!(drop_zero.boards[0].delta.note.contains("dropped to 0"));

    // Outage blocks false removals.
    let out = compare_runs_jobs_history(&store, "jh1", "jh_outage", "acct").unwrap();
    assert_eq!(out.status, "insufficient_evidence");
    assert!(out.boards[0].delta.no_longer_listed.is_empty());

    // Switched identity blocks inheriting old jobs.
    let sw = compare_runs_jobs_history(&store, "jh1", "jh_switched", "acct").unwrap();
    assert_eq!(sw.status, "identity_changed");
    assert!(sw.boards.is_empty());

    // Paused row withheld.
    let ps = compare_runs_jobs_history(&store, "jh1", "jh_paused", "acct").unwrap();
    assert_eq!(ps.status, "incomplete");

    // Timeline extracted strictly from local evidence.
    let tr = build_run_row_timeline(&store, "jh1", "acct").unwrap();
    assert_eq!(tr.events.len(), 1);
    assert_eq!(tr.events[0].event_kind, "regulatory_filing");

    // CLI JSONL check for both `history jobs` and `history timeline`.
    let out_cli = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--format",
            "jsonl",
            "history",
            "jobs",
            "--old-run",
            "jh1",
            "--new-run",
            "jh_zero",
            "--row-id",
            "acct",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cli.status.code(), Some(0));
    let v: Value =
        serde_json::from_str(std::str::from_utf8(&out_cli.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        v["boards"][0]["delta"]["no_longer_listed"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let tl_cli = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--format",
            "jsonl",
            "history",
            "timeline",
            "--run-id",
            "jh1",
            "--row-id",
            "acct",
        ])
        .output()
        .unwrap();
    assert_eq!(tl_cli.status.code(), Some(0));
    let tv: Value =
        serde_json::from_str(std::str::from_utf8(&tl_cli.stdout).unwrap().trim()).unwrap();
    assert_eq!(tv["events"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn sec_company_facts_optional_fetch_offline_budget_and_warm_cache() {
    use company_intel::clock::shared_system_clock;
    use company_intel::config::AppConfig;
    use company_intel::scheduler::Scheduler;
    use company_intel::sources::sec::lookup_company_facts;
    use company_intel::transport::{ReplayEntry, ReplayTransport};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let body = serde_json::json!({
        "cik": 999001,
        "entityName": "SYNTHETIC ACME CORP",
        "facts": {
            "us-gaap": {
                "Revenues": {
                    "units": {
                        "USD": [
                            {"start":"2023-01-01","end":"2023-12-31","val":100,"form":"10-K","fp":"FY","fy":2023,"filed":"2024-02-01","accn":"0000999001-24-000001"},
                            {"start":"2024-01-01","end":"2024-12-31","val":125,"form":"10-K","fp":"FY","fy":2024,"filed":"2025-02-01","accn":"0000999001-25-000001"}
                        ]
                    }
                }
            }
        }
    });
    let url = "https://data.sec.gov/api/xbrl/companyfacts/CIK0000999001.json";
    let mut map = BTreeMap::new();
    map.insert(
        url.to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("application/json".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body,
            body_text: None,
            final_url: Some(url.to_string()),
        }],
    );
    let rp = Arc::new(ReplayTransport::from_map(map, true));

    // 1. Live mode without INTEL_SEC_USER_AGENT fails cleanly with prerequisite_missing.
    let mut cfg_live = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg_live.sec_user_agent = None;
    let req_t = Arc::new(company_intel::transport::ReqwestTransport::new(5, 2).unwrap());
    let sched_live = Scheduler::new(cfg_live, store.clone(), shared_system_clock(), req_t);
    let (s_none, rep_none) = lookup_company_facts(&sched_live, "999001").await;
    assert!(s_none.is_none());
    assert_eq!(rep_none.status, "prerequisite_missing");

    // 2. Uncached offline with live transport blocks outbound request cleanly (zero network/DNS!).
    let mut cfg_off = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg_off.offline = true;
    let req_off = Arc::new(company_intel::transport::ReqwestTransport::new(5, 2).unwrap());
    let sched_off = Scheduler::new(cfg_off, store.clone(), shared_system_clock(), req_off);
    let (s_off, rep_off) = lookup_company_facts(&sched_off, "999001").await;
    assert!(s_off.is_none());
    assert_eq!(rep_off.status, "unavailable");
    assert!(rep_off.detail.to_ascii_lowercase().contains("offline"));

    // 3. Synthetic replay fetch succeeds (1 dispatch), second call hits warm cache (0 extra dispatches!).
    let cfg_rp = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let sched_rp = Scheduler::new(cfg_rp, store.clone(), shared_system_clock(), rp.clone());
    let (s1, r1) = lookup_company_facts(&sched_rp, "999001").await;
    assert_eq!(r1.status, "ok");
    assert_eq!(s1.unwrap().growth[0].growth_pct.as_deref(), Some("25.00"));
    assert_eq!(sched_rp.requests_used(), 1);

    let (s2, r2) = lookup_company_facts(&sched_rp, "999001").await;
    assert_eq!(r2.status, "ok");
    assert!(s2.is_some());
    assert_eq!(
        sched_rp.requests_used(),
        1,
        "warm cache must spend 0 extra requests"
    );
}

#[test]
fn reversible_compaction_rehearsal_interrupt_resume_and_byte_identical_rollback() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    let work_dir = tmp.path().join("work");
    let store = Store::open(&src_dir).unwrap();
    let now = Utc::now();
    let opts = options_explicit_row_id();

    let mut rows = Vec::new();
    for i in 1..=20u64 {
        let rid = format!("r{i}");
        let inp = make_input(&rid);
        let mut rec = IntelRecord::empty(inp.clone(), now, true);
        rec.identity_state = IdentityState::Verified;
        rec.retrieval_state = RetrievalState::Complete;
        rec.fields.insert(
            "lei".into(),
            ev(
                "lei",
                "549300DEMO0000000001",
                json!("549300DEMO0000000001"),
                "gleif",
                "LEI",
            ),
        );
        rec.summary = format!(
            "Synthetic company record #{i} with repeated descriptive payload text for deflate compression."
        );
        rows.push((i, rid, inp, "done", rec));
    }
    seed_run(&store, "cmp1", &"7".repeat(64), &opts, rows);
    drop(store);

    let rep = company_intel::store::compaction::rehearse_reversible_compaction(
        &src_dir, &work_dir, "cmp1", 7,
    )
    .unwrap();
    assert_eq!(rep.rows_compacted, 20);
    assert_eq!(rep.rows_resumed_after_interrupt, 13);
    assert_eq!(rep.rows_restored, 20);
    assert!(rep.all_row_digests_matched);
    assert!(rep.csv_byte_identical);
    assert_eq!(rep.integrity_check, "ok");
    assert!(rep.compressed_blob_bytes < rep.raw_record_json_bytes);
}

#[tokio::test]
async fn multipart_dataset_preview_budget_guard_corrupt_retry_and_resume_recovery() {
    use company_intel::clock::shared_system_clock;
    use company_intel::config::AppConfig;
    use company_intel::datasets::{
        MultipartDownloadPart, MultipartPart, preview_multipart_download, stage_multipart_download,
    };
    use company_intel::scheduler::Scheduler;
    use company_intel::transport::{ReplayEntry, ReplayTransport};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let p1 = b"company_number,company_name\n00445790,ALPHA LTD\n";
    let p2 = b"company_number,company_name\n00123456,BETA LTD\n";
    let sha1 = hex::encode(Sha256::digest(p1));
    let sha2 = hex::encode(Sha256::digest(p2));

    let parts = vec![
        MultipartDownloadPart {
            part: MultipartPart {
                part_index: 1,
                total_parts: 2,
                snapshot_date: "2026-12-01".into(),
                filename: "ch_part1.csv".into(),
            },
            url: "https://download.companieshouse.gov.uk/ch_part1.csv".into(),
            expected_sha256: sha1.clone(),
            expected_bytes: p1.len() as u64,
        },
        MultipartDownloadPart {
            part: MultipartPart {
                part_index: 2,
                total_parts: 2,
                snapshot_date: "2026-12-01".into(),
                filename: "ch_part2.csv".into(),
            },
            url: "https://download.companieshouse.gov.uk/ch_part2.csv".into(),
            expected_sha256: sha2,
            expected_bytes: p2.len() as u64,
        },
    ];

    // Preview detects over-budget plan with zero network calls.
    let small_plan = preview_multipart_download(&parts, 10).unwrap();
    assert!(!small_plan.fits_budget);

    // Pre-seed verified part 1 + CORRUPT part 2 to verify interruption recovery & bad-digest cleanup!
    let staging = tmp.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("ch_part1.csv"), p1).unwrap();
    std::fs::write(staging.join("ch_part2.csv"), b"CORRUPT").unwrap();

    let mut map = BTreeMap::new();
    map.insert(
        "https://download.companieshouse.gov.uk/ch_part1.csv".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/csv".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: Value::Null,
            body_text: Some(std::str::from_utf8(p1).unwrap().to_string()),
            final_url: None,
        }],
    );
    map.insert(
        "https://download.companieshouse.gov.uk/ch_part2.csv".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/csv".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: Value::Null,
            body_text: Some(std::str::from_utf8(p2).unwrap().to_string()),
            final_url: None,
        }],
    );
    let rp = Arc::new(ReplayTransport::from_map(map, true));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let sched = Scheduler::new(cfg, store, shared_system_clock(), rp);

    let staged = stage_multipart_download(&sched, &parts, &staging, 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(staged.parts_resumed_from_staging, 1);
    assert_eq!(staged.parts_fetched, 1);
    assert_eq!(std::fs::read(staging.join("ch_part2.csv")).unwrap(), p2);
}

#[test]
fn cli_search_unicode_matches_accented_rows() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();
    let opts = options_explicit_row_id();
    let inp = make_input("fr1");
    let mut rec = IntelRecord::empty(inp.clone(), now, true);
    rec.identity_state = IdentityState::Verified;
    rec.retrieval_state = RetrievalState::Complete;
    rec.fields.insert(
        "legal_name".into(),
        ev(
            "legal_name",
            "FR-SIRENE:001234567",
            json!("ÉTOILE SYNTHÉTIQUE SAS"),
            "fr-insee-sirene",
            "001234567",
        ),
    );
    seed_run(
        &store,
        "uni1",
        &"8".repeat(64),
        &opts,
        vec![(1, "fr1".into(), inp, "done", rec)],
    );

    let out = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--format",
            "json",
            "search",
            "--q",
            "e\u{0301}toile",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total"], 1);
    assert_eq!(v["items"][0]["row_id"], "fr1");
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
