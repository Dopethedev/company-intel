use chrono::{TimeZone, Utc};
use company_intel::clock::{Clock, MockClock};
use company_intel::config::AppConfig;
use company_intel::datasets::import_local_dataset_ns;
use company_intel::diff::diff_runs;
use company_intel::enrich::{
    ADDED_COLUMN_SUFFIXES, ColumnMapping, choose_added_prefix, dry_run_enrich_with_options,
    export_run_outputs, run_enrich_new, run_enrich_resume,
};
use company_intel::error::ExitCode;
use company_intel::explain::{RowSelector, explain_cell_selected};
use company_intel::model::IdentityState;
use company_intel::pipeline::LookupOptions;
use company_intel::review::{
    apply_decisions_csv, export_review_queue_with_options, preview_decisions_csv,
};
use company_intel::scheduler::Scheduler;
use company_intel::security::{csv_formula_safe, decode_row_key, encode_row_key};
use company_intel::store::Store;
use company_intel::transport::ReplayTransport;
use company_intel::verify::verify_manifest_bundle;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn pilot_ref() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("AI_UK_PILOT/reference.csv")
}

fn pilot_queries() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("AI_UK_PILOT/queries.csv")
}

fn fixed_clock(h: u32, m: u32, s: u32) -> Arc<MockClock> {
    Arc::new(MockClock::new(
        Utc.with_ymd_and_hms(2026, 12, 23, h, m, s).unwrap(),
    ))
}

fn make_offline_scheduler(data_dir: &Path, clock: Arc<MockClock>) -> (Store, Scheduler) {
    let store = Store::open(data_dir).unwrap();
    let mut cfg = AppConfig::default_with_data_dir(data_dir.to_path_buf());
    cfg.offline = true;
    cfg.max_requests = Some(0);
    let transport = Arc::new(ReplayTransport::from_map(BTreeMap::new(), false));
    let sched = Scheduler::new(cfg, store.clone(), clock, transport);
    (store, sched)
}

fn ch_only_opts() -> LookupOptions {
    let mut s = HashSet::new();
    s.insert("companies-house-basic".to_string());
    LookupOptions {
        requested_fields: vec![],
        enabled_sources: Some(s),
        explain: false,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    }
}

/// Minutes 0–10: `@acct` vs `'@acct` must verify cleanly, target the exact chosen row in
/// both directions, reject tampered row_key/row_index/row_id, and survive reopen/re-export/diff.
#[tokio::test]
async fn formula_collision_pair_verifies_and_reviews_exact_row_both_directions() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 0, 0);
    let (store, sched) = make_offline_scheduler(&state, clock.clone());
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let in_csv = tmp.path().join("pair.csv");
    std::fs::write(
        &in_csv,
        "row_id,name,country\n@acct,Tesco,GB\n'@acct,Tesco,GB\n",
    )
    .unwrap();
    let out_csv = tmp.path().join("out.csv");
    let res = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.total_rows, 2);
    assert_eq!(res.review_rows, 2);

    // Original untouched bundle must verify with zero errors!
    let rep = verify_manifest_bundle(&tmp.path().join("out.manifest.json")).unwrap();
    assert!(rep.ok, "verify failed: {:?}", rep.errors);

    // Export queue and confirm distinct canonical row_keys while formula protection stays on.
    let q_csv = tmp.path().join("queue.csv");
    let exported =
        export_review_queue_with_options(&store, &res.run_id, &q_csv, false, false).unwrap();
    assert!(exported >= 4);
    let mut rdr = csv::Reader::from_path(&q_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let col = |n: &str| hdrs.iter().position(|h| h == n).unwrap();
    let qrows: Vec<csv::StringRecord> = rdr.records().map(|r| r.unwrap()).collect();

    let r1 = qrows
        .iter()
        .find(|r| r.get(col("row_index")) == Some("1"))
        .unwrap();
    let r2 = qrows
        .iter()
        .find(|r| r.get(col("row_index")) == Some("2"))
        .unwrap();
    assert_eq!(r1.get(col("row_id")), Some("'@acct"));
    assert_eq!(r2.get(col("row_id")), Some("'@acct"));
    assert_ne!(r1.get(col("row_key")), r2.get(col("row_key")));
    assert_eq!(
        decode_row_key(r1.get(col("row_key")).unwrap()).unwrap(),
        "@acct"
    );
    assert_eq!(
        decode_row_key(r2.get(col("row_key")).unwrap()).unwrap(),
        "'@acct"
    );

    let write_single = |path: &Path,
                        rec: &csv::StringRecord,
                        action: &str,
                        override_idx: Option<&str>,
                        override_key: Option<&str>,
                        override_dec: Option<&str>| {
        let mut wtr = csv::Writer::from_path(path).unwrap();
        wtr.write_record(hdrs.iter()).unwrap();
        let mut v: Vec<String> = rec.iter().map(str::to_string).collect();
        v[col("action")] = action.to_string();
        if let Some(i) = override_idx {
            v[col("row_index")] = i.to_string();
        }
        if let Some(k) = override_key {
            v[col("row_key")] = k.to_string();
        }
        if let Some(d) = override_dec {
            v[col("active_decision_id")] = d.to_string();
        }
        wtr.write_record(&v).unwrap();
        wtr.flush().unwrap();
    };

    // Tampered index/key disagreements must be rejected with zero mutations!
    let tamper_idx = tmp.path().join("tamper_idx.csv");
    write_single(&tamper_idx, r1, "SELECT", Some("2"), None, None);
    assert!(apply_decisions_csv(&store, &res.run_id, &tamper_idx, clock.as_ref()).is_err());

    let tamper_key = tmp.path().join("tamper_key.csv");
    write_single(
        &tamper_key,
        r1,
        "SELECT",
        None,
        Some(r2.get(col("row_key")).unwrap()),
        None,
    );
    assert!(apply_decisions_csv(&store, &res.run_id, &tamper_key, clock.as_ref()).is_err());

    // Legacy queue without row_key must refuse ambiguous '@acct!
    let legacy_q = tmp.path().join("legacy_ambig.csv");
    std::fs::write(
        &legacy_q,
        format!(
            "run_id,row_id,candidate_set_fingerprint,candidate_id,action\n{},'@acct,{},{},SELECT\n",
            res.run_id,
            r1.get(col("candidate_set_fingerprint")).unwrap(),
            r1.get(col("candidate_id")).unwrap(),
        ),
    )
    .unwrap();
    assert!(apply_decisions_csv(&store, &res.run_id, &legacy_q, clock.as_ref()).is_err());

    // Preview + apply for row_index=1 MUST mutate ONLY @acct (index 1), leaving '@acct (index 2) in review!
    let dec1 = tmp.path().join("dec1.csv");
    write_single(&dec1, r1, "SELECT", None, None, None);
    let prev1 = preview_decisions_csv(&store, &res.run_id, &dec1, clock.as_ref()).unwrap();
    assert_eq!(prev1.affected_row_ids, vec!["@acct".to_string()]);
    assert_eq!(
        store
            .get_row_by_index(&res.run_id, 1)
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::Review
    );
    let app1 = apply_decisions_csv(&store, &res.run_id, &dec1, clock.as_ref()).unwrap();
    assert_eq!(app1.applied, 1);

    // Reopen fresh Store handle to simulate process restart.
    drop(sched);
    drop(store);
    let store2 = Store::open(&state).unwrap();
    assert_eq!(
        store2
            .get_row_by_index(&res.run_id, 1)
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::UserSelected
    );
    assert_eq!(
        store2
            .get_row_by_index(&res.run_id, 2)
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::Review
    );
    assert_eq!(
        store2.review_history(&res.run_id, "@acct").unwrap().len(),
        1
    );
    assert_eq!(
        store2.review_history(&res.run_id, "'@acct").unwrap().len(),
        0
    );

    // Now select row_index=2 in the opposite direction and verify re-export, explain, and diff.
    let dec2 = tmp.path().join("dec2.csv");
    write_single(&dec2, r2, "SELECT", None, None, None);
    let app2 = apply_decisions_csv(&store2, &res.run_id, &dec2, clock.as_ref()).unwrap();
    assert_eq!(app2.applied, 1);
    assert_eq!(
        store2
            .get_row_by_index(&res.run_id, 2)
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::UserSelected
    );

    let reexp = tmp.path().join("after.csv");
    export_run_outputs(&store2, &res.run_id, &reexp, true, false, clock.now()).unwrap();
    let rep_after = verify_manifest_bundle(&tmp.path().join("after.manifest.json")).unwrap();
    assert!(
        rep_after.ok,
        "post-review verify failed: {:?}",
        rep_after.errors
    );

    let exp1 = explain_cell_selected(
        &store2,
        &res.run_id,
        RowSelector::RowKey(&encode_row_key("@acct")),
        "legal_name",
    )
    .unwrap();
    let exp2 = explain_cell_selected(
        &store2,
        &res.run_id,
        RowSelector::RowId("'@acct"),
        "legal_name",
    )
    .unwrap();
    assert_eq!(exp1.row_index, Some(1));
    assert_eq!(exp2.row_index, Some(2));
    assert_eq!(exp1.review_history.len(), 1);
    assert_eq!(exp2.review_history.len(), 1);

    // Confirm resume & diff stay clean with canonical IDs.
    let (_, sched2) = make_offline_scheduler(&state, clock.clone());
    let resumed = run_enrich_resume(&sched2, &res.run_id, None, false)
        .await
        .unwrap();
    assert_eq!(resumed.completed_rows, 2);
    let diff = diff_runs(&store2, &res.run_id, &res.run_id).unwrap();
    assert_eq!(diff.counts.unchanged, 2);
}

/// Table-driven identity contract across formula-active, leading-zero, apostrophe, numeric, and UTF-8 IDs.
#[tokio::test]
async fn table_driven_special_row_ids_preserve_safe_and_raw_contracts() {
    let ids = [
        "@acct",
        "'@acct",
        "+001",
        "'+001",
        "-7",
        "=1+1",
        "0042",
        "42",
        "it's",
        "αβγ-東京",
    ];
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 1, 0);
    let (store, sched) = make_offline_scheduler(&state, clock);
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let in_csv = tmp.path().join("special.csv");
    {
        let mut wtr = csv::Writer::from_path(&in_csv).unwrap();
        wtr.write_record(["row_id", "registry", "number"]).unwrap();
        for id in ids {
            wtr.write_record([id, "GB", "00445790"]).unwrap();
        }
        wtr.flush().unwrap();
    }

    let safe_csv = tmp.path().join("safe.csv");
    let raw_csv = tmp.path().join("raw.csv");
    let r_safe = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&safe_csv),
        true,
        false,
    )
    .await
    .unwrap();
    let r_raw = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&raw_csv),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_safe.total_rows, ids.len() as u64);
    assert_eq!(r_raw.total_rows, ids.len() as u64);

    assert!(
        verify_manifest_bundle(&tmp.path().join("safe.manifest.json"))
            .unwrap()
            .ok
    );
    assert!(
        verify_manifest_bundle(&tmp.path().join("raw.manifest.json"))
            .unwrap()
            .ok
    );

    let mut sr = csv::Reader::from_path(&safe_csv).unwrap();
    let sh = sr.headers().unwrap().clone();
    let scol = |n: &str| sh.iter().position(|h| h == n).unwrap();
    let mut rr = csv::Reader::from_path(&raw_csv).unwrap();
    let rh = rr.headers().unwrap().clone();
    let rcol = |n: &str| rh.iter().position(|h| h == n).unwrap();

    for ((srec, rrec), expected_id) in sr.records().zip(rr.records()).zip(ids.iter()) {
        let srec = srec.unwrap();
        let rrec = rrec.unwrap();
        let exp_key = encode_row_key(expected_id);
        assert_eq!(
            srec.get(scol("ci_row_id")).unwrap(),
            csv_formula_safe(expected_id)
        );
        assert_eq!(srec.get(scol("ci_row_key")).unwrap(), exp_key);
        assert_eq!(rrec.get(rcol("ci_row_id")).unwrap(), *expected_id);
        assert_eq!(rrec.get(rcol("ci_row_key")).unwrap(), exp_key);
        assert_eq!(
            decode_row_key(srec.get(scol("ci_row_key")).unwrap()).unwrap(),
            *expected_id
        );
    }
}

/// Minutes 10–16: Duplicate/empty headers rejected before creating any run; dry-run agrees.
#[tokio::test]
async fn duplicate_and_empty_headers_rejected_without_phantom_run() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 2, 0);
    let (store, sched) = make_offline_scheduler(&state, clock);

    let dup = tmp.path().join("dup.csv");
    std::fs::write(
        &dup,
        "row_id,registry,number,Notes,Notes\nE01,GB,00445790,first,second\n",
    )
    .unwrap();
    let e_dry = dry_run_enrich_with_options(
        &store,
        &dup,
        &ColumnMapping::default(),
        &[],
        None,
        true,
        "normal",
        false,
    )
    .unwrap_err();
    assert_eq!(e_dry.exit_code(), ExitCode::InvalidInvocation);
    assert!(
        e_dry.to_string().contains("[4, 5]"),
        "expected 1-based positions: {e_dry}"
    );

    let e_run = run_enrich_new(
        &sched,
        &dup,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(e_run.exit_code(), ExitCode::InvalidInvocation);
    assert!(e_run.to_string().contains("Notes"));
    assert_eq!(store.list_runs(10).unwrap().len(), 0);

    let empty_hdr = tmp.path().join("empty_hdr.csv");
    std::fs::write(
        &empty_hdr,
        "row_id,registry,number,,Extra\nE01,GB,00445790,val,ok\n",
    )
    .unwrap();
    let e_empty = run_enrich_new(
        &sched,
        &empty_hdr,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(e_empty.exit_code(), ExitCode::InvalidInvocation);
    assert!(e_empty.to_string().contains("[4]"), "{e_empty}");
    assert_eq!(store.list_runs(10).unwrap().len(), 0);

    // Valid CSV with quoted commas and embedded newlines succeeds cleanly.
    let messy = tmp.path().join("messy.csv");
    std::fs::write(
        &messy,
        "row_id,registry,number,Notes\nE01,GB,00445790,\"line1, a\nline2\"\n",
    )
    .unwrap();
    let ok = run_enrich_new(
        &sched,
        &messy,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(ok.total_rows, 1);
    let stored = store.get_row_by_id(&ok.run_id, "E01").unwrap().unwrap();
    assert_eq!(
        stored.input.extra.get("Notes").map(String::as_str),
        Some("line1, a\nline2")
    );
}

/// Minutes 10–16: Generated duplicate IDs never collide with `X__dup3` or `r1`, and malformed
/// CSV mid-file leaves zero phantom `running` jobs (while keeping other runs intact).
#[tokio::test]
async fn generated_duplicate_ids_and_midfile_corruption_never_collide_or_leak_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 3, 0);
    let (store, sched) = make_offline_scheduler(&state, clock);
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let collide = tmp.path().join("collide.csv");
    std::fs::write(
        &collide,
        "row_id,name,country\nX,Tesco,GB\nX__dup3,Tesco,GB\nX,Tesco,GB\n,Tesco,GB\nr4,Tesco,GB\n",
    )
    .unwrap();
    let out_csv = tmp.path().join("collide_out.csv");
    let res = run_enrich_new(
        &sched,
        &collide,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.total_rows, 5);
    assert_eq!(res.completed_rows, 5);
    assert!(
        verify_manifest_bundle(&tmp.path().join("collide_out.manifest.json"))
            .unwrap()
            .ok
    );

    let rows = store.all_rows(&res.run_id).unwrap();
    let ids: Vec<String> = rows.into_iter().map(|r| r.row_id).collect();
    assert_eq!(ids.len(), 5);
    let uniq: HashSet<&String> = ids.iter().collect();
    assert_eq!(uniq.len(), 5, "all row IDs must be unique: {ids:?}");
    assert!(ids.contains(&"X__dup3".to_string()));
    assert!(ids.contains(&"r4".to_string()));

    // Now test malformed CSV quote after 2 valid rows -> exit 3, existing run untouched, zero new runs!
    let bad = tmp.path().join("bad_mid.csv");
    std::fs::write(
        &bad,
        "row_id,name,country\nA,Tesco,GB\nB,Barclays,GB\n\"unterminated,Tesco,GB\n",
    )
    .unwrap();
    let err = run_enrich_new(
        &sched,
        &bad,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::InvalidInvocation);
    let runs = store.list_runs(10).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].run_id, res.run_id);

    // Also test non-UTF-8 bytes after 2 valid rows -> exit 3, zero new runs!
    let bad_utf8 = tmp.path().join("bad_utf8.csv");
    std::fs::write(
        &bad_utf8,
        b"row_id,name,country\nA,Tesco,GB\nB,Barclays,GB\nC,\xff\xfe,GB\n",
    )
    .unwrap();
    let err2 = run_enrich_new(
        &sched,
        &bad_utf8,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(err2.exit_code(), ExitCode::InvalidInvocation);
    assert_eq!(store.list_runs(10).unwrap().len(), 1);
}

/// Minutes 10–16: When every built-in output prefix already exists, prefix selection expands
/// deterministically across ALL suffixes (including `data_origin` and `row_key`).
#[tokio::test]
async fn exhaustive_prefix_collision_expands_and_preserves_all_original_cells() {
    let headers = vec![
        "row_id".to_string(),
        "registry".to_string(),
        "number".to_string(),
        "ci_row_id".to_string(),
        "intel_row_id".to_string(),
        "ci2_row_id".to_string(),
        "ci3_row_id".to_string(),
        "company_intel_row_id".to_string(),
        "company_intel_2_data_origin".to_string(),
        "company_intel_3_row_key".to_string(),
    ];
    assert_eq!(choose_added_prefix(&headers), "company_intel_4_");
    assert!(ADDED_COLUMN_SUFFIXES.contains(&"row_key"));
    assert!(ADDED_COLUMN_SUFFIXES.contains(&"data_origin"));

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 4, 0);
    let (store, sched) = make_offline_scheduler(&state, clock);
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let in_csv = tmp.path().join("prefixes.csv");
    std::fs::write(
        &in_csv,
        "row_id,registry,number,ci_row_id,intel_row_id,ci2_row_id,ci3_row_id,company_intel_row_id\nE01,GB,00445790,old1,old2,old3,old4,old5\n",
    )
    .unwrap();
    let out_csv = tmp.path().join("out.csv");
    let dry = dry_run_enrich_with_options(
        &store,
        &in_csv,
        &ColumnMapping::default(),
        &[],
        None,
        true,
        "normal",
        false,
    )
    .unwrap();
    assert_eq!(dry.input_quality.output_column_prefix, "company_intel_2_");

    let res = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.verified_rows, 1);

    let rep = verify_manifest_bundle(&tmp.path().join("out.manifest.json")).unwrap();
    assert!(rep.ok, "verify failed: {:?}", rep.errors);

    let mut rdr = csv::Reader::from_path(&out_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let rec = rdr.records().next().unwrap().unwrap();
    let col = |n: &str| hdrs.iter().position(|h| h == n).unwrap();
    assert_eq!(rec.get(col("ci_row_id")), Some("old1"));
    assert_eq!(rec.get(col("intel_row_id")), Some("old2"));
    assert_eq!(rec.get(col("ci2_row_id")), Some("old3"));
    assert_eq!(rec.get(col("ci3_row_id")), Some("old4"));
    assert_eq!(rec.get(col("company_intel_row_id")), Some("old5"));
    assert_eq!(rec.get(col("company_intel_2_row_id")), Some("E01"));
    assert_eq!(
        decode_row_key(rec.get(col("company_intel_2_row_key")).unwrap()).unwrap(),
        "E01"
    );
}

/// Minutes 16–20: Legacy REVERT without active_decision_id is refused even if column is dropped;
/// `--include-decided` retrieves a valid undo row; old undo file cannot undo a newer decision.
#[tokio::test]
async fn revert_replay_blocked_and_include_decided_supports_safe_undo() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 5, 0);
    let (store, sched) = make_offline_scheduler(&state, clock.clone());
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let res = run_enrich_new(
        &sched,
        &pilot_queries(),
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    let q1 = tmp.path().join("q1.csv");
    export_review_queue_with_options(&store, &res.run_id, &q1, false, false).unwrap();

    let read_all = |p: &Path| {
        let mut r = csv::Reader::from_path(p).unwrap();
        let h = r.headers().unwrap().clone();
        let rows: Vec<csv::StringRecord> = r.records().map(|x| x.unwrap()).collect();
        (h, rows)
    };
    let (h1, rows1) = read_all(&q1);
    let col = |h: &csv::StringRecord, n: &str| h.iter().position(|x| x == n).unwrap();
    let a01 = rows1
        .iter()
        .find(|r| r.get(col(&h1, "row_id")) == Some("A01"))
        .unwrap();
    let a02 = rows1
        .iter()
        .find(|r| r.get(col(&h1, "row_id")) == Some("A02"))
        .unwrap();

    let write_rows = |p: &Path, h: &[String], rs: &[Vec<String>]| {
        let mut w = csv::Writer::from_path(p).unwrap();
        w.write_record(h).unwrap();
        for r in rs {
            w.write_record(r).unwrap();
        }
        w.flush().unwrap();
    };
    let h1v: Vec<String> = h1.iter().map(str::to_string).collect();
    let mut sel1 = a01.iter().map(str::to_string).collect::<Vec<_>>();
    sel1[col(&h1, "action")] = "SELECT".to_string();
    let sel1_p = tmp.path().join("sel1.csv");
    write_rows(&sel1_p, &h1v, &[sel1.clone()]);
    apply_decisions_csv(&store, &res.run_id, &sel1_p, clock.as_ref()).unwrap();

    // 1. Drop active_decision_id column completely -> REVERT MUST fail!
    let drop_i = col(&h1, "active_decision_id");
    let hn: Vec<String> = h1v
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != drop_i)
        .map(|(_, s)| s.clone())
        .collect();
    let mut rev_nocol = sel1
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != drop_i)
        .map(|(_, s)| s.clone())
        .collect::<Vec<_>>();
    rev_nocol[hn.iter().position(|x| x == "action").unwrap()] = "REVERT".to_string();
    let rev_nocol_p = tmp.path().join("rev_nocol.csv");
    write_rows(&rev_nocol_p, &hn, &[rev_nocol]);
    assert!(apply_decisions_csv(&store, &res.run_id, &rev_nocol_p, clock.as_ref()).is_err());

    // 2. Also cannot overwrite already-decided A01 with an omitted active_decision_id column!
    let sel_nocol_p = tmp.path().join("sel_nocol.csv");
    let sel_nocol: Vec<String> = sel1
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != drop_i)
        .map(|(_, s)| s.clone())
        .collect();
    write_rows(&sel_nocol_p, &hn, &[sel_nocol]);
    assert!(apply_decisions_csv(&store, &res.run_id, &sel_nocol_p, clock.as_ref()).is_err());

    // 3. Export with --include-decided to get active decision ID #1 and REVERT cleanly.
    let q_inc = tmp.path().join("q_inc.csv");
    export_review_queue_with_options(&store, &res.run_id, &q_inc, false, true).unwrap();
    let (hi, rowsi) = read_all(&q_inc);
    let hiv: Vec<String> = hi.iter().map(str::to_string).collect();
    let a01_inc = rowsi
        .iter()
        .find(|r| r.get(col(&hi, "row_id")) == Some("A01"))
        .unwrap();
    assert_eq!(a01_inc.get(col(&hi, "active_decision_id")), Some("1"));
    let mut rev1 = a01_inc.iter().map(str::to_string).collect::<Vec<_>>();
    rev1[col(&hi, "action")] = "REVERT".to_string();
    let rev1_p = tmp.path().join("rev1.csv");
    write_rows(&rev1_p, &hiv, &[rev1.clone()]);
    assert_eq!(
        apply_decisions_csv(&store, &res.run_id, &rev1_p, clock.as_ref())
            .unwrap()
            .reverted,
        1
    );

    // 4. Re-select A01 (decision #2), then replay rev1 alongside valid A02 SELECT -> atomic refusal!
    apply_decisions_csv(&store, &res.run_id, &sel1_p, clock.as_ref()).unwrap();
    let mut sel_a02 = a02.iter().map(str::to_string).collect::<Vec<_>>();
    sel_a02[col(&hi, "action")] = "SELECT".to_string();
    let mixed_p = tmp.path().join("mixed.csv");
    write_rows(&mixed_p, &hiv, &[rev1, sel_a02]);
    assert!(apply_decisions_csv(&store, &res.run_id, &mixed_p, clock.as_ref()).is_err());
    assert_eq!(
        store
            .get_row_by_id(&res.run_id, "A01")
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::UserSelected
    );
    assert_eq!(
        store
            .get_row_by_id(&res.run_id, "A02")
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::Review
    );
    assert_eq!(store.review_history(&res.run_id, "A01").unwrap().len(), 2);

    // 5. Also verify REJECT -> --include-decided -> REVERT works!
    let q_rej = tmp.path().join("q_rej.csv");
    export_review_queue_with_options(&store, &res.run_id, &q_rej, false, false).unwrap();
    let (hr, rowsr) = read_all(&q_rej);
    let hrv: Vec<String> = hr.iter().map(str::to_string).collect();
    let mut rej_a02 = rowsr
        .iter()
        .find(|r| r.get(col(&hr, "row_id")) == Some("A02"))
        .unwrap()
        .iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    rej_a02[col(&hr, "action")] = "REJECT".to_string();
    let rej_p = tmp.path().join("rej_a02.csv");
    write_rows(&rej_p, &hrv, &[rej_a02]);
    assert_eq!(
        apply_decisions_csv(&store, &res.run_id, &rej_p, clock.as_ref())
            .unwrap()
            .rejected,
        1
    );

    let q_inc2 = tmp.path().join("q_inc2.csv");
    export_review_queue_with_options(&store, &res.run_id, &q_inc2, false, true).unwrap();
    let (hi2, rowsi2) = read_all(&q_inc2);
    let hi2v: Vec<String> = hi2.iter().map(str::to_string).collect();
    let mut rev_a02 = rowsi2
        .iter()
        .find(|r| r.get(col(&hi2, "row_id")) == Some("A02"))
        .unwrap()
        .iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    rev_a02[col(&hi2, "action")] = "REVERT".to_string();
    let rev_a02_p = tmp.path().join("rev_a02.csv");
    write_rows(&rev_a02_p, &hi2v, &[rev_a02]);
    assert_eq!(
        apply_decisions_csv(&store, &res.run_id, &rev_a02_p, clock.as_ref())
            .unwrap()
            .reverted,
        1
    );
    assert_eq!(
        store
            .get_row_by_id(&res.run_id, "A02")
            .unwrap()
            .unwrap()
            .record
            .unwrap()
            .identity_state,
        IdentityState::Review
    );
}

/// Minutes 16–20: `explain` rejects ambiguous `--row 1` when row_index=1 has row_id='2'
/// and row_index=2 has row_id='1', while `--row-id`, `--row-index`, and `--row-key` succeed.
#[tokio::test]
async fn explain_rejects_ambiguous_numeric_row_and_supports_explicit_selectors() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 6, 0);
    let (store, sched) = make_offline_scheduler(&state, clock);
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    let in_csv = tmp.path().join("numids.csv");
    std::fs::write(
        &in_csv,
        "row_id,registry,number\n2,GB,00445790\n1,GB,00048839\n001,GB,00519500\n",
    )
    .unwrap();
    let res = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap();

    let amb = explain_cell_selected(&store, &res.run_id, RowSelector::Auto("1"), "legal_name")
        .unwrap_err();
    assert_eq!(amb.exit_code(), ExitCode::InvalidInvocation);
    assert!(amb.to_string().contains("--row-index 1"));
    assert!(amb.to_string().contains("--row-id '1'"));

    let by_idx =
        explain_cell_selected(&store, &res.run_id, RowSelector::RowIndex(1), "legal_name").unwrap();
    assert_eq!(by_idx.row_id, "2");
    assert_eq!(
        by_idx.selected_value.as_ref().and_then(|v| v.as_str()),
        Some("TESCO PLC")
    );

    let by_id =
        explain_cell_selected(&store, &res.run_id, RowSelector::RowId("1"), "legal_name").unwrap();
    assert_eq!(by_id.row_id, "1");
    assert_eq!(
        by_id.selected_value.as_ref().and_then(|v| v.as_str()),
        Some("BARCLAYS PLC")
    );

    // Zero-padded "001" MUST resolve to literal row_id "001", never row_index 1!
    let by_auto_zp =
        explain_cell_selected(&store, &res.run_id, RowSelector::Auto("001"), "legal_name").unwrap();
    assert_eq!(by_auto_zp.row_id, "001");
    assert_eq!(
        by_auto_zp.selected_value.as_ref().and_then(|v| v.as_str()),
        Some("TESCO STORES LIMITED")
    );

    let by_key = explain_cell_selected(
        &store,
        &res.run_id,
        RowSelector::RowKey(&encode_row_key("001")),
        "legal_name",
    )
    .unwrap();
    assert_eq!(by_key.row_id, "001");
    assert_eq!(by_key.row_index, Some(3));
}

/// Independent edge-case hunt: UTF-8 BOM + CRLF in review decisions CSV, zero-row CSV bundle
/// verification, diff accuracy on `@acct` vs `'@acct`, and verify catching tampered row_key/index
/// even after manifest SHA-256 recomputation.
#[tokio::test]
async fn bom_review_csv_zero_row_bundle_diff_isolation_and_tampered_row_key_verify() {
    use sha2::{Digest, Sha256};

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let clock = fixed_clock(6, 7, 0);
    let (store, sched) = make_offline_scheduler(&state, clock.clone());
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &pilot_ref(),
        Some("2026-12-23"),
        100_000_000,
        false,
    )
    .unwrap();

    // 1. Headers-only zero-row CSV enriches & verifies cleanly.
    let zero_in = tmp.path().join("zero.csv");
    std::fs::write(&zero_in, "row_id,registry,number\n").unwrap();
    let zero_out = tmp.path().join("zero_out.csv");
    let zres = run_enrich_new(
        &sched,
        &zero_in,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&zero_out),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(zres.total_rows, 0);
    assert!(
        verify_manifest_bundle(&tmp.path().join("zero_out.manifest.json"))
            .unwrap()
            .ok
    );

    // 2. Two runs with `@acct` vs `'@acct`: review `@acct` in run 2, verify diff isolates `@acct` only.
    let pair_in = tmp.path().join("pair2.csv");
    std::fs::write(
        &pair_in,
        "row_id,name,country\n@acct,Tesco,GB\n'@acct,Tesco,GB\n",
    )
    .unwrap();
    let r_old = run_enrich_new(
        &sched,
        &pair_in,
        &ColumnMapping::default(),
        &ch_only_opts(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    let r_new = run_enrich_new(
        &sched,
        &pair_in,
        &ColumnMapping::default(),
        &ch_only_opts(),
        Some(&tmp.path().join("pair2_out.csv")),
        true,
        false,
    )
    .await
    .unwrap();

    let q_path = tmp.path().join("pair2_q.csv");
    export_review_queue_with_options(&store, &r_new.run_id, &q_path, false, false).unwrap();
    let mut rdr = csv::Reader::from_path(&q_path).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let col = |n: &str| hdrs.iter().position(|h| h == n).unwrap();
    let row1 = rdr
        .records()
        .map(|r| r.unwrap())
        .find(|r| r.get(col("row_index")) == Some("1"))
        .unwrap();

    // Write decisions CSV with UTF-8 BOM, CRLF line endings, and a quoted note with comma.
    let bom_dec = tmp.path().join("bom_dec.csv");
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        {
            let mut wtr = csv::WriterBuilder::new()
                .terminator(csv::Terminator::CRLF)
                .from_writer(&mut buf);
            wtr.write_record(hdrs.iter()).unwrap();
            let mut v: Vec<String> = row1.iter().map(str::to_string).collect();
            v[col("action")] = "SELECT".to_string();
            v[col("note")] = "checked, confirmed".to_string();
            wtr.write_record(&v).unwrap();
            wtr.flush().unwrap();
        }
        std::fs::write(&bom_dec, buf).unwrap();
    }
    let app = apply_decisions_csv(&store, &r_new.run_id, &bom_dec, clock.as_ref()).unwrap();
    assert_eq!(app.applied, 1);

    let diff = diff_runs(&store, &r_old.run_id, &r_new.run_id).unwrap();
    assert_eq!(diff.counts.corrected_by_reviewer, 1);
    assert_eq!(diff.counts.unchanged, 1);
    assert_eq!(diff.sample_changes[0].row_id, "@acct");

    // 3. Re-sign a tampered CSV (row_key changed on row 1) and ensure verify STILL fails!
    let t_csv = tmp.path().join("pair2_out.csv");
    let t_ev = tmp.path().join("pair2_out.evidence.jsonl");
    let t_man = tmp.path().join("pair2_out.manifest.json");
    let orig_csv = std::fs::read_to_string(&t_csv).unwrap();
    let bad_csv = orig_csv.replacen(&encode_row_key("@acct"), &encode_row_key("'@acct"), 1);
    std::fs::write(&t_csv, &bad_csv).unwrap();
    let mut man_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&t_man).unwrap()).unwrap();
    man_val["files"]["csv"]["sha256"] =
        serde_json::Value::String(hex::encode(Sha256::digest(bad_csv.as_bytes())));
    std::fs::write(&t_man, serde_json::to_vec_pretty(&man_val).unwrap()).unwrap();
    let vrep = verify_manifest_bundle(&t_man).unwrap();
    assert!(!vrep.ok);
    assert!(!vrep.row_id_order_match);
    assert!(!vrep.duplicate_row_ids.is_empty());

    // 4. Restore CSV hash, swap JSONL row_index values, re-sign JSONL -> verify catches row_index!
    std::fs::write(&t_csv, &orig_csv).unwrap();
    man_val["files"]["csv"]["sha256"] =
        serde_json::Value::String(hex::encode(Sha256::digest(orig_csv.as_bytes())));
    let orig_ev = std::fs::read_to_string(&t_ev).unwrap();
    let bad_ev = orig_ev.replacen("\"row_index\":1,", "\"row_index\":9,", 1);
    std::fs::write(&t_ev, &bad_ev).unwrap();
    man_val["files"]["evidence_jsonl"]["sha256"] =
        serde_json::Value::String(hex::encode(Sha256::digest(bad_ev.as_bytes())));
    std::fs::write(&t_man, serde_json::to_vec_pretty(&man_val).unwrap()).unwrap();
    let vrep2 = verify_manifest_bundle(&t_man).unwrap();
    assert!(!vrep2.ok);
    assert!(!vrep2.mismatched_rows.is_empty());
}

/// Regression from real-world GLEIF check (HE-X02..X04): supplying an LEI from one jurisdiction
/// together with an unverified registration number from a DIFFERENT register family must NEVER
/// silently ignore the second authoritative ID and auto-verify 100/100.
#[test]
fn cross_jurisdiction_unverified_secondary_authoritative_id_holds_for_review() {
    use chrono::TimeZone;
    use company_intel::model::{Candidate, Freshness, LookupInput, RetrievalMode, SubjectKind};
    use company_intel::resolver::resolve;

    let now = chrono::Utc
        .with_ymd_and_hms(2026, 12, 23, 6, 15, 0)
        .unwrap();
    let cand = Candidate {
        candidate_id: "gleif:549300MKFYEKVRWML317".to_string(),
        subject_kind: SubjectKind::LegalEntity,
        source_name: "gleif".to_string(),
        display_name: "UNILEVER PLC".to_string(),
        legal_name: Some("UNILEVER PLC".to_string()),
        jurisdiction: Some("GB".to_string()),
        country: Some("GB".to_string()),
        city: Some("LONDON".to_string()),
        lei: Some("549300MKFYEKVRWML317".to_string()),
        registry: Some("RA000585".to_string()),
        registry_number: Some("00041424".to_string()),
        cik: None,
        company_status: Some("ACTIVE".to_string()),
        lei_registration_status: Some("ISSUED".to_string()),
        record_ref: Some(
            "https://api.gleif.org/api/v1/lei-records/549300MKFYEKVRWML317".to_string(),
        ),
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: RetrievalMode::Live,
        freshness: Freshness::Fresh,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields: Vec::new(),
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    };

    // 1. Cross-jurisdiction unverified secondary ID (GB LEI + DE HRB) MUST hold for review!
    let cross = LookupInput {
        row_id: Some("X-CROSS".to_string()),
        name: Some("UNILEVER PLC".to_string()),
        country: Some("GB".to_string()),
        registry: Some("DE".to_string()),
        number: Some("HRB 6684".to_string()),
        lei: Some("549300MKFYEKVRWML317".to_string()),
        ..Default::default()
    };
    let rec = resolve(
        cross,
        vec![cand.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        false,
    );
    assert_eq!(rec.identity_state, IdentityState::Review);
    assert_eq!(rec.acceptance_rule, "unlinked_authoritative_identifiers");
    assert!(rec.fields.is_empty(), "legal fields must stay withheld");

    // 2. Legitimate GB alias matching RA000585:00041424 MUST still verify cleanly!
    let same_ok = LookupInput {
        row_id: Some("X-OK".to_string()),
        name: Some("UNILEVER PLC".to_string()),
        country: Some("GB".to_string()),
        registry: Some("GB".to_string()),
        number: Some("00041424".to_string()),
        lei: Some("549300MKFYEKVRWML317".to_string()),
        ..Default::default()
    };
    let rec_ok = resolve(
        same_ok,
        vec![cand.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        false,
    );
    assert_eq!(rec_ok.identity_state, IdentityState::Verified);

    // 3. Same-register conflicting UK number MUST remain Conflict!
    let same_bad = LookupInput {
        row_id: Some("X-BAD".to_string()),
        name: Some("UNILEVER PLC".to_string()),
        country: Some("GB".to_string()),
        registry: Some("GB".to_string()),
        number: Some("02723534".to_string()),
        lei: Some("549300MKFYEKVRWML317".to_string()),
        ..Default::default()
    };
    let rec_bad = resolve(same_bad, vec![cand], None, vec![], vec![], &[], now, false);
    assert_eq!(rec_bad.identity_state, IdentityState::Conflict);
}
