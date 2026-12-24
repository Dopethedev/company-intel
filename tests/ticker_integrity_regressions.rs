use chrono::Utc;
use company_intel::clock::shared_system_clock;
use company_intel::config::AppConfig;
use company_intel::datasets::{
    MultipartDownloadPart, MultipartPart, import_local_dataset_ns, preview_multipart_download,
    stage_multipart_download,
};
use company_intel::enrich::{
    ColumnMapping, dry_run_enrich_full, export_run_outputs, run_enrich_new, run_enrich_resume,
};
use company_intel::model::{IdentityState, LookupInput, RetrievalState};
use company_intel::normalize::normalize_ticker;
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::scheduler::Scheduler;
use company_intel::sources::sec::{parse_company_tickers_exchange_detailed, parse_submissions};
use company_intel::store::Store;
use company_intel::store::compaction::compact_store_in_place;
use company_intel::store::datasets::SecTickerRow;
use company_intel::ticker_audit::audit_run_tickers;
use company_intel::transport::{ReplayEntry, ReplayTransport};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;

const CIK_A: &str = "0000999001";
const CIK_B: &str = "0000999002";
const CIK_C: &str = "0000999003";

fn json_entry(status: u16, body: serde_json::Value) -> ReplayEntry {
    ReplayEntry {
        status,
        content_type: Some("application/json".into()),
        etag: None,
        last_modified: None,
        retry_after: None,
        body,
        body_text: None,
        final_url: None,
    }
}

fn sec_submission(cik: &str, name: &str, tickers: &[&str], exchanges: &[&str]) -> ReplayEntry {
    json_entry(
        200,
        json!({
            "cik": cik,
            "name": name,
            "tickers": tickers,
            "exchanges": exchanges,
            "stateOfIncorporation": "DE",
            "filings": {
                "recent": {
                    "form": ["10-K"],
                    "filingDate": ["2026-10-01"],
                    "accessionNumber": ["0000999001-26-000001"],
                    "primaryDocument": ["annual.htm"]
                }
            }
        }),
    )
}

fn make_sched(
    tmp: &TempDir,
    store: Store,
    map: BTreeMap<String, Vec<ReplayEntry>>,
    sample_dataset: bool,
    max_requests: Option<u64>,
) -> Scheduler {
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg.sample_dataset = sample_dataset;
    cfg.max_requests = max_requests;
    cfg.max_wait_secs = 2;
    Scheduler::new(
        cfg,
        store,
        shared_system_clock(),
        Arc::new(ReplayTransport::from_map(map, true)),
    )
}

fn write_ticker_file(tmp: &TempDir, name: &str, data: serde_json::Value) -> std::path::PathBuf {
    let p = tmp.path().join(name);
    std::fs::write(&p, serde_json::to_vec(&data).unwrap()).unwrap();
    p
}

#[test]
fn ticker_normalization_and_activation_validation_preserve_last_good() {
    assert_eq!(normalize_ticker("  sacme ").as_deref(), Some("SACME"));
    assert_eq!(normalize_ticker("brk.b").as_deref(), Some("BRK.B"));
    assert_eq!(normalize_ticker("bf-b").as_deref(), Some("BF-B"));
    assert_eq!(normalize_ticker("bac/a").as_deref(), Some("BAC/A"));
    assert_eq!(normalize_ticker("   "), None);
    assert_eq!(normalize_ticker("AB CD"), None);
    assert_eq!(normalize_ticker("ABC."), None);
    assert_eq!(normalize_ticker(".ABC"), None);
    assert_eq!(normalize_ticker("A..B"), None);
    assert_eq!(normalize_ticker("???"), None);

    // Valid file with exact duplicate, legitimate punctuated symbol, one invalid row, and shared symbol.
    let valid_mixed = serde_json::to_vec(&json!({
        "fields": ["cik", "name", "ticker", "exchange"],
        "data": [
            [999001, "Alpha Holdings", "brk.b", "NYSE"],
            [999001, "Alpha Holdings", "BRK.B", "NYSE"], // exact duplicate
            [999002, "Beta Corp", "DUAL", "Nasdaq"],
            [999003, "Gamma Corp", "DUAL", "NYSE"],    // legitimate shared symbol across distinct CIKs
            [null, "Invalid Row", "BAD", "ZZ"]         // skipped invalid
        ]
    }))
    .unwrap();
    let (rows, stats) = parse_company_tickers_exchange_detailed(&valid_mixed, "v1").unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(stats.accepted_rows, 3);
    assert_eq!(stats.exact_duplicate_rows, 1);
    assert_eq!(stats.skipped_invalid_rows, 1);
    assert_eq!(stats.disputed_symbol_groups, 1);
    assert_eq!(stats.distinct_ciks, 3);

    // Reject duplicate headers, truncated JSON, empty data, all-invalid, whitespace ticker, conflicting (cik, ticker).
    let dup_hdr = serde_json::to_vec(&json!({
        "fields": ["cik", "CIK", "name", "ticker"],
        "data": [[999001, 999001, "Alpha", "ALP"]]
    }))
    .unwrap();
    assert!(parse_company_tickers_exchange_detailed(&dup_hdr, "bad").is_err());
    assert!(parse_company_tickers_exchange_detailed(br#"{"fields":["cik""#, "bad").is_err());
    let empty_data = serde_json::to_vec(&json!({
        "fields": ["cik", "name", "ticker", "exchange"],
        "data": []
    }))
    .unwrap();
    assert!(parse_company_tickers_exchange_detailed(&empty_data, "bad").is_err());
    let conflict_pk = serde_json::to_vec(&json!({
        "fields": ["cik", "name", "ticker", "exchange"],
        "data": [
            [999001, "Alpha One", "ALP", "NYSE"],
            [999001, "Completely Different Name", "ALP", "NYSE"]
        ]
    }))
    .unwrap();
    assert!(parse_company_tickers_exchange_detailed(&conflict_pk, "bad").is_err());

    // Store-level empty activation guard for BOTH sec-tickers AND companies-house-basic.
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let good_tk = write_ticker_file(
        &tmp,
        "good.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999001, "SYNTHETIC ACME HOLDINGS INC", "SACME", "Nasdaq"],
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SORB", "NYSE"]
            ]
        }),
    );
    let rep1 = import_local_dataset_ns(
        &store,
        "sec-tickers",
        &good_tk,
        Some("2026-01-01"),
        64_000_000,
        true,
    )
    .unwrap();
    assert!(
        store
            .activate_sec_tickers_ns(
                "sample:empty",
                "sample",
                "sample_isolated_local",
                "file:///empty",
                &Utc::now().to_rfc3339(),
                Some("2026-02-01"),
                Some("deadbeef"),
                2,
                &[],
            )
            .is_err()
    );
    assert_eq!(
        store
            .active_dataset_ns("sec-tickers", "sample")
            .unwrap()
            .unwrap()
            .version,
        rep1.version.unwrap()
    );

    // Companies House empty CSV + store-level empty guard preserve previous good snapshot.
    let good_ch = tmp.path().join("ch_good.csv");
    std::fs::write(
        &good_ch,
        "CompanyName,CompanyNumber,CompanyStatus\nALPHA LIMITED,00001234,Active\n",
    )
    .unwrap();
    let ch1 = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &good_ch,
        Some("2026-01-01"),
        64_000_000,
        false,
    )
    .unwrap();
    let empty_ch = tmp.path().join("ch_empty.csv");
    std::fs::write(&empty_ch, "CompanyName,CompanyNumber,CompanyStatus\n").unwrap();
    assert!(
        import_local_dataset_ns(
            &store,
            "companies-house-basic",
            &empty_ch,
            Some("2026-02-01"),
            64_000_000,
            false,
        )
        .is_err()
    );
    assert!(
        store
            .activate_ch_snapshot_ns(
                "empty-ch",
                "normal",
                "user_supplied_local",
                "file:///empty.csv",
                &Utc::now().to_rfc3339(),
                Some("2026-02-01"),
                Some("abc"),
                0,
                &[],
            )
            .is_err()
    );
    assert_eq!(
        store
            .active_dataset_ns("companies-house-basic", "normal")
            .unwrap()
            .unwrap()
            .version,
        ch1.version.unwrap()
    );
}

#[tokio::test]
async fn pinned_same_date_and_delayed_revisions_stay_reproducible_across_resumes_and_stores() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let v1_path = write_ticker_file(
        &tmp,
        "v1.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999001, "SYNTHETIC ACME HOLDINGS INC", "SACME", "Nasdaq"],
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SORB", "NYSE"]
            ]
        }),
    );
    let v2_path = write_ticker_file(
        &tmp,
        "v2.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SACME", "NYSE"],
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SORB", "NYSE"]
            ]
        }),
    );
    let v1 = import_local_dataset_ns(
        &store,
        "sec-tickers",
        &v1_path,
        Some("2026-01-01"),
        64_000_000,
        true,
    )
    .unwrap();

    let mut replay = BTreeMap::new();
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_A}.json"),
        vec![sec_submission(
            CIK_A,
            "SYNTHETIC ACME HOLDINGS INC",
            &["SACME"],
            &["Nasdaq"],
        )],
    );
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_B}.json"),
        vec![sec_submission(
            CIK_B,
            "SYNTHETIC ORBITAL LABS CORP",
            &["SORB", "SACME"],
            &["NYSE", "NYSE"],
        )],
    );

    let csv_path = tmp.path().join("rows.csv");
    std::fs::write(&csv_path, "row_id,ticker\none,SORB\ntwo,SACME\n").unwrap();

    // Pause before row 1 completes (`max_requests = 0`), update on SAME date, resume with separate Store handle!
    let sched_p0 = make_sched(&tmp, store.clone(), replay.clone(), true, Some(0));
    let paused0 = run_enrich_new(
        &sched_p0,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(paused0.status, "paused");
    assert_eq!(paused0.completed_rows, 0);

    // Same-date revision produces a distinct version (+shortsha) and activates v2.
    let v2 = import_local_dataset_ns(
        &store,
        "sec-tickers",
        &v2_path,
        Some("2026-01-01"),
        64_000_000,
        true,
    )
    .unwrap();
    assert_ne!(v1.version, v2.version);

    // Reopen Store separately (simulating a second CLI process) and resume paused0 in 1-request steps.
    let store_proc2 = Store::open(tmp.path()).unwrap();
    let sched_r1 = make_sched(&tmp, store_proc2.clone(), replay.clone(), true, Some(1));
    let step1 = run_enrich_resume(&sched_r1, &paused0.run_id, None, false)
        .await
        .unwrap();
    assert_eq!(step1.status, "paused");
    assert_eq!(step1.completed_rows, 1);

    let sched_r2 = make_sched(&tmp, store_proc2.clone(), replay.clone(), true, Some(1));
    let step2 = run_enrich_resume(&sched_r2, &paused0.run_id, None, false)
        .await
        .unwrap();
    assert_eq!(step2.status, "completed");
    assert_eq!(step2.completed_rows, 2);

    let row2 = store_proc2
        .get_row_by_id(&paused0.run_id, "two")
        .unwrap()
        .unwrap();
    let rec2 = row2.record.unwrap();
    assert_eq!(rec2.identity_state, IdentityState::Review);
    assert_eq!(rec2.candidates[0].cik.as_deref(), Some(CIK_A));
    assert!(rec2.summary.contains(v1.version.as_deref().unwrap()));

    // Verify clean audit on resumed run with the fixed binary.
    let audit = audit_run_tickers(&store_proc2, &paused0.run_id).unwrap();
    assert!(audit.ok);
    assert_eq!(audit.status, "clean");
    assert_eq!(audit.checked_rows, 2);
    assert_eq!(audit.mismatched_rows, 0);
    assert_eq!(audit.dataset_version, v1.version);
    assert_eq!(audit.dataset_sha256, v1.sha256);

    // A fresh run started after v2 activation uses v2 (SACME -> CIK_B).
    let sched_new = make_sched(&tmp, store_proc2.clone(), replay, true, None);
    let fresh = run_enrich_new(
        &sched_new,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    let fresh_row2 = store_proc2
        .get_row_by_id(&fresh.run_id, "two")
        .unwrap()
        .unwrap();
    assert_eq!(
        fresh_row2.record.unwrap().candidates[0].cik.as_deref(),
        Some(CIK_B)
    );
}

#[tokio::test]
async fn unpinned_paused_runs_never_discover_newly_imported_ticker_or_uk_snapshots() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let csv_path = tmp.path().join("unpinned.csv");
    std::fs::write(
        &csv_path,
        "row_id,ticker,registry,number\none,SACME,,\ntwo,,GB,00001234\n",
    )
    .unwrap();

    // Pause run while ZERO datasets are installed (empty pin map persisted!).
    let mut replay = BTreeMap::new();
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_A}.json"),
        vec![sec_submission(
            CIK_A,
            "SYNTHETIC ACME HOLDINGS INC",
            &["SACME"],
            &["Nasdaq"],
        )],
    );
    let sched0 = make_sched(&tmp, store.clone(), replay.clone(), false, Some(0));
    let created = run_enrich_new(
        &sched0,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(created.status, "completed"); // 0 network dispatches because no datasets were pinned!

    // Now import BOTH a ticker table AND a UK Companies House snapshot AFTER the run started.
    let tk_file = write_ticker_file(
        &tmp,
        "late_tk.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [[999001, "LATE ISSUER CORP", "SACME", "Nasdaq"]]
        }),
    );
    import_local_dataset_ns(
        &store,
        "sec-tickers",
        &tk_file,
        Some("2026-03-01"),
        64_000_000,
        false,
    )
    .unwrap();
    let ch_file = tmp.path().join("late_ch.csv");
    std::fs::write(
        &ch_file,
        "CompanyName,CompanyNumber,CompanyStatus\nLATE UK LTD,00001234,Active\n",
    )
    .unwrap();
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &ch_file,
        Some("2026-03-01"),
        64_000_000,
        false,
    )
    .unwrap();

    // Force rows back to pending in a second unpinned run via direct Ledger state & resume on a fresh Store.
    let meta = store.get_run(&created.run_id).unwrap().unwrap();
    let mut unpinned_meta = meta.clone();
    unpinned_meta.run_id = "run_unpinned_resume".to_string();
    unpinned_meta.status = "paused".to_string();
    unpinned_meta.completed_rows = 0;
    let rows = vec![
        (
            1u64,
            "one".to_string(),
            LookupInput {
                row_id: Some("one".into()),
                ticker: Some("SACME".into()),
                ..Default::default()
            },
        ),
        (
            2u64,
            "two".to_string(),
            LookupInput {
                row_id: Some("two".into()),
                registry: Some("GB".into()),
                number: Some("00001234".into()),
                ..Default::default()
            },
        ),
    ];
    store.create_run(&unpinned_meta, &rows).unwrap();

    let store2 = Store::open(tmp.path()).unwrap();
    let sched_resume = make_sched(&tmp, store2.clone(), replay, false, None);
    let resumed = run_enrich_resume(&sched_resume, "run_unpinned_resume", None, false)
        .await
        .unwrap();
    assert_eq!(resumed.requests_this_invocation, 0);

    let r1 = store2
        .get_row_by_id("run_unpinned_resume", "one")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    let r2 = store2
        .get_row_by_id("run_unpinned_resume", "two")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    assert!(r1.candidates.is_empty());
    assert!(r2.candidates.is_empty());
    assert!(
        r1.sources
            .iter()
            .any(|s| s.source_name == "sec-tickers" && s.status == "prerequisite_missing")
    );
    assert!(
        r2.sources
            .iter()
            .any(|s| s.source_name == "companies-house-basic" && s.status == "prerequisite_missing")
    );
}

#[tokio::test]
async fn ticker_conflicts_reuse_ambiguity_and_preflight_budget_accuracy() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let tk_file = write_ticker_file(
        &tmp,
        "tk_mix.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999001, "ACME HOLDINGS INC", "ACME", "Nasdaq"],
                [999002, "ORBITAL LABS CORP", "ORB", "NYSE"],
                [999001, "ACME HOLDINGS INC", "SHARED", "NYSE"],
                [999003, "GAMMA VENTURES INC", "SHARED", "Nasdaq"],
                [999003, "GAMMA VENTURES INC", "OLDT", "NYSE"]
            ]
        }),
    );
    import_local_dataset_ns(
        &store,
        "sec-tickers",
        &tk_file,
        Some("2026-01-10"),
        64_000_000,
        false,
    )
    .unwrap();

    let mut replay = BTreeMap::new();
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_A}.json"),
        vec![sec_submission(
            CIK_A,
            "ACME HOLDINGS INC",
            &["ACME"],
            &["Nasdaq"],
        )],
    );
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_B}.json"),
        vec![sec_submission(
            CIK_B,
            "ORBITAL LABS CORP",
            &["ORB"],
            &["NYSE"],
        )],
    );
    replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_C}.json"),
        vec![sec_submission(
            CIK_C,
            "GAMMA VENTURES INC",
            &["NEWG"],
            &["NYSE"],
        )],
    );
    let sched = make_sched(&tmp, store.clone(), replay, false, None);

    // 1. Ticker contradicted by SEC returned ticker list (possible historical reuse / stale snapshot).
    let reuse = run_lookup(
        &sched,
        LookupInput {
            ticker: Some("OLDT".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(reuse.identity_state, IdentityState::Review);
    assert_eq!(reuse.acceptance_rule, "ticker_not_in_sec_submissions");
    assert!(reuse.summary.contains("NEWG"));
    assert!(reuse.fields.is_empty());

    // 2. Shared ticker across distinct CIKs abstains with zero SEC dispatches.
    let amb = run_lookup(
        &sched,
        LookupInput {
            ticker: Some("SHARED".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(amb.identity_state, IdentityState::Unresolved);
    assert_eq!(amb.acceptance_rule, "ambiguous_ticker_crosswalk");
    assert!(amb.candidates.is_empty());
    assert!(amb.summary.contains(CIK_A) && amb.summary.contains(CIK_C));

    // 3. Explicit CIK + contradicting ticker (no snapshot match needed) caught via SEC returned list!
    let mismatch_returned = run_lookup(
        &sched,
        LookupInput {
            cik: Some(CIK_A.into()),
            ticker: Some("ZZZZ".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(mismatch_returned.identity_state, IdentityState::Review);
    assert_eq!(
        mismatch_returned.acceptance_rule,
        "ticker_not_in_sec_submissions"
    );
    assert!(mismatch_returned.fields.is_empty());

    // 4. Explicit CIK + contradicting local crosswalk ticker yields Conflict & withholds accepted fields!
    let clash = run_lookup(
        &sched,
        LookupInput {
            cik: Some(CIK_A.into()),
            ticker: Some("ORB".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(clash.identity_state, IdentityState::Conflict);
    assert_eq!(clash.acceptance_rule, "ticker_conflicts_with_cik");
    assert!(clash.summary.contains(CIK_A) && clash.summary.contains(CIK_B));
    assert!(clash.fields.is_empty());

    // 5. Mixed 10-row preflight vs actual replay dispatch count (dedup case variants + explicit CIK).
    let mixed = tmp.path().join("mixed10.csv");
    std::fs::write(
        &mixed,
        "row_id,StockCode,cik\n\
         r1,acme,\n\
         r2,ACME,\n\
         r3,,0000999001\n\
         r4,orb,\n\
         r5,ORB,0000999002\n\
         r6,SHARED,\n\
         r7,UNKNOWN1,\n\
         r8,UNKNOWN2,\n\
         r9,OLDT,\n\
         r10,??BAD??,\n",
    )
    .unwrap();
    let mut only_sec = HashSet::new();
    only_sec.insert("sec-edgar".to_string());
    let custom_map = ColumnMapping::parse_spec("ticker=StockCode").unwrap();
    let dry = dry_run_enrich_full(
        &store,
        &mixed,
        &custom_map,
        &[],
        Some(&only_sec),
        false,
        "normal",
        false,
        true,
    )
    .unwrap();
    assert!(dry.invalid_rows.is_empty());
    assert_eq!(dry.ticker_ambiguous_count, 1);
    assert_eq!(dry.ticker_unmatched_count, 2);
    assert_eq!(dry.potential_cold_requests_max, 3); // CIK_A, CIK_B, CIK_C deduplicated across all 10 rows!
    assert_eq!(dry.input_quality.empty_identifier_rows, 8); // only r3 and r5 have explicit CIK!

    let tmp_run = TempDir::new().unwrap();
    let store_run = Store::open(tmp_run.path()).unwrap();
    import_local_dataset_ns(
        &store_run,
        "sec-tickers",
        &tk_file,
        Some("2026-01-10"),
        64_000_000,
        false,
    )
    .unwrap();
    let mut run_replay = BTreeMap::new();
    run_replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_A}.json"),
        vec![sec_submission(
            CIK_A,
            "ACME HOLDINGS INC",
            &["ACME"],
            &["Nasdaq"],
        )],
    );
    run_replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_B}.json"),
        vec![sec_submission(
            CIK_B,
            "ORBITAL LABS CORP",
            &["ORB"],
            &["NYSE"],
        )],
    );
    run_replay.insert(
        format!("https://data.sec.gov/submissions/CIK{CIK_C}.json"),
        vec![sec_submission(
            CIK_C,
            "GAMMA VENTURES INC",
            &["NEWG"],
            &["NYSE"],
        )],
    );
    let sched_run = make_sched(&tmp_run, store_run, run_replay, false, None);
    let opts = LookupOptions {
        enabled_sources: Some(only_sec),
        ..Default::default()
    };
    let ran = run_enrich_new(&sched_run, &mixed, &custom_map, &opts, None, true, false)
        .await
        .unwrap();
    assert_eq!(ran.requests_this_invocation, 3);
    assert!(dry.potential_cold_requests_max >= ran.requests_this_invocation);
}

#[test]
fn portable_historical_ticker_audit_detects_drift_supports_compaction_and_never_mutates() {
    // Portable CI-safe reproduction of a historical pre-fix drifted run + clean run + unfinished row.
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let v1_file = write_ticker_file(
        &tmp,
        "v1.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999001, "SYNTHETIC ACME HOLDINGS INC", "SACME", "Nasdaq"],
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SORB", "NYSE"]
            ]
        }),
    );
    let v1 = import_local_dataset_ns(
        &store,
        "sec-tickers",
        &v1_file,
        Some("2026-01-01"),
        64_000_000,
        true,
    )
    .unwrap();
    let v1_ver = v1.version.unwrap();
    let v1_sha = v1.sha256.unwrap();

    // Activate v2 so the CURRENT active table disagrees with v1 pin!
    let v2_file = write_ticker_file(
        &tmp,
        "v2.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SACME", "NYSE"],
                [999002, "SYNTHETIC ORBITAL LABS CORP", "SORB", "NYSE"]
            ]
        }),
    );
    import_local_dataset_ns(
        &store,
        "sec-tickers",
        &v2_file,
        Some("2026-02-02"),
        64_000_000,
        true,
    )
    .unwrap();

    let pins_json = serde_json::to_string(&json!({
        "sec-tickers": {
            "version": v1_ver,
            "sha256": v1_sha,
            "namespace": "sample",
            "origin_kind": "known_sample_fixture"
        }
    }))
    .unwrap();

    let drifted_run = "run_hist_drift";
    let now = Utc::now();
    let cand_b = parse_submissions(
        &json!({
            "cik": CIK_B,
            "name": "SYNTHETIC ORBITAL LABS CORP",
            "tickers": ["SORB", "SACME"],
            "exchanges": ["NYSE", "NYSE"]
        }),
        CIK_B,
        "https://data.sec.gov/submissions/CIK0000999002.json",
        "sha_b",
        now,
        company_intel::model::RetrievalMode::OfflineReplay,
        company_intel::model::Freshness::Fresh,
        true,
    )
    .unwrap();

    let mut rec_one = company_intel::model::IntelRecord::empty(
        LookupInput {
            row_id: Some("one".into()),
            ticker: Some("SORB".into()),
            ..Default::default()
        },
        now,
        true,
    );
    rec_one.retrieval_state = RetrievalState::Complete;
    rec_one.candidates = vec![cand_b.clone()];
    let mut rec_two = company_intel::model::IntelRecord::empty(
        LookupInput {
            row_id: Some("two".into()),
            ticker: Some("SACME".into()),
            ..Default::default()
        },
        now,
        true,
    );
    rec_two.retrieval_state = RetrievalState::Complete;
    rec_two.candidates = vec![cand_b];

    let meta = company_intel::store::ledger::RunMetadata {
        run_id: drifted_run.into(),
        input_path: "rows.csv".into(),
        input_sha256: "abc".into(),
        options_json: serde_json::to_string(&json!({
            "requested_fields": [],
            "enabled_sources": null,
            "safe_csv": true,
            "mapping": {},
            "input_headers": ["row_id", "ticker"],
            "cache_namespace": "replay:test",
            "is_synthetic": true,
            "dataset_namespace": "sample",
            "dataset_pins": serde_json::from_str::<serde_json::Value>(&pins_json).unwrap()
        }))
        .unwrap(),
        schema_version: company_intel::config::RECORD_SCHEMA_VERSION.into(),
        resolver_version: company_intel::config::RESOLVER_VERSION.into(),
        dataset_versions_json: "{}".into(),
        total_rows: 3,
        completed_rows: 2,
        verified_rows: 0,
        review_rows: 2,
        conflict_rows: 0,
        unresolved_rows: 0,
        requests_used: 2,
        max_requests: None,
        status: "paused".into(),
        output_version: 1,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        dataset_namespace: Some("sample".into()),
        dataset_pins_json: Some(pins_json),
    };
    let rows = vec![
        (1, "one".into(), rec_one.input.clone()),
        (2, "two".into(), rec_two.input.clone()),
        (
            3,
            "three".into(),
            LookupInput {
                row_id: Some("three".into()),
                ticker: Some("SACME".into()),
                ..Default::default()
            },
        ),
    ];
    store.create_run(&meta, &rows).unwrap();
    store
        .checkpoint_row(drifted_run, 1, &rec_one, 1, now)
        .unwrap();
    store
        .checkpoint_row(drifted_run, 2, &rec_two, 2, now)
        .unwrap();

    // Compact disposable DB to prototype v7 and verify audit reads transparently without mutating!
    let _ = compact_store_in_place(&store, 100).unwrap();
    let rep = audit_run_tickers(&store, drifted_run).unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.status, "mismatch_detected");
    assert_eq!(rep.checked_rows, 2);
    assert_eq!(rep.mismatched_rows, 1);
    assert_eq!(rep.unverifiable_rows, 1); // pending row "three"
    assert!(rep.synthetic_demo);
    assert_eq!(rep.dataset_version.as_deref(), Some(v1_ver.as_str()));
    assert_eq!(rep.dataset_sha256.as_deref(), Some(v1_sha.as_str()));
    let mismatch = rep
        .findings
        .iter()
        .find(|f| f.kind == "ticker_cik_mismatch")
        .unwrap();
    assert_eq!(mismatch.row_id, "two");
    assert_eq!(mismatch.row_key, "rk1:74776f");
    assert_eq!(mismatch.expected_ciks, vec![CIK_A.to_string()]);
    assert_eq!(mismatch.observed_ciks, vec![CIK_B.to_string()]);
    let pending_f = rep
        .findings
        .iter()
        .find(|f| f.kind == "unverifiable_unfinished_row")
        .unwrap();
    assert!(pending_f.observed_ciks.is_empty());

    // Confirm export after auditing still preserves the exact historical candidate (zero mutation).
    let out_csv = tmp.path().join("after_audit.csv");
    let (ev_path, _) = export_run_outputs(&store, drifted_run, &out_csv, true, false, now).unwrap();
    let ev_lines: Vec<serde_json::Value> = std::fs::read_to_string(ev_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(ev_lines[1]["record"]["candidates"][0]["cik"], CIK_B);

    // Unused helper check to ensure SecTickerRow compiles cleanly if referenced.
    let _ = SecTickerRow {
        dataset_version: v1_ver,
        cik: CIK_A.into(),
        ticker: "SACME".into(),
        name: "TEST".into(),
        exchange: None,
    };
}

#[tokio::test]
async fn multipart_staging_preserves_prior_snapshot_on_missing_part_or_sha_mismatch() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let good = write_ticker_file(
        &tmp,
        "good.json",
        json!({
            "fields": ["cik", "name", "ticker", "exchange"],
            "data": [[999001, "KEEP ME INC", "KEEP", "NYSE"]]
        }),
    );
    let active = import_local_dataset_ns(
        &store,
        "sec-tickers",
        &good,
        Some("2026-01-01"),
        64_000_000,
        false,
    )
    .unwrap();

    let body1 = b"part1-content";
    let sha1 = hex::encode(Sha256::digest(body1));
    let body2 = b"part2-content";
    let sha2 = hex::encode(Sha256::digest(body2));

    // Missing part rejected before any fetch.
    let missing_part = vec![MultipartDownloadPart {
        part: MultipartPart {
            part_index: 1,
            total_parts: 2,
            snapshot_date: "2026-02-01".into(),
            filename: "part1.csv".into(),
        },
        url: "https://download.companieshouse.gov.uk/part1.csv".into(),
        expected_sha256: sha1.clone(),
        expected_bytes: body1.len() as u64,
    }];
    assert!(preview_multipart_download(&missing_part, 1024).is_err());

    // SHA mismatch on part 2 fails cleanly and leaves active SQLite snapshot untouched.
    let both = vec![
        MultipartDownloadPart {
            part: MultipartPart {
                part_index: 1,
                total_parts: 2,
                snapshot_date: "2026-02-01".into(),
                filename: "part1.csv".into(),
            },
            url: "https://download.companieshouse.gov.uk/part1.csv".into(),
            expected_sha256: sha1,
            expected_bytes: body1.len() as u64,
        },
        MultipartDownloadPart {
            part: MultipartPart {
                part_index: 2,
                total_parts: 2,
                snapshot_date: "2026-02-01".into(),
                filename: "part2.csv".into(),
            },
            url: "https://download.companieshouse.gov.uk/part2.csv".into(),
            expected_sha256: sha2,
            expected_bytes: body2.len() as u64,
        },
    ];
    let mut map = BTreeMap::new();
    map.insert(
        "https://download.companieshouse.gov.uk/part1.csv".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/csv".into()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::Value::Null,
            body_text: Some(String::from_utf8(body1.to_vec()).unwrap()),
            final_url: None,
        }],
    );
    map.insert(
        "https://download.companieshouse.gov.uk/part2.csv".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/csv".into()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::Value::Null,
            body_text: Some("corrupted-bytes".into()),
            final_url: None,
        }],
    );
    let sched = make_sched(&tmp, store.clone(), map, false, None);
    let staging = tmp.path().join("staging");
    assert!(
        stage_multipart_download(&sched, &both, &staging, 10_000)
            .await
            .is_err()
    );
    assert!(!staging.join("part2.csv").exists());
    assert_eq!(
        store
            .active_dataset_ns("sec-tickers", "normal")
            .unwrap()
            .unwrap()
            .version,
        active.version.unwrap()
    );
}
