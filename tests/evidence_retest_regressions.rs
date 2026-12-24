use chrono::Utc;
use company_intel::clock::shared_system_clock;
use company_intel::config::AppConfig;
use company_intel::dashboard::{DiscoveryFilter, query_saved_rows};
use company_intel::datasets::{
    MultipartDownloadPart, MultipartPart, preview_multipart_download, validate_multipart_source_url,
};
use company_intel::diff::diff_runs;
use company_intel::enrich::{RunOptionsSnapshot, export_run_outputs};
use company_intel::explain::{RowSelector, explain_cell_selected};
use company_intel::financials::{parse_form_d_date, parse_form_d_quarter_dir};
use company_intel::jobs_history::{
    build_run_row_timeline, compare_job_snapshots, compare_runs_jobs_history,
    extract_record_timeline_with_origin, parse_uk_dmy_date,
};
use company_intel::model::{
    Evidence, Freshness, IdentityState, IntelRecord, JobBoardLinkSource, JobBoardOutcome,
    JobBoardProvider, JobBoardSummary, LookupInput, RetrievalMode, RetrievalState,
    SiteEntityRelation, SubjectKind,
};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::resolver::recompute_company_open_postings;
use company_intel::review::{apply_decisions_csv, export_review_queue};
use company_intel::scheduler::Scheduler;
use company_intel::sources::gleif::{parse_lei_record, search_by_name};
use company_intel::sources::jobs::parse_board_json;
use company_intel::sources::sec::{lookup_by_cik, parse_submissions, validate_submissions_cik};
use company_intel::store::Store;
use company_intel::store::compaction::{compact_store_in_place, resolve_record_json};
use company_intel::store::ledger::RunMetadata;
use company_intel::transport::{ReplayEntry, ReplayTransport};
use company_intel::watchlist::{
    add_confirmed_watch, check_watchlist_against_run, create_watchlist,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;

fn replay_entry_json(status: u16, body: Value) -> ReplayEntry {
    ReplayEntry {
        status,
        content_type: Some("application/json".to_string()),
        etag: None,
        last_modified: None,
        retry_after: None,
        body,
        body_text: None,
        final_url: None,
    }
}

fn replay_entry_html(html: &str) -> ReplayEntry {
    ReplayEntry {
        status: 200,
        content_type: Some("text/html".to_string()),
        etag: None,
        last_modified: None,
        retry_after: None,
        body: Value::Null,
        body_text: Some(html.to_string()),
        final_url: None,
    }
}

fn make_opts() -> String {
    let mapping = company_intel::enrich::ColumnMapping {
        row_id: Some("row_id".to_string()),
        ..Default::default()
    };
    let snap = RunOptionsSnapshot {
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

fn make_run_meta(run_id: &str, sha: &str, ns: &str) -> RunMetadata {
    let now = Utc::now().to_rfc3339();
    RunMetadata {
        run_id: run_id.to_string(),
        input_path: "test.csv".to_string(),
        input_sha256: sha.to_string(),
        options_json: make_opts(),
        schema_version: "1.0.0".to_string(),
        resolver_version: "0.1.0".to_string(),
        dataset_versions_json: "{}".to_string(),
        total_rows: 1,
        completed_rows: 1,
        verified_rows: 1,
        review_rows: 0,
        conflict_rows: 0,
        unresolved_rows: 0,
        requests_used: 0,
        max_requests: None,
        status: "completed".to_string(),
        output_version: 1,
        created_at: now.clone(),
        updated_at: now,
        dataset_namespace: Some(ns.to_string()),
        dataset_pins_json: Some("{}".to_string()),
    }
}

fn make_input(row_id: &str) -> LookupInput {
    let mut inp = LookupInput {
        row_id: Some(row_id.to_string()),
        name: Some("Meridian Cloud Systems Ltd".to_string()),
        ..Default::default()
    };
    inp.extra.insert("row_id".to_string(), row_id.to_string());
    inp
}

fn make_input_named(row_id: &str, name: &str) -> LookupInput {
    let mut inp = LookupInput {
        row_id: Some(row_id.to_string()),
        name: Some(name.to_string()),
        ..Default::default()
    };
    inp.extra.insert("row_id".to_string(), row_id.to_string());
    inp
}

fn mk_evidence(field: &str, value: Value, source: &str, mode: RetrievalMode) -> Evidence {
    Evidence {
        evidence_id: format!("ev_{field}"),
        subject_id: "sub_1".to_string(),
        subject_kind: SubjectKind::LegalEntity,
        field_name: field.to_string(),
        value,
        source_name: source.to_string(),
        record_ref: "https://example.test/rec".to_string(),
        locator: format!("/{field}"),
        observed_at: Utc::now(),
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: mode,
        freshness: Freshness::Fresh,
        selection_reason: "test".to_string(),
        excerpt: None,
        rule_version: None,
        input_evidence_ids: Vec::new(),
        content_retained: true,
    }
}

#[tokio::test]
async fn sec_submissions_issuer_validation_and_sequence_isolation() {
    let now = Utc::now();
    let url = "https://data.sec.gov/submissions/CIK0000999001.json";

    // Padded string and integer equivalent pass.
    let good_str = json!({"cik": "0000999001", "name": "ACME INC"});
    let good_num = json!({"cik": 999001, "name": "ACME INC"});
    assert_eq!(
        validate_submissions_cik(&good_str, "0000999001", url).unwrap(),
        "0000999001"
    );
    assert_eq!(
        validate_submissions_cik(&good_num, "0000999001", url).unwrap(),
        "0000999001"
    );

    // Wrong CIK -> issuer_mismatch.
    let wrong = json!({"cik": "0000999002", "name": "OTHER INC", "tickers": ["OTH"]});
    assert_eq!(
        validate_submissions_cik(&wrong, "0000999001", url)
            .unwrap_err()
            .0,
        "issuer_mismatch"
    );

    // Absent, empty, non-object, float, negative, bool, invalid string -> malformed.
    for bad in [
        json!({}),
        json!([]),
        json!("oops"),
        json!({"name": "NO CIK"}),
        json!({"cik": "unknown"}),
        json!({"cik": "12345678901"}),
        json!({"cik": 999001.5}),
        json!({"cik": -999001}),
        json!({"cik": true}),
        json!({"cik": null}),
    ] {
        let err = parse_submissions(
            &bad,
            "0000999001",
            url,
            "deadbeefdeadbeef",
            now,
            RetrievalMode::OfflineReplay,
            Freshness::Fresh,
            true,
        )
        .unwrap_err();
        assert_eq!(err.0, "malformed", "expected malformed for {bad}");
    }

    // Valid before and after invalid through real Scheduler lookup_by_cik.
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let mut map = BTreeMap::new();
    map.insert(
        url.to_string(),
        vec![
            replay_entry_json(200, good_str),
            replay_entry_json(200, wrong.clone()),
            replay_entry_json(200, good_num),
        ],
    );
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg.legal_ttl_secs = 1;
    let rp = Arc::new(ReplayTransport::from_map(map, true));
    let mclock = company_intel::clock::MockClock::new(now);
    let sched = Scheduler::new(cfg, store, Arc::new(mclock.clone()), rp);

    let (c1, r1) = lookup_by_cik(&sched, "0000999001").await;
    assert!(c1.is_some() && r1.status == "ok");

    // Advance past TTL -> fetches wrong issuer payload.
    mclock.advance_secs(5);
    let (c2, r2) = lookup_by_cik(&sched, "0000999001").await;
    assert!(
        c2.is_none() && r2.status == "issuer_mismatch",
        "expected issuer_mismatch, got c2={:?} r2={r2:?}",
        c2.map(|c| c.cik)
    );

    // Even if re-read while still cached, wrong payload MUST stay quarantined (never auto-verified!).
    let (c2_cached, r2_cached) = lookup_by_cik(&sched, "0000999001").await;
    assert!(c2_cached.is_none() && r2_cached.status == "issuer_mismatch");

    // Advance past TTL -> next valid payload (numeric 999001) succeeds cleanly!
    mclock.advance_secs(5);
    let (c3, r3) = lookup_by_cik(&sched, "0000999001").await;
    assert!(c3.is_some() && r3.status == "ok");

    // Combined with valid independent GLEIF record -> never auto-verified, failed cross-check visible!
    let tmp2 = TempDir::new().unwrap();
    let store2 = Store::open(tmp2.path()).unwrap();
    let mut map2 = BTreeMap::new();
    map2.insert(
        "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001".to_string(),
        vec![replay_entry_json(
            200,
            json!({
                "data": {
                    "type": "lei-records",
                    "id": "549300DEMO0000000001",
                    "attributes": {
                        "lei": "549300DEMO0000000001",
                        "entity": { "legalName": { "name": "Meridian Cloud Systems Ltd" } }
                    }
                }
            }),
        )],
    );
    map2.insert(url.to_string(), vec![replay_entry_json(200, wrong)]);
    let cfg2 = AppConfig::default_with_data_dir(tmp2.path().to_path_buf());
    let sched2 = Scheduler::new(
        cfg2,
        store2,
        shared_system_clock(),
        Arc::new(ReplayTransport::from_map(map2, true)),
    );
    let rec = run_lookup(
        &sched2,
        LookupInput {
            lei: Some("549300DEMO0000000001".into()),
            cik: Some("0000999001".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert!(!rec.identity_state.is_accepted());
    assert_eq!(rec.retrieval_state, RetrievalState::Partial);
    assert!(rec.sources.iter().any(|s| s.status == "issuer_mismatch"));
    assert!(!rec.fields.contains_key("cik"));
}

#[tokio::test]
async fn sec_ticker_and_site_legal_notice_reject_wrong_issuer() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    // Seed local sec-tickers mapping SACME -> 0000999001.
    store
        .activate_sec_tickers_ns(
            "v1",
            "normal",
            "user_supplied_local",
            "file:///test",
            &Utc::now().to_rfc3339(),
            Some("2026-12-01"),
            Some("abc"),
            10,
            &[company_intel::store::datasets::SecTickerRow {
                dataset_version: "v1".into(),
                cik: "0000999001".into(),
                ticker: "SACME".into(),
                name: "SYNTHETIC ACME".into(),
                exchange: Some("Nasdaq".into()),
            }],
        )
        .unwrap();

    let mut map = BTreeMap::new();
    map.insert(
        "https://data.sec.gov/submissions/CIK0000999001.json".to_string(),
        vec![replay_entry_json(
            200,
            json!({"cik": "0000999002", "name": "IMPOSTOR CORP", "tickers": ["IMP"]}),
        )],
    );
    map.insert(
        "https://acme-site.example/".to_string(),
        vec![replay_entry_html(
            "<html><body><p>Operated by Synthetic Acme. SEC CIK: 0000999001.</p></body></html>",
        )],
    );
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let sched = Scheduler::new(
        cfg,
        store,
        shared_system_clock(),
        Arc::new(ReplayTransport::from_map(map, true)),
    );

    // 1. Ticker path.
    let rec_tk = run_lookup(
        &sched,
        LookupInput {
            ticker: Some("SACME".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert!(!rec_tk.identity_state.is_accepted());
    assert!(rec_tk.candidates.is_empty());
    assert!(rec_tk.sources.iter().any(|s| s.status == "issuer_mismatch"));

    // 2. Site legal notice path.
    let rec_site = run_lookup(
        &sched,
        LookupInput {
            domain: Some("acme-site.example".into()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert!(!rec_site.identity_state.is_accepted());
    assert!(rec_site.candidates.is_empty());
    assert!(
        rec_site
            .sources
            .iter()
            .any(|s| s.status == "issuer_mismatch")
    );
}

#[tokio::test]
async fn gleif_quarantines_malformed_and_conflicting_list_members_individually() {
    let now = Utc::now();
    // Direct conflict check.
    let bad = json!({
        "type": "lei-records",
        "id": "549300NORTH000000001",
        "attributes": { "lei": "549300DEMO0000000001" }
    });
    assert_eq!(
        parse_lei_record(
            &bad,
            Some("549300DEMO0000000001"),
            "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001",
            "/data",
            None,
            "sha",
            now,
            RetrievalMode::OfflineReplay,
            Freshness::Fresh,
            true,
        )
        .unwrap_err()
        .0,
        "issuer_mismatch"
    );

    // Search list keeps valid sibling and quarantines conflicting + non-object entries!
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let search_url = "https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=MixTest&page[size]=10&page[number]=1";
    let mut map = BTreeMap::new();
    map.insert(
        search_url.to_string(),
        vec![replay_entry_json(
            200,
            json!({
                "meta": {"pagination": {"total": 3}},
                "data": [
                    {
                        "type": "lei-records",
                        "id": "549300DEMO0000000001",
                        "attributes": {
                            "lei": "549300DEMO0000000001",
                            "entity": {"legalName": {"name": "Good Sibling Ltd"}}
                        }
                    },
                    bad,
                    "not-an-object"
                ]
            }),
        )],
    );
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let sched = Scheduler::new(
        cfg,
        store,
        shared_system_clock(),
        Arc::new(ReplayTransport::from_map(map, true)),
    );
    let (cands, rep) = search_by_name(&sched, "MixTest", None, 10).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].lei.as_deref(), Some("549300DEMO0000000001"));
    assert_eq!(rep.status, "partial");
    assert!(rep.detail.contains("quarantined 2"));
}

#[test]
fn sec_latest_filing_dates_amendments_ties_and_misaligned_arrays() {
    let now = Utc::now();
    let url = "https://data.sec.gov/submissions/CIK0000999001.json";

    // Same-date tie favors amendment then higher accession, independent of array order.
    let a = json!({
        "cik": "0000999001",
        "name": "TIE CO",
        "filings": {"recent": {
            "form": ["10-K", "10-K/A"],
            "filingDate": ["2026-11-12", "2026-11-12"],
            "accessionNumber": ["0000999001-26-000099", "0000999001-26-000010"],
            "primaryDocument": ["orig.htm", "amend.htm"]
        }}
    });
    let b = json!({
        "cik": "0000999001",
        "name": "TIE CO",
        "filings": {"recent": {
            "form": ["10-K/A", "10-K"],
            "filingDate": ["2026-11-12", "2026-11-12"],
            "accessionNumber": ["0000999001-26-000010", "0000999001-26-000099"],
            "primaryDocument": ["amend.htm", "orig.htm"]
        }}
    });
    let ca = parse_submissions(
        &a,
        "0000999001",
        url,
        "sha",
        now,
        RetrievalMode::OfflineReplay,
        Freshness::Fresh,
        true,
    )
    .unwrap();
    let cb = parse_submissions(
        &b,
        "0000999001",
        url,
        "sha",
        now,
        RetrievalMode::OfflineReplay,
        Freshness::Fresh,
        true,
    )
    .unwrap();
    let fa = ca
        .fields
        .iter()
        .find(|f| f.field_name == "latest_filing")
        .unwrap();
    let fb = cb
        .fields
        .iter()
        .find(|f| f.field_name == "latest_filing")
        .unwrap();
    assert_eq!(fa.value, fb.value);
    assert_eq!(fa.value["form"], "10-K/A");
    assert_eq!(fa.locator, "/filings/recent[index=1]");
    assert_eq!(fb.locator, "/filings/recent[index=0]");

    // Misaligned parallel array lengths withhold latest_filing rather than pairing wrong doc.
    let bad_len = json!({
        "cik": "0000999001",
        "name": "BAD LEN",
        "filings": {"recent": {
            "form": ["10-K", "8-K"],
            "filingDate": ["2026-11-12"],
            "accessionNumber": ["0000999001-26-000001", "0000999001-26-000002"]
        }}
    });
    let cl = parse_submissions(
        &bad_len,
        "0000999001",
        url,
        "sha",
        now,
        RetrievalMode::OfflineReplay,
        Freshness::Fresh,
        true,
    )
    .unwrap();
    assert!(!cl.fields.iter().any(|f| f.field_name == "latest_filing"));
}

#[test]
fn jobs_four_providers_duplicates_conflicts_ashby_unlisted_and_multi_board_withhold() {
    // 1. Greenhouse: exact dup collapses cleanly when meta.total matches unique count; bad meta.total flagged.
    let gh_dup_ok = json!({
        "jobs": [
            {"id": 10, "title": "Eng", "absolute_url": "https://gh/10"},
            {"id": 10, "title": "Eng", "absolute_url": "https://gh/10"}
        ],
        "meta": {"total": 1}
    });
    let (p, d, reason) = parse_board_json(
        &JobBoardProvider::Greenhouse,
        "acme",
        gh_dup_ok.to_string().as_bytes(),
    )
    .unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(d.duplicate_count, 1);
    assert!(reason.is_none());

    // Declared zero with non-empty data and string meta.total rejected.
    let gh_zero_nonempty = json!({"jobs": [{"id": 1, "title": "Eng"}], "meta": {"total": 0}});
    assert!(
        parse_board_json(
            &JobBoardProvider::Greenhouse,
            "acme",
            gh_zero_nonempty.to_string().as_bytes()
        )
        .unwrap()
        .2
        .is_some()
    );
    let gh_bad_total = json!({"jobs": [{"id": 1, "title": "Eng"}], "meta": {"total": "1"}});
    assert!(
        parse_board_json(
            &JobBoardProvider::Greenhouse,
            "acme",
            gh_bad_total.to_string().as_bytes()
        )
        .unwrap()
        .2
        .is_some()
    );

    // 2. Lever global & EU: conflicting same-ID postings both removed.
    for prov in [JobBoardProvider::LeverGlobal, JobBoardProvider::LeverEu] {
        let clash = json!([
            {"id": "op:1", "text": "Backend"},
            {"id": "op:1", "text": "Frontend"}
        ]);
        let (p, d, r) = parse_board_json(&prov, "acme", clash.to_string().as_bytes()).unwrap();
        assert!(p.is_empty());
        assert_eq!(d.conflicting_id_count, 1);
        assert!(r.is_some());
    }

    // 3. Ashby: isListed=false excluded separately; missing id falls back to jobUrl; blank id rejected.
    let ashby_ok = json!({"jobs": [
        {"id": "hidden", "isListed": false, "title": "Internal"},
        {"jobUrl": "https://jobs.ashbyhq.com/acme/role-1", "title": "Open Role"}
    ]});
    let (ap, ad, ar) = parse_board_json(
        &JobBoardProvider::Ashby,
        "acme",
        ashby_ok.to_string().as_bytes(),
    )
    .unwrap();
    assert_eq!(ap.len(), 1);
    assert_eq!(ad.excluded_unlisted_count, 1);
    assert_eq!(ad.rejected_count, 0);
    assert!(ar.is_none());

    let ashby_blank = json!({"jobs": [
        {"id": "   ", "jobUrl": "https://jobs.ashbyhq.com/acme/role-2", "title": "Bad Blank Id"}
    ]});
    let (bp, bd, br) = parse_board_json(
        &JobBoardProvider::Ashby,
        "acme",
        ashby_blank.to_string().as_bytes(),
    )
    .unwrap();
    assert!(bp.is_empty());
    assert_eq!(bd.rejected_count, 1);
    assert!(br.is_some());

    // 4. Multi-board company total withheld when one linked board is NotFound (never sum subset!).
    let now = Utc::now();
    let mut rec = IntelRecord::empty(make_input("r1"), now, true);
    rec.identity_state = IdentityState::Verified;
    rec.job_boards = vec![
        JobBoardSummary {
            provider: JobBoardProvider::Greenhouse,
            board_token: "ok-board".into(),
            outcome: JobBoardOutcome::ListingsObserved,
            observed_count: Some(2),
            is_shared_board: false,
            link_source: JobBoardLinkSource::FirstPartySite,
            link_sources: vec![JobBoardLinkSource::FirstPartySite],
            ownership_verified: true,
            board_scope_note: None,
            attribution: SiteEntityRelation::Operator,
            attribution_reason: None,
            attribution_entity_name: None,
            anchor_text: None,
            block_ref: None,
            discovered_on: None,
            context_excerpt: None,
            partial_reason: None,
            diagnostics: None,
            observed_at: now,
            freshness: Freshness::Fresh,
            postings: vec![],
        },
        JobBoardSummary {
            provider: JobBoardProvider::Ashby,
            board_token: "gone-board".into(),
            outcome: JobBoardOutcome::NotFound,
            observed_count: None,
            is_shared_board: false,
            link_source: JobBoardLinkSource::FirstPartySite,
            link_sources: vec![JobBoardLinkSource::FirstPartySite],
            ownership_verified: true,
            board_scope_note: None,
            attribution: SiteEntityRelation::Operator,
            attribution_reason: None,
            attribution_entity_name: None,
            anchor_text: None,
            block_ref: None,
            discovered_on: None,
            context_excerpt: None,
            partial_reason: Some("404".into()),
            diagnostics: None,
            observed_at: now,
            freshness: Freshness::Fresh,
            postings: vec![],
        },
    ];
    recompute_company_open_postings(&mut rec);
    assert!(!rec.fields.contains_key("open_postings"));
    assert_eq!(
        compare_job_snapshots(&rec.job_boards[0], &rec.job_boards[0]).status,
        "compared"
    );
}

#[test]
fn watch_repeat_fault_dedup_recovery_then_confirmed_zero() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();

    let save_run = |rid: &str, ret: RetrievalState, postings: Option<u64>| {
        let inp = make_input("acct");
        store
            .create_run(
                &make_run_meta(rid, "sha_same", "normal"),
                &[(1, "acct".into(), inp.clone())],
            )
            .unwrap();
        let mut rec = IntelRecord::empty(inp.clone(), now, true);
        rec.identity_state = IdentityState::Verified;
        rec.retrieval_state = ret;
        rec.fields.insert(
            "lei".into(),
            mk_evidence(
                "lei",
                json!("549300DEMO0000000001"),
                "gleif",
                RetrievalMode::OfflineReplay,
            ),
        );
        if let Some(n) = postings {
            rec.fields.insert(
                "open_postings".into(),
                mk_evidence(
                    "open_postings",
                    json!(n),
                    "jobs",
                    RetrievalMode::OfflineReplay,
                ),
            );
        }
        store.checkpoint_row(rid, 1, &rec, 0, now).unwrap();
    };

    save_run("base", RetrievalState::Complete, Some(2));
    save_run("fault1", RetrievalState::Partial, None);
    save_run("fault2", RetrievalState::Partial, None);
    save_run("recover", RetrievalState::Complete, Some(2));
    save_run("zero", RetrievalState::Complete, Some(0));

    create_watchlist(tmp.path(), "jobs_guard", now).unwrap();
    add_confirmed_watch(tmp.path(), &store, "jobs_guard", "base", "acct", now).unwrap();

    let c1 = check_watchlist_against_run(tmp.path(), &store, "jobs_guard", "fault1", now).unwrap();
    assert_eq!(c1.new_alerts.len(), 1);
    assert_eq!(c1.new_alerts[0].class, "collection_warning");
    assert_eq!(c1.new_alerts[0].kind, "collection_degraded");

    let c2 = check_watchlist_against_run(tmp.path(), &store, "jobs_guard", "fault2", now).unwrap();
    assert!(c2.new_alerts.is_empty());
    assert_eq!(c2.suppressed_duplicates, 1);

    let c3 = check_watchlist_against_run(tmp.path(), &store, "jobs_guard", "recover", now).unwrap();
    assert!(c3.new_alerts.is_empty());

    let c4 = check_watchlist_against_run(tmp.path(), &store, "jobs_guard", "zero", now).unwrap();
    assert_eq!(c4.new_alerts.len(), 1);
    assert_eq!(c4.new_alerts[0].class, "business_change");
    assert_eq!(c4.new_alerts[0].kind, "observed_jobs_changed");
}

#[test]
fn timeline_uk_incorporation_leap_days_ambiguous_locale_and_dual_origin() {
    assert_eq!(
        parse_uk_dmy_date("29/02/2020").unwrap().to_string(),
        "2020-02-29"
    );
    assert!(parse_uk_dmy_date("29/02/2021").is_none());
    assert!(parse_uk_dmy_date("30/02/2020").is_none());

    let now = Utc::now();
    let mut rec = IntelRecord::empty(make_input("uk1"), now, true);
    rec.identity_state = IdentityState::Verified;
    rec.fields.insert(
        "registry_id".into(),
        mk_evidence(
            "registry_id",
            json!("GB:00987654"),
            "companies-house-basic",
            RetrievalMode::FixtureSynthetic,
        ),
    );
    rec.fields.insert(
        "incorporation_date".into(),
        mk_evidence(
            "incorporation_date",
            json!("19/09/2019"),
            "companies-house-basic",
            RetrievalMode::FixtureSynthetic,
        ),
    );
    // Inject invalid legacy filing date — must NOT re-enter timeline!
    rec.fields.insert(
        "cik".into(),
        mk_evidence(
            "cik",
            json!("0000999001"),
            "sec-edgar",
            RetrievalMode::OfflineReplay,
        ),
    );
    rec.fields.insert(
        "latest_filing".into(),
        mk_evidence(
            "latest_filing",
            json!({"form": "10-K", "filing_date": "2026-02-30", "url": "https://sec.example/bad"}),
            "sec-edgar",
            RetrievalMode::OfflineReplay,
        ),
    );

    let tl = extract_record_timeline_with_origin(&rec, Some(true), Some(true), Some("sample"));
    assert!(tl.synthetic_demo);
    assert_eq!(tl.origin_tags, vec!["offline_replay", "sample_fixture"]);
    assert_eq!(tl.events.len(), 1);
    assert_eq!(tl.events[0].event_date, "2019-09-19");
    assert_eq!(tl.events[0].event_kind, "incorporation");
    assert!(tl.events[0].attribution_note.contains("19/09/2019"));
    assert!(tl.events[0].synthetic_demo);
    assert_eq!(
        tl.events[0].origin_tags,
        vec!["offline_replay", "sample_fixture"]
    );

    // Unknown source with ambiguous DD/MM/YYYY must NOT be guessed.
    let mut amb = IntelRecord::empty(make_input("unk"), now, false);
    amb.identity_state = IdentityState::Verified;
    amb.fields.insert(
        "registry_id".into(),
        mk_evidence(
            "registry_id",
            json!("XX:123"),
            "unknown-registry",
            RetrievalMode::LocalDataset,
        ),
    );
    amb.fields.insert(
        "incorporation_date".into(),
        mk_evidence(
            "incorporation_date",
            json!("04/07/2020"),
            "unknown-registry",
            RetrievalMode::LocalDataset,
        ),
    );
    let tl_amb = extract_record_timeline_with_origin(&amb, None, None, None);
    assert!(tl_amb.events.is_empty());
    assert!(tl_amb.note.contains("ambiguous"));
}

#[test]
fn form_d_quarter_dir_bom_crlf_quoting_zero_indefinite_and_coissuer_seq() {
    assert_eq!(
        parse_form_d_date("11-MAR-24").unwrap().to_string(),
        "2024-03-11"
    );
    assert_eq!(
        parse_form_d_date("11-MAR-99").unwrap().to_string(),
        "1999-03-11"
    );
    assert_eq!(
        parse_form_d_date("29-FEB-24").unwrap().to_string(),
        "2024-02-29"
    );
    assert!(parse_form_d_date("29-FEB-23").is_none());
    assert!(parse_form_d_date("30-FEB-24").is_none());

    let tmp = TempDir::new().unwrap();
    let d = tmp.path();
    // BOM before quoted header + CRLF + shuffled columns + extra ignored table + tab-quoted entity name!
    let sub = "\u{FEFF}\"SUBMISSIONTYPE\"\tFILING_DATE\tACCESSIONNUMBER\tEXTRA\r\n\
               D\t01-FEB-24\t0000999001-24-000010\tignored\r\n\
               D/A\t11-MAR-24\t0000999001-24-000030\tignored\r\n\
               D\t02-FEB-24\t0000999001-24-000020\tignored\r\n\
               D/A\t15-MAR-24\t0000999001-24-000040\tignored\r\n";
    // Primary has ISSUER_SEQ_KEY=2 while co-issuer has ISSUER_SEQ_KEY=1!
    let iss = "\u{FEFF}ENTITYNAME\tCIK\tISSUER_SEQ_KEY\tIS_PRIMARYISSUER_FLAG\tACCESSIONNUMBER\r\n\
               \"CO-ISSUER\tINC\"\t0000999002\t1\tNo\t0000999001-24-000010\r\n\
               \"ALPHA\t\"\"HOLDINGS\"\"\"\t999001\t2\tYes\t0000999001-24-000010\r\n\
               \"ALPHA\t\"\"HOLDINGS\"\"\"\t999001\t2\tYes\t0000999001-24-000010\r\n\
               ALPHA HOLDINGS\t0000999001\t1\tYes\t0000999001-24-000020\r\n\
               ALPHA HOLDINGS\t0000999001\t1\tYes\t0000999001-24-000030\r\n\
               ALPHA HOLDINGS\t0000999001\t1\tYes\t0000999001-24-000040\r\n";
    // Covers: explicit 0, Indefinite, missing, YETTOOCCUR=true, and cross-quarter missing predecessor!
    let off = "ACCESSIONNUMBER\tISAMENDMENT\tPREVIOUSACCESSIONNUMBER\tSALE_DATE\tYETTOOCCUR\tTOTALOFFERINGAMOUNT\tTOTALAMOUNTSOLD\r\n\
               0000999001-24-000010\tfalse\t\t2024-01-01\tfalse\t5000000\t0\r\n\
               0000999001-24-000030\ttrue\t0000999001-24-000010\t2024-01-01\tfalse\t5000000\t3000000\r\n\
               0000999001-24-000020\tfalse\t\t\ttrue\tIndefinite\t\r\n\
               0000999001-24-000040\ttrue\t0000999001-23-999999\t2023-12-01\tfalse\t1000000\t250000\r\n";
    std::fs::write(d.join("FORMDSUBMISSION.tsv"), sub).unwrap();
    std::fs::write(d.join("ISSUERS.tsv"), iss).unwrap();
    std::fs::write(d.join("OFFERING.tsv"), off).unwrap();
    // Unrelated ignored table.
    std::fs::write(d.join("SIGNATURES.tsv"), "FOO\tBAR\n1\t2\n").unwrap();

    let res = parse_form_d_quarter_dir(d).unwrap();
    assert_eq!(res.len(), 3);
    let o40 = res
        .iter()
        .find(|o| o.latest_accession == "0000999001-24-000040")
        .unwrap();
    assert_eq!(
        o40.linkage_status.as_deref(),
        Some("unlinked_missing_predecessor")
    );
    let o20 = res
        .iter()
        .find(|o| o.offering_key == "0000999001-24-000020")
        .unwrap();
    assert_eq!(o20.total_offering_amount, None);
    assert_eq!(o20.offering_amount_status.as_deref(), Some("indefinite"));
    assert_eq!(o20.yet_to_occur, Some(true));
    assert_eq!(o20.total_amount_sold, None);
    let o10 = res
        .iter()
        .find(|o| o.offering_key == "0000999001-24-000010")
        .unwrap();
    assert_eq!(o10.cik, "0000999001");
    assert_eq!(o10.total_amount_sold.as_deref(), Some("3000000"));
    assert_eq!(
        o10.source_origin.as_deref(),
        Some("local_form_d_quarter_dir")
    );

    // Conflicting duplicate in OFFERING rejected.
    let bad_off =
        format!("{off}0000999001-24-000010\tfalse\t\t2024-01-01\tfalse\t5000000\t999\r\n");
    std::fs::write(d.join("OFFERING.tsv"), bad_off).unwrap();
    assert!(parse_form_d_quarter_dir(d).is_err());

    // Submission/Offering ISAMENDMENT mismatch rejected.
    let bad_amend = "ACCESSIONNUMBER\tISAMENDMENT\tPREVIOUSACCESSIONNUMBER\tTOTALOFFERINGAMOUNT\tTOTALAMOUNTSOLD\r\n\
                     0000999001-24-000010\ttrue\t\t5000000\t0\r\n\
                     0000999001-24-000020\tfalse\t\t100\t0\r\n\
                     0000999001-24-000030\ttrue\t\t100\t0\r\n\
                     0000999001-24-000040\ttrue\t\t100\t0\r\n";
    std::fs::write(d.join("OFFERING.tsv"), bad_amend).unwrap();
    assert!(parse_form_d_quarter_dir(d).is_err());
}

#[test]
fn compacted_disposable_db_reads_transparently_across_all_workflows() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();

    let mk_cand = |cid: &str, name: &str| company_intel::model::Candidate {
        candidate_id: cid.into(),
        subject_kind: SubjectKind::LegalEntity,
        source_name: "gleif".into(),
        display_name: name.into(),
        legal_name: Some(name.into()),
        jurisdiction: Some("GB".into()),
        country: Some("GB".into()),
        city: Some("London".into()),
        lei: Some(cid.into()),
        cik: None,
        registry: None,
        registry_number: None,
        company_status: Some("ACTIVE".into()),
        lei_registration_status: None,
        record_ref: None,
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: RetrievalMode::OfflineReplay,
        freshness: Freshness::Fresh,
        score: 50,
        contributions: vec![],
        disqualifiers: vec![],
        fields: vec![mk_evidence(
            "legal_name",
            json!(name),
            "gleif",
            RetrievalMode::OfflineReplay,
        )],
        member_candidate_ids: vec![],
        member_sources: vec![],
        member_records: vec![],
        merge_basis: vec![],
    };

    // Run 1: 1 verified row + 1 review row + 1 pending row.
    let mut m1 = make_run_meta("r1", "sha1", "normal");
    m1.total_rows = 3;
    m1.completed_rows = 2;
    m1.review_rows = 1;
    m1.status = "paused".into();
    let inp1 = make_input_named("row1", "Meridian Cloud Systems Ltd");
    let inp2 = make_input_named("row2", "Northstar Labs");
    let inp3 = make_input_named("row3", "Pending Co Ltd");
    store
        .create_run(
            &m1,
            &[
                (1, "row1".into(), inp1.clone()),
                (2, "row2".into(), inp2.clone()),
                (3, "row3".into(), inp3),
            ],
        )
        .unwrap();
    let mut rec1 = IntelRecord::empty(inp1.clone(), now, true);
    rec1.identity_state = IdentityState::Verified;
    rec1.retrieval_state = RetrievalState::Complete;
    rec1.fields.insert(
        "legal_name".into(),
        mk_evidence(
            "legal_name",
            json!("Meridian Cloud Systems Ltd"),
            "gleif",
            RetrievalMode::OfflineReplay,
        ),
    );
    rec1.fields.insert(
        "lei".into(),
        mk_evidence(
            "lei",
            json!("549300DEMO0000000001"),
            "gleif",
            RetrievalMode::OfflineReplay,
        ),
    );
    rec1.fields.insert(
        "open_postings".into(),
        mk_evidence(
            "open_postings",
            json!(2),
            "jobs-greenhouse",
            RetrievalMode::OfflineReplay,
        ),
    );
    store.checkpoint_row("r1", 1, &rec1, 0, now).unwrap();

    let mut rec2 = IntelRecord::empty(inp2.clone(), now, true);
    rec2.identity_state = IdentityState::Review;
    rec2.retrieval_state = RetrievalState::Complete;
    rec2.candidates = vec![
        mk_cand("549300NORTH000000001", "Northstar A Ltd"),
        mk_cand("549300NORTH000000002", "Northstar B Ltd"),
    ];
    rec2.candidate_set_fingerprint =
        company_intel::model::compute_candidate_set_fingerprint(&rec2.candidates);
    store.checkpoint_row("r1", 2, &rec2, 0, now).unwrap();

    // Run 2: row1 updated postings -> 0.
    store
        .create_run(
            &make_run_meta("r2", "sha1", "normal"),
            &[(1, "row1".into(), inp1.clone())],
        )
        .unwrap();
    let mut rec1_b = rec1.clone();
    rec1_b.fields.insert(
        "open_postings".into(),
        mk_evidence(
            "open_postings",
            json!(0),
            "jobs-greenhouse",
            RetrievalMode::OfflineReplay,
        ),
    );
    store.checkpoint_row("r2", 1, &rec1_b, 0, now).unwrap();

    // Compact IN PLACE (no rollback!) and assert inline record_json is genuinely NULL!
    let (compacted, resumed, _, _) = compact_store_in_place(&store, 1).unwrap();
    assert_eq!(compacted, 3);
    assert_eq!(resumed, 2);
    let inline_non_null: i64 = store
        .with_conn(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM run_rows WHERE record_json IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(inline_non_null, 0);

    // 1. Search reads compacted row.
    let s = query_saved_rows(
        &store,
        &DiscoveryFilter {
            run_id: Some("r1".into()),
            q: Some("Meridian".into()),
            ..Default::default()
        },
        1,
        25,
    )
    .unwrap();
    assert_eq!(s.items.len(), 1);
    assert_eq!(
        s.items[0].legal_name.as_deref(),
        Some("Meridian Cloud Systems Ltd")
    );

    // 2. Explain reads compacted row.
    let ex = explain_cell_selected(&store, "r1", RowSelector::RowId("row1"), "legal_name").unwrap();
    assert_eq!(ex.selected_value, Some(json!("Meridian Cloud Systems Ltd")));

    // 3. History (jobs + timeline) reads compacted rows.
    let hist = compare_runs_jobs_history(&store, "r1", "r2", "row1").unwrap();
    assert_eq!(hist.identity_relation.as_deref(), Some("same"));
    let tl = build_run_row_timeline(&store, "r1", "row1").unwrap();
    assert!(tl.synthetic_demo);

    // 4. Diff reads compacted runs.
    let dr = diff_runs(&store, "r1", "r2").unwrap();
    assert!(dr.counts.field_updated >= 1);

    // 5. Watch reads compacted runs.
    create_watchlist(tmp.path(), "cmp_w", now).unwrap();
    add_confirmed_watch(tmp.path(), &store, "cmp_w", "r1", "row1", now).unwrap();
    let wc = check_watchlist_against_run(tmp.path(), &store, "cmp_w", "r2", now).unwrap();
    assert_eq!(wc.new_alerts.len(), 1);
    assert_eq!(wc.new_alerts[0].kind, "observed_jobs_changed");

    // 6. Resume pending_rows still sees row3.
    let pend = store.pending_rows("r1").unwrap();
    assert_eq!(pend.len(), 1);
    assert_eq!(pend[0].row_id, "row3");

    // 7. Review export + apply works on compacted row2 AND removes stale compressed blob!
    let rq = tmp.path().join("queue.csv");
    export_review_queue(&store, "r1", &rq).unwrap();
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_path(&rq)
        .unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let mut buf = Vec::new();
    {
        let mut wtr = csv::Writer::from_writer(&mut buf);
        wtr.write_record(&hdrs).unwrap();
        let act_i = hdrs.iter().position(|h| h == "action").unwrap();
        let cand_i = hdrs.iter().position(|h| h == "candidate_id").unwrap();
        let note_i = hdrs.iter().position(|h| h == "note").unwrap();
        for rec_r in rdr.records() {
            let mut fields: Vec<String> = rec_r.unwrap().iter().map(str::to_string).collect();
            if fields[cand_i] == "549300NORTH000000001" {
                fields[act_i] = "SELECT".into();
                fields[note_i] = "picked in compacted test".into();
            }
            wtr.write_record(&fields).unwrap();
        }
        wtr.flush().unwrap();
    }
    let dec_path = tmp.path().join("decisions.csv");
    std::fs::write(&dec_path, buf).unwrap();
    let rv = apply_decisions_csv(&store, "r1", &dec_path, shared_system_clock().as_ref()).unwrap();
    assert_eq!(rv.applied, 1);
    let after_row2 = store.get_row_by_id("r1", "row2").unwrap().unwrap();
    assert_eq!(
        after_row2.record.unwrap().identity_state,
        IdentityState::UserSelected
    );

    // 8. Export works cleanly on compacted run.
    let out_csv = tmp.path().join("exported.csv");
    export_run_outputs(&store, "r1", &out_csv, false, false, now).unwrap();
    assert!(out_csv.exists());

    // 9. Tampered compacted blob fails closed via SHA-256 check!
    store
        .with_conn(|c| {
            c.execute(
                "UPDATE run_rows_compacted_v7 SET raw_sha256 = '0000000000000000000000000000000000000000000000000000000000000000'
                 WHERE run_id = 'r1' AND row_index = 1",
                [],
            )?;
            let err = resolve_record_json(c, true, "r1", 1, None);
            assert!(err.is_err());
            Ok(())
        })
        .unwrap();
}

#[test]
fn multipart_dataset_origin_allowlist_and_bad_digest_reject() {
    assert!(validate_multipart_source_url("https://download.companieshouse.gov.uk/a.zip").is_ok());
    assert!(validate_multipart_source_url("https://www.sec.gov/files/a.json").is_ok());
    assert!(validate_multipart_source_url("http://download.companieshouse.gov.uk/a.zip").is_err());
    assert!(validate_multipart_source_url("https://evil.example/a.zip").is_err());

    let bad = vec![MultipartDownloadPart {
        part: MultipartPart {
            part_index: 1,
            total_parts: 1,
            snapshot_date: "2026-12-01".into(),
            filename: "a.zip".into(),
        },
        url: "https://evil.example/a.zip".into(),
        expected_sha256: "a".repeat(64),
        expected_bytes: 10,
    }];
    assert!(preview_multipart_download(&bad, 1024).is_err());
}
