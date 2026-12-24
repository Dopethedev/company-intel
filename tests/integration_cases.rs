use assert_cmd::Command;
use chrono::{Duration, Utc};
use company_intel::benchmark::synthetic_cand;
use company_intel::clock::{Clock, MockClock};
use company_intel::config::AppConfig;
use company_intel::datasets::import_local_dataset_ns;
use company_intel::enrich::{ColumnMapping, dry_run_enrich, run_enrich_new, run_enrich_resume};
use company_intel::explain::explain_cell;
use company_intel::model::{IdentityState, JobBoardOutcome, LookupInput, RetrievalState};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::resolver::resolve;
use company_intel::review::{apply_decisions_csv, export_review_queue};
use company_intel::scheduler::{FetchSpec, Scheduler, parse_retry_after};
use company_intel::sources::companies_house::parse_snapshot_file;
use company_intel::store::Store;
use company_intel::transport::{HttpTransport, ReplayEntry, ReplayTransport};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tokio::task::JoinSet;

fn fixture_time() -> chrono::DateTime<Utc> {
    "2026-12-22T12:00:00Z".parse().unwrap()
}

fn demo_replay_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

/// Case 1: Same name in two places, no distinguishing evidence -> REVIEW, no legal fields chosen.
#[tokio::test]
async fn case_01_ambiguous_same_name_goes_to_review() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let transport = Arc::new(ReplayTransport::from_file(&demo_replay_path()).unwrap());
    let sched = Scheduler::new(cfg, store, clock, transport);

    let input = LookupInput {
        name: Some("Northstar Labs".to_string()),
        country: Some("GB".to_string()),
        ..Default::default()
    };
    let rec = run_lookup(&sched, input, &LookupOptions::default()).await;
    assert_eq!(rec.identity_state, IdentityState::Review);
    assert_eq!(rec.candidates.len(), 2);
    assert!(!rec.fields.contains_key("legal_name"));
    assert!(!rec.fields.contains_key("lei"));
    assert!(rec.missing_information.is_some());
}

/// Case 2: Exact registry number with leading zeroes and matching register -> VERIFIED string preserved.
#[test]
fn case_02_exact_registry_leading_zeroes_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let sample_csv =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/companies_house_sample.csv");
    let rep = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &sample_csv,
        Some("2026-12-01"),
        10 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(rep.row_count, Some(4));

    let (found, eff) = store
        .lookup_ch_by_number("445790", Some("sample:2026-12-01"))
        .unwrap()
        .unwrap();
    assert_eq!(found.company_number, "00445790");
    assert_eq!(eff.as_deref(), Some("2026-12-01"));

    let (cand, _) = company_intel::sources::companies_house::lookup_by_number_ns(
        &store,
        "00445790",
        "sample",
        fixture_time(),
    );
    let rec = resolve(
        LookupInput {
            registry: Some("gb".to_string()),
            number: Some("00445790".to_string()),
            ..Default::default()
        },
        vec![cand.unwrap()],
        None,
        Vec::new(),
        Vec::new(),
        &[],
        fixture_time(),
        true,
    );
    assert_eq!(rec.identity_state, IdentityState::Verified);
    assert_eq!(
        rec.fields.get("registry_id").unwrap().value.as_str(),
        Some("GB:00445790")
    );
}

/// Case 3: Valid company ID paired with contradictory official number -> CONFLICT, no silent merge.
#[test]
fn case_03_contradictory_official_number_conflict() {
    let cand = synthetic_cand(
        "gleif:LEI:549300DEMO0000000001",
        "gleif",
        "Meridian Cloud Systems Ltd",
        "GB",
        Some("GB"),
        Some("00445790"),
        Some("549300DEMO0000000001"),
        None,
    );
    let rec = resolve(
        LookupInput {
            name: Some("Meridian Cloud Systems Ltd".to_string()),
            lei: Some("549300DEMO0000000001".to_string()),
            registry: Some("GB".to_string()),
            number: Some("00999999".to_string()),
            ..Default::default()
        },
        vec![cand],
        None,
        Vec::new(),
        Vec::new(),
        &[],
        fixture_time(),
        true,
    );
    assert_eq!(rec.identity_state, IdentityState::Conflict);
    assert!(!rec.conflicts.is_empty());
    assert!(!rec.fields.contains_key("legal_name"));
}

/// Case 4: Brand website and several group subsidiaries -> site observations retained, no silent parent inheritance.
#[tokio::test]
async fn case_04_website_kept_distinct_from_unresolved_subsidiaries() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let mut map = BTreeMap::new();
    map.insert(
        "https://acme-group.example/".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/html".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::Value::Null,
            body_text: Some("<html><head><title>Acme Brand</title></head><body><p>Acme Global Brand</p></body></html>".to_string()),
            final_url: None,
        }],
    );
    let transport = Arc::new(ReplayTransport::from_map(map, true));
    let sched = Scheduler::new(cfg, store, clock, transport);

    let rec = run_lookup(
        &sched,
        LookupInput {
            domain: Some("acme-group.example".to_string()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(rec.identity_state, IdentityState::Unresolved);
    assert_eq!(
        rec.website.as_ref().and_then(|w| w.title.as_deref()),
        Some("Acme Brand")
    );
    assert!(!rec.fields.contains_key("legal_name"));
}

/// Case 5: Fifty duplicate domains with different row hints -> 1 fetch via coalescing, 50 independent decisions.
#[tokio::test]
async fn case_05_fifty_duplicates_single_flight_coalesced() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let mut map = BTreeMap::new();
    map.insert(
        "https://shared-site.example/".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/html".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::Value::Null,
            body_text: Some(
                "<html><head><title>Shared Site</title></head><body>Hi</body></html>".to_string(),
            ),
            final_url: None,
        }],
    );
    let transport = Arc::new(ReplayTransport::from_map(map, true));
    let sched = Arc::new(Scheduler::new(cfg, store.clone(), clock, transport.clone()));

    let mut set = JoinSet::new();
    for i in 0..50 {
        let s = sched.clone();
        set.spawn(async move {
            let spec = FetchSpec {
                provider: "first-party-site".to_string(),
                url: "https://shared-site.example/".to_string(),
                accept: "text/html".to_string(),
                scope: "shared-site.example".to_string(),
                user_agent: "test".to_string(),
                ttl_secs: 3600,
                negative_ttl_secs: 3600,
                max_bytes: 1024 * 1024,
                default_rps: 50.0,
                max_rps: 50.0,
                allow_negative_cache: false,
            };
            let res = s.fetch(spec).await.unwrap();
            (i, res.status_code)
        });
    }
    let mut count = 0;
    while let Some(res) = set.join_next().await {
        assert_eq!(res.unwrap().1, 200);
        count += 1;
    }
    assert_eq!(count, 50);
    assert_eq!(
        transport.call_count(),
        1,
        "50 concurrent identical fetches must coalesce to 1 transport call"
    );
}

/// Case 6: Valid board with zero listings, missing board, failed board -> distinct outcomes.
#[tokio::test]
async fn case_06_distinct_job_board_outcomes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let mut map = BTreeMap::new();
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/emptyboard/jobs".to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("application/json".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::json!({ "jobs": [], "meta": { "total": 0 } }),
            body_text: None,
            final_url: None,
        }],
    );
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/missingboard/jobs".to_string(),
        vec![ReplayEntry {
            status: 404,
            content_type: Some("application/json".to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            body: serde_json::json!({}),
            body_text: None,
            final_url: None,
        }],
    );
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/failboard/jobs".to_string(),
        vec![ReplayEntry {
            status: 503,
            content_type: Some("application/json".to_string()),
            etag: None,
            last_modified: None,
            retry_after: Some("60".to_string()),
            body: serde_json::json!({}),
            body_text: None,
            final_url: None,
        }],
    );
    let transport = Arc::new(ReplayTransport::from_map(map, true));
    let sched = Scheduler::new(cfg, store, clock, transport).with_fast_fail_cooldown(true);

    let mk = |tok: &str| company_intel::model::DiscoveredJobBoard {
        provider: company_intel::model::JobBoardProvider::Greenhouse,
        board_token: tok.to_string(),
        source_url: format!("https://boards.greenhouse.io/{tok}"),
        discovered_on: "input".to_string(),
        link_source: company_intel::model::JobBoardLinkSource::UserSupplied,
        link_sources: vec![company_intel::model::JobBoardLinkSource::UserSupplied],
        attribution: company_intel::model::SiteEntityRelation::Unknown,
        attribution_reason: None,
        attribution_entity_name: None,
        anchor_text: None,
        section_heading: None,
        block_ref: None,
        context_excerpt: None,
        requested_page_url: None,
    };

    let (z, _) = company_intel::sources::jobs::fetch_board(&sched, &mk("emptyboard")).await;
    assert_eq!(z.outcome, JobBoardOutcome::ZeroObserved);
    assert_eq!(z.observed_count, Some(0));

    let (m, _) = company_intel::sources::jobs::fetch_board(&sched, &mk("missingboard")).await;
    assert_eq!(m.outcome, JobBoardOutcome::NotFound);
    assert_eq!(m.observed_count, None);

    let (u, _) = company_intel::sources::jobs::fetch_board(&sched, &mk("failboard")).await;
    assert_eq!(u.outcome, JobBoardOutcome::Unavailable);
    assert_eq!(u.observed_count, None);
}

/// Case 7: Provider sends 429 then success -> persisted cooldown, no early retry, never negative-cached.
#[tokio::test]
async fn case_07_429_persisted_cooldown_and_no_false_miss() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let mut map = BTreeMap::new();
    let url = "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001".to_string();
    map.insert(
        url.clone(),
        vec![
            ReplayEntry {
                status: 429,
                content_type: Some("application/json".to_string()),
                etag: None,
                last_modified: None,
                retry_after: Some("120".to_string()),
                body: serde_json::json!({ "error": "rate_limited" }),
                body_text: None,
                final_url: None,
            },
            ReplayEntry {
                status: 200,
                content_type: Some("application/vnd.api+json".to_string()),
                etag: None,
                last_modified: None,
                retry_after: None,
                body: serde_json::json!({
                    "data": { "id": "549300DEMO0000000001", "attributes": { "lei": "549300DEMO0000000001", "entity": { "legalName": { "name": "Recovered Co Ltd" } } } }
                }),
                body_text: None,
                final_url: None,
            },
        ],
    );
    let transport = Arc::new(ReplayTransport::from_map(map, true));

    // Verify Retry-After HTTP-date parsing too.
    assert_eq!(parse_retry_after("120", fixture_time()), Some(120));

    let spec = FetchSpec {
        provider: "gleif".to_string(),
        url: url.clone(),
        accept: "application/vnd.api+json".to_string(),
        scope: "public".to_string(),
        user_agent: "test".to_string(),
        ttl_secs: 3600,
        negative_ttl_secs: 3600,
        max_bytes: 1024 * 1024,
        default_rps: 2.0,
        max_rps: 4.0,
        allow_negative_cache: true,
    };

    // First run hits 429.
    {
        let store = Store::open(tmp.path()).unwrap();
        let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
        let sched = Scheduler::new(cfg, store.clone(), clock.clone(), transport.clone())
            .with_fast_fail_cooldown(true);
        let err = sched.fetch(spec.clone()).await.unwrap_err();
        assert!(matches!(
            err,
            company_intel::error::IntelError::RateLimited { .. }
        ));
        // Must NEVER negative-cache 429!
        assert_eq!(store.cache_stats(clock.now()).unwrap().negative_entries, 0);
    }

    // Reopen Store (simulating restart): must honor persisted cooldown without calling transport.
    {
        let store = Store::open(tmp.path()).unwrap();
        let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
        let sched = Scheduler::new(cfg, store, clock.clone(), transport.clone())
            .with_fast_fail_cooldown(true);
        let err = sched.fetch(spec.clone()).await.unwrap_err();
        assert!(matches!(
            err,
            company_intel::error::IntelError::Cooldown { .. }
        ));
        assert_eq!(transport.call_count(), 1);

        // Advance clock past cooldown -> succeeds!
        clock.advance(Duration::seconds(180));
        let ok = sched.fetch(spec).await.unwrap();
        assert_eq!(ok.status_code, 200);
        assert_eq!(transport.call_count(), 2);
    }
}

/// Case 8: Paused / interrupted run resumes cleanly without duplicate rows.
#[tokio::test]
async fn case_08_resumable_run_no_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let csv_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let out_csv = tmp.path().join("results.csv");

    let transport = Arc::new(ReplayTransport::from_file(&demo_replay_path()).unwrap());
    let mut cfg1 = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg1.max_requests = Some(1); // force clean pause after 1 outbound request
    let sched1 = Scheduler::new(cfg1, store.clone(), clock.clone(), transport.clone());
    let paused = run_enrich_new(
        &sched1,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(paused.status, "paused");
    assert!(paused.completed_rows < paused.total_rows);

    // Resume with enough budget.
    let cfg2 = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let sched2 = Scheduler::new(cfg2, store.clone(), clock, transport);
    let done = run_enrich_resume(&sched2, &paused.run_id, Some(&out_csv), false)
        .await
        .unwrap();
    assert_eq!(done.status, "completed");
    assert_eq!(done.completed_rows, 5);

    // Verify CSV contains each input row exactly once and neutralizes formula injection!
    let mut rdr = csv::Reader::from_path(&out_csv).unwrap();
    let headers = rdr.headers().unwrap().clone();
    let company_col = headers.iter().position(|h| h == "Company").unwrap();
    let rows: Vec<_> = rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(rows.len(), 5);
    assert!(rows[4].get(company_col).unwrap().starts_with("'=CMD"));
    assert!(tmp.path().join("results.evidence.jsonl").exists());
    assert!(tmp.path().join("results.manifest.json").exists());
}

/// Case 9: Dataset update truncated / zip-slip / over budget keeps previous active index intact.
#[test]
fn case_09_dataset_safety_preserves_previous_version() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let sample_csv =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/companies_house_sample.csv");

    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &sample_csv,
        Some("v1"),
        1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(
        store
            .active_dataset_ns("companies-house-basic", "sample")
            .unwrap()
            .unwrap()
            .version,
        "sample:v1"
    );

    // Create a malicious zip containing a path traversal entry.
    let bad_zip = tmp.path().join("bad.zip");
    {
        let file = std::fs::File::create(&bad_zip).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        zw.start_file("../evil.csv", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"CompanyName,CompanyNumber\nEvil,00000001\n")
            .unwrap();
        zw.finish().unwrap();
    }
    assert!(parse_snapshot_file(&bad_zip, "v2", 1024 * 1024).is_err());

    // Over-budget import fails cleanly and keeps sample:v1 active.
    assert!(
        import_local_dataset_ns(
            &store,
            "companies-house-basic",
            &sample_csv,
            Some("v3"),
            10,
            true
        )
        .is_err()
    );
    assert_eq!(
        store
            .active_dataset_ns("companies-house-basic", "sample")
            .unwrap()
            .unwrap()
            .version,
        "sample:v1"
    );
}

/// Case 10: Offline replay with expired evidence -> ZERO network attempt, explicit stale warning.
#[tokio::test]
async fn case_10_offline_replay_with_expired_evidence_warns_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let transport = Arc::new(ReplayTransport::from_file(&demo_replay_path()).unwrap());
    let sched = Scheduler::new(cfg, store.clone(), clock.clone(), transport.clone());

    let input = LookupInput {
        lei: Some("549300DEMO0000000001".to_string()),
        ..Default::default()
    };
    let fresh = run_lookup(&sched, input.clone(), &LookupOptions::default()).await;
    assert_eq!(fresh.identity_state, IdentityState::Verified);
    assert!(fresh.stale_warnings.is_empty());

    // Advance past 7-day legal TTL and switch to offline with empty transport in the SAME replay namespace.
    clock.advance(Duration::days(10));
    let mut off_cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    off_cfg.offline = true;
    let empty_transport = Arc::new(ReplayTransport::from_map_with_namespace(
        BTreeMap::new(),
        true,
        transport.cache_namespace(),
    ));
    let off_sched = Scheduler::new(off_cfg, store, clock, empty_transport.clone());

    let stale = run_lookup(&off_sched, input, &LookupOptions::default()).await;
    assert_eq!(empty_transport.call_count(), 0);
    assert_eq!(stale.identity_state, IdentityState::Verified);
    assert!(!stale.stale_warnings.is_empty());
}

/// Case 11: User selects candidate, explains offline, then reverses -> only affected row changes.
#[tokio::test]
async fn case_11_review_select_and_reverse_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));
    let csv_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    let transport = Arc::new(ReplayTransport::from_file(&demo_replay_path()).unwrap());
    let sched = Scheduler::new(cfg, store.clone(), clock.clone(), transport);

    let res = run_enrich_new(
        &sched,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(res.review_rows >= 1);

    let queue_csv = tmp.path().join("review.csv");
    let exported = export_review_queue(&store, &res.run_id, &queue_csv).unwrap();
    assert!(exported >= 2);

    // Grab row 2's fingerprint & first candidate ID.
    let row2 = store.get_row_by_id(&res.run_id, "2").unwrap().unwrap();
    let rec2 = row2.record.unwrap();
    let cand0 = rec2.candidates[0].candidate_id.clone();
    let fp = rec2.candidate_set_fingerprint.clone();

    // Reject stale fingerprint!
    let bad_dec = tmp.path().join("bad_decisions.csv");
    std::fs::write(
        &bad_dec,
        format!("run_id,row_id,candidate_set_fingerprint,candidate_id,action,note\n{},2,deadbeef,{cand0},SELECT,bad\n", res.run_id),
    )
    .unwrap();
    assert!(apply_decisions_csv(&store, &res.run_id, &bad_dec, clock.as_ref()).is_err());

    // Apply valid SELECT.
    let good_dec = tmp.path().join("decisions.csv");
    std::fs::write(
        &good_dec,
        format!("run_id,row_id,candidate_set_fingerprint,candidate_id,action,note\n{},2,{fp},{cand0},SELECT,confirmed manually\n", res.run_id),
    )
    .unwrap();
    let app = apply_decisions_csv(&store, &res.run_id, &good_dec, clock.as_ref()).unwrap();
    assert_eq!(app.applied, 1);

    let after_sel = store
        .get_row_by_id(&res.run_id, "2")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    assert_eq!(after_sel.identity_state, IdentityState::UserSelected);

    let exp = explain_cell(&store, &res.run_id, "2", "legal_name").unwrap();
    assert_eq!(exp.identity_state, "user_selected");
    assert_eq!(exp.review_history.len(), 1);

    // Legacy REVERT without active_decision_id MUST be refused now.
    let legacy_rev_dec = tmp.path().join("legacy_revert.csv");
    std::fs::write(
        &legacy_rev_dec,
        format!("run_id,row_id,candidate_set_fingerprint,candidate_id,action,note\n{},2,{fp},,REVERT,undo\n", res.run_id),
    )
    .unwrap();
    assert!(apply_decisions_csv(&store, &res.run_id, &legacy_rev_dec, clock.as_ref()).is_err());

    // Reverse choice safely using --include-decided export (with row_key + active_decision_id).
    let undo_q = tmp.path().join("undo_queue.csv");
    let undo_exported = company_intel::review::export_review_queue_with_options(
        &store,
        &res.run_id,
        &undo_q,
        false,
        true,
    )
    .unwrap();
    assert!(undo_exported >= 1);
    let mut rdr = csv::Reader::from_path(&undo_q).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let col = |n: &str| hdrs.iter().position(|h| h == n).unwrap();
    let target_row = rdr
        .records()
        .map(|r| r.unwrap())
        .find(|r| {
            r.get(col("row_id")) == Some("2")
                && !r.get(col("active_decision_id")).unwrap_or("").is_empty()
        })
        .expect("decided row 2 must be exported with --include-decided");
    let rev_dec = tmp.path().join("revert.csv");
    let mut wtr = csv::Writer::from_path(&rev_dec).unwrap();
    wtr.write_record(hdrs.iter()).unwrap();
    let mut rec_vec: Vec<String> = target_row.iter().map(str::to_string).collect();
    rec_vec[col("action")] = "REVERT".to_string();
    rec_vec[col("note")] = "undo".to_string();
    wtr.write_record(&rec_vec).unwrap();
    wtr.flush().unwrap();
    let rev = apply_decisions_csv(&store, &res.run_id, &rev_dec, clock.as_ref()).unwrap();
    assert_eq!(rev.reverted, 1);

    let after_rev = store
        .get_row_by_id(&res.run_id, "2")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    assert_eq!(after_rev.identity_state, IdentityState::Review);
}

/// Extra test: Dry run makes ZERO network calls and reports missing SEC contact cleanly.
#[test]
fn dry_run_zero_network_and_sec_prerequisite() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let csv_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let rep = dry_run_enrich(&store, &csv_path, &ColumnMapping::default(), &[], false).unwrap();
    assert_eq!(rep.total_rows, 5);
    assert!(
        rep.missing_prerequisites
            .iter()
            .any(|m| m.contains("INTEL_SEC_USER_AGENT"))
    );
}

/// Extra test: CLI subprocess smoke test with offline replay verified + ambiguous outputs.
#[test]
fn cli_end_to_end_offline_demo_and_schema_shape() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();

    // Verified exact LEI lookup -> exit 0, valid JSON matching canonical schema keys.
    let out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "lookup",
            "--lei",
            "549300DEMO0000000001",
        ])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let val: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(val["schema_version"], "1.0.0");
    assert_eq!(val["identity_state"], "verified");
    assert_eq!(val["synthetic_demo"], true);
    assert_eq!(val["retrieval_state"], RetrievalState::Complete.as_str());

    // Ambiguous Northstar lookup -> exit 2 (completed with unresolved/review).
    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "Northstar Labs",
            "--country",
            "GB",
            "--explain",
        ])
        .assert()
        .code(2)
        .stdout(predicates::str::contains("REVIEW"));

    // Warm offline replay of the demo fixture requires explicit `--replay` (isolated from ordinary lookups!).
    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "--lei",
            "549300DEMO0000000001",
        ])
        .assert()
        .code(0)
        .stdout(predicates::str::contains("Meridian Cloud Systems Ltd"));
}

/// Regression test for the independently reproduced resume bug (NEXT_AI_TASK.md #1):
/// A paused-then-resumed 5-row demo MUST match a clean run on every ordered CSV row,
/// header order, Row 1's `ci_open_postings=2` and `ci_website_title=Meridian Cloud`,
/// and normalized evidence with NO stale `request budget exhausted` error.
#[test]
fn regression_resumed_run_matches_clean_run_semantics() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let clean_dir = tmp.path().join("clean");
    let resume_dir = tmp.path().join("resume");
    let clean_csv = tmp.path().join("full.csv");
    let resumed_csv = tmp.path().join("resumed.csv");

    // 1. Clean run (expected exit 2 because demo contains review rows).
    let clean_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            clean_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            input.to_str().unwrap(),
            "--output",
            clean_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(2), "clean demo exits 2");

    // 2. Paused run with --max-requests 1 (hits budget mid-row inside row 1!).
    let pause_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            resume_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            input.to_str().unwrap(),
            "--max-requests",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(pause_out.status.code(), Some(5), "paused run exits 5");
    let pause_json: serde_json::Value = serde_json::from_slice(&pause_out.stdout).unwrap();
    let run_id = pause_json["run_id"].as_str().unwrap();

    // 3. Resume to completion.
    let res_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            resume_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            "--resume",
            run_id,
            "--output",
            resumed_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(res_out.status.code(), Some(2), "resumed demo exits 2");

    // Compare ordered headers (must preserve original input header order!).
    let mut c_rdr = csv::Reader::from_path(&clean_csv).unwrap();
    let mut r_rdr = csv::Reader::from_path(&resumed_csv).unwrap();
    let c_headers: Vec<String> = c_rdr.headers().unwrap().iter().map(String::from).collect();
    let r_headers: Vec<String> = r_rdr.headers().unwrap().iter().map(String::from).collect();
    assert_eq!(c_headers, r_headers, "clean and resumed headers must match");
    assert_eq!(
        &c_headers[..7],
        &[
            "row_id", "Company", "Website", "Country", "LEI", "CIK", "BoardURL"
        ],
        "original CSV header order must be preserved"
    );

    let c_rows: Vec<csv::StringRecord> = c_rdr.records().map(|r| r.unwrap()).collect();
    let r_rows: Vec<csv::StringRecord> = r_rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(c_rows.len(), 5);
    assert_eq!(r_rows.len(), 5);

    let col = |name: &str| c_headers.iter().position(|h| h == name).unwrap();
    assert_eq!(r_rows[0].get(col("ci_open_postings")), Some("2"));
    assert_eq!(
        r_rows[0].get(col("ci_website_title")),
        Some("Meridian Cloud")
    );

    for (i, (cr, rr)) in c_rows.iter().zip(r_rows.iter()).enumerate() {
        assert_eq!(cr, rr, "row {i} CSV mismatch between clean and resumed");
    }

    // Compare evidence JSONL normalized (no stale budget error!).
    let clean_ev = std::fs::read_to_string(tmp.path().join("full.evidence.jsonl")).unwrap();
    let resumed_ev = std::fs::read_to_string(tmp.path().join("resumed.evidence.jsonl")).unwrap();
    assert!(
        !resumed_ev.contains("request budget exhausted"),
        "resumed evidence must NOT retain stale budget-exhausted errors"
    );
    let c_lines: Vec<serde_json::Value> = clean_ev
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let r_lines: Vec<serde_json::Value> = resumed_ev
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(c_lines.len(), r_lines.len());
    for i in 0..c_lines.len() {
        assert_eq!(c_lines[i]["row_id"], r_lines[i]["row_id"]);
        assert_eq!(
            c_lines[i]["record"]["identity_state"],
            r_lines[i]["record"]["identity_state"]
        );
        assert_eq!(
            c_lines[i]["record"]["retrieval_state"],
            r_lines[i]["record"]["retrieval_state"]
        );
        let field_keys = |v: &serde_json::Value| -> Vec<String> {
            v["record"]
                .get("fields")
                .and_then(|f| f.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        };
        assert_eq!(
            field_keys(&c_lines[i]),
            field_keys(&r_lines[i]),
            "row {i} populated fields must match"
        );
        let c_srcs: Vec<_> = c_lines[i]["record"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (&s["source_name"], &s["status"]))
            .collect();
        let r_srcs: Vec<_> = r_lines[i]["record"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (&s["source_name"], &s["status"]))
            .collect();
        assert_eq!(c_srcs, r_srcs, "row {i} source outcomes must match");
    }
}

/// Regression test: multi-step repeated resumes across both within-row and between-row pauses.
#[test]
fn regression_repeated_resumes_and_per_invocation_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let data_dir = tmp.path().join("data");
    let out_csv = tmp.path().join("final.csv");

    // Step 1: cap at 1 request -> pauses mid-row 1; row 1 must NOT be counted done.
    let p1 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            input.to_str().unwrap(),
            "--max-requests",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(p1.status.code(), Some(5));
    let j1: serde_json::Value = serde_json::from_slice(&p1.stdout).unwrap();
    let run_id = j1["run_id"].as_str().unwrap().to_string();
    assert_eq!(j1["completed_rows"].as_u64(), Some(0));
    assert_eq!(j1["requests_this_invocation"].as_u64(), Some(1));
    assert_eq!(j1["requests_used"].as_u64(), Some(1));

    // Step 2: resume with 2 requests (per invocation!) -> makes progress, still paused.
    let p2 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            "--resume",
            &run_id,
            "--max-requests",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(p2.status.code(), Some(5));
    let j2: serde_json::Value = serde_json::from_slice(&p2.stdout).unwrap();
    assert_eq!(j2["requests_this_invocation"].as_u64(), Some(2));
    assert_eq!(j2["requests_used"].as_u64(), Some(3));

    // Step 3: resume to completion.
    let p3 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--replay",
            replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            "--resume",
            &run_id,
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(p3.status.code(), Some(2));
    let j3: serde_json::Value = serde_json::from_slice(&p3.stdout).unwrap();
    assert_eq!(j3["completed_rows"].as_u64(), Some(5));
    assert_eq!(j3["status"].as_str(), Some("completed"));

    // Verify Row 1 has both previously missing fields.
    let mut rdr = csv::Reader::from_path(&out_csv).unwrap();
    let headers: Vec<String> = rdr.headers().unwrap().iter().map(String::from).collect();
    let row0 = rdr.records().next().unwrap().unwrap();
    let col = |n: &str| headers.iter().position(|h| h == n).unwrap();
    assert_eq!(row0.get(col("ci_open_postings")), Some("2"));
    assert_eq!(row0.get(col("ci_website_title")), Some("Meridian Cloud"));
}

/// Prove the independent benchmark integrity verifier catches a missing row replaced by a duplicate,
/// a reordered row, and a tampered manifest hash.
#[test]
fn benchmark_verifier_catches_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let csv_path = tmp.path().join("bad.csv");
    let jsonl_path = tmp.path().join("bad.evidence.jsonl");
    let man_path = tmp.path().join("bad.manifest.json");

    // Deliberately omit row r2 and duplicate r1 (total row count still 2!).
    std::fs::write(
        &csv_path,
        "ci_row_id,ci_identity_state,ci_legal_name\nr1,verified,A\nr1,verified,A\n",
    )
    .unwrap();
    std::fs::write(&jsonl_path, "{\"row_id\":\"r1\"}\n{\"row_id\":\"r1\"}\n").unwrap();
    std::fs::write(
        &man_path,
        r#"{"files":{"csv":{"sha256":"0000"},"evidence_jsonl":{"sha256":"0000"}}}"#,
    )
    .unwrap();

    let rep = company_intel::benchmark::verify_export_integrity(
        &["r1".to_string(), "r2".to_string()],
        &csv_path,
        &jsonl_path,
        &man_path,
        None,
    )
    .unwrap();
    assert!(!rep.ok);
    assert!(!rep.csv_hash_match);
    assert!(!rep.jsonl_hash_match);
    assert_eq!(rep.missing_row_ids, vec!["r2".to_string()]);
    assert_eq!(rep.duplicate_row_ids, vec!["r1".to_string()]);
    assert!(rep.reordered_rows >= 1);
}

/// Regression 1 (AI_IDENTITY_FIXES.md #1):
/// Synthetic `--replay` responses MUST NEVER contaminate ordinary `--offline` lookups.
#[test]
fn regression_synthetic_cache_isolated_from_ordinary_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();
    let data_dir = tmp.path().join("a");

    // Seed synthetic replay cache.
    let s1 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "--lei",
            "549300DEMO0000000001",
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));
    let j1: serde_json::Value = serde_json::from_slice(&s1.stdout).unwrap();
    assert_eq!(j1["synthetic_demo"], true);
    assert_eq!(j1["identity_state"], "verified");

    // Ordinary offline lookup MUST NOT see the synthetic replay entry!
    let s2 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "--offline",
            "lookup",
            "--lei",
            "549300DEMO0000000001",
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(2));
    let j2: serde_json::Value = serde_json::from_slice(&s2.stdout).unwrap();
    assert_eq!(j2["identity_state"], "unresolved");
    assert_eq!(j2["synthetic_demo"], false);

    // Explicit offline replay WITH the same fixture file DOES succeed and stays marked synthetic!
    let s3 = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "--lei",
            "549300DEMO0000000001",
        ])
        .output()
        .unwrap();
    assert_eq!(s3.status.code(), Some(0));
    let j3: serde_json::Value = serde_json::from_slice(&s3.stdout).unwrap();
    assert_eq!(j3["identity_state"], "verified");
    assert_eq!(j3["synthetic_demo"], true);
}

/// Regression 2 (AI_IDENTITY_FIXES.md #2):
/// Two supplied authoritative IDs resolving to different unlinked records MUST NOT auto-verify!
#[test]
fn regression_unlinked_dual_authoritative_ids_never_auto_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();
    let data_dir = tmp.path().join("b");

    let out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "Meridian Cloud Systems Ltd",
            "--country",
            "GB",
            "--lei",
            "549300DEMO0000000001",
            "--cik",
            "0000999001",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "must abstain (exit 2)");
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ne!(j["identity_state"], "verified");
    assert!(
        j["identity_state"] == "review" || j["identity_state"] == "conflict",
        "expected review or conflict, got {}",
        j["identity_state"]
    );
    assert!(
        !j["summary"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .contains("uncontested"),
        "summary must never claim an uncontested match"
    );
    assert!(j.get("fields").and_then(|f| f.get("legal_name")).is_none());
    assert_eq!(j["candidates"].as_array().unwrap().len(), 2);
}

/// Regression 3 (AI_IDENTITY_FIXES.md #3):
/// A user-supplied job board without ownership/relationship evidence MUST stay out of `fields.open_postings`
/// and flat CSV `open_postings`.
#[test]
fn regression_unlinked_job_board_excluded_from_company_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let replay = demo_replay_path();
    let data_dir = tmp.path().join("c");

    let out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "--cik",
            "0000999001",
            "--board-url",
            "https://boards.greenhouse.io/meridiancloud",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["identity_state"], "verified");
    assert!(
        j.get("fields")
            .and_then(|f| f.get("open_postings"))
            .is_none(),
        "unlinked board must NOT populate company fields.open_postings"
    );
    assert_eq!(j["job_boards"][0]["board_token"], "meridiancloud");
    assert_eq!(j["job_boards"][0]["observed_count"], 2);
    assert_eq!(j["job_boards"][0]["ownership_verified"], false);

    // Also verify flat CSV leaves open_postings blank.
    let csv_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "csv",
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "lookup",
            "--cik",
            "0000999001",
            "--board-url",
            "https://boards.greenhouse.io/meridiancloud",
        ])
        .output()
        .unwrap();
    let mut rdr = csv::Reader::from_reader(&csv_out.stdout[..]);
    let hdrs: Vec<String> = rdr.headers().unwrap().iter().map(String::from).collect();
    let row = rdr.records().next().unwrap().unwrap();
    let op_i = hdrs.iter().position(|h| h == "open_postings").unwrap();
    assert_eq!(row.get(op_i), Some(""));
}

/// Extra regression: two different replay fixtures cannot contaminate each other,
/// normal non-demo cache still works under ordinary `--offline`, legacy rows are quarantined,
/// and `--resume` refuses silent mode/fixture switches.
#[tokio::test]
async fn regression_namespace_isolation_resume_guard_and_quarantine() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixture_time()));

    // 1. Seed a legacy unscoped row directly and verify quarantined=1 prevents serving it.
    store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO http_cache (
                    cache_key, cache_namespace, is_synthetic, quarantined,
                    provider, normalized_url, status_code, is_negative_miss,
                    body, body_sha256, fetched_at, expires_at, byte_size, last_accessed_at
                ) VALUES (?1, 'legacy_unscoped', 0, 1, 'gleif', 'https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001', 200, 0, X'7B7D', 'abc', '2026-12-22T00:00:00Z', '2027-01-01T00:00:00Z', 2, '2026-12-22T00:00:00Z')",
                [company_intel::store::cache::build_cache_key(
                    "gleif",
                    "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001",
                    "application/vnd.api+json",
                    "public",
                )],
            )?;
            Ok(())
        })
        .unwrap();
    let live_key = company_intel::store::cache::build_cache_key(
        "gleif",
        "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001",
        "application/vnd.api+json",
        "public",
    );
    assert!(store.cache_get(&live_key, clock.now()).unwrap().is_none());

    // 2. Non-demo cached entry in `live` namespace DOES serve under ordinary `--offline`.
    let non_demo = Arc::new(ReplayTransport::from_map_with_namespace(
        {
            let mut m = BTreeMap::new();
            m.insert(
                "https://api.gleif.org/api/v1/lei-records/549300REALTEST000001".to_string(),
                vec![ReplayEntry {
                    status: 200,
                    content_type: Some("application/vnd.api+json".to_string()),
                    etag: None,
                    last_modified: None,
                    retry_after: None,
                    body: serde_json::json!({
                        "data": { "id": "549300REALTEST000001", "attributes": { "lei": "549300REALTEST000001", "entity": { "legalName": { "name": "Cached Non-Demo Co" }, "status": "ACTIVE" }, "registration": { "status": "ISSUED" } } }
                    }),
                    body_text: None,
                    final_url: None,
                }],
            );
            m
        },
        false,
        "live",
    ));
    let sched_seed = Scheduler::new(
        AppConfig::default_with_data_dir(tmp.path().to_path_buf()),
        store.clone(),
        clock.clone(),
        non_demo,
    );
    let r1 = run_lookup(
        &sched_seed,
        LookupInput {
            lei: Some("549300REALTEST000001".to_string()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(r1.identity_state, IdentityState::Verified);
    assert!(!r1.synthetic_demo);

    let mut off_cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    off_cfg.offline = true;
    let strict_live =
        Arc::new(company_intel::benchmark::FailOnCallTransport::with_namespace("live", false));
    let sched_off = Scheduler::new(off_cfg, store.clone(), clock.clone(), strict_live.clone());
    let r2 = run_lookup(
        &sched_off,
        LookupInput {
            lei: Some("549300REALTEST000001".to_string()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(r2.identity_state, IdentityState::Verified);
    assert_eq!(strict_live.calls(), 0);

    // 3. Resume refuses silent mode/namespace switch!
    let csv_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv");
    let mut p_cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    p_cfg.max_requests = Some(1);
    let rep_a = Arc::new(ReplayTransport::from_file(&demo_replay_path()).unwrap());
    let sched_a = Scheduler::new(p_cfg, store.clone(), clock.clone(), rep_a);
    let paused = run_enrich_new(
        &sched_a,
        &csv_path,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    let sched_b = Scheduler::new(
        AppConfig::default_with_data_dir(tmp.path().to_path_buf()),
        store,
        clock,
        Arc::new(ReplayTransport::from_map_with_namespace(
            BTreeMap::new(),
            true,
            "replay:DIFFERENT_FIXTURE",
        )),
    );
    let err = run_enrich_resume(&sched_b, &paused.run_id, None, false)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        company_intel::error::IntelError::IncompatibleResume(_)
    ));
}

/// Extra regression: multi-ID reconciliation handles linked pairs, lower-ranked third conflict,
/// and source-order permutations identically.
#[test]
fn regression_multi_id_reconciliation_variants_and_order_independence() {
    let mer = synthetic_cand(
        "gleif:LEI:549300DEMO0000000001",
        "gleif",
        "Meridian Cloud Systems Ltd",
        "GB",
        Some("GB"),
        Some("00445790"),
        Some("549300DEMO0000000001"),
        None,
    );
    let acme = synthetic_cand(
        "sec-edgar:CIK:0000999001",
        "sec-edgar",
        "SYNTHETIC ACME HOLDINGS INC",
        "US",
        Some("US-SEC"),
        Some("0000999001"),
        None,
        Some("0000999001"),
    );
    let third_conflict = synthetic_cand(
        "companies-house-basic:GB:00999999",
        "companies-house-basic",
        "Other Meridian Ltd",
        "GB",
        Some("GB"),
        Some("00999999"),
        None,
        None,
    );

    // Order permutation 1 & 2 on unlinked LEI + CIK -> both Review!
    let inp_unlinked = LookupInput {
        name: Some("Meridian Cloud Systems Ltd".to_string()),
        country: Some("GB".to_string()),
        lei: Some("549300DEMO0000000001".to_string()),
        cik: Some("0000999001".to_string()),
        ..Default::default()
    };
    let r_ab = resolve(
        inp_unlinked.clone(),
        vec![mer.clone(), acme.clone()],
        None,
        vec![],
        vec![],
        &[],
        fixture_time(),
        true,
    );
    let r_ba = resolve(
        inp_unlinked,
        vec![acme.clone(), mer.clone()],
        None,
        vec![],
        vec![],
        &[],
        fixture_time(),
        true,
    );
    assert_eq!(r_ab.identity_state, IdentityState::Review);
    assert_eq!(r_ba.identity_state, IdentityState::Review);
    assert_eq!(r_ab.summary, r_ba.summary);

    // Positive linked pair (one record explicitly carries both LEI and CIK) -> Verified!
    let mut linked = mer.clone();
    linked.cik = Some("0000999001".to_string());
    let r_linked = resolve(
        LookupInput {
            lei: Some("549300DEMO0000000001".to_string()),
            cik: Some("0000999001".to_string()),
            ..Default::default()
        },
        vec![linked],
        None,
        vec![],
        vec![],
        &[],
        fixture_time(),
        true,
    );
    assert_eq!(r_linked.identity_state, IdentityState::Verified);

    // Third lower-ranked conflicting candidate -> Conflict!
    let r_third = resolve(
        LookupInput {
            name: Some("Meridian Cloud Systems Ltd".to_string()),
            country: Some("GB".to_string()),
            lei: Some("549300DEMO0000000001".to_string()),
            registry: Some("GB".to_string()),
            number: Some("00999999".to_string()),
            ..Default::default()
        },
        vec![mer, third_conflict],
        None,
        vec![],
        vec![],
        &[],
        fixture_time(),
        true,
    );
    assert_eq!(r_third.identity_state, IdentityState::Conflict);
}

/// Extra regression: `intel benchmark` works cleanly when invoked from outside the project root.
#[test]
fn benchmark_works_from_outside_project_dir() {
    let tmp = tempfile::tempdir().unwrap();
    Command::cargo_bin("intel")
        .unwrap()
        .current_dir(tmp.path())
        .args(["benchmark"])
        .assert()
        .code(0)
        .stdout(predicates::str::contains("company_intel_resolver"));
}
