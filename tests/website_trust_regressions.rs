use company_intel::clock::MockClock;
use company_intel::config::AppConfig;
use company_intel::model::{
    IdentityState, JobBoardLinkSource, JobBoardOutcome, JobBoardProvider, LookupInput,
    RetrievalState, SourceReport,
};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::render::render_record_human;
use company_intel::resolver::compute_retrieval_state;
use company_intel::scheduler::Scheduler;
use company_intel::sources::site;
use company_intel::store::Store;
use company_intel::transport::{ReplayEntry, ReplayTransport};
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;

fn load_demo_replay_map() -> BTreeMap<String, Vec<ReplayEntry>> {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json"),
    )
    .unwrap();
    let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mut map = BTreeMap::new();
    for (url, entry) in val["responses"].as_object().unwrap() {
        let status = entry["status"].as_u64().unwrap_or(200) as u16;
        let ct = entry["content_type"].as_str().map(str::to_string);
        let body_text = entry
            .get("body_text")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let body = entry
            .get("body")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        map.insert(
            url.clone(),
            vec![ReplayEntry {
                status,
                content_type: ct,
                body,
                body_text,
                etag: None,
                last_modified: None,
                retry_after: None,
                final_url: None,
            }],
        );
    }
    map
}

fn set_html(map: &mut BTreeMap<String, Vec<ReplayEntry>>, url: &str, html: &str) {
    map.insert(
        url.to_string(),
        vec![ReplayEntry {
            status: 200,
            content_type: Some("text/html".to_string()),
            body: serde_json::Value::Null,
            body_text: Some(html.to_string()),
            etag: None,
            last_modified: None,
            retry_after: None,
            final_url: None,
        }],
    );
}

fn replay_scheduler(
    dir: &std::path::Path,
    map: BTreeMap<String, Vec<ReplayEntry>>,
) -> (Store, Scheduler) {
    let mut cfg = AppConfig::default_with_data_dir(dir.to_path_buf());
    cfg.offline = false;
    let store = Store::open(dir).unwrap();
    let clock = Arc::new(MockClock::new("2026-12-23T08:30:00Z".parse().unwrap()));
    let transport = Arc::new(ReplayTransport::from_map(map, true));
    let sched = Scheduler::new(cfg, store.clone(), clock, transport);
    (store, sched)
}

#[test]
fn retrieval_state_table_driven_policy() {
    let mk = |status: &str| SourceReport::ok("s", status, "d", None, None);
    // Single partial page MUST be Partial (NOT Unavailable!)
    assert_eq!(
        compute_retrieval_state(&[mk("partial")]),
        RetrievalState::Partial
    );
    // Partial + complete -> Partial
    assert_eq!(
        compute_retrieval_state(&[mk("ok"), mk("partial")]),
        RetrievalState::Partial
    );
    // Complete + late job error -> Partial
    assert_eq!(
        compute_retrieval_state(&[mk("ok"), mk("unavailable")]),
        RetrievalState::Partial
    );
    // All prerequisite_missing -> Deferred
    assert_eq!(
        compute_retrieval_state(&[mk("prerequisite_missing")]),
        RetrievalState::Deferred
    );
    // Only unavailable -> Unavailable
    assert_eq!(
        compute_retrieval_state(&[mk("unavailable")]),
        RetrievalState::Unavailable
    );
    // Complete + definitive not_found -> Complete
    assert_eq!(
        compute_retrieval_state(&[mk("ok"), mk("not_found")]),
        RetrievalState::Complete
    );
}

fn assert_no_legal_or_job_fields(rec: &company_intel::model::IntelRecord, label: &str) {
    for k in [
        "legal_name",
        "lei",
        "cik",
        "registry_id",
        "jurisdiction",
        "company_status",
        "open_postings",
    ] {
        assert!(
            !rec.fields.contains_key(k),
            "{label}: unexpected promoted field '{k}' ({:?})",
            rec.fields.get(k)
        );
    }
}

#[tokio::test]
async fn domain_trust_synthetic_suite_end_to_end() {
    let lei = "549300DEMO0000000001";
    let home = "https://meridian-cloud.example/";
    let legal = "https://meridian-cloud.example/legal";
    let careers = "https://meridian-cloud.example/careers";

    // 1. Script-only / hidden-only / display:none / aria-hidden -> NEVER verify, 0 jobs!
    for (label, html) in [
        (
            "script",
            format!("<script>const example = \"LEI: {lei}\";</script><p>Contact us</p>"),
        ),
        (
            "hidden_attr",
            format!("<div hidden>LEI: {lei}</div><p>Contact us</p>"),
        ),
        (
            "inline_display_none",
            format!("<p style=\"display: none\">Meridian Cloud Systems Ltd. LEI: {lei}.</p>"),
        ),
        (
            "aria_hidden",
            format!("<div aria-hidden=\"true\">Meridian Cloud Systems Ltd. LEI: {lei}.</div>"),
        ),
    ] {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(&mut map, legal, &html);
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_ne!(rec.identity_state, IdentityState::Verified, "{label}");
        assert_no_legal_or_job_fields(&rec, label);
        assert!(
            rec.job_boards.iter().all(|b| !b.ownership_verified),
            "{label}"
        );
    }

    // 2. Vendor / privacy processor / different operator -> withheld + concrete reason!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(
            &mut map,
            home,
            "<title>Birch Bakery</title><a href=\"/legal\">Legal</a><a href=\"/careers\">Careers</a>",
        );
        set_html(
            &mut map,
            legal,
            &format!(
                "<p>This site is operated by Birch Bakery Ltd.</p><p>Data processor and infrastructure supplier: Meridian Cloud Systems Ltd. LEI: {lei}.</p>"
            ),
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                country: Some("GB".into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_ne!(rec.identity_state, IdentityState::Verified);
        assert_no_legal_or_job_fields(&rec, "different_operator");
        let human = render_record_human(&rec, true);
        assert!(human.contains("Birch Bakery"), "{human}");
        assert!(human.contains("third_party"), "{human}");
    }

    // 3. Split inline markup inside valid operator statement WITHOUT country hint -> VERIFIED + 2 jobs!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(
            &mut map,
            legal,
            "<p>This website is operated by Meridian Cloud Systems Ltd. Company Number: <span>0044</span><b>5790</b>. LEI: <code>549300DEMO</code><span>0000000001</span>.</p>",
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_eq!(rec.identity_state, IdentityState::Verified);
        assert_eq!(
            rec.fields.get("open_postings").map(|e| e.value.as_u64()),
            Some(Some(2))
        );
    }

    // 4. Harmless vendor AFTER a real operator -> operator STILL verifies cleanly!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(
            &mut map,
            legal,
            &format!(
                "<p>This website is operated by Meridian Cloud Systems Ltd. LEI: {lei}.</p><p>Payment provider: Fictional Pay Ltd. Company Number: 09998888.</p>"
            ),
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_eq!(rec.identity_state, IdentityState::Verified);
        assert_eq!(
            rec.fields.get("open_postings").map(|e| e.value.as_u64()),
            Some(Some(2))
        );
    }

    // 5. Explicit board + site careers link -> BOTH origins preserved, fetched ONCE, count 2!
    {
        let tmp = TempDir::new().unwrap();
        let map = load_demo_replay_map();
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                job_board_urls: vec!["https://boards.greenhouse.io/meridiancloud".into()],
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_eq!(rec.identity_state, IdentityState::Verified);
        assert_eq!(rec.job_boards.len(), 1);
        let jb = &rec.job_boards[0];
        assert!(jb.ownership_verified);
        assert!(jb.link_sources.contains(&JobBoardLinkSource::UserSupplied));
        assert!(
            jb.link_sources
                .contains(&JobBoardLinkSource::FirstPartySite)
        );
        assert_eq!(
            rec.fields.get("open_postings").map(|e| e.value.as_u64()),
            Some(Some(2))
        );
    }

    // 6. Conflicting co-located UK number vs GLEIF LEI record (NO local snapshot!) -> Conflict!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(
            &mut map,
            legal,
            &format!("<p>Meridian Cloud Systems Ltd. Company Number: 00987654. LEI: {lei}.</p>"),
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                country: Some("GB".into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_eq!(rec.identity_state, IdentityState::Conflict);
        assert_eq!(rec.acceptance_rule, "site_notice_id_contradicts_record");
        assert_no_legal_or_job_fields(&rec, "bad_numbers");
    }

    // 7. Two distinct entities across separate pages -> NEVER linked!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        set_html(
            &mut map,
            careers,
            "<p>Separate US company: Synthetic Acme Holdings Inc. CIK: 0000999001.</p>",
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                country: Some("GB".into()),
                lei: Some(lei.into()),
                cik: Some("0000999001".into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_ne!(rec.identity_state, IdentityState::Verified);
        assert_no_legal_or_job_fields(&rec, "two_entities");
    }

    // 8. Lever global vs Lever EU remain distinct board entries!
    let mut boards = Vec::new();
    site::merge_discovered_board(
        &mut boards,
        site::parse_ats_url("https://jobs.lever.co/acme", "input").unwrap(),
    );
    site::merge_discovered_board(
        &mut boards,
        site::parse_ats_url(
            "https://jobs.eu.lever.co/acme",
            "https://acme.example/careers",
        )
        .unwrap(),
    );
    assert_eq!(boards.len(), 2);
    assert_eq!(boards[0].provider, JobBoardProvider::LeverGlobal);
    assert_eq!(boards[1].provider, JobBoardProvider::LeverEu);

    // 9. Late job board unavailability marks retrieval_state Partial without undoing verified legal identity!
    {
        let tmp = TempDir::new().unwrap();
        let mut map = load_demo_replay_map();
        map.insert(
            "https://boards-api.greenhouse.io/v1/boards/meridiancloud/jobs".to_string(),
            vec![ReplayEntry {
                status: 503,
                content_type: Some("application/json".to_string()),
                body: serde_json::json!({}),
                body_text: None,
                etag: None,
                last_modified: None,
                retry_after: None,
                final_url: None,
            }],
        );
        let (_, sched) = replay_scheduler(tmp.path(), map);
        let rec = run_lookup(
            &sched,
            LookupInput {
                domain: Some(home.into()),
                ..Default::default()
            },
            &LookupOptions::default(),
        )
        .await;
        assert_eq!(rec.identity_state, IdentityState::Verified);
        assert_eq!(rec.retrieval_state, RetrievalState::Partial);
        assert_eq!(rec.job_boards[0].outcome, JobBoardOutcome::Unavailable);
        assert!(!rec.fields.contains_key("open_postings"));
    }

    // 10. Terminal control characters escaped in excerpts.
    let clean = site::sanitize_excerpt("Acme\x1b[31mLtd\x07\nInc", 40);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\x07'));
}
