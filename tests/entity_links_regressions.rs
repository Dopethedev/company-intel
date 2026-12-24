use chrono::{TimeZone, Utc};
use company_intel::clock::MockClock;
use company_intel::config::AppConfig;
use company_intel::enrich::{ColumnMapping, run_enrich_new, run_enrich_resume};
use company_intel::explain::{explain_cell, render_explanation_human};
use company_intel::model::{
    Candidate, DiscoveredJobBoard, Evidence, ExtractedLegalId, Freshness, IdentityState,
    IntelRecord, JobBoardLinkSource, JobBoardOutcome, JobBoardProvider, JobBoardSummary,
    LookupInput, RetrievalMode, SiteClaimPolarity, SiteEntityRelation, SubjectKind,
    WebsiteObservation,
};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::render::render_record_human;
use company_intel::resolver::{
    apply_candidate_selection, build_source_comparison, evaluate_board_ownership, resolve,
};
use company_intel::review::{
    apply_decisions_csv, export_review_queue_with_options, preview_decisions_csv,
};
use company_intel::scheduler::Scheduler;
use company_intel::sources::{companies_house, gleif, jobs, site};
use company_intel::store::Store;
use company_intel::transport::{ReplayEntry, ReplayTransport};
use company_intel::verify::verify_manifest_bundle;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 23, 8, 0, 0).unwrap()
}

fn make_ev(
    subj: &str,
    field: &str,
    val: serde_json::Value,
    source: &str,
    rec_ref: &str,
    eff_date: Option<&str>,
    mode: RetrievalMode,
) -> Evidence {
    Evidence {
        evidence_id: format!("ev:{subj}:{field}:{source}"),
        subject_id: subj.to_string(),
        subject_kind: SubjectKind::LegalEntity,
        field_name: field.to_string(),
        value: val,
        source_name: source.to_string(),
        record_ref: rec_ref.to_string(),
        locator: format!("/{field}"),
        observed_at: fixed_now(),
        effective_date: eff_date.map(|s| s.to_string()),
        dataset_or_digest: None,
        retrieval_mode: mode,
        freshness: Freshness::Snapshot,
        selection_reason: format!("{source} {field}"),
        excerpt: None,
        rule_version: None,
        input_evidence_ids: Vec::new(),
        content_retained: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_cand(
    id: &str,
    source: &str,
    name: &str,
    lei: Option<&str>,
    cik: Option<&str>,
    reg: Option<&str>,
    num: Option<&str>,
    eff_date: Option<&str>,
    status: &str,
    extra_fields: Vec<(&str, serde_json::Value)>,
) -> Candidate {
    let rref = format!("ref:{source}:{id}");
    let mode = if source == "companies-house-basic" {
        RetrievalMode::FixtureSynthetic
    } else {
        RetrievalMode::OfflineReplay
    };
    let mut fields = vec![
        make_ev(id, "legal_name", json!(name), source, &rref, eff_date, mode),
        make_ev(
            id,
            "company_status",
            json!(status),
            source,
            &rref,
            eff_date,
            mode,
        ),
    ];
    if let Some(l) = lei {
        fields.push(make_ev(id, "lei", json!(l), source, &rref, eff_date, mode));
    }
    if let Some(c) = cik {
        fields.push(make_ev(id, "cik", json!(c), source, &rref, eff_date, mode));
    }
    if let (Some(r), Some(n)) = (reg, num) {
        fields.push(make_ev(
            id,
            "registry_id",
            json!(format!("{r}:{n}")),
            source,
            &rref,
            eff_date,
            mode,
        ));
    }
    for (k, v) in extra_fields {
        fields.push(make_ev(id, k, v, source, &rref, eff_date, mode));
    }
    Candidate {
        candidate_id: id.to_string(),
        subject_kind: SubjectKind::LegalEntity,
        source_name: source.to_string(),
        display_name: name.to_string(),
        legal_name: Some(name.to_string()),
        jurisdiction: Some("GB".to_string()),
        country: Some("GB".to_string()),
        city: Some("Edinburgh".to_string()),
        lei: lei.map(|s| s.to_string()),
        cik: cik.map(|s| s.to_string()),
        registry: reg.map(|s| s.to_string()),
        registry_number: num.map(|s| s.to_string()),
        company_status: Some(status.to_string()),
        lei_registration_status: lei.map(|_| "ISSUED".to_string()),
        record_ref: Some(rref),
        effective_date: eff_date.map(|s| s.to_string()),
        dataset_or_digest: None,
        retrieval_mode: mode,
        freshness: if source == "companies-house-basic" {
            Freshness::Snapshot
        } else {
            Freshness::Fresh
        },
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields,
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    }
}

fn permutations_3<T: Clone>(items: [T; 3]) -> Vec<Vec<T>> {
    let idx = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    idx.iter()
        .map(|p| {
            vec![
                items[p[0]].clone(),
                items[p[1]].clone(),
                items[p[2]].clone(),
            ]
        })
        .collect()
}

fn replay_html(body: &str, final_url: Option<&str>) -> Vec<ReplayEntry> {
    vec![ReplayEntry {
        status: 200,
        content_type: Some("text/html; charset=utf-8".to_string()),
        etag: None,
        last_modified: None,
        retry_after: None,
        final_url: final_url.map(|s| s.to_string()),
        body: serde_json::Value::Null,
        body_text: Some(body.to_string()),
    }]
}

fn replay_json(body: serde_json::Value) -> Vec<ReplayEntry> {
    vec![ReplayEntry {
        status: 200,
        content_type: Some("application/json".to_string()),
        etag: None,
        last_modified: None,
        retry_after: None,
        final_url: None,
        body,
        body_text: None,
    }]
}

fn gleif_record(
    lei: &str,
    name: &str,
    ra: &str,
    num: &str,
    city: &str,
    date: &str,
) -> serde_json::Value {
    json!({
        "meta": { "goldenCopy": { "publishDate": date } },
        "data": {
            "type": "lei-records",
            "id": lei,
            "attributes": {
                "lei": lei,
                "entity": {
                    "legalName": { "name": name, "language": "en" },
                    "legalAddress": { "city": city, "country": "GB" },
                    "headquartersAddress": { "city": city, "country": "GB" },
                    "registeredAt": { "id": ra },
                    "registeredAs": num,
                    "jurisdiction": "GB",
                    "status": "ACTIVE"
                },
                "registration": {
                    "status": "ISSUED",
                    "lastUpdateDate": date
                },
                "bic": ["THSTGB2LXXX"]
            }
        }
    })
}

fn gh_jobs_json(board: &str, ids: &[u64]) -> serde_json::Value {
    let jobs: Vec<_> = ids
        .iter()
        .map(|id| {
            json!({
                "id": id,
                "title": format!("Role {id}"),
                "location": { "name": "Remote" },
                "absolute_url": format!("https://boards.greenhouse.io/{board}/jobs/{id}"),
                "updated_at": "2026-12-01T10:00:00Z"
            })
        })
        .collect();
    json!({ "jobs": jobs, "meta": { "total": ids.len() } })
}

#[test]
fn entity_grouping_provenance_runner_up_and_abc_conflict_all_six_orders() {
    let now = fixed_now();

    // 1. Compatible GLEIF (RA000587:SC778899) + broad CH (GB:SC778899) merge into ONE group!
    // Keeps unique provider fields, treats GB vs RA000587 as agreeing (NOT competing),
    // prefers newer effective_date on genuine status disagreement while keeping older in competing_fields!
    let ch = make_cand(
        "ch:GB:SC778899",
        "companies-house-basic",
        "Thistle Analytics Limited",
        None,
        None,
        Some("GB"),
        Some("SC778899"),
        Some("2026-01-10T00:00:00Z"),
        "DISSOLVED",
        vec![
            ("incorporation_date", json!("2015-04-01")),
            ("company_category", json!("Private Limited Company")),
        ],
    );
    let gl = make_cand(
        "gleif:LEI:549300THISTLE0000001",
        "gleif",
        "Thistle Analytics Ltd",
        Some("549300THISTLE0000001"),
        None,
        Some("RA000587"),
        Some("SC778899"),
        Some("2026-11-20T00:00:00Z"),
        "ACTIVE",
        vec![("bic", json!(["THSTGB2LXXX"]))],
    );
    let inp = LookupInput {
        lei: Some("549300THISTLE0000001".to_string()),
        registry: Some("GB".to_string()),
        number: Some("SC778899".to_string()),
        name: Some("Thistle Analytics Limited".to_string()),
        ..Default::default()
    };
    let rec_ab = resolve(
        inp.clone(),
        vec![ch.clone(), gl.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    let rec_ba = resolve(
        inp.clone(),
        vec![gl.clone(), ch.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_ab.identity_state, IdentityState::Verified);
    assert_eq!(rec_ab.selected_candidate_id, rec_ba.selected_candidate_id);
    assert_eq!(
        rec_ab.candidate_set_fingerprint,
        rec_ba.candidate_set_fingerprint
    );
    assert!(
        rec_ab
            .selected_candidate_id
            .as_deref()
            .unwrap()
            .starts_with("grp:")
    );
    assert_eq!(rec_ab.candidates.len(), 1);
    assert_eq!(rec_ab.fields["lei"].source_name, "gleif");
    assert_eq!(
        rec_ab.fields["incorporation_date"].source_name,
        "companies-house-basic"
    );
    assert_eq!(
        rec_ab.fields["registry_id"].value,
        json!("RA000587:SC778899")
    );
    assert!(!rec_ab.competing_fields.contains_key("registry_id"));
    assert_eq!(rec_ab.fields["company_status"].value, json!("ACTIVE"));
    assert!(rec_ab.competing_fields.contains_key("company_status"));
    assert!(
        rec_ab.competing_fields["company_status"]
            .iter()
            .any(|e| e.value == json!("ACTIVE"))
    );
    assert!(
        rec_ab.competing_fields["company_status"]
            .iter()
            .any(|e| e.value == json!("DISSOLVED"))
    );
    assert_eq!(
        rec_ab.candidates[0].member_sources,
        vec!["companies-house-basic", "gleif"]
    );

    // 2. Third genuine runner-up: margin is measured against the REAL competitor, NOT the winner's copy!
    let sibling = make_cand(
        "gleif:LEI:549300THISTLE0000002",
        "gleif",
        "Thistle Logistics Limited",
        Some("549300THISTLE0000002"),
        None,
        Some("RA000587"),
        Some("SC778900"),
        Some("2026-10-01T00:00:00Z"),
        "ACTIVE",
        vec![],
    );
    let site_ok = WebsiteObservation {
        requested_domain: "thistle-analytics.example".into(),
        extracted_legal_ids: vec![ExtractedLegalId {
            registry: "LEI".into(),
            number: "549300THISTLE0000001".into(),
            source_url: "https://thistle-analytics.example/legal".into(),
            excerpt: "Legal operator: Thistle Analytics Ltd.".into(),
            raw_authority: Some("LEI".into()),
            page_role: Some("legal".into()),
            block_ref: Some("p#1".into()),
            entity_name: Some("Thistle Analytics Ltd".into()),
            relation: SiteEntityRelation::Operator,
            reason_code: Some("explicit_operator_statement".into()),
            polarity: SiteClaimPolarity::Affirmative,
            section_heading: None,
            requested_url: None,
            context_evaluated: true,
        }],
        ..Default::default()
    };
    let rec_with_third = resolve(
        LookupInput {
            domain: Some("thistle-analytics.example".into()),
            name: Some("Thistle Analytics".into()),
            country: Some("GB".into()),
            ..Default::default()
        },
        vec![ch.clone(), gl.clone(), sibling],
        Some(site_ok),
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_with_third.identity_state, IdentityState::Verified);
    assert_eq!(rec_with_third.candidates.len(), 2); // 1 merged winner + 1 genuine runner-up
    assert!(rec_with_third.runner_up_margin.unwrap() >= 15);

    // 3. Duplicate name-only provider copies MUST NOT turn weak match into Verified!
    let weak_inp = LookupInput {
        name: Some("Thistle Analytics Limited".into()),
        country: Some("GB".into()),
        ..Default::default()
    };
    let rec_dup = resolve(
        weak_inp,
        vec![ch.clone(), ch.clone(), gl.clone(), gl.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_dup.identity_state, IdentityState::Review);
    assert_eq!(rec_dup.candidates.len(), 1);
    // Newer GLEIF record carries "Ltd" vs query "Limited" -> core_name_match (40) + country (18) + active (2) = 60 (< 80).
    assert_eq!(rec_dup.candidates[0].score, 60);

    // 4. A-B-C transitive chain with contradictory endpoints (A and C disagree on GB number):
    // ALL 6 permutations MUST refuse blind merge and report Conflict!
    let a = make_cand(
        "cand:A",
        "gleif",
        "Lough Sensors Ltd",
        Some("549300LOUGH000000001"),
        None,
        Some("RA000586"),
        Some("NI665544"),
        None,
        "ACTIVE",
        vec![],
    );
    let b = make_cand(
        "cand:B",
        "sec-edgar",
        "Lough Sensors Ltd",
        Some("549300LOUGH000000001"),
        Some("0001112223"),
        Some("GB"),
        Some("NI665599"),
        None,
        "ACTIVE",
        vec![],
    );
    let c = make_cand(
        "cand:C",
        "companies-house-basic",
        "Lough Sensors Ltd",
        None,
        None,
        Some("GB"),
        Some("NI665599"),
        None,
        "ACTIVE",
        vec![],
    );
    let mut ref_conflicts: Option<Vec<String>> = None;
    for perm in permutations_3([a, b, c]) {
        let r = resolve(
            LookupInput {
                lei: Some("549300LOUGH000000001".into()),
                ..Default::default()
            },
            perm,
            None,
            vec![],
            vec![],
            &[],
            now,
            true,
        );
        assert_eq!(r.identity_state, IdentityState::Conflict);
        assert_eq!(
            r.candidates.len(),
            3,
            "conflicting A-B-C chain must stay unmerged"
        );
        let mut cf_keys: Vec<String> = r
            .conflicts
            .iter()
            .map(|x| format!("{}:{}:{}", x.field, x.left_value, x.right_value))
            .collect();
        cf_keys.sort();
        if let Some(ref prev) = ref_conflicts {
            assert_eq!(
                prev, &cf_keys,
                "conflict set must be order-independent across all 6 permutations"
            );
        } else {
            ref_conflicts = Some(cf_keys);
        }
    }

    // 5. Coherent A-B-C chain (all compatible!) merges cleanly into 1 entity group!
    let c_ok_a = make_cand(
        "cand:A2",
        "gleif",
        "Lough Sensors Ltd",
        Some("549300LOUGH000000001"),
        None,
        Some("RA000586"),
        Some("NI665544"),
        None,
        "ACTIVE",
        vec![],
    );
    let c_ok_b = make_cand(
        "cand:B2",
        "sec-edgar",
        "Lough Sensors Limited",
        Some("549300LOUGH000000001"),
        Some("0001112223"),
        None,
        None,
        None,
        "ACTIVE",
        vec![],
    );
    let c_ok_c = make_cand(
        "cand:C2",
        "companies-house-basic",
        "Lough Sensors Limited",
        None,
        None,
        Some("GB"),
        Some("NI665544"),
        None,
        "ACTIVE",
        vec![],
    );
    let r_coherent = resolve(
        LookupInput {
            lei: Some("549300LOUGH000000001".into()),
            ..Default::default()
        },
        vec![c_ok_a, c_ok_b, c_ok_c],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(r_coherent.identity_state, IdentityState::Verified);
    assert_eq!(r_coherent.candidates.len(), 1);
    assert_eq!(r_coherent.candidates[0].member_candidate_ids.len(), 3);
    assert_eq!(r_coherent.fields["cik"].source_name, "sec-edgar");
    assert_eq!(r_coherent.fields["lei"].source_name, "gleif");

    // Same LEI with materially incompatible legal names MUST refuse automatic merge!
    let n_a = make_cand(
        "cand:NA",
        "gleif",
        "Thistle Analytics Ltd",
        Some("549300SHARED00000001"),
        None,
        None,
        None,
        None,
        "ACTIVE",
        vec![],
    );
    let n_b = make_cand(
        "cand:NB",
        "companies-house-basic",
        "Harbor Catering Limited",
        Some("549300SHARED00000001"),
        None,
        Some("GB"),
        Some("00112233"),
        None,
        "ACTIVE",
        vec![],
    );
    let r_name_conflict = resolve(
        LookupInput {
            lei: Some("549300SHARED00000001".into()),
            ..Default::default()
        },
        vec![n_a, n_b],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(r_name_conflict.identity_state, IdentityState::Conflict);
    assert_eq!(r_name_conflict.candidates.len(), 2);

    // 6. Legacy single-candidate JSON lacking new fields deserializes cleanly and keeps its fingerprint!
    let legacy_json = json!({
        "schema_version": "1.0.0",
        "resolver_version": "0.1.0",
        "synthetic_demo": true,
        "generated_at": "2026-12-22T00:00:00Z",
        "input": { "name": "Legacy Co", "job_board_urls": [] },
        "identity_state": "review",
        "retrieval_state": "complete",
        "summary": "old",
        "acceptance_rule": "insufficient_corroboration_single_candidate",
        "candidate_set_fingerprint": "deadbeef12345678",
        "candidates": []
    });
    let parsed_legacy: IntelRecord =
        serde_json::from_value(legacy_json).expect("legacy record readable");
    assert!(parsed_legacy.source_comparison.is_none());
    assert_eq!(parsed_legacy.candidate_set_fingerprint, "deadbeef12345678");
}

#[tokio::test]
async fn independent_fictional_companies_site_claims_redirects_and_job_matrix() {
    let td = TempDir::new().unwrap();
    let cfg = AppConfig::default_with_data_dir(td.path().to_path_buf());
    let store = Store::open(td.path()).unwrap();
    let clock = Arc::new(MockClock::new(fixed_now()));

    let thistle_lei = "549300THISTLE0000001";
    let mut map = BTreeMap::new();
    map.insert(
        format!("https://api.gleif.org/api/v1/lei-records/{thistle_lei}"),
        replay_json(gleif_record(
            thistle_lei,
            "Thistle Analytics Ltd",
            "RA000587",
            "SC778899",
            "Edinburgh",
            "2026-11-20T00:00:00Z",
        )),
    );
    map.insert(
        "https://thistle-analytics.example/".to_string(),
        replay_html(
            "<html><head><title>Thistle Analytics</title></head><body>\
            <a href='/legal'>Imprint</a> <a href='/careers'>Careers</a></body></html>",
            None,
        ),
    );
    // Vendor section in one <section>, positive legal operator notice in a DIFFERENT <section>,
    // AND a same-host path redirect (/legal -> /legal/imprint) as a positive control!
    map.insert(
        "https://thistle-analytics.example/legal".to_string(),
        replay_html(
            "<html><body>\
            <section><h2>Our Partners</h2><p>Harbor Catering Ltd. LEI: 549300HARBOR00000009.</p></section>\
            <section><h2>Imprint</h2><p>Legal operator: Thistle Analytics Limited. LEI: 549300THISTLE0000001.</p></section>\
            </body></html>",
            Some("https://thistle-analytics.example/legal/imprint"),
        ),
    );
    // Careers page mixes: one owned Lever EU board, one partner Greenhouse board WITHOUT the word "partner",
    // one hidden Greenhouse board, and one group board!
    map.insert(
        "https://thistle-analytics.example/careers".to_string(),
        replay_html(
            "<html><body>\
            <p>Engineering roles: <a href='https://jobs.eu.lever.co/thistle'>Join us (EU)</a></p>\
            <p>Jobs at Harbor Catering Ltd. <a href='https://boards.greenhouse.io/harbor'>View catering roles</a></p>\
            <div style='display: none !important; display: block'><a href='https://boards.greenhouse.io/secret'>Hidden</a></div>\
            <p>Group careers across all brands: <a href='https://boards.greenhouse.io/thistle-group'>All group jobs</a></p>\
            </body></html>",
            None,
        ),
    );
    map.insert(
        "https://api.eu.lever.co/v0/postings/thistle?mode=json".to_string(),
        replay_json(json!([
            { "id": "L1", "text": "Rust Engineer", "categories": { "location": "Edinburgh" }, "hostedUrl": "https://jobs.eu.lever.co/thistle/L1" },
            { "id": "L2", "text": "Data Engineer", "categories": { "location": "Glasgow" }, "hostedUrl": "https://jobs.eu.lever.co/thistle/L2" }
        ])),
    );
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/harbor/jobs".to_string(),
        replay_json(gh_jobs_json("harbor", &[1, 2, 3])),
    );
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/thistle-group/jobs".to_string(),
        replay_json(gh_jobs_json("thistle-group", &[9])),
    );

    let transport = Arc::new(ReplayTransport::from_map(map, true));
    let sched = Scheduler::new(cfg, store, clock, transport);
    let rec = run_lookup(
        &sched,
        LookupInput {
            domain: Some("https://thistle-analytics.example/".to_string()),
            // User supplies Lever GLOBAL with the SAME token -> must stay DISTINCT from Lever EU!
            job_board_urls: vec!["https://jobs.eu.lever.co/thistle".to_string()],
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;

    assert_eq!(rec.identity_state, IdentityState::Verified);
    assert_eq!(rec.fields["open_postings"].value, json!(2));
    // User + site origin both preserved on the owned Lever EU board!
    let eu_board = rec
        .job_boards
        .iter()
        .find(|b| b.provider == JobBoardProvider::LeverEu)
        .unwrap();
    assert!(eu_board.ownership_verified);
    assert!(
        eu_board
            .link_sources
            .contains(&JobBoardLinkSource::UserSupplied)
    );
    assert!(
        eu_board
            .link_sources
            .contains(&JobBoardLinkSource::FirstPartySite)
    );
    // Hidden board was never followed!
    assert!(!rec.job_boards.iter().any(|b| b.board_token == "secret"));
    // Partner board (named entity mismatch) and group board were withheld!
    let harbor = rec
        .job_boards
        .iter()
        .find(|b| b.board_token == "harbor")
        .unwrap();
    assert!(!harbor.ownership_verified);
    let grp = rec
        .job_boards
        .iter()
        .find(|b| b.board_token == "thistle-group")
        .unwrap();
    assert!(!grp.ownership_verified);
    // Compact human explanation carries link basis, website verdict, and excluded boards!
    let human = render_record_human(&rec, true);
    assert!(human.contains("Comparison   :"), "{human}");
    assert!(human.contains("confirmed_operator"), "{human}");
    assert!(human.contains("Excluded   :"), "{human}");

    // Test distinct Lever global vs EU merge keys!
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

    // Partial board + empty complete board policy checks via evaluate_board_ownership
    let cand = make_cand(
        "g:1",
        "gleif",
        "Thistle Analytics Ltd",
        Some(thistle_lei),
        None,
        Some("RA000587"),
        Some("SC778899"),
        None,
        "ACTIVE",
        vec![],
    );
    let jb_zero = JobBoardSummary {
        provider: JobBoardProvider::Greenhouse,
        board_token: "zero".into(),
        outcome: JobBoardOutcome::ZeroObserved,
        observed_count: Some(0),
        is_shared_board: false,
        link_source: JobBoardLinkSource::FirstPartySite,
        link_sources: vec![JobBoardLinkSource::FirstPartySite],
        ownership_verified: false,
        board_scope_note: None,
        attribution: SiteEntityRelation::Operator,
        attribution_reason: Some("first_party_careers_link".into()),
        attribution_entity_name: None,
        anchor_text: None,
        block_ref: None,
        discovered_on: None,
        context_excerpt: None,
        partial_reason: None,
        diagnostics: None,
        observed_at: fixed_now(),
        freshness: Freshness::Fresh,
        postings: vec![],
    };
    let (owned_ok, _) = evaluate_board_ownership(&jb_zero, rec.website.as_ref(), &cand, true);
    assert!(owned_ok);

    // Unused imports sanity
    let _ = (
        gleif::SOURCE_ID,
        companies_house::SOURCE_ID,
        jobs::SOURCE_ID,
    );
    let _ = std::any::type_name::<DiscoveredJobBoard>();
}

#[tokio::test]
async fn mixed_csv_pause_resume_review_undo_and_offline_warm() {
    let td = TempDir::new().unwrap();
    let state = td.path().join("state");
    let mut cfg = AppConfig::default_with_data_dir(state.clone());
    cfg.sample_dataset = true;
    cfg.max_requests = Some(1); // Force mid-run budget pause!
    let store = Store::open(&state).unwrap();
    let clock = Arc::new(MockClock::new(fixed_now()));

    let mut map = BTreeMap::new();
    let m_lei = "549300DEMO0000000001";
    map.insert(
        format!("https://api.gleif.org/api/v1/lei-records/{m_lei}"),
        replay_json(gleif_record(
            m_lei,
            "Meridian Cloud Systems Ltd",
            "RA000585",
            "00445790",
            "London",
            "2026-12-01T00:00:00Z",
        )),
    );
    map.insert(
        "https://meridian-cloud.example/".to_string(),
        replay_html(
            "<html><head><title>Meridian Cloud</title></head><body>\
            <p>This website is operated by Meridian Cloud Systems Ltd. LEI: 549300DEMO0000000001.</p>\
            <p>Jobs at our partner Birch Bakery Ltd. <a href='https://boards.greenhouse.io/birchbakery'>Their jobs</a></p>\
            </body></html>",
            None,
        ),
    );
    map.insert(
        "https://boards-api.greenhouse.io/v1/boards/birchbakery/jobs".to_string(),
        replay_json(gh_jobs_json("birchbakery", &[101, 102])),
    );

    // Import synthetic sample snapshot under sample namespace.
    let sample_csv = std::path::PathBuf::from("fixtures/companies_house_sample.csv");
    company_intel::datasets::import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &sample_csv,
        Some("2026-12-22"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();

    let inp_csv = td.path().join("mixed.csv");
    std::fs::write(
        &inp_csv,
        "row_id,Company,Website,Country,LEI,Registry,Number\n\
        M-MERGED,,https://meridian-cloud.example/,GB,,,\n\
        M-PARTNER,Unrelated Bakery Ltd,https://meridian-cloud.example/,GB,,,\n\
        M-CONFLICT,,,GB,549300DEMO0000000001,GB,00987654\n\
        =FORMULA,,,GB,549300DEMO0000000001,GB,00445790\n",
    )
    .unwrap();

    let opts = LookupOptions {
        requested_fields: vec![],
        enabled_sources: Some(HashSet::from([
            "gleif".to_string(),
            "companies-house-basic".to_string(),
            "first-party-site".to_string(),
            "job-boards".to_string(),
        ])),
        explain: false,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    };
    let out_csv = td.path().join("out.csv");

    // Pass 1: pauses on request budget (max_requests=1).
    let t1 = Arc::new(ReplayTransport::from_map_with_namespace(
        map.clone(),
        true,
        "replay:matrix-demo",
    ));
    let s1 = Scheduler::new(cfg.clone(), store.clone(), clock.clone(), t1);
    let r1 = run_enrich_new(
        &s1,
        &inp_csv,
        &ColumnMapping::default(),
        &opts,
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(r1.status, "paused");
    let run_id = r1.run_id.clone();

    // Pass 2 & 3: resume with sufficient budget until completed!
    let mut cfg2 = cfg.clone();
    cfg2.max_requests = Some(10);
    let t2 = Arc::new(ReplayTransport::from_map_with_namespace(
        map.clone(),
        true,
        "replay:matrix-demo",
    ));
    let s2 = Scheduler::new(cfg2.clone(), store.clone(), clock.clone(), t2);
    let r2 = run_enrich_resume(&s2, &run_id, Some(&out_csv), true)
        .await
        .unwrap();
    assert_eq!(r2.status, "completed");
    assert_eq!(r2.completed_rows, 4);
    assert_eq!(r2.verified_rows, 2); // M-MERGED + =FORMULA
    assert_eq!(r2.review_rows, 1); // M-PARTNER
    assert_eq!(r2.conflict_rows, 1); // M-CONFLICT

    // Exported bundle verifies cleanly!
    let man_path = td.path().join("out.manifest.json");
    let vr = verify_manifest_bundle(&man_path).unwrap();
    assert!(vr.ok, "{:?}", vr.errors);

    // Offline explain on M-MERGED includes source_comparison & partner exclusion reason!
    let exp = explain_cell(&store, &run_id, "M-MERGED", "open_postings").unwrap();
    assert!(
        exp.missing_field_reason
            .as_ref()
            .unwrap()
            .contains("birchbakery")
    );
    let exp_text = render_explanation_human(&exp);
    assert!(exp_text.contains("Excluded"), "{exp_text}");

    // Review queue export carries `source_summary` column; preview does NOT mutate DB!
    let q_path = td.path().join("queue.csv");
    let q_count = export_review_queue_with_options(&store, &run_id, &q_path, true, false).unwrap();
    assert!(q_count >= 1);
    let q_text = std::fs::read_to_string(&q_path).unwrap();
    let mut rdr = csv::Reader::from_reader(q_text.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .unwrap()
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(headers.contains(&"source_summary".to_string()));
    let rows: Vec<_> = rdr.records().map(|r| r.unwrap()).collect();
    let row_id_i = headers.iter().position(|h| h == "row_id").unwrap();
    let act_i = headers.iter().position(|h| h == "action").unwrap();
    let partner_row = rows
        .iter()
        .find(|r| r.get(row_id_i) == Some("M-PARTNER"))
        .unwrap();
    let sel_csv = td.path().join("select.csv");
    let mut wtr = csv::Writer::from_path(&sel_csv).unwrap();
    wtr.write_record(&headers).unwrap();
    let mut vals: Vec<String> = partner_row.iter().map(|s| s.to_string()).collect();
    vals[act_i] = "SELECT".to_string();
    wtr.write_record(&vals).unwrap();
    wtr.flush().unwrap();

    let prev = preview_decisions_csv(&store, &run_id, &sel_csv, clock.as_ref()).unwrap();
    assert!(prev.preview);
    assert_eq!(prev.applied, 1);
    // Still unmutated!
    assert_eq!(store.get_run(&run_id).unwrap().unwrap().review_rows, 1);

    // Apply SELECT -> website_title preserved, partner open_postings stays blank!
    let applied = apply_decisions_csv(&store, &run_id, &sel_csv, clock.as_ref()).unwrap();
    assert_eq!(applied.applied, 1);
    let after_rec = store
        .get_row_by_id(&run_id, "M-PARTNER")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    assert_eq!(after_rec.identity_state, IdentityState::UserSelected);
    assert_eq!(
        after_rec.fields["website_title"].value,
        json!("Meridian Cloud")
    );
    assert!(!after_rec.fields.contains_key("open_postings"));

    // Apply REVERT -> restored to exact review state and original counts!
    let dec_q = td.path().join("decided.csv");
    export_review_queue_with_options(&store, &run_id, &dec_q, true, true).unwrap();
    let mut drdr = csv::Reader::from_path(&dec_q).unwrap();
    let dh: Vec<String> = drdr
        .headers()
        .unwrap()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let d_rid_i = dh.iter().position(|h| h == "row_id").unwrap();
    let d_act_i = dh.iter().position(|h| h == "action").unwrap();
    let target = drdr
        .records()
        .map(|r| r.unwrap())
        .find(|r| r.get(d_rid_i) == Some("M-PARTNER"))
        .unwrap();
    let undo_csv = td.path().join("undo.csv");
    let mut uw = csv::Writer::from_path(&undo_csv).unwrap();
    uw.write_record(&dh).unwrap();
    let mut uvals: Vec<String> = target.iter().map(|s| s.to_string()).collect();
    uvals[d_act_i] = "REVERT".to_string();
    uw.write_record(&uvals).unwrap();
    uw.flush().unwrap();

    let rev_rep = apply_decisions_csv(&store, &run_id, &undo_csv, clock.as_ref()).unwrap();
    assert_eq!(rev_rep.reverted, 1);
    assert_eq!(store.get_run(&run_id).unwrap().unwrap().review_rows, 1);
    let restored = store
        .get_row_by_id(&run_id, "M-PARTNER")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    assert_eq!(restored.identity_state, IdentityState::Review);
    assert_eq!(
        restored.fields["website_title"].value,
        json!("Meridian Cloud")
    );
    assert!(!restored.fields.contains_key("open_postings"));

    // Also verify build_source_comparison & apply_candidate_selection directly stay consistent!
    let cmp = build_source_comparison(&restored);
    assert!(!cmp.headline.is_empty());
    let sel_id = restored.candidates[0].candidate_id.clone();
    let manual = apply_candidate_selection(&restored, &sel_id, None, fixed_now()).unwrap();
    assert_eq!(
        manual.fields["website_title"].value,
        json!("Meridian Cloud")
    );
    assert!(!manual.fields.contains_key("open_postings"));

    // 1. Ordinary offline mode (default live namespace) MUST remain isolated from synthetic replay cache!
    let mut iso_cfg = AppConfig::default_with_data_dir(state.clone());
    iso_cfg.offline = true;
    iso_cfg.sample_dataset = false;
    let iso_sched = Scheduler::new(
        iso_cfg,
        store.clone(),
        clock.clone(),
        Arc::new(ReplayTransport::from_map(BTreeMap::new(), false)),
    );
    let iso_rec = run_lookup(
        &iso_sched,
        LookupInput {
            lei: Some(m_lei.to_string()),
            domain: Some("https://meridian-cloud.example/".to_string()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(iso_rec.identity_state, IdentityState::Unresolved);

    // 2. Warmed replay-offline mode (matching replay namespace) reuses cached responses with zero dispatches!
    let mut off_cfg = AppConfig::default_with_data_dir(state);
    off_cfg.offline = true;
    off_cfg.sample_dataset = true;
    let empty_same_ns = Arc::new(ReplayTransport::from_map_with_namespace(
        BTreeMap::new(),
        true,
        "replay:matrix-demo",
    ));
    let off_sched = Scheduler::new(off_cfg, store, clock, empty_same_ns.clone());
    let off_rec = run_lookup(
        &off_sched,
        LookupInput {
            lei: Some(m_lei.to_string()),
            domain: Some("https://meridian-cloud.example/".to_string()),
            ..Default::default()
        },
        &LookupOptions::default(),
    )
    .await;
    assert_eq!(off_rec.identity_state, IdentityState::Verified);
    assert!(!off_rec.fields.contains_key("open_postings"));
    assert_eq!(empty_same_ns.recorded_calls().len(), 0);
}
