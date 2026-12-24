use company_intel::clock::MockClock;
use company_intel::config::AppConfig;
use company_intel::enrich::{ColumnMapping, dry_run_enrich_with_options, run_enrich_new};
use company_intel::explain::{RowSelector, explain_cell_selected};
use company_intel::model::{
    Candidate, ExtractedLegalId, Freshness, IdentityState, LookupInput, RetrievalMode,
    SiteEntityRelation, SubjectKind, WebsiteObservation,
};
use company_intel::normalize::{
    RegisterComparison, RegisterScope, UkSubScope, classify_register_scope, compare_register_ids,
    infer_uk_subscope_from_number, validate_supplied_identifiers,
};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::render::render_record_human;
use company_intel::resolver::resolve;
use company_intel::review::export_review_queue_with_options;
use company_intel::scheduler::Scheduler;
use company_intel::sources::companies_house;
use company_intel::store::Store;
use company_intel::transport::ReplayTransport;
use company_intel::verify::verify_manifest_bundle;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn offline_scheduler(dir: &Path) -> (Store, Scheduler, Arc<MockClock>) {
    let mut cfg = AppConfig::default_with_data_dir(dir.to_path_buf());
    cfg.offline = true;
    cfg.max_requests = Some(0);
    let store = Store::open(dir).unwrap();
    let clock = Arc::new(MockClock::new("2026-12-23T08:00:00Z".parse().unwrap()));
    let transport = Arc::new(ReplayTransport::from_map(BTreeMap::new(), false));
    let sched = Scheduler::new(cfg, store.clone(), clock.clone(), transport);
    (store, sched, clock)
}

fn import_pilot_and_ni(store: &Store) {
    let csv = concat!(
        "CompanyName,CompanyNumber,CompanyStatus,CompanyCategory,CountryOfOrigin,RegAddress.PostTown,RegAddress.Country,RegAddress.PostCode,IncorporationDate,SICCode.SicText_1\n",
        "TESCO PLC,00445790,Active,PLC,United Kingdom,Welwyn Garden City,United Kingdom,AL7 1GA,27/11/1947,47110\n",
        "TESCO STORES LIMITED,00519500,Active,LTD,United Kingdom,Welwyn Garden City,United Kingdom,AL7 1GA,01/01/1953,47110\n",
        "BARCLAYS PLC,00048839,Active,PLC,United Kingdom,London,United Kingdom,E14 5HP,20/07/1896,64191\n",
        "NATWEST GROUP PLC,SC045551,Active,PLC,United Kingdom,Edinburgh,United Kingdom,EH12 1HQ,25/03/1968,64191\n",
        "SYNTHETIC ULSTER HOLDINGS LTD,NI012345,Active,LTD,United Kingdom,Belfast,United Kingdom,BT1 1AA,01/01/2010,70100\n",
    );
    let rows = companies_house::parse_ch_csv(csv.as_bytes(), "v_test").unwrap();
    store
        .activate_ch_snapshot_ns(
            "v_test",
            "normal",
            "user_supplied_local",
            "local://test.csv",
            "2026-12-23T08:00:00Z",
            Some("2026-12-23"),
            Some("0000"),
            csv.len() as u64,
            &rows,
        )
        .unwrap();
}

fn ch_only_opts() -> LookupOptions {
    let mut set = HashSet::new();
    set.insert("companies-house-basic".to_string());
    LookupOptions {
        requested_fields: vec![],
        enabled_sources: Some(set),
        explain: true,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    }
}

#[test]
fn centralized_register_scope_and_prefix_rules() {
    assert_eq!(
        classify_register_scope("GB"),
        RegisterScope::Uk(UkSubScope::Any)
    );
    assert_eq!(
        classify_register_scope("gb-ch"),
        RegisterScope::Uk(UkSubScope::Any)
    );
    assert_eq!(
        classify_register_scope("RA000585"),
        RegisterScope::Uk(UkSubScope::EnglandWales)
    );
    assert_eq!(
        classify_register_scope("RA000586"),
        RegisterScope::Uk(UkSubScope::NorthernIreland)
    );
    assert_eq!(
        classify_register_scope("RA000587"),
        RegisterScope::Uk(UkSubScope::Scotland)
    );
    assert_eq!(classify_register_scope("CH"), RegisterScope::AmbiguousCh);
    assert_eq!(
        classify_register_scope("DE"),
        RegisterScope::Other("DE".to_string())
    );

    assert_eq!(
        infer_uk_subscope_from_number("445790"),
        Some(UkSubScope::EnglandWales)
    );
    assert_eq!(
        infer_uk_subscope_from_number("OC301234"),
        Some(UkSubScope::EnglandWales)
    );
    assert_eq!(
        infer_uk_subscope_from_number("SC045551"),
        Some(UkSubScope::Scotland)
    );
    assert_eq!(
        infer_uk_subscope_from_number("SO301234"),
        Some(UkSubScope::Scotland)
    );
    assert_eq!(
        infer_uk_subscope_from_number("NI012345"),
        Some(UkSubScope::NorthernIreland)
    );
    assert_eq!(
        infer_uk_subscope_from_number("NC001234"),
        Some(UkSubScope::NorthernIreland)
    );
    assert_eq!(infer_uk_subscope_from_number("CHE-105.909.036"), None);
    assert_eq!(infer_uk_subscope_from_number("FC012345"), None);

    assert_eq!(
        compare_register_ids("GB", "SC045551", "RA000587", "SC045551"),
        RegisterComparison::ExactMatch
    );
    assert_eq!(
        compare_register_ids("RA000585", "SC045551", "GB", "SC045551"),
        RegisterComparison::ScopeConflict {
            left_scope: UkSubScope::EnglandWales,
            right_scope: UkSubScope::Scotland
        }
    );
    assert_eq!(
        compare_register_ids("RA000586", "NI012345", "GB", "NI012345"),
        RegisterComparison::ExactMatch
    );
    assert_eq!(
        compare_register_ids("CH", "00445790", "GB", "00445790"),
        RegisterComparison::DifferentFamily
    );
}

#[tokio::test]
async fn uk_subscopes_ch_ambiguity_and_malformed_ids_in_lookup() {
    let tmp = TempDir::new().unwrap();
    let (store, sched, _) = offline_scheduler(tmp.path());
    import_pilot_and_ni(&store);
    let opts = ch_only_opts();

    // 1. Broad GB + SC045551 -> verified
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("GB".into()),
            registry: Some("GB".into()),
            number: Some("SC045551".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Verified);
    assert_eq!(r.acceptance_rule, "exact_authoritative_id");

    // 2. Unambiguous GB-CH + SC045551 -> verified
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("GB".into()),
            registry: Some("GB-CH".into()),
            number: Some("SC045551".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Verified);

    // 3. RA000587 (Scotland) + SC045551 -> verified
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("GB".into()),
            registry: Some("RA000587".into()),
            number: Some("SC045551".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Verified);

    // 4. RA000585 (England & Wales) + SC045551 -> conflict (NEVER verified!)
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("GB".into()),
            registry: Some("RA000585".into()),
            number: Some("SC045551".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Conflict);
    assert_eq!(r.acceptance_rule, "register_scope_mismatch");
    assert!(r.fields.is_empty());

    // 5. Synthetic Northern Ireland (RA000586) -> verified; RA000585 & RA000587 -> conflict
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("GB".into()),
            registry: Some("RA000586".into()),
            number: Some("NI012345".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Verified);

    for bad_ra in ["RA000585", "RA000587"] {
        let r = run_lookup(
            &sched,
            LookupInput {
                country: Some("GB".into()),
                registry: Some(bad_ra.into()),
                number: Some("NI012345".into()),
                ..Default::default()
            },
            &opts,
        )
        .await;
        assert_eq!(r.identity_state, IdentityState::Conflict);
        assert_eq!(r.acceptance_rule, "register_scope_mismatch");
    }

    // 6. Legacy CH ambiguity (both country=CH and country=GB) -> NEVER routed to Companies House!
    for cc in ["CH", "GB"] {
        let r = run_lookup(
            &sched,
            LookupInput {
                country: Some(cc.into()),
                registry: Some("CH".into()),
                number: Some("00445790".into()),
                ..Default::default()
            },
            &opts,
        )
        .await;
        assert_eq!(r.identity_state, IdentityState::Unresolved);
        assert_eq!(r.acceptance_rule, "ambiguous_register_scope");
        assert!(r.candidates.is_empty());
        assert!(r.summary.contains("GB-CH"));
    }

    // 7. Swiss UID with CH/CH -> unsupported_register_scope, never coerced
    let r = run_lookup(
        &sched,
        LookupInput {
            country: Some("CH".into()),
            registry: Some("CH".into()),
            number: Some("CHE-105.909.036".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Unresolved);
    assert_eq!(r.acceptance_rule, "unsupported_register_scope");
    assert!(r.candidates.is_empty());

    // 8. Malformed LEI or CIK alongside valid GB number -> review, NEVER "uncontested verified"!
    for (lei, cik) in [(Some("INVALID"), None), (None, Some("nope"))] {
        let r = run_lookup(
            &sched,
            LookupInput {
                registry: Some("GB".into()),
                number: Some("00445790".into()),
                lei: lei.map(str::to_string),
                cik: cik.map(str::to_string),
                ..Default::default()
            },
            &opts,
        )
        .await;
        assert_eq!(r.identity_state, IdentityState::Review);
        assert_eq!(r.acceptance_rule, "malformed_supplied_identifier");
        assert!(r.fields.is_empty());
    }

    // 9. Valid but unverified secondary CIK -> review, NEVER called a "distinct record" / "resolved second record"!
    let r = run_lookup(
        &sched,
        LookupInput {
            registry: Some("GB".into()),
            number: Some("00445790".into()),
            cik: Some("0000320193".into()),
            ..Default::default()
        },
        &opts,
    )
    .await;
    assert_eq!(r.identity_state, IdentityState::Review);
    assert_eq!(r.acceptance_rule, "unlinked_authoritative_identifiers");
    assert!(!r.summary.contains("resolve to distinct records"));
    assert!(r.summary.contains("not a resolved second record"));
}

#[tokio::test]
async fn batch_csv_dry_run_enrich_review_explain_and_verify_preserve_bad_rows() {
    let tmp = TempDir::new().unwrap();
    let (store, sched, _) = offline_scheduler(tmp.path());
    import_pilot_and_ni(&store);
    let opts = ch_only_opts();

    let in_csv = tmp.path().join("batch.csv");
    let out_csv = tmp.path().join("out.csv");
    std::fs::write(
        &in_csv,
        concat!(
            "row_id,country,registry,number,lei,cik,name\n",
            "R1,GB,GB,00445790,,,\n",
            "R2,GB,RA000587,SC045551,,,\n",
            "R3,GB,RA000585,SC045551,,,\n",
            "R4,CH,CH,00445790,,,\n",
            "R5,GB,GB,00445790,INVALID,,\n",
            "R6,GB,GB,00445790,,0000320193,\n",
            "R7,GB,,,,,TESCO PLC\n",
        ),
    )
    .unwrap();

    // Dry-run reports the scope/malformed/ambiguous issues cleanly with 0 network.
    let plan = dry_run_enrich_with_options(
        &store,
        &in_csv,
        &ColumnMapping::default(),
        &[],
        opts.enabled_sources.as_ref(),
        true,
        "normal",
        false,
    )
    .unwrap();
    let joined_warn = plan.input_warnings.join("\n");
    assert!(joined_warn.contains("malformed"), "{joined_warn}");
    assert!(joined_warn.contains("ambiguous"), "{joined_warn}");
    assert!(joined_warn.contains("scope_mismatch"), "{joined_warn}");

    let summary = run_enrich_new(
        &sched,
        &in_csv,
        &ColumnMapping::default(),
        &opts,
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(summary.total_rows, 7);
    assert_eq!(summary.verified_rows, 2); // R1 and R2
    assert_eq!(summary.review_rows, 3); // R5, R6, R7
    assert_eq!(summary.conflict_rows, 1); // R3
    assert_eq!(summary.unresolved_rows, 1); // R4

    let ver = verify_manifest_bundle(Path::new(summary.manifest_json.as_deref().unwrap())).unwrap();
    assert!(ver.ok, "{:?}", ver.errors);

    // Explain surfaces conflict/review honestly for R3 and R5.
    let e3 = explain_cell_selected(
        &store,
        &summary.run_id,
        RowSelector::RowId("R3"),
        "legal_name",
    )
    .unwrap();
    assert_eq!(e3.identity_state, "conflict");
    assert_eq!(e3.acceptance_rule, "register_scope_mismatch");

    let e5 = explain_cell_selected(
        &store,
        &summary.run_id,
        RowSelector::RowId("R5"),
        "legal_name",
    )
    .unwrap();
    assert_eq!(e5.identity_state, "review");
    assert_eq!(e5.acceptance_rule, "malformed_supplied_identifier");

    // Review queue export carries helpful suggestion with warning not to copy back as proof!
    let q_path = tmp.path().join("review_q.csv");
    export_review_queue_with_options(&store, &summary.run_id, &q_path, false, false).unwrap();
    let q_text = std::fs::read_to_string(&q_path).unwrap();
    assert!(q_text.contains("Do not copy suggested ID as independent proof"));
    assert!(q_text.contains("Leading unverified"));

    // Human render for R7 shows Suggestion without populating accepted fields.
    let r7 = store
        .get_row_by_id(&summary.run_id, "R7")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    let human = render_record_human(&r7, false);
    assert!(human.contains("Suggestion") || human.contains("Top score tied"));
    assert!(r7.fields.is_empty());
}

fn make_uk_cand(num: &str, name: &str, ra: &str) -> Candidate {
    Candidate {
        candidate_id: format!("ch:GB:{num}"),
        subject_kind: SubjectKind::LegalEntity,
        source_name: "companies-house-basic".to_string(),
        display_name: name.to_string(),
        legal_name: Some(name.to_string()),
        jurisdiction: Some("GB".to_string()),
        country: Some("GB".to_string()),
        city: Some("London".to_string()),
        lei: None,
        cik: None,
        registry: Some(ra.to_string()),
        registry_number: Some(num.to_string()),
        company_status: Some("Active".to_string()),
        lei_registration_status: None,
        record_ref: Some(format!("dataset:test:GB:{num}")),
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: RetrievalMode::LocalDataset,
        freshness: Freshness::Snapshot,
        score: 0,
        contributions: vec![],
        disqualifiers: vec![],
        fields: vec![],
        member_candidate_ids: vec![],
        member_sources: vec![],
        member_records: vec![],
        merge_basis: vec![],
    }
}

#[test]
fn legal_notice_corroboration_parent_subsidiary_contradiction_and_dedup() {
    let now = "2026-12-23T08:00:00Z".parse().unwrap();
    let parent = make_uk_cand("00445790", "ACME HOLDINGS PLC", "RA000585");
    let sub = make_uk_cand("00519500", "ACME STORES LIMITED", "RA000585");

    // 1. Positive corroboration: first-party legal notice explicitly links supplied domain to scoped parent ID.
    let site_parent = WebsiteObservation {
        requested_domain: "acme.example".into(),
        extracted_legal_ids: vec![ExtractedLegalId {
            registry: "GB".into(),
            number: "00445790".into(),
            source_url: "https://acme.example/legal".into(),
            excerpt: "Company No. 00445790".into(),
            raw_authority: Some("GB".into()),
            page_role: Some("legal".into()),
            block_ref: Some("p#1".into()),
            entity_name: Some("ACME HOLDINGS PLC".into()),
            relation: SiteEntityRelation::LegalImprint,
            reason_code: Some("concise_legal_imprint".into()),
            polarity: company_intel::model::SiteClaimPolarity::Affirmative,
            section_heading: None,
            requested_url: None,
            context_evaluated: true,
        }],
        ..Default::default()
    };
    let rec = resolve(
        LookupInput {
            name: Some("ACME HOLDINGS PLC".into()),
            domain: Some("acme.example".into()),
            country: Some("GB".into()),
            ..Default::default()
        },
        vec![parent.clone(), sub.clone()],
        Some(site_parent.clone()),
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec.identity_state, IdentityState::Verified);
    assert_eq!(rec.acceptance_rule, "site_legal_notice_corroborated");
    assert_eq!(rec.selected_candidate_id.as_deref(), Some("ch:GB:00445790"));

    // 2. Parent & subsidiary sharing a site: notice only names parent (00445790) -> subsidiary is NOT falsely verified!
    let rec_sub = resolve(
        LookupInput {
            name: Some("ACME STORES LIMITED".into()),
            domain: Some("acme.example".into()),
            country: Some("GB".into()),
            ..Default::default()
        },
        vec![parent.clone(), sub.clone()],
        Some(site_parent),
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_sub.identity_state, IdentityState::Review);
    assert_ne!(
        rec_sub.selected_candidate_id.as_deref(),
        Some("ch:GB:00519500")
    );

    // 3. Duplicate copies of same register entry + active status + country hint -> NEVER exceeds 68 or auto-verifies!
    let rec_dup = resolve(
        LookupInput {
            name: Some("ACME HOLDINGS PLC".into()),
            country: Some("GB".into()),
            ..Default::default()
        },
        vec![parent.clone(), parent.clone()],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_dup.identity_state, IdentityState::Review);
    assert_eq!(rec_dup.candidates.len(), 1);
    assert_eq!(rec_dup.candidates[0].score, 68);

    // 4. Lookalike brand names without legal notice -> Review
    let b1 = make_uk_cand("01000001", "HORIZON SYSTEMS LIMITED", "RA000585");
    let b2 = make_uk_cand("01000002", "HORIZON SYSTEMS UK LTD", "RA000585");
    let rec_look = resolve(
        LookupInput {
            name: Some("Horizon Systems".into()),
            country: Some("GB".into()),
            ..Default::default()
        },
        vec![b1, b2],
        None,
        vec![],
        vec![],
        &[],
        now,
        true,
    );
    assert_eq!(rec_look.identity_state, IdentityState::Review);
    assert_eq!(rec_look.acceptance_rule, "ambiguous_candidates_need_review");

    // 5. Validation helper flags malformed LEI/CIK cleanly without dropping them.
    let issues = validate_supplied_identifiers(
        Some("INVALID"),
        Some("nope"),
        Some("RA000585"),
        Some("SC045551"),
        Some("GB"),
    );
    assert_eq!(issues.len(), 3);
}
