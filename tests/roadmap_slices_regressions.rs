use chrono::Utc;
use company_intel::datasets::{MultipartPart, validate_multipart_release};
use company_intel::financials::{parse_form_d_csv, parse_sec_company_facts};
use company_intel::jobs_history::{TimelineEvent, build_event_timeline, compare_job_snapshots};
use company_intel::model::{
    Evidence, Freshness, IdentityState, IntelRecord, JobBoardLinkSource, JobBoardOutcome,
    JobBoardProvider, JobBoardSummary, JobPosting, LookupInput, RetrievalMode, RetrievalState,
    SiteEntityRelation, SubjectKind,
};
use company_intel::sources::gleif_l2::parse_gleif_level2_csv;
use company_intel::sources::sirene::{
    map_insee_workforce_band, normalize_siren, parse_sirene_legal_units_csv,
};
use company_intel::store::Store;
use company_intel::tech::detect_passive_tech;
use company_intel::watchlist::{
    acknowledge_alert, add_confirmed_watch, check_watchlist_against_run, create_watchlist,
    load_watchlist,
};
use serde_json::json;
use tempfile::TempDir;

#[test]
fn m3a_sec_company_facts_amendments_zero_negative_wrong_issuer_and_competing_concepts() {
    let payload = json!({
        "cik": 999001,
        "entityName": "SYNTHETIC ACME CORP",
        "facts": {
            "us-gaap": {
                "RevenueFromContractWithCustomerExcludingAssessedTax": {
                    "units": {
                        "USD": [
                            {"start": "2023-01-01", "end": "2023-12-31", "val": 1000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                            {"start": "2023-01-01", "end": "2023-12-31", "val": 1200, "form": "10-K/A", "fp": "FY", "fy": 2023, "filed": "2024-03-10", "accn": "0000999001-24-000002"},
                            {"start": "2024-01-01", "end": "2024-12-31", "val": 1500, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-14", "accn": "0000999001-25-000001"},
                            {"start": "2024-07-01", "end": "2024-09-30", "val": 400, "form": "10-Q", "fp": "Q3", "fy": 2024, "filed": "2024-11-01", "accn": "0000999001-24-000099"},
                            {"start": "2024-01-01", "end": "2024-06-30", "val": 600, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2024-08-01", "accn": "0000999001-24-000088"}
                        ],
                        "EUR": [
                            {"start": "2024-01-01", "end": "2024-12-31", "val": 1400, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-14", "accn": "0000999001-25-000001"}
                        ]
                    }
                },
                "Revenues": {
                    "units": {
                        "USD": [
                            {"start": "2024-01-01", "end": "2024-12-31", "val": 9999, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-15", "accn": "0000999001-25-000005"}
                        ]
                    }
                },
                "NetIncomeLoss": {
                    "units": {
                        "USD": [
                            {"start": "2023-01-01", "end": "2023-12-31", "val": -50, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                            {"start": "2024-01-01", "end": "2024-12-31", "val": 0, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-14", "accn": "0000999001-25-000001"}
                        ]
                    }
                },
                "Assets": {
                    "units": {
                        "USD": [
                            {"end": "2024-12-31", "val": 5000, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-14", "accn": "0000999001-25-000001"}
                        ]
                    }
                }
            }
        }
    });
    let bytes = serde_json::to_vec(&payload).unwrap();

    // Wrong issuer CIK rejected!
    assert!(parse_sec_company_facts("0000123456", &bytes).is_err());

    let summary = parse_sec_company_facts("999001", &bytes).unwrap();
    assert_eq!(summary.cik, "0000999001");
    assert!(summary.skipped_incompatible_count >= 2); // Q3 10-Q + 6-month partial flow skipped

    let rev_2023 = summary
        .facts
        .iter()
        .find(|f| f.metric == "annual_revenue" && f.end_date == "2023-12-31" && f.unit == "USD")
        .unwrap();
    assert_eq!(rev_2023.value, "1200"); // 10-K/A amendment selected!
    assert!(rev_2023.is_amendment);
    assert_eq!(rev_2023.superseded_accessions, vec!["0000999001-24-000001"]);

    let rev_2024 = summary
        .facts
        .iter()
        .find(|f| f.metric == "annual_revenue" && f.end_date == "2024-12-31" && f.unit == "USD")
        .unwrap();
    assert_eq!(rev_2024.value, "1500"); // Precedence #1 chosen; Revenues=9999 NOT summed!

    let ni_2023 = summary
        .facts
        .iter()
        .find(|f| f.metric == "net_income" && f.end_date == "2023-12-31")
        .unwrap();
    assert_eq!(ni_2023.value, "-50");
    let ni_2024 = summary
        .facts
        .iter()
        .find(|f| f.metric == "net_income" && f.end_date == "2024-12-31")
        .unwrap();
    assert_eq!(ni_2024.value, "0");

    // Revenue growth USD computed (+25.00%), EUR single-year skipped, negative net_income growth withheld!
    let rev_g = summary
        .growth
        .iter()
        .find(|g| g.metric == "annual_revenue" && g.unit == "USD")
        .unwrap();
    assert_eq!(rev_g.growth_pct.as_deref(), Some("25.00"));
    let ni_g = summary
        .growth
        .iter()
        .find(|g| g.metric == "net_income")
        .unwrap();
    assert!(ni_g.growth_pct.is_none());
}

#[test]
fn m3b_form_d_separates_offered_vs_sold_and_deduplicates_amendments() {
    let csv_data = b"CIK,ENTITYNAME,SUBMISSIONTYPE,FILING_DATE,ACCESSIONNUMBER,PREVIOUSACCESSIONNUMBER,TOTALOFFERINGAMOUNT,TOTALAMOUNTSOLD,DATEOFFIRSTSALE,SIGNATURENAME\n\
0000999001,Synthetic Acme Corp,D,2024-01-10,0000999001-24-000010,,5000000,1000000,2024-01-01,Alice Secret\n\
0000999001,Synthetic Acme Corp,D/A,2024-03-10,0000999001-24-000020,0000999001-24-000010,5000000,3200000,2024-01-01,Alice Secret\n";
    let offerings = parse_form_d_csv(csv_data).unwrap();
    assert_eq!(offerings.len(), 1);
    let o = &offerings[0];
    assert_eq!(o.total_offering_amount.as_deref(), Some("5000000"));
    assert_eq!(o.total_amount_sold.as_deref(), Some("3200000")); // NOT summed to 4200000!
    assert_eq!(o.amendment_count, 1);
    assert_eq!(o.superseded_accessions, vec!["0000999001-24-000010"]);
    assert!(!serde_json::to_string(o).unwrap().contains("Alice Secret"));
}

#[test]
fn m4a_sirene_preserves_siren_bands_and_excludes_non_diffusible_and_siret() {
    assert!(normalize_siren("12345678901234").is_err());
    assert_eq!(normalize_siren("004 457 901").unwrap(), "004457901");
    assert_eq!(map_insee_workforce_band("21"), Some("50-99"));
    assert_eq!(map_insee_workforce_band("NN"), None);

    let csv_data = b"siren,denominationUniteLegale,etatAdministratifUniteLegale,categorieJuridiqueUniteLegale,activitePrincipaleUniteLegale,statutDiffusionUniteLegale,trancheEffectifsUniteLegale,anneeEffectifsUniteLegale\n\
004457901,SYNTHETIC ALPHA SAS,A,5710,62.01Z,O,21,2024\n\
111222333,PRIVATE SECRET SAS,A,5710,62.01Z,P,12,2024\n\
12345678901234,SIRET ESTABLISHMENT,A,5710,62.01Z,O,12,2024\n\
222333444,SYNTHETIC BETA SA,C,5599,70.10Z,O,NN,\n";
    let res = parse_sirene_legal_units_csv(csv_data).unwrap();
    assert_eq!(res.records.len(), 2);
    assert_eq!(res.excluded_non_diffusible, 1);
    assert_eq!(res.excluded_invalid_or_siret, 1);
    assert_eq!(res.records[0].siren, "004457901");
    assert_eq!(res.records[0].scoped_id, "FR-SIRENE:004457901");
    assert_eq!(
        res.records[0].workforce_band_range.as_deref(),
        Some("50-99")
    );
    assert_eq!(res.records[0].workforce_year.as_deref(), Some("2024"));
    assert!(res.records[1].workforce_band_range.is_none());
}

#[test]
fn m4b_gleif_level2_preserves_distinct_entities_exceptions_dedup_and_blocks_cycles() {
    let sub = "549300SUB00000000001";
    let par = "549300PAR00000000002";
    let ult = "549300ULT00000000003";
    let rr = format!(
        "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Relationship.Period.1.startDate\n\
{sub},{par},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{sub},{par},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{sub},{ult},IS_ULTIMATELY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{par},{sub},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n"
    );
    let rr_rev = format!(
        "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Relationship.Period.1.startDate\n\
{par},{sub},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{sub},{ult},IS_ULTIMATELY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{sub},{par},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n\
{sub},{par},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,2022-01-01\n"
    );
    let exc = format!(
        "LEI,ExceptionCategory,ExceptionReason\n{ult},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NATURAL_PERSONS\n"
    );
    let g = parse_gleif_level2_csv(rr.as_bytes(), Some(exc.as_bytes())).unwrap();
    let g_rev = parse_gleif_level2_csv(rr_rev.as_bytes(), Some(exc.as_bytes())).unwrap();
    assert_eq!(g, g_rev); // Fully order-independent!
    assert_eq!(g.duplicate_edges_skipped, 1);
    // Both sides of the active 2-node cycle are flagged & retained in disputed_relationships;
    // NEITHER side is silently promoted as a confirmed active parent.
    assert_eq!(g.cycle_edges_flagged.len(), 2);
    assert_eq!(g.disputed_relationships.len(), 2);
    assert!(g.direct_parents(sub).is_empty());
    assert!(g.direct_parents(par).is_empty());
    assert_eq!(g.ultimate_parents(sub)[0].parent_lei, ult);
    assert_eq!(g.reported_children(ult).len(), 1);
    assert_eq!(g.exceptions_for(ult)[0].exception_reason, "NATURAL_PERSONS");
    assert_ne!(sub, par);
}

#[test]
fn m5a_passive_tech_detects_markup_only_and_ignores_vendor_mentions() {
    let now = Utc::now();
    let html_pos = r#"<!doctype html><html><head>
        <meta name="generator" content="WordPress 6.7">
        <script src="/_next/static/chunks/app.js"></script>
        <script src="https://boards.greenhouse.io/embed/job_board/js?for=acme"></script>
    </head><body><div id="ashby_embed"></div></body></html>"#;
    let obs = detect_passive_tech(html_pos, "https://acme.example/", now);
    let ids: Vec<&str> = obs.iter().map(|o| o.rule_id.as_str()).collect();
    assert!(ids.contains(&"WP-GENERATOR-META"));
    assert!(ids.contains(&"NEXTJS-ASSET-PATH"));
    assert!(ids.contains(&"GREENHOUSE-EMBED-SCRIPT"));
    assert!(ids.contains(&"ASHBY-EMBED-CONTAINER"));
    assert!(obs.iter().all(|o| o.subject_kind == SubjectKind::Website));

    let html_neg = r#"<html><body><p>We wrote a blog post comparing WordPress, Shopify, Next.js, and Greenhouse.</p></body></html>"#;
    assert!(detect_passive_tech(html_neg, "https://acme.example/blog", now).is_empty());
}

#[test]
fn m5b_and_m5c_jobs_history_guards_against_outage_and_timeline_dedups() {
    let now = Utc::now();
    let mk = |outcome, owned, postings| JobBoardSummary {
        provider: JobBoardProvider::Greenhouse,
        board_token: "acme".into(),
        outcome,
        observed_count: Some(0),
        is_shared_board: false,
        link_source: JobBoardLinkSource::FirstPartySite,
        link_sources: vec![JobBoardLinkSource::FirstPartySite],
        ownership_verified: owned,
        board_scope_note: None,
        attribution: SiteEntityRelation::Operator,
        attribution_reason: Some("test".into()),
        attribution_entity_name: None,
        anchor_text: None,
        block_ref: None,
        discovered_on: None,
        context_excerpt: None,
        partial_reason: None,
        diagnostics: None,
        observed_at: now,
        freshness: Freshness::Fresh,
        postings,
    };
    let s1 = mk(
        JobBoardOutcome::ListingsObserved,
        true,
        vec![
            JobPosting {
                provider: JobBoardProvider::Greenhouse,
                board_token: "acme".into(),
                posting_id: "1".into(),
                title: "Engineer".into(),
                location: None,
                public_url: "https://boards.greenhouse.io/acme/jobs/1".into(),
                updated_at: None,
            },
            JobPosting {
                provider: JobBoardProvider::Greenhouse,
                board_token: "acme".into(),
                posting_id: "2".into(),
                title: "Designer".into(),
                location: None,
                public_url: "https://boards.greenhouse.io/acme/jobs/2".into(),
                updated_at: None,
            },
        ],
    );
    let s2 = mk(
        JobBoardOutcome::ListingsObserved,
        true,
        vec![
            JobPosting {
                provider: JobBoardProvider::Greenhouse,
                board_token: "acme".into(),
                posting_id: "1".into(),
                title: "Staff Engineer".into(),
                location: None,
                public_url: "https://boards.greenhouse.io/acme/jobs/1".into(),
                updated_at: None,
            },
            JobPosting {
                provider: JobBoardProvider::Greenhouse,
                board_token: "acme".into(),
                posting_id: "3".into(),
                title: "PM".into(),
                location: None,
                public_url: "https://boards.greenhouse.io/acme/jobs/3".into(),
                updated_at: None,
            },
        ],
    );
    let d = compare_job_snapshots(&s1, &s2);
    assert_eq!(d.status, "compared");
    assert_eq!(d.newly_observed, vec!["greenhouse::acme::3"]);
    assert_eq!(d.changed, vec!["greenhouse::acme::1"]);
    assert_eq!(d.no_longer_listed, vec!["greenhouse::acme::2"]);

    // Unavailable or unowned snapshot CANNOT trigger false hiring collapse!
    let outage = mk(JobBoardOutcome::Unavailable, true, vec![]);
    let d_out = compare_job_snapshots(&s1, &outage);
    assert_eq!(d_out.status, "unavailable");
    assert!(d_out.no_longer_listed.is_empty());

    // Timeline deduplicates identical events and excludes wrong company!
    let evs = vec![
        TimelineEvent {
            event_date: "2025-02-14".into(),
            event_kind: "regulatory_filing".into(),
            publisher: "SEC".into(),
            headline: "Form 10-K".into(),
            reference_url: "https://www.sec.gov/example".into(),
            subject_id: "CIK:0000999001".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "filing".to_string(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
        TimelineEvent {
            event_date: "2025-02-14".into(),
            event_kind: "regulatory_filing".into(),
            publisher: "SEC".into(),
            headline: "Form 10-K duplicate".into(),
            reference_url: "https://WWW.SEC.GOV/example".into(),
            subject_id: "CIK:0000999001".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "filing".to_string(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
        TimelineEvent {
            event_date: "2025-02-14".into(),
            event_kind: "company_announcement".into(),
            publisher: "Other Co".into(),
            headline: "Wrong issuer".into(),
            reference_url: "https://other.example/news".into(),
            subject_id: "CIK:0000000002".into(),
            observed_at: now.to_rfc3339(),
            attribution_note: "self-report".to_string(),
            synthetic_demo: false,
            origin_tags: Vec::new(),
        },
    ];
    let tl = build_event_timeline("CIK:0000999001", evs);
    assert_eq!(tl.len(), 1);
}

#[test]
fn m6_watchlist_idempotent_outage_preserves_baseline_recovery_and_recurrence() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let now = Utc::now();

    let mk_run =
        |rid: &str, lei: &str, jobs: Option<u64>, status: &str, retrieval: RetrievalState| {
            let inp = LookupInput {
                row_id: Some("acct-1".into()),
                ..Default::default()
            };
            let mut rec = IntelRecord::empty(inp.clone(), now, true);
            rec.identity_state = IdentityState::Verified;
            rec.retrieval_state = retrieval;
            rec.fields.insert(
                "lei".into(),
                Evidence {
                    evidence_id: "e1".into(),
                    subject_id: lei.into(),
                    subject_kind: SubjectKind::LegalEntity,
                    field_name: "lei".into(),
                    value: json!(lei),
                    source_name: "gleif".into(),
                    record_ref: lei.into(),
                    locator: "data.id".into(),
                    observed_at: now,
                    effective_date: None,
                    dataset_or_digest: None,
                    retrieval_mode: RetrievalMode::FixtureSynthetic,
                    freshness: Freshness::Fresh,
                    selection_reason: "test".into(),
                    excerpt: None,
                    rule_version: None,
                    input_evidence_ids: vec![],
                    content_retained: false,
                },
            );
            if let Some(j) = jobs {
                rec.fields.insert(
                    "open_postings".into(),
                    Evidence {
                        evidence_id: "e2".into(),
                        subject_id: lei.into(),
                        subject_kind: SubjectKind::JobBoard,
                        field_name: "open_postings".into(),
                        value: json!(j),
                        source_name: "job-boards".into(),
                        record_ref: "greenhouse:acme".into(),
                        locator: "jobs".into(),
                        observed_at: now,
                        effective_date: None,
                        dataset_or_digest: None,
                        retrieval_mode: RetrievalMode::FixtureSynthetic,
                        freshness: Freshness::Fresh,
                        selection_reason: "test".into(),
                        excerpt: None,
                        rule_version: None,
                        input_evidence_ids: vec![],
                        content_retained: false,
                    },
                );
            }
            let meta = company_intel::store::ledger::RunMetadata {
                run_id: rid.into(),
                input_path: "mem".into(),
                input_sha256: "a".repeat(64),
                options_json: "{}".into(),
                schema_version: "1.0.0".into(),
                resolver_version: "0.1.0".into(),
                dataset_versions_json: "{}".into(),
                total_rows: 1,
                completed_rows: 0,
                verified_rows: 0,
                review_rows: 0,
                conflict_rows: 0,
                unresolved_rows: 0,
                requests_used: 0,
                max_requests: None,
                status: status.into(),
                output_version: 1,
                created_at: now.to_rfc3339(),
                updated_at: now.to_rfc3339(),
                dataset_namespace: Some("normal".into()),
                dataset_pins_json: Some("{}".into()),
            };
            store
                .create_run(&meta, &[(1, "acct-1".into(), inp)])
                .unwrap();
            if status == "completed" {
                store.checkpoint_row(rid, 1, &rec, 0, now).unwrap();
            } else {
                store
                    .defer_row(rid, 1, &rec, "budget_exhausted", 0, now)
                    .unwrap();
            }
        };

    mk_run(
        "r_base",
        "549300DEMO0000000001",
        Some(2),
        "completed",
        RetrievalState::Complete,
    );
    mk_run(
        "r_zero",
        "549300DEMO0000000001",
        Some(0),
        "completed",
        RetrievalState::Complete,
    );
    mk_run(
        "r_out",
        "549300DEMO0000000001",
        None,
        "paused",
        RetrievalState::Deferred,
    );
    mk_run(
        "r_zero2",
        "549300DEMO0000000001",
        Some(0),
        "completed",
        RetrievalState::Complete,
    );

    create_watchlist(tmp.path(), "core", now).unwrap();
    let base = add_confirmed_watch(tmp.path(), &store, "core", "r_base", "acct-1", now).unwrap();
    assert_eq!(base.baseline_open_postings, Some(2));

    // Drop to 0 -> 1 alert. Repeat -> 0 new alerts (suppressed!).
    let c1 = check_watchlist_against_run(tmp.path(), &store, "core", "r_zero", now).unwrap();
    assert_eq!(c1.new_alerts.len(), 1);
    let c1_dup = check_watchlist_against_run(tmp.path(), &store, "core", "r_zero", now).unwrap();
    assert_eq!(c1_dup.new_alerts.len(), 0);
    assert_eq!(c1_dup.suppressed_duplicates, 1);

    // Outage -> collection warning, baseline preserved!
    let c_out = check_watchlist_against_run(tmp.path(), &store, "core", "r_out", now).unwrap();
    assert_eq!(c_out.new_alerts.len(), 1);
    assert_eq!(c_out.new_alerts[0].class, "collection_warning");
    assert_eq!(c_out.baseline_preserved_count, 1);

    // Recovery back to baseline clears active condition; recurrence emits a fresh alert!
    let c_rec = check_watchlist_against_run(tmp.path(), &store, "core", "r_base", now).unwrap();
    assert_eq!(c_rec.new_alerts.len(), 0);
    let c_again = check_watchlist_against_run(tmp.path(), &store, "core", "r_zero2", now).unwrap();
    assert_eq!(c_again.new_alerts.len(), 1);

    // Acknowledge works cleanly.
    let key = c1.new_alerts[0].event_key.clone();
    let acked = acknowledge_alert(tmp.path(), "core", &key, now).unwrap();
    assert!(acked.acknowledged);
    assert_eq!(
        load_watchlist(tmp.path(), "core")
            .unwrap()
            .entries
            .values()
            .next()
            .unwrap()
            .baseline_open_postings,
        Some(2)
    );
}

#[test]
fn m7b_multipart_dataset_validator_rejects_incomplete_and_mixed_dates() {
    let ok = [
        MultipartPart {
            part_index: 1,
            total_parts: 2,
            snapshot_date: "2026-12-01".into(),
            filename: "p1.zip".into(),
        },
        MultipartPart {
            part_index: 2,
            total_parts: 2,
            snapshot_date: "2026-12-01".into(),
            filename: "p2.zip".into(),
        },
    ];
    assert!(validate_multipart_release(&ok).is_ok());
    assert!(validate_multipart_release(&ok[..1]).is_err()); // incomplete
    let mixed = [
        MultipartPart {
            part_index: 1,
            total_parts: 2,
            snapshot_date: "2026-12-01".into(),
            filename: "p1.zip".into(),
        },
        MultipartPart {
            part_index: 2,
            total_parts: 2,
            snapshot_date: "2026-11-01".into(),
            filename: "p2.zip".into(),
        },
    ];
    assert!(validate_multipart_release(&mixed).is_err()); // mixed date
}

#[test]
fn cli_end_to_end_financials_form_d_sirene_groups_jsonl_and_json() {
    let tmp = TempDir::new().unwrap();
    let cf = tmp.path().join("cf.json");
    std::fs::write(
        &cf,
        serde_json::to_vec(&json!({
            "cik": 999001,
            "entityName": "SYNTHETIC ACME CORP",
            "facts": {"us-gaap": {"Assets": {"units": {"USD": [{"end":"2024-12-31","val":5000,"form":"10-K","fp":"FY","fy":2024,"filed":"2025-02-14","accn":"0000999001-25-000001"}]}}}}
        })).unwrap(),
    ).unwrap();
    let out_cf = assert_cmd::cargo::cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "financials",
            "--cik",
            "999001",
            "--from",
            cf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_cf.status.code(), Some(0));
    let cf_v: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&out_cf.stdout).unwrap().trim()).unwrap();
    assert_eq!(cf_v["cik"], "0000999001");
    assert_eq!(cf_v["facts"][0]["value"], "5000");

    let fd = tmp.path().join("fd.csv");
    std::fs::write(&fd, "CIK,ENTITYNAME,SUBMISSIONTYPE,FILING_DATE,ACCESSIONNUMBER,TOTALOFFERINGAMOUNT,TOTALAMOUNTSOLD,DATEOFFIRSTSALE\n999001,Acme,D,2024-01-10,0000999001-24-000001,5000000,1000000,2024-01-01\n").unwrap();
    let out_fd = assert_cmd::cargo::cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "form-d",
            "--from",
            fd.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_fd.status.code(), Some(0));
    let fd_v: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&out_fd.stdout).unwrap().trim()).unwrap();
    assert_eq!(fd_v["total_amount_sold"], "1000000");

    let sr = tmp.path().join("sirene.csv");
    std::fs::write(&sr, "siren,denominationUniteLegale,etatAdministratifUniteLegale,statutDiffusionUniteLegale,trancheEffectifsUniteLegale,anneeEffectifsUniteLegale\n004457901,ALPHA SAS,A,O,21,2024\n").unwrap();
    let out_sr = assert_cmd::cargo::cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "sirene",
            "--from",
            sr.to_str().unwrap(),
            "--query",
            "alpha",
        ])
        .output()
        .unwrap();
    assert_eq!(out_sr.status.code(), Some(0));
    let sr_v: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&out_sr.stdout).unwrap().trim()).unwrap();
    assert_eq!(sr_v["records"][0]["workforce_band_range"], "50-99");

    let rr = tmp.path().join("rr.csv");
    std::fs::write(&rr, "child_lei,parent_lei,relationship_type,relationship_status\n549300SUB00000000001,549300PAR00000000002,IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n").unwrap();
    let out_gr = assert_cmd::cargo::cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "groups",
            "--from",
            rr.to_str().unwrap(),
            "--lei",
            "549300SUB00000000001",
        ])
        .output()
        .unwrap();
    assert_eq!(out_gr.status.code(), Some(0));
    let gr_v: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&out_gr.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        gr_v["direct_parents"][0]["parent_lei"],
        "549300PAR00000000002"
    );

    // Wrong issuer CIK rejected cleanly with exit 3!
    let bad_cf = assert_cmd::cargo::cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "financials",
            "--cik",
            "123456",
            "--from",
            cf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_cf.status.code(), Some(3));
}
