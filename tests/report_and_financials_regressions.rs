use assert_cmd::cargo::cargo_bin_cmd;
use company_intel::clock::shared_system_clock;
use company_intel::config::AppConfig;
use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
use company_intel::enrich::{ColumnMapping, run_enrich_new};
use company_intel::financials::parse_sec_company_facts;
use company_intel::pipeline::LookupOptions;
use company_intel::scheduler::Scheduler;
use company_intel::security::encode_row_key;
use company_intel::store::Store;
use company_intel::transport::ReplayTransport;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

fn demo_replay() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

fn sha256_file(p: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(p).unwrap()))
}

fn strip_html_tags(html: &str) -> String {
    let body = html
        .split_once("<body>")
        .map(|(_, r)| r)
        .unwrap_or(html)
        .split_once("</body>")
        .map(|(l, _)| l)
        .unwrap_or(html);
    let mut out = String::with_capacity(body.len());
    let mut in_tag = false;
    for ch in body.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn annual_row(year: i32, val: Value) -> Value {
    json!({
        "start": format!("{year}-01-01"),
        "end": format!("{year}-12-31"),
        "val": val,
        "form": "10-K",
        "fp": "FY",
        "fy": year,
        "filed": format!("{}-02-15", year + 1),
        "accn": format!("0000999001-{:02}-000001", (year + 1) % 100),
    })
}

fn rev_payload(rows: Vec<Value>, cik: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "cik": cik,
        "entityName": "SYNTHETIC ACME HOLDINGS INC",
        "facts": {
            "us-gaap": {
                "Revenues": {
                    "units": {
                        "USD": rows
                    }
                }
            }
        }
    }))
    .unwrap()
}

#[test]
fn financials_overlap_and_gap_retain_facts_but_withhold_yoy_growth() {
    let old = annual_row(2023, json!(100));

    // Overlap: starts 2023-12-23 while prior ended 2023-12-31.
    let mut overlap = annual_row(2024, json!(120));
    overlap["start"] = json!("2023-12-23");
    let s_ov = parse_sec_company_facts(
        "0000999001",
        &rev_payload(vec![old.clone(), overlap], 999001),
    )
    .unwrap();
    assert_eq!(
        s_ov.facts.len(),
        2,
        "both individually valid facts retained"
    );
    assert!(
        s_ov.growth.iter().all(|g| g.growth_pct.is_none()),
        "overlapping periods must withhold growth: {:?}",
        s_ov.growth
    );
    assert!(
        s_ov.growth
            .iter()
            .any(|g| g.note.to_ascii_lowercase().contains("overlap")),
        "expected overlap explanation in {:?}",
        s_ov.growth
    );

    // Gap: starts 2024-01-11 while prior ended 2023-12-31.
    let mut gap = annual_row(2024, json!(120));
    gap["start"] = json!("2024-01-11");
    let s_gap =
        parse_sec_company_facts("0000999001", &rev_payload(vec![old, gap], 999001)).unwrap();
    assert_eq!(
        s_gap.facts.len(),
        2,
        "both individually valid facts retained"
    );
    assert!(
        s_gap.growth.iter().all(|g| g.growth_pct.is_none()),
        "gapped periods must withhold growth: {:?}",
        s_gap.growth
    );
    assert!(
        s_gap.growth.iter().any(|g| {
            let n = g.note.to_ascii_lowercase();
            n.contains("gap") || n.contains("missing")
        }),
        "expected gap explanation in {:?}",
        s_gap.growth
    );
}

#[test]
fn financials_same_day_equal_rank_disagreement_is_order_independent_and_suppressed() {
    let old = annual_row(2023, json!(100));
    let now = annual_row(2024, json!(120));
    let mut tied = annual_row(2024, json!(200));
    tied["accn"] = json!("0000999001-25-000002");

    let fwd = parse_sec_company_facts(
        "0000999001",
        &rev_payload(vec![old.clone(), now.clone(), tied.clone()], 999001),
    )
    .unwrap();
    let rev =
        parse_sec_company_facts("0000999001", &rev_payload(vec![tied, now, old], 999001)).unwrap();

    assert_eq!(
        serde_json::to_value(&fwd).unwrap(),
        serde_json::to_value(&rev).unwrap(),
        "forward and reverse permutations must produce identical output"
    );
    assert_eq!(fwd.facts.len(), 1, "only undisputed 2023 fact retained");
    assert_eq!(fwd.disputed_facts.len(), 1, "2024 must be marked disputed");
    assert!(fwd.growth.iter().all(|g| g.growth_pct.is_none()));
    assert_eq!(fwd.disputed_facts[0].conflicting_values, vec!["120", "200"]);
}

#[test]
fn financials_equal_amount_conflicting_start_dates_are_order_independent_and_withhold_yoy() {
    let old = annual_row(2023, json!(100));
    let now = annual_row(2024, json!(120));
    let mut variant = annual_row(2024, json!(120));
    variant["start"] = json!("2024-01-03");

    let a = parse_sec_company_facts(
        "0000999001",
        &rev_payload(vec![old.clone(), now.clone(), variant.clone()], 999001),
    )
    .unwrap();
    let b = parse_sec_company_facts("0000999001", &rev_payload(vec![old, variant, now], 999001))
        .unwrap();

    assert_eq!(
        serde_json::to_value(&a).unwrap(),
        serde_json::to_value(&b).unwrap(),
        "reversing equal-amount start-date variants must not change selected metadata"
    );
    assert!(a.growth.iter().all(|g| g.growth_pct.is_none()));
    assert!(b.growth.iter().all(|g| g.growth_pct.is_none()));
}

#[test]
fn financials_malformed_accession_omits_direct_link_and_records_diagnostic() {
    let mut bad = annual_row(2024, json!(120));
    bad["accn"] = json!("bad ref");

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("bad_accn.json");
    std::fs::write(&path, rev_payload(vec![bad], 999001)).unwrap();

    let out = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "json",
            "financials",
            "--cik",
            "0000999001",
            "--from",
            path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let facts = v["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1);
    let url = facts[0]["filing_url"].as_str().unwrap_or("");
    assert!(
        !url.contains("bad ref"),
        "filing_url must never embed malformed accession text: {url}"
    );
    assert!(
        !v["diagnostics"].as_array().unwrap_or(&vec![]).is_empty(),
        "malformed accession must be exposed as a diagnostic: {v}"
    );
}

#[test]
fn financials_leap_year_52_53_week_non_january_and_split_assets_and_dispute_bridge() {
    // 1. Non-January fiscal year across a leap year (Mar 1 .. Feb 28/29).
    let leap_payload = serde_json::to_vec(&json!({
        "cik": "0000999001",
        "entityName": "SYNTHETIC ACME HOLDINGS INC",
        "facts": {
            "us-gaap": {
                "Revenues": {
                    "units": {
                        "USD": [
                            {"start": "2022-03-01", "end": "2023-02-28", "val": 1000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2023-04-15", "accn": "0000999001-23-000001"},
                            {"start": "2023-03-01", "end": "2024-02-29", "val": 1250, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2024-04-15", "accn": "0000999001-24-000001"},
                            {"start": "2024-03-01", "end": "2025-02-28", "val": 1500, "form": "10-K", "fp": "FY", "fy": 2025, "filed": "2025-04-15", "accn": "0000999001-25-000001"}
                        ]
                    }
                },
                "Assets": {
                    "units": {
                        "USD": [
                            {"end": "2023-02-28", "val": 5000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2023-04-15", "accn": "0000999001-23-000001"},
                            {"end": "2024-02-29", "val": 5500, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2024-04-15", "accn": "0000999001-24-000001"}
                        ]
                    }
                }
            }
        }
    })).unwrap();
    let sl = parse_sec_company_facts("0000999001", &leap_payload).unwrap();
    let rev_pcts: Vec<&str> = sl
        .growth
        .iter()
        .filter_map(|g| g.growth_pct.as_deref())
        .collect();
    assert_eq!(rev_pcts, vec!["25.00", "20.00"]);
    // Point-in-time assets MUST be split from annual flow growth!
    assert!(sl.growth.iter().all(|g| g.metric != "total_assets"));
    assert_eq!(sl.snapshot_changes.len(), 1);
    assert_eq!(sl.snapshot_changes[0].metric, "total_assets");
    assert_eq!(sl.snapshot_changes[0].growth_pct.as_deref(), Some("10.00"));
    assert_eq!(
        sl.snapshot_changes[0].comparison_kind.as_deref(),
        Some("point_in_time_instant")
    );

    // 2. Adjacent 52/53-week retail fiscal periods (371d -> 364d -> 371d).
    let retail_payload = rev_payload(
        vec![
            json!({"start": "2022-09-25", "end": "2023-09-30", "val": 200, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2023-11-10", "accn": "0000999001-23-000001"}),
            json!({"start": "2023-10-01", "end": "2024-09-28", "val": 220, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2024-11-10", "accn": "0000999001-24-000001"}),
            json!({"start": "2024-09-29", "end": "2025-10-04", "val": 264, "form": "10-K", "fp": "FY", "fy": 2025, "filed": "2025-11-10", "accn": "0000999001-25-000001"}),
        ],
        999001,
    );
    let sr = parse_sec_company_facts("0000999001", &retail_payload).unwrap();
    let rpcts: Vec<&str> = sr
        .growth
        .iter()
        .filter_map(|g| g.growth_pct.as_deref())
        .collect();
    assert_eq!(rpcts, vec!["10.00", "20.00"]);

    // 3. Missing intervening year vs disputed intervening year (never bridge disputed year!).
    let missing_yr = parse_sec_company_facts(
        "0000999001",
        &rev_payload(
            vec![annual_row(2022, json!(100)), annual_row(2024, json!(150))],
            999001,
        ),
    )
    .unwrap();
    assert_eq!(missing_yr.growth.len(), 1);
    assert!(missing_yr.growth[0].growth_pct.is_none());
    assert_eq!(
        missing_yr.growth[0].status.as_deref(),
        Some("missing_period")
    );
    assert_eq!(
        missing_yr.growth[0].withheld_reason.as_deref(),
        Some("missing_intervening_period")
    );

    let mut d2023_b = annual_row(2023, json!(999));
    d2023_b["accn"] = json!("0000999001-24-000002");
    let bridged = parse_sec_company_facts(
        "0000999001",
        &rev_payload(
            vec![
                annual_row(2022, json!(100)),
                annual_row(2023, json!(110)),
                d2023_b,
                annual_row(2024, json!(150)),
            ],
            999001,
        ),
    )
    .unwrap();
    assert_eq!(bridged.disputed_facts.len(), 1);
    assert_eq!(bridged.growth.len(), 1);
    assert!(bridged.growth[0].growth_pct.is_none());
    assert_eq!(
        bridged.growth[0].withheld_reason.as_deref(),
        Some("intervening_disputed_period")
    );

    // 4. Same-day 10-K/A amendment beats same-day 10-K, and corroborating equal-rank duplicates
    //    are distinguished from superseded filings (across all 6 permutations).
    let base_10k = annual_row(2024, json!(100));
    let mut amend_a = annual_row(2024, json!(140));
    amend_a["form"] = json!("10-K/A");
    amend_a["accn"] = json!("0000999001-25-000002");
    let mut amend_b = annual_row(2024, json!("140.00"));
    amend_b["form"] = json!("10-K/A");
    amend_b["accn"] = json!("0000999001-25-000003");

    let perms = [
        vec![base_10k.clone(), amend_a.clone(), amend_b.clone()],
        vec![base_10k.clone(), amend_b.clone(), amend_a.clone()],
        vec![amend_a.clone(), base_10k.clone(), amend_b.clone()],
        vec![amend_a.clone(), amend_b.clone(), base_10k.clone()],
        vec![amend_b.clone(), base_10k.clone(), amend_a.clone()],
        vec![amend_b, amend_a, base_10k],
    ];
    let baseline =
        parse_sec_company_facts("0000999001", &rev_payload(perms[0].clone(), 999001)).unwrap();
    assert_eq!(baseline.facts.len(), 1);
    assert_eq!(baseline.facts[0].value, "140");
    assert!(baseline.facts[0].is_amendment);
    assert_eq!(
        baseline.facts[0].superseded_accessions,
        vec!["0000999001-25-000001"]
    );
    assert_eq!(
        baseline.facts[0].corroborating_accessions,
        vec!["0000999001-25-000003"]
    );
    for p in &perms[1..] {
        let got = parse_sec_company_facts("0000999001", &rev_payload(p.clone(), 999001)).unwrap();
        assert_eq!(baseline, got);
    }

    // 5. Incompatible concept semantics across consecutive years withhold YoY.
    let mixed_concepts = serde_json::to_vec(&json!({
        "cik": 999001,
        "entityName": "SYNTHETIC ACME HOLDINGS INC",
        "facts": {
            "us-gaap": {
                "RevenueFromContractWithCustomerExcludingAssessedTax": {
                    "units": { "USD": [annual_row(2023, json!(100))] }
                },
                "RevenueFromContractWithCustomerIncludingAssessedTax": {
                    "units": { "USD": [annual_row(2024, json!(120))] }
                }
            }
        }
    }))
    .unwrap();
    let sm = parse_sec_company_facts("0000999001", &mixed_concepts).unwrap();
    assert_eq!(sm.facts.len(), 2);
    assert_eq!(sm.growth.len(), 1);
    assert!(sm.growth[0].growth_pct.is_none());
    assert_eq!(
        sm.growth[0].withheld_reason.as_deref(),
        Some("incompatible_concepts")
    );
}

#[tokio::test]
async fn dashboard_report_shows_paused_notice_for_completed_row_and_sec_filer_heading() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let mut cfg = AppConfig::default_with_data_dir(state_dir.clone());
    cfg.max_requests = Some(1);
    let store = Store::open(&cfg.data_dir).unwrap();
    let transport = Arc::new(ReplayTransport::from_file(&demo_replay()).unwrap());
    let sched = Scheduler::new(cfg.clone(), store.clone(), shared_system_clock(), transport);

    let csv_path = tmp.path().join("paused_sec.csv");
    fs::write(
        &csv_path,
        "row_id,CIK,LEI,Company,Country\nsec,0000999001,,,US\nlei,,549300DEMO0000000001,,GB\nreview,,,Northstar Labs,GB\n",
    )
    .unwrap();
    let run = run_enrich_new(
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
    assert_eq!(run.status, "paused");

    let mut dash_cfg = AppConfig::default_with_data_dir(state_dir);
    dash_cfg.offline = true;
    let dstate = Arc::new(DashboardState {
        config: dash_cfg,
        store,
        clock: shared_system_clock(),
        replay_path: Some(demo_replay()),
        token: "tok123".to_string(),
        port: 49998,
    });
    let mut auth = HashMap::new();
    auth.insert("host".into(), "127.0.0.1:49998".into());
    auth.insert("x-intel-token".into(), "tok123".into());

    // Row 1 is DONE (SEC-only) inside a PAUSED run: must show paused notice, verified counts, AND SEC filer name heading!
    let r1 = handle_http_request_for_test(
        dstate.clone(),
        "GET",
        &format!("/api/runs/{}/report?row_index=1", run.run_id),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r1.status, 200);
    let h1 = String::from_utf8(r1.body).unwrap();
    let vis1 = strip_html_tags(&h1);
    assert!(
        vis1.to_ascii_lowercase().contains("paused"),
        "dashboard completed row in paused run must show paused notice: {vis1}"
    );
    assert!(vis1.contains("1/3 rows completed"));
    assert!(h1.contains("<h1>SYNTHETIC ACME HOLDINGS INC</h1>"));
    assert!(vis1.contains("SEC filer name"));
    assert!(
        !h1.contains("Accepted company (legal name unavailable)"),
        "SEC filer name should replace generic unavailable heading"
    );

    // Row 2 is DEFERRED/PENDING: must remain redacted and not leak LEI!
    let r2 = handle_http_request_for_test(
        dstate,
        "GET",
        &format!("/api/runs/{}/report?row_index=2", run.run_id),
        auth,
        vec![],
    )
    .await;
    assert_eq!(r2.status, 200);
    let h2 = String::from_utf8(r2.body).unwrap();
    assert!(h2.contains("PAUSED / INCOMPLETE SNAPSHOT"));
    assert!(!h2.contains("549300DEMO0000000001"));
}

#[test]
fn report_combined_cik_and_lei_selectors_repeatability_escaping_and_atomic_failures() {
    let tmp = TempDir::new().unwrap();
    let sender_db = tmp.path().join("sender_state");
    let recipient_db = tmp.path().join("recipient_state");

    // Synthetic replay where ONE entity has BOTH supported CIK 0000999001 and LEI 549300DEMO0000000001
    // explicitly linked via shared authoritative register ID US-SEC:0000999001.
    let mut replay: Value =
        serde_json::from_str(&fs::read_to_string(demo_replay()).unwrap()).unwrap();
    replay["responses"]["https://data.sec.gov/submissions/CIK0000999001.json"]["body"]["name"] =
        json!("Meridian Cloud Systems Ltd");
    let gleif_ent = &mut replay["responses"]["https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001"]
        ["body"]["data"]["attributes"]["entity"];
    gleif_ent["registeredAt"] = json!({"id": "US-SEC"});
    gleif_ent["registeredAs"] = json!("0000999001");
    gleif_ent["jurisdiction"] = json!("US-DE");
    gleif_ent["legalAddress"]["country"] = json!("US");
    gleif_ent["headquartersAddress"]["country"] = json!("US");
    let dual_replay = tmp.path().join("dual_replay.json");
    fs::write(&dual_replay, serde_json::to_vec_pretty(&replay).unwrap()).unwrap();

    let inp = tmp.path().join("dual.csv");
    fs::write(
        &inp,
        "row_id,CIK,LEI,Company,Country\ndual,0000999001,549300DEMO0000000001,Meridian Cloud Systems Ltd,US\nreview,,,Northstar Labs,GB\nreview_rej,,,Northstar Labs,GB\n",
    )
    .unwrap();
    let out_csv = tmp.path().join("dual_out.csv");
    let out_man = tmp.path().join("dual_out.manifest.json");
    let out_zip = tmp.path().join("dual_out.zip");

    let en = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            sender_db.to_str().unwrap(),
            "--replay",
            dual_replay.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            inp.to_str().unwrap(),
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(matches!(en.status.code(), Some(0 | 2)));
    let en_v: Value = serde_json::from_slice(&en.stdout).unwrap();
    let run_id = en_v["run_id"].as_str().unwrap().to_string();

    let pk = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "bundle",
            "pack",
            out_man.to_str().unwrap(),
            "--output",
            out_zip.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(pk.status.code(), Some(0));

    let man_hash_before = sha256_file(&out_man);
    let zip_hash_before = sha256_file(&out_zip);

    // Supplemental fixtures with XSS payload inside entityName, bad accession, and exception reason.
    let cf_path = tmp.path().join("acme_cf.json");
    let mut bad_acc = annual_row(2024, json!(120));
    bad_acc["accn"] = json!("<img src=x onerror=alert(1)>");
    let cf_json = json!({
        "cik": 999001,
        "entityName": "Meridian <script>alert(9)</script> Ltd",
        "facts": {
            "us-gaap": {
                "Revenues": {
                    "units": {
                        "USD": [annual_row(2023, json!(100)), bad_acc]
                    }
                },
                "Assets": {
                    "units": {
                        "USD": [
                            {"end": "2023-12-31", "val": 500, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                            {"end": "2024-12-31", "val": 550, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-15", "accn": "0000999001-25-000001"}
                        ]
                    }
                }
            }
        }
    });
    fs::write(&cf_path, serde_json::to_vec(&cf_json).unwrap()).unwrap();

    let lei = "549300DEMO0000000001";
    let par_cur = "549300TEST0000000002";
    let par_old = "549300TEST0000000003";
    let unrelated = "549300UNREL000000099";
    let rel_cur = tmp.path().join("rel_cur.csv");
    fs::write(
        &rel_cur,
        format!(
            "child_lei,parent_lei,relationship_type,relationship_status\n\
             {lei},{par_cur},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n\
             {unrelated},549300OTHER000000088,IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n"
        ),
    )
    .unwrap();
    let rel_old = tmp.path().join("rel_old.csv");
    fs::write(
        &rel_old,
        format!(
            "child_lei,parent_lei,relationship_type,relationship_status\n\
             {lei},{par_old},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n"
        ),
    )
    .unwrap();
    let exc_cur = tmp.path().join("exc_cur.csv");
    fs::write(
        &exc_cur,
        format!(
            "LEI,Exception.Category,Exception.Reason\n\
             {lei},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC\n\
             {unrelated},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NATURAL_PERSONS\n"
        ),
    )
    .unwrap();
    let exc_old = tmp.path().join("exc_old.csv");
    fs::write(
        &exc_old,
        format!(
            "LEI,Exception.Category,Exception.Reason\n\
             {lei},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NO_KNOWN_PERSON\n"
        ),
    )
    .unwrap();

    // 1. Combined report using --row-key on ZIP with ALL 5 supplemental roles!
    let rk = encode_row_key("dual");
    let comb_a = tmp.path().join("combined_a.html");
    let comb_b = tmp.path().join("combined_b.html");
    for (out_path, selector_args) in [
        (&comb_a, vec!["--row-key", rk.as_str()]),
        (&comb_b, vec!["--row-index", "1"]),
    ] {
        let mut cmd = cargo_bin_cmd!("intel");
        cmd.args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            out_zip.to_str().unwrap(),
        ]);
        cmd.args(&selector_args);
        cmd.args([
            "--output",
            out_path.to_str().unwrap(),
            "--companyfacts",
            cf_path.to_str().unwrap(),
            "--relationships",
            rel_cur.to_str().unwrap(),
            "--exceptions",
            exc_cur.to_str().unwrap(),
            "--compare-relationships",
            rel_old.to_str().unwrap(),
            "--compare-exceptions",
            exc_old.to_str().unwrap(),
        ]);
        let r = cmd.output().unwrap();
        assert_eq!(
            r.status.code(),
            Some(0),
            "combined report failed: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        let rv: Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(rv["complete"], true);
        let supps = rv["supplements"].as_object().unwrap();
        assert_eq!(supps.len(), 5);
        for (k, p) in [
            ("companyfacts", &cf_path),
            ("relationships", &rel_cur),
            ("exceptions", &exc_cur),
            ("compare_relationships", &rel_old),
            ("compare_exceptions", &exc_old),
        ] {
            assert_eq!(supps[k]["sha256"].as_str().unwrap(), sha256_file(p));
            assert_eq!(
                supps[k]["filename"].as_str().unwrap(),
                p.file_name().unwrap().to_str().unwrap()
            );
            assert!(
                !supps[k]["filename"]
                    .as_str()
                    .unwrap()
                    .contains(tmp.path().to_str().unwrap())
            );
        }
    }

    // Repeatability: both runs produce byte-identical HTML!
    let html_a = fs::read_to_string(&comb_a).unwrap();
    let html_b = fs::read_to_string(&comb_b).unwrap();
    assert_eq!(html_a, html_b, "reports must be byte-identical across runs");

    // Verify visible HTML content, XSS escaping, absence of external resources & unrelated entities.
    let vis = strip_html_tags(&html_a);
    assert!(vis.contains("20.00%"));
    assert!(vis.contains("10.00%")); // point-in-time assets split cleanly
    assert!(vis.contains("Point-in-Time Balance Sheet"));
    assert!(vis.contains(par_cur) && vis.contains(par_old));
    assert!(vis.to_ascii_lowercase().contains("changed"));
    assert!(vis.contains("NON_PUBLIC"));
    assert!(
        !html_a.contains(unrelated),
        "unrelated entity leaked into report"
    );
    assert!(
        !html_a.contains("549300OTHER000000088"),
        "unrelated parent leaked into report"
    );
    assert!(
        !html_a.contains("NATURAL_PERSONS"),
        "unrelated entity exception leaked into report"
    );
    assert!(
        !html_a.contains("<script>"),
        "raw script tag must be escaped"
    );
    assert!(
        !html_a.contains("<img src=x"),
        "raw img XSS in accn must be escaped"
    );
    assert!(
        !html_a.contains("https://fonts.") && !html_a.contains("<link "),
        "zero external resources permitted"
    );
    assert!(
        !html_a.contains(tmp.path().to_str().unwrap()),
        "private absolute paths must not leak into HTML"
    );

    // 2. Multiple requested supplements with ONE invalid source -> exit 3, zero output, zero temp residue.
    let bad_rel = tmp.path().join("bad_rel.csv");
    fs::write(&bad_rel, "wrong_col_a,wrong_col_b\n1,2\n").unwrap();
    let fail_dir = tmp.path().join("atomic_fail");
    fs::create_dir_all(&fail_dir).unwrap();
    let fail_out = fail_dir.join("never.html");
    let f_out = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            out_man.to_str().unwrap(),
            "--row-id",
            "dual",
            "--output",
            fail_out.to_str().unwrap(),
            "--companyfacts",
            cf_path.to_str().unwrap(),
            "--relationships",
            bad_rel.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(f_out.status.code(), Some(3));
    assert!(!fail_out.exists());
    assert_eq!(
        fs::read_dir(&fail_dir).unwrap().count(),
        0,
        "no leftover temp files on failure"
    );

    // 3. Orphan --compare-exceptions without --compare-relationships -> exit 3.
    let orphan_ce = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "report",
            out_man.to_str().unwrap(),
            "--row-id",
            "dual",
            "--output",
            fail_out.to_str().unwrap(),
            "--relationships",
            rel_cur.to_str().unwrap(),
            "--compare-exceptions",
            exc_old.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(orphan_ce.status.code(), Some(3));
    assert!(!fail_out.exists());

    // 4. Valid snapshot with NO scoped records for entity yields unknown (never claims independence).
    let empty_rel = tmp.path().join("no_match_rel.csv");
    fs::write(
        &empty_rel,
        format!("child_lei,parent_lei,relationship_type,relationship_status\n{unrelated},{par_cur},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n"),
    )
    .unwrap();
    let unk_out = tmp.path().join("unknown_parent.html");
    let u_cmd = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            out_zip.to_str().unwrap(),
            "--row-id",
            "dual",
            "--output",
            unk_out.to_str().unwrap(),
            "--relationships",
            empty_rel.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(u_cmd.status.code(), Some(0));
    let u_html = fs::read_to_string(&unk_out).unwrap();
    let u_vis = strip_html_tags(&u_html).to_ascii_lowercase();
    assert!(u_vis.contains("unknown") && u_vis.contains("does not establish independence"));
    assert!(!u_html.contains(unrelated));

    // 5. Genuine manual selection (UserSelected) allows supplements & keeps manual label visible;
    //    REJECT decision (Unresolved) rejects supplements with exit 3!
    let queue_csv = tmp.path().join("queue.csv");
    let q_exp = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            sender_db.to_str().unwrap(),
            "--offline",
            "review",
            &run_id,
            "--export",
            queue_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(q_exp.status.code(), Some(0));
    let mut rdr = csv::Reader::from_path(&queue_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let fp_i = hdrs
        .iter()
        .position(|h| h == "candidate_set_fingerprint")
        .unwrap();
    let c1_i = hdrs.iter().position(|h| h == "candidate_id").unwrap();
    let sc_i = hdrs.iter().position(|h| h == "candidate_scope").unwrap();
    let mut fp = String::new();
    let mut cand1_id = String::new();
    for rec_res in rdr.records() {
        let qrow = rec_res.unwrap();
        if qrow
            .get(sc_i)
            .unwrap_or("")
            .contains("549300NORTH000000001")
        {
            fp = qrow.get(fp_i).unwrap().to_string();
            cand1_id = qrow.get(c1_i).unwrap().to_string();
            break;
        }
    }
    assert!(
        !cand1_id.is_empty(),
        "expected Northstar candidate 1 in queue"
    );

    // Apply manual selection of candidate 1 (Northstar Labs Ltd, LEI 549300NORTH000000001).
    let dec_sel = tmp.path().join("dec_sel.csv");
    fs::write(
        &dec_sel,
        format!("run_id,row_id,candidate_set_fingerprint,candidate_id,action,note\n{run_id},review,{fp},{cand1_id},SELECT,Verified by analyst\n"),
    )
    .unwrap();
    let man_csv = tmp.path().join("manual_out.csv");
    let man_manifest = tmp.path().join("manual_out.manifest.json");
    let ap1 = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            sender_db.to_str().unwrap(),
            "--offline",
            "review",
            &run_id,
            "--apply",
            dec_sel.to_str().unwrap(),
            "--output",
            man_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ap1.status.code(), Some(0));

    let north_lei = "549300NORTH000000001";
    let north_rel = tmp.path().join("north_rel.csv");
    fs::write(
        &north_rel,
        format!("child_lei,parent_lei,relationship_type,relationship_status\n{north_lei},{par_cur},IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n"),
    )
    .unwrap();
    let man_html = tmp.path().join("manual_report.html");
    let mrep = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            man_manifest.to_str().unwrap(),
            "--row-id",
            "review",
            "--output",
            man_html.to_str().unwrap(),
            "--relationships",
            north_rel.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(mrep.status.code(), Some(0));
    let mhtml = fs::read_to_string(&man_html).unwrap();
    assert!(mhtml.contains("USER SELECTED"));
    assert!(mhtml.contains("Manually selected"));
    assert!(mhtml.contains(par_cur));

    // Now apply REJECT on review_rej -> Unresolved -> supplements MUST be rejected with exit 3!
    let dec_rej = tmp.path().join("dec_rej.csv");
    fs::write(
        &dec_rej,
        format!("run_id,row_id,candidate_set_fingerprint,candidate_id,action,note\n{run_id},review_rej,{fp},{cand1_id},REJECT,Not a match\n"),
    )
    .unwrap();
    let rej_csv = tmp.path().join("rejected_out.csv");
    let rej_manifest = tmp.path().join("rejected_out.manifest.json");
    let ap2 = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            sender_db.to_str().unwrap(),
            "--offline",
            "review",
            &run_id,
            "--apply",
            dec_rej.to_str().unwrap(),
            "--output",
            rej_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ap2.status.code(), Some(0));

    let rej_html = tmp.path().join("rejected_report.html");
    let rrep = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            rej_manifest.to_str().unwrap(),
            "--row-id",
            "review_rej",
            "--output",
            rej_html.to_str().unwrap(),
            "--relationships",
            north_rel.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rrep.status.code(), Some(3));
    assert!(!rej_html.exists());

    // 6. Subsidiary row (manually selected Northstar with LEI only, NO accepted CIK) + parent's
    //    companyfacts MUST be rejected with exit 3 — never silently attach a parent's business facts!
    let sub_parent_html = tmp.path().join("sub_parent.html");
    let sp_cmd = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "report",
            man_manifest.to_str().unwrap(),
            "--row-id",
            "review",
            "--output",
            sub_parent_html.to_str().unwrap(),
            "--relationships",
            north_rel.to_str().unwrap(),
            "--companyfacts",
            cf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sp_cmd.status.code(), Some(3));
    assert!(!sub_parent_html.exists());

    // 7. Output path aliasing an input file is rejected cleanly without modifying input.
    let alias_cmd = cargo_bin_cmd!("intel")
        .args([
            "--data-dir",
            recipient_db.to_str().unwrap(),
            "--offline",
            "report",
            out_zip.to_str().unwrap(),
            "--row-id",
            "dual",
            "--output",
            cf_path.to_str().unwrap(),
            "--companyfacts",
            cf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(alias_cmd.status.code(), Some(3));

    // Source archive & manifest unchanged byte-for-byte, and ZERO recipient DB created!
    assert_eq!(sha256_file(&out_man), man_hash_before);
    assert_eq!(sha256_file(&out_zip), zip_hash_before);
    assert!(!recipient_db.join("intel.db").exists());
}
