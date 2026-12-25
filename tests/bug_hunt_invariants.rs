use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const LEI_M: &str = "549300DEMO0000000001";
const CIK_ACME: &str = "0000999001";

fn demo_replay() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

fn run_json(data_dir: &Path, args: &[&str], replay: Option<&Path>, expected: &[i32]) -> Value {
    let mut cmd = cargo_bin_cmd!("intel");
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--format")
        .arg("json");
    if let Some(rp) = replay {
        cmd.arg("--replay").arg(rp);
    } else {
        cmd.arg("--offline");
    }
    cmd.args(args);
    let out = cmd.output().expect("run intel");
    let code = out.status.code().unwrap_or(-1);
    assert!(
        expected.contains(&code),
        "unexpected exit {code} for {args:?}\nstderr={}\nstdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("bad JSON ({e}): {}", String::from_utf8_lossy(&out.stdout)))
}

fn det_shuffle<T>(items: &mut [T], mut seed: u64) {
    for i in (1..items.len()).rev() {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = (seed as usize) % (i + 1);
        items.swap(i, j);
    }
}

#[test]
fn shuffle_invariant_seeds_7_29_101_produce_zero_diff_changes() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let rp = demo_replay();

    let base_rows = vec![
        format!("id-alpha,{LEI_M},meridian-cloud.example,"),
        format!("id-beta,,,{CIK_ACME}"),
        "id-gamma,,,0000999002".to_string(),
        "id-delta,,missing.example,".to_string(),
    ];

    let mut run_ids = Vec::new();
    let mut maps: Vec<BTreeMap<String, (String, String)>> = Vec::new();

    for seed in [7u64, 29, 101] {
        let mut rows = base_rows.clone();
        det_shuffle(&mut rows, seed);
        let inp = tmp.path().join(format!("shuf_{seed}.csv"));
        let out_csv = tmp.path().join(format!("shuf_{seed}.csv.out.csv"));
        let mut body = String::from("row_id,LEI,Website,CIK\n");
        for r in &rows {
            body.push_str(r);
            body.push('\n');
        }
        fs::write(&inp, body).unwrap();
        let res = run_json(
            &db,
            &[
                "enrich",
                inp.to_str().unwrap(),
                "--output",
                out_csv.to_str().unwrap(),
            ],
            Some(&rp),
            &[0, 2],
        );
        run_ids.push(res["run_id"].as_str().unwrap().to_string());

        let mut rdr = csv::Reader::from_path(&out_csv).unwrap();
        let hdrs = rdr.headers().unwrap().clone();
        let rk_i = hdrs.iter().position(|h| h == "ci_row_key").unwrap();
        let st_i = hdrs.iter().position(|h| h == "ci_identity_state").unwrap();
        let ln_i = hdrs.iter().position(|h| h == "ci_legal_name").unwrap();
        let mut map = BTreeMap::new();
        for (idx, rec) in rdr.records().enumerate() {
            let r = rec.unwrap();
            let expected_id = rows[idx].split(',').next().unwrap();
            assert_eq!(
                company_intel::security::decode_row_key(r.get(rk_i).unwrap()).unwrap(),
                expected_id
            );
            map.insert(
                r.get(rk_i).unwrap().to_string(),
                (
                    r.get(st_i).unwrap().to_string(),
                    r.get(ln_i).unwrap().to_string(),
                ),
            );
        }
        maps.push(map);
    }

    assert_eq!(maps[0], maps[1]);
    assert_eq!(maps[0], maps[2]);

    // Zero changes across shuffled runs + legitimate 0-byte changes.jsonl export!
    let zero_out = tmp.path().join("zero_changes.jsonl");
    let d = run_json(
        &db,
        &[
            "runs",
            "diff",
            &run_ids[0],
            &run_ids[1],
            "--changes-out",
            zero_out.to_str().unwrap(),
        ],
        None,
        &[0],
    );
    assert_eq!(d["counts"]["unchanged"], 4, "{d}");
    assert_eq!(d["counts"]["needs_attention"], 0, "{d}");
    assert_eq!(d["changes_written"], 0);
    assert_eq!(fs::read(&zero_out).unwrap().len(), 0);
}

#[test]
fn unicode_spaces_path_roundtrip_and_projection_consistency() {
    let tmp = TempDir::new().unwrap();
    let spaced = tmp.path().join("dir with spaces café");
    fs::create_dir_all(&spaced).unwrap();
    let db = spaced.join("db state");
    let recipient = spaced.join("recipient box");
    let rp = demo_replay();

    let inp = spaced.join("in file.csv");
    fs::write(
        &inp,
        format!("row_id,LEI,Website\nrow one,{LEI_M},meridian-cloud.example\n"),
    )
    .unwrap();
    let out_csv = spaced.join("out file.csv");
    let man = spaced.join("out file.manifest.json");
    let zip = spaced.join("pack file.zip");
    let html = spaced.join("report file.html");

    let res = run_json(
        &db,
        &[
            "enrich",
            inp.to_str().unwrap(),
            "--output",
            out_csv.to_str().unwrap(),
        ],
        Some(&rp),
        &[0, 2],
    );
    let rid = res["run_id"].as_str().unwrap();

    // CSV legal_name == local explain == bundle explain == HTML report!
    let mut rdr = csv::Reader::from_path(&out_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let ln_i = hdrs.iter().position(|h| h == "ci_legal_name").unwrap();
    let csv_name = rdr
        .records()
        .next()
        .unwrap()
        .unwrap()
        .get(ln_i)
        .unwrap()
        .to_string();
    assert!(!csv_name.is_empty());

    let local_exp = run_json(
        &db,
        &[
            "explain",
            rid,
            "--row-id",
            "row one",
            "--field",
            "legal_name",
        ],
        None,
        &[0],
    );
    assert_eq!(
        local_exp["selected_value"].as_str(),
        Some(csv_name.as_str())
    );

    run_json(
        &recipient,
        &[
            "bundle",
            "pack",
            man.to_str().unwrap(),
            "--output",
            zip.to_str().unwrap(),
        ],
        None,
        &[0],
    );
    let bundle_exp = run_json(
        &recipient,
        &[
            "bundle",
            "explain",
            zip.to_str().unwrap(),
            "--row-id",
            "row one",
            "--field",
            "legal_name",
        ],
        None,
        &[0],
    );
    assert_eq!(
        bundle_exp["selected_value"].as_str(),
        Some(csv_name.as_str())
    );

    run_json(
        &recipient,
        &[
            "report",
            zip.to_str().unwrap(),
            "--row-id",
            "row one",
            "--output",
            html.to_str().unwrap(),
        ],
        None,
        &[0],
    );
    assert!(fs::read_to_string(&html).unwrap().contains(&csv_name));
    assert!(!recipient.join("intel.db").exists());
}

#[test]
fn cli_watch_end_to_end_jsonl_workflow() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let rp = demo_replay();

    let inp = tmp.path().join("w.csv");
    fs::write(
        &inp,
        format!("row_id,LEI,Website\nw1,{LEI_M},meridian-cloud.example\n"),
    )
    .unwrap();
    let r1 = run_json(&db, &["enrich", inp.to_str().unwrap()], Some(&rp), &[0, 2]);
    let rid1 = r1["run_id"].as_str().unwrap();

    run_json(&db, &["watch", "create", "accounts"], None, &[0]);
    run_json(
        &db,
        &[
            "watch", "add", "accounts", "--run-id", rid1, "--row-id", "w1",
        ],
        None,
        &[0],
    );
    let chk = run_json(
        &db,
        &["watch", "check", "accounts", "--run-id", rid1],
        None,
        &[0],
    );
    assert_eq!(chk["checked_entries"], 1);
    assert_eq!(chk["new_alerts"].as_array().unwrap().len(), 0);
    let shown = run_json(&db, &["watch", "show", "accounts"], None, &[0]);
    assert_eq!(shown["name"], "accounts");
}

#[test]
fn bug_hunt_security_config_normalize_and_parser_regressions() {
    use company_intel::config::{AppConfig, is_valid_sec_user_agent, parse_byte_size};
    use company_intel::financials::parse_form_d_csv;
    use company_intel::model::{
        DiscoveredJobBoard, JobBoardLinkSource, JobBoardProvider, SiteEntityRelation,
    };
    use company_intel::normalize::{normalize_name_for_retrieval, token_similarity};
    use company_intel::scheduler::parse_retry_after;
    use company_intel::security::{csv_formula_safe, safe_archive_join, validate_ip};
    use company_intel::sources::sirene::parse_sirene_legal_units_reader;
    use company_intel::sources::site::{merge_discovered_board, parse_ats_url};
    use std::io::Cursor;
    use std::net::IpAddr;

    // 1. Multi-token "Limited Liability Company" suffix normalization.
    assert_eq!(
        normalize_name_for_retrieval("Acme Limited Liability Company"),
        "acme"
    );
    assert_eq!(
        normalize_name_for_retrieval("Limited Liability Company"),
        "limited liability company"
    );
    assert!(
        (token_similarity("Acme Limited Liability Company", "Acme LLC") - 1.0).abs() < f64::EPSILON
    );

    // 2. Expanded SSRF IP blocklist (IPv4 0.0.0.0/8, embedded-IPv4 IPv6, transition/site-local).
    for ip_str in [
        "0.0.0.1",
        "192.0.0.1",
        "192.88.99.1",
        "::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "2002:7f00:0001::",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "fec0::1",
        "100::1",
        "3fff::1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(validate_ip(ip).is_err(), "expected {ip_str} to be blocked");
    }

    // 3. Archive traversal with backslashes/NUL & CSV formula injection with leading whitespace/newlines.
    let tmp = TempDir::new().unwrap();
    assert!(safe_archive_join(tmp.path(), "..\\..\\evil").is_err());
    assert!(safe_archive_join(tmp.path(), "foo\0bar").is_err());
    assert!(csv_formula_safe(" =1+1").starts_with('\''));
    assert!(csv_formula_safe("\n+1").starts_with('\''));
    assert!(csv_formula_safe("\u{FEFF}@SUM(1,2)").starts_with('\''));
    assert_eq!(csv_formula_safe("Meridian Ltd"), "Meridian Ltd");

    // 4. Config validation: control chars / non-ASCII UA, NaN RPS, u64 overflow byte size.
    assert!(!is_valid_sec_user_agent("MyApp\nalice@corp.io"));
    assert!(!is_valid_sec_user_agent("MüllerResearch alice@corp.io"));
    assert!(parse_byte_size("999999999999TiB").is_err());
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg.sec_max_rps = f64::NAN;
    assert!(cfg.validate().is_err());

    // 5. Retry-After cap prevents chrono overflow panic.
    let now = chrono::Utc::now();
    assert_eq!(parse_retry_after("99999999999999999", now), Some(86_400));

    // 6. ATS URL parsing: Greenhouse embed `?for=`, reject ftp:// and encoded traversal tokens.
    let emb = parse_ats_url(
        "https://boards.greenhouse.io/embed/job_board?for=acme",
        "https://acme.example/careers",
    )
    .expect("should parse greenhouse embed");
    assert_eq!(emb.board_token, "acme");
    assert!(parse_ats_url("ftp://boards.greenhouse.io/acme", "input").is_none());
    assert!(parse_ats_url("https://boards.greenhouse.io/acme%2F..%2Fadmin", "input").is_none());

    // 7. merge_discovered_board preserves attribution_entity_name when upgrading LegalImprint -> Operator.
    let mut boards = Vec::new();
    let make_b = |rel, entity_name: Option<&str>| DiscoveredJobBoard {
        provider: JobBoardProvider::Greenhouse,
        board_token: "other".into(),
        source_url: "https://boards.greenhouse.io/other".into(),
        discovered_on: "https://acme.example/".into(),
        link_source: JobBoardLinkSource::FirstPartySite,
        link_sources: vec![JobBoardLinkSource::FirstPartySite],
        attribution: rel,
        attribution_reason: None,
        attribution_entity_name: entity_name.map(str::to_string),
        anchor_text: None,
        section_heading: None,
        block_ref: None,
        context_excerpt: None,
        requested_page_url: None,
    };
    merge_discovered_board(
        &mut boards,
        make_b(SiteEntityRelation::LegalImprint, Some("Other Corp Ltd")),
    );
    merge_discovered_board(&mut boards, make_b(SiteEntityRelation::Operator, None));
    assert_eq!(
        boards[0].attribution_entity_name.as_deref(),
        Some("Other Corp Ltd")
    );

    // 8. UTF-8 BOM accepted in Sirene & Form D parsers; conflicting initial D->D kept separate.
    let sirene_bom = b"\xEF\xBB\xBFsiren,denominationUniteLegale,statutDiffusionUniteLegale\n552032534,SYNTHETIC TEST SAS,O\n";
    let sres = parse_sirene_legal_units_reader(Cursor::new(sirene_bom), None, None).unwrap();
    assert_eq!(sres.records.len(), 1);

    let form_d_bom = concat!(
        "\u{FEFF}CIK,ENTITYNAME,SUBMISSIONTYPE,FILING_DATE,ACCESSIONNUMBER,PREVIOUSACCESSIONNUMBER,TOTALOFFERINGAMOUNT,TOTALAMOUNTSOLD\n",
        "0000999001,Acme Inc,D,2026-01-01,0001,,1000,500\n",
        "0000999001,Acme Inc,D,2026-02-01,0002,0001,2000,900\n"
    );
    let offerings = parse_form_d_csv(form_d_bom.as_bytes()).unwrap();
    assert_eq!(offerings.len(), 2);
}

#[test]
fn bug_hunt_store_isolation_cooldown_and_cache_validator_regressions() {
    use company_intel::store::Store;
    use company_intel::store::datasets::SecTickerRow;

    let store = Store::open_in_memory().unwrap();
    let now = chrono::Utc::now();

    // 1. Concurrent record_success must not wipe an active 429 cooldown.
    store.ensure_provider("gleif", 2.0, 4.0).unwrap();
    let cd = store
        .record_failure("gleif", now, true, 120, "HTTP 429")
        .unwrap();
    store
        .record_success("gleif", now + chrono::Duration::seconds(1), false, None)
        .unwrap();
    let st = store.get_provider_state("gleif").unwrap().unwrap();
    assert_eq!(st.cooldown_until, Some(cd));

    // 2. cache_put_ns clears stale ETag / Last-Modified when replaced by 404 without validators.
    store
        .cache_put_ns(
            "k1",
            "live",
            false,
            "gleif",
            "https://example.invalid/a",
            200,
            false,
            Some("application/json"),
            Some("\"v1\""),
            Some("Mon, 01 Jan 2026 00:00:00 GMT"),
            b"{}",
            now,
            60,
        )
        .unwrap();
    store
        .cache_put_ns(
            "k1",
            "live",
            false,
            "gleif",
            "https://example.invalid/a",
            404,
            true,
            None,
            None,
            None,
            b"",
            now,
            60,
        )
        .unwrap();
    let entry = store.cache_get("k1", now).unwrap().unwrap();
    assert_eq!(entry.status_code, 404);
    assert!(entry.etag.is_none());
    assert!(entry.last_modified.is_none());

    // 3. activate_sec_tickers_ns enforces namespace isolation and rejects invalid namespaces.
    let row = SecTickerRow {
        dataset_version: "v1".into(),
        cik: "999001".into(),
        ticker: "ACME".into(),
        name: "Acme Inc".into(),
        exchange: Some("NASDAQ".into()),
    };
    assert!(
        store
            .activate_sec_tickers_ns(
                "v1",
                "bogus",
                "test",
                "file://t",
                &now.to_rfc3339(),
                None,
                None,
                10,
                std::slice::from_ref(&row),
            )
            .is_err()
    );
    store
        .activate_sec_tickers_ns(
            "v1",
            "normal",
            "user_supplied_local",
            "file://t",
            &now.to_rfc3339(),
            None,
            None,
            10,
            std::slice::from_ref(&row),
        )
        .unwrap();
    assert!(
        store
            .activate_sec_tickers_ns(
                "v1",
                "sample",
                "sample_isolated_local",
                "file://s",
                &now.to_rfc3339(),
                None,
                None,
                10,
                std::slice::from_ref(&row),
            )
            .is_err()
    );
    let stored = store.lookup_sec_ticker_ns("ACME", "normal").unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].cik, "0000999001");
}

#[tokio::test]
async fn bug_hunt_async_dashboard_benchmark_and_verify_regressions() {
    use company_intel::benchmark::run_scale_benchmark;
    use company_intel::clock::MockClock;
    use company_intel::config::AppConfig;
    use company_intel::dashboard::{
        DashboardState, DiscoveryFilter, handle_http_request_for_test, query_saved_rows,
    };
    use company_intel::store::Store;
    use std::collections::HashMap;
    use std::sync::Arc;

    // 1. benchmark rejects unique == 0 when rows > 0 and rejects unknown phases.
    assert!(run_scale_benchmark(5, 0, "cold", None).await.is_err());
    assert!(run_scale_benchmark(2, 1, "typo-phase", None).await.is_err());

    // 2. Dashboard pagination overflow guard + cookie-only POST without Origin/header rejected.
    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig::default_with_data_dir(tmp.path().join("db"));
    let store = Store::open(&cfg.data_dir).unwrap();
    let page = query_saved_rows(&store, &DiscoveryFilter::default(), usize::MAX, 25).unwrap();
    assert_eq!(page.items.len(), 0);

    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock: Arc::new(MockClock::new("2026-12-22T12:00:00Z".parse().unwrap())),
        port: 49996,
        token: "bughunttoken12345".into(),
        replay_path: None,
    });
    let mut cookie_only = HashMap::new();
    cookie_only.insert("host".into(), "127.0.0.1:49996".into());
    cookie_only.insert("cookie".into(), "intel_session=bughunttoken12345".into());
    let resp = handle_http_request_for_test(state, "POST", "/api/demo", cookie_only, vec![]).await;
    assert_eq!(resp.status, 403);

    // 3. verify_manifest_bundle rejects symlinked companion CSV on Unix.
    #[cfg(unix)]
    {
        use company_intel::verify::verify_manifest_bundle;
        let rp = demo_replay();
        let inp = tmp.path().join("in.csv");
        fs::write(&inp, format!("row_id,LEI\nr1,{LEI_M}\n")).unwrap();
        let out_csv = tmp.path().join("out.csv");
        run_json(
            &tmp.path().join("vdb"),
            &[
                "enrich",
                inp.to_str().unwrap(),
                "--output",
                out_csv.to_str().unwrap(),
            ],
            Some(&rp),
            &[0, 2],
        );
        let moved = tmp.path().join("real_out.csv");
        fs::rename(&out_csv, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &out_csv).unwrap();
        let rep = verify_manifest_bundle(&tmp.path().join("out.manifest.json")).unwrap();
        assert!(!rep.ok);
        assert!(rep.errors.iter().any(|e| e.contains("symlink")));
    }
}

#[test]
fn bug_hunt_bare_relative_output_and_xlsx_xml_unescape_do_not_fail_or_hang() {
    use company_intel::xlsx::parse_xlsx_bytes_to_csv;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    // 1. Bare relative --output filename works cleanly without create_dir_all("") error.
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let rp = demo_replay();
    let inp = tmp.path().join("in.csv");
    fs::write(&inp, format!("row_id,LEI\nb1,{LEI_M}\n")).unwrap();
    let out_dir = tmp.path().join("cwd");
    fs::create_dir_all(&out_dir).unwrap();
    let out = assert_cmd::Command::cargo_bin("intel")
        .unwrap()
        .current_dir(&out_dir)
        .args([
            "--data-dir",
            db.to_str().unwrap(),
            "--replay",
            rp.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "enrich",
            inp.to_str().unwrap(),
            "--output",
            "bare_results.csv",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(out.status.code(), Some(0) | Some(2)),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_dir.join("bare_results.csv").exists());

    // 2. XLSX reader handles 100 KB of bare '&' quickly (O(n), not O(n^2)) and ignores <rPh>.
    let amps = "&".repeat(100_000);
    let ss_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Company</t></si><si><t>Tokyo Co</t><rPh><t>TOKYO</t></rPh></si><si><t>{amps}</t></si></sst>"#
    );
    let sheet_xml = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row><row r="3"><c r="A3" t="s"><v>2</v></c></row></sheetData></worksheet>"#;
    let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Vendors" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts = SimpleFileOptions::default();
        zw.start_file("xl/workbook.xml", opts).unwrap();
        zw.write_all(wb_xml.as_bytes()).unwrap();
        zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
        zw.write_all(rels_xml.as_bytes()).unwrap();
        zw.start_file("xl/sharedStrings.xml", opts).unwrap();
        zw.write_all(ss_xml.as_bytes()).unwrap();
        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zw.write_all(sheet_xml.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let parsed = parse_xlsx_bytes_to_csv(&buf).unwrap();
    assert!(parsed.csv_text.contains("Tokyo Co"));
    assert!(!parsed.csv_text.contains("TOKYO"));
}
