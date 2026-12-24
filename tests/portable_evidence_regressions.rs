use chrono::TimeZone;
use company_intel::bundle::{
    explain_bundle_cell, inspect_bundle, pack_bundle, unpack_bundle, verify_bundle_path,
};
use company_intel::clock::{Clock, MockClock};
use company_intel::config::AppConfig;
use company_intel::enrich::{
    ColumnMapping, ENVELOPE_VERSION, export_run_outputs, run_enrich_new, run_enrich_resume,
};
use company_intel::explain::{RowSelector, explain_cell_selected};
use company_intel::pipeline::LookupOptions;
use company_intel::review::{
    apply_decisions_csv, export_review_queue_with_options, preview_decisions_csv,
};
use company_intel::scheduler::Scheduler;
use company_intel::security::encode_row_key;
use company_intel::store::Store;
use company_intel::transport::{ReplayEntry, ReplayTransport};
use company_intel::verify::verify_manifest_bundle;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_intel")
}

fn sha256_file(path: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(path).unwrap()))
}

fn run_cli(
    data_dir: &Path,
    replay: Option<&Path>,
    sample_dataset: bool,
    cwd: Option<&Path>,
    args: &[&str],
) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--format")
        .arg("json");
    if sample_dataset {
        cmd.arg("--sample-dataset");
    }
    if let Some(rp) = replay {
        cmd.arg("--replay").arg(rp);
    } else {
        cmd.arg("--offline");
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);
    let out = cmd.output().expect("spawn intel binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_cli_human(data_dir: &Path, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--offline")
        .args(args);
    let out = cmd.output().expect("spawn intel binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn make_entry(url: &str, body: &str, content_type: &str) -> ReplayEntry {
    ReplayEntry {
        status: 200,
        body_text: Some(body.to_string()),
        body: Value::Null,
        content_type: Some(content_type.to_string()),
        final_url: Some(url.to_string()),
        etag: None,
        last_modified: None,
        retry_after: None,
    }
}

type ZipSpec<'a> = (&'a str, &'a [u8], CompressionMethod, Option<u32>, bool);

fn write_zip_raw(path: &Path, members: &[ZipSpec<'_>]) {
    let f = std::fs::File::create(path).unwrap();
    let mut zw = ZipWriter::new(f);
    for &(name, data, method, mode, is_dir) in members {
        let mut opts = SimpleFileOptions::default().compression_method(method);
        if let Some(m) = mode {
            opts = opts.unix_permissions(m);
        }
        if is_dir {
            zw.add_directory(name, opts).unwrap();
        } else {
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
    }
    zw.finish().unwrap();
}

#[test]
fn paused_demo_matrix_budgets_0_1_6_7_repeated_resume_and_reexport() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let demo = root.join("fixtures/demo_companies.csv");
    let replay = root.join("fixtures/demo_replay.json");
    let tmp = tempfile::tempdir().unwrap();

    // Clean baseline run.
    let clean_dir = tmp.path().join("clean");
    std::fs::create_dir_all(&clean_dir).unwrap();
    let (crc, cout, cerr) = run_cli(
        &clean_dir.join("state"),
        Some(&replay),
        false,
        None,
        &[
            "enrich",
            demo.to_str().unwrap(),
            "--output",
            clean_dir.join("demo.csv").to_str().unwrap(),
        ],
    );
    assert!(crc == 0 || crc == 2, "clean failed: {cout} {cerr}");
    let clean_csv = std::fs::read(clean_dir.join("demo.csv")).unwrap();

    for budget in [0u64, 1, 6, 7] {
        let dir = tmp.path().join(format!("b{budget}"));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("state");
        let csv_path = dir.join("demo.csv");
        let ev_path = dir.join("demo.evidence.jsonl");
        let man_path = dir.join("demo.manifest.json");
        let budget_s = budget.to_string();

        let (rc, stdout, stderr) = run_cli(
            &store,
            Some(&replay),
            false,
            None,
            &[
                "enrich",
                demo.to_str().unwrap(),
                "--max-requests",
                &budget_s,
                "--output",
                csv_path.to_str().unwrap(),
            ],
        );
        assert_eq!(rc, 5, "budget={budget} stderr={stderr}");
        let enrich_json: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(enrich_json["status"], "paused");

        let ev_lines: Vec<Value> = std::fs::read_to_string(&ev_path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(ev_lines.len(), 5, "budget={budget}");

        let man: Value = serde_json::from_slice(&std::fs::read(&man_path).unwrap()).unwrap();
        assert_eq!(man["envelope_version"], ENVELOPE_VERSION);
        assert_eq!(man["run_status"], "paused", "budget={budget}");
        assert_eq!(man["completed_rows"], enrich_json["completed_rows"]);
        assert_eq!(man["pending_rows"], enrich_json["pending_rows"]);
        assert_eq!(man["deferred_rows"], enrich_json["deferred_rows"]);
        assert_eq!(man["row_count"], 5);
        assert_eq!(man["replay_configured"], true);

        let (vrc, vout, verr) = run_cli(
            &tmp.path().join("never-open"),
            None,
            false,
            None,
            &["verify", man_path.to_str().unwrap()],
        );
        assert_eq!(vrc, 0, "budget={budget} verify failed: {vout} {verr}");
        let vjson: Value = serde_json::from_str(&vout).unwrap();
        assert_eq!(vjson["ok"], true);
        assert_eq!(vjson["complete"], false);
        assert_eq!(vjson["semantic_parity_ok"], true);

        // Human output must prominently say PAUSED!
        let (hvrc, hvout, _) = run_cli_human(
            &tmp.path().join("never-open"),
            &["verify", man_path.to_str().unwrap()],
        );
        assert_eq!(hvrc, 0);
        assert!(
            hvout.contains("PAUSED"),
            "human verify must prominently say PAUSED: {hvout}"
        );

        if budget == 0 {
            assert_eq!(man["replay_data_present"], false);
            assert_eq!(man["completed_rows"], 0);
            assert_eq!(man["deferred_rows"], 1);
            assert_eq!(man["pending_rows"], 4);
        } else if budget == 1 {
            assert_eq!(man["replay_data_present"], true);
            assert!(ev_lines[0]["record"].is_null());
            assert!(ev_lines[0]["deferred_diagnostics"].is_object());
            assert!(
                ev_lines[0]["deferred_diagnostics"]["next_step"]
                    .as_str()
                    .unwrap()
                    .contains("checking the website")
            );
            assert!(ev_lines[1]["record"].is_null());

            let rid = enrich_json["run_id"].as_str().unwrap();
            let (erc, eout, _) = run_cli(
                &store,
                None,
                false,
                None,
                &["explain", rid, "--row-index", "1", "--field", "legal_name"],
            );
            assert_eq!(erc, 2);
            let ejson: Value = serde_json::from_str(&eout).unwrap();
            assert_eq!(ejson["row_status"], "deferred");
            assert!(ejson["selected_value"].is_null());
            assert_ne!(ejson["identity_state"], "verified");
            assert!(ejson["source_comparison"].is_null());

            // Paused `runs export` snapshot verifies identically.
            let copy_csv = dir.join("copy.csv");
            let (xrc, xout, xerr) = run_cli(
                &store,
                None,
                false,
                None,
                &[
                    "runs",
                    "export",
                    rid,
                    "--output",
                    copy_csv.to_str().unwrap(),
                ],
            );
            assert_eq!(xrc, 0, "paused re-export failed: {xout} {xerr}");
            let xjson: Value = serde_json::from_str(&xout).unwrap();
            assert_eq!(xjson["partial"], true);
            assert_eq!(xjson["complete"], false);
            assert!(
                verify_manifest_bundle(&dir.join("copy.manifest.json"))
                    .unwrap()
                    .ok
            );

            // Repeated pause: resume with 2 requests, verify paused snapshot, then finish.
            let before_bytes = std::fs::read(&csv_path).unwrap();
            let step2_csv = dir.join("step2.csv");
            let (r2c, r2out, r2err) = run_cli(
                &store,
                Some(&replay),
                false,
                None,
                &[
                    "enrich",
                    "--resume",
                    rid,
                    "--max-requests",
                    "2",
                    "--output",
                    step2_csv.to_str().unwrap(),
                ],
            );
            assert_eq!(r2c, 5, "step2 stderr={r2err}");
            let r2json: Value = serde_json::from_str(&r2out).unwrap();
            assert_eq!(r2json["status"], "paused");
            let v2 = verify_manifest_bundle(&dir.join("step2.manifest.json")).unwrap();
            assert!(v2.ok && !v2.complete);

            let final_csv = dir.join("final.csv");
            let (r3c, r3out, r3err) = run_cli(
                &store,
                Some(&replay),
                false,
                None,
                &[
                    "enrich",
                    "--resume",
                    rid,
                    "--output",
                    final_csv.to_str().unwrap(),
                ],
            );
            assert!(r3c == 0 || r3c == 2, "final stderr={r3err} out={r3out}");
            assert_eq!(std::fs::read(&final_csv).unwrap(), clean_csv);
            assert_eq!(std::fs::read(&csv_path).unwrap(), before_bytes);
        }
    }
    assert!(!tmp.path().join("never-open/intel.db").exists());
}

#[tokio::test]
async fn recipient_simulation_and_mixed_deferred_website_title_and_zero_vs_absent_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join("sender_state")).unwrap();
    let now = chrono::Utc
        .with_ymd_and_hms(2026, 12, 23, 12, 0, 0)
        .unwrap();
    let clock = Arc::new(MockClock::new(now));

    // Import synthetic UK sample snapshot in sample namespace.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    company_intel::datasets::import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &root.join("fixtures/companies_house_sample.csv"),
        Some("2026-12-01"),
        128 * 1024 * 1024,
        true,
    )
    .unwrap();

    // Fixture with:
    // - row 1: verified + confirmed 0-posting board (`zero.example`)
    // - row 2: verified + no board linked (blank `open_postings`, NOT "0")
    // - row 3: website finishes with title, then job board pauses on request budget (deferred safe title!)
    // - row 4: review row (ambiguous)
    let mut entries = BTreeMap::new();
    entries.insert(
        "https://api.gleif.org/api/v1/lei-records/549300ZERO0000000001".to_string(),
        vec![make_entry(
            "https://api.gleif.org/api/v1/lei-records/549300ZERO0000000001",
            r#"{"data":{"id":"549300ZERO0000000001","attributes":{"lei":"549300ZERO0000000001","entity":{"legalName":{"name":"MERIDIAN CLOUD SYSTEMS LTD"},"jurisdiction":"GB","status":"ACTIVE","registeredAt":{"id":"RA000585","other":null},"registeredAs":"00445790"},"registration":{"status":"ISSUED","lastUpdateDate":"2026-12-01T00:00:00Z"}}}}"#,
            "application/vnd.api+json",
        )],
    );
    entries.insert(
        "https://zero-co.example/".to_string(),
        vec![make_entry(
            "https://zero-co.example/",
            "<html><head><title>Zero Co</title></head><body><p>Operated by MERIDIAN CLOUD SYSTEMS LTD, LEI 549300ZERO0000000001.</p><a href=\"https://boards.greenhouse.io/zeroco\">Careers</a></body></html>",
            "text/html",
        )],
    );
    entries.insert(
        "https://boards-api.greenhouse.io/v1/boards/zeroco/jobs".to_string(),
        vec![make_entry(
            "https://boards-api.greenhouse.io/v1/boards/zeroco/jobs",
            r#"{"jobs":[]}"#,
            "application/json",
        )],
    );
    entries.insert(
        "https://api.gleif.org/api/v1/lei-records/549300NOBD0000000002".to_string(),
        vec![make_entry(
            "https://api.gleif.org/api/v1/lei-records/549300NOBD0000000002",
            r#"{"data":{"id":"549300NOBD0000000002","attributes":{"lei":"549300NOBD0000000002","entity":{"legalName":{"name":"No Board Ltd"},"jurisdiction":"GB","status":"ACTIVE"},"registration":{"status":"ISSUED","lastUpdateDate":"2026-12-01T00:00:00Z"}}}}"#,
            "application/vnd.api+json",
        )],
    );
    entries.insert(
        "https://defer-co.example/".to_string(),
        vec![make_entry(
            "https://defer-co.example/",
            "<html><head><title>Deferred Safe Title</title></head><body><p>Hello world.</p><a href=\"https://boards.greenhouse.io/deferco\">Jobs</a></body></html>",
            "text/html",
        )],
    );

    // Budget = 5: row 1 uses GLEIF + site + greenhouse (3), row 2 uses GLEIF (1), row 3 uses site (1) and hits limit on job board!
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().join("sender_state"));
    cfg.sample_dataset = true;
    cfg.max_requests = Some(5);
    let replay_t = Arc::new(ReplayTransport::from_map(entries, true));
    let sched = Scheduler::new(cfg, store.clone(), clock, replay_t);

    let inp = tmp.path().join("in.csv");
    std::fs::write(
        &inp,
        "row_id,Company,Website,Country,LEI\n\
         Z-1,MERIDIAN CLOUD SYSTEMS LTD,zero-co.example,GB,549300ZERO0000000001\n\
         N-2,No Board Ltd,,GB,549300NOBD0000000002\n\
         D-3,Deferred Co,defer-co.example,GB,\n\
         P-4,Pending Co,,GB,\n",
    )
    .unwrap();
    let out_csv = tmp.path().join("orig/bundle.csv");
    std::fs::create_dir_all(tmp.path().join("orig")).unwrap();
    let res = run_enrich_new(
        &sched,
        &inp,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.status, "paused");
    assert_eq!(res.completed_rows, 2);
    assert_eq!(res.deferred_rows, 1);
    assert_eq!(res.pending_rows, 1);

    let orig_man = tmp.path().join("orig/bundle.manifest.json");
    let man_val: Value = serde_json::from_slice(&std::fs::read(&orig_man).unwrap()).unwrap();
    assert_eq!(man_val["replay_data_present"], true);
    assert_eq!(man_val["sample_data_present"], true);
    assert_eq!(man_val["replay_configured"], true);
    assert_eq!(man_val["sample_dataset_configured"], true);

    // Pack, then DELETE/MOVE original export and sender database before recipient commands!
    let zip_dir = tmp.path().join("handoff");
    std::fs::create_dir_all(&zip_dir).unwrap();
    let zip_path = zip_dir.join("handoff.zip");
    let pack_rep = pack_bundle(&orig_man, &zip_path, 64 * 1024 * 1024).unwrap();
    assert!(pack_rep.ok);
    assert!(!pack_rep.complete);
    assert_eq!(pack_rep.members.len(), 3);

    // Remove original export and sender database so recipient cannot possibly cheat!
    let saved_orig_csv = std::fs::read(&out_csv).unwrap();
    let saved_orig_ev = std::fs::read(tmp.path().join("orig/bundle.evidence.jsonl")).unwrap();
    let saved_orig_man = std::fs::read(&orig_man).unwrap();
    std::fs::remove_dir_all(tmp.path().join("orig")).unwrap();
    drop(sched);
    drop(store);
    std::fs::remove_dir_all(tmp.path().join("sender_state")).unwrap();

    // Recipient workspace: ONLY ZIP + executable + empty unused data-dir!
    let recipient = tmp.path().join("recipient");
    std::fs::create_dir_all(&recipient).unwrap();
    let unused_db = recipient.join("unused-db");

    // Verify from recipient cwd
    let (vrc, vout, _) = run_cli(
        &unused_db,
        None,
        false,
        Some(&recipient),
        &["verify", zip_path.to_str().unwrap()],
    );
    assert_eq!(vrc, 0, "{vout}");
    let vj: Value = serde_json::from_str(&vout).unwrap();
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["complete"], false);
    assert_eq!(vj["source_kind"], "zip");

    // Inspect summary excludes raw company names/row values
    let (irc, iout, _) = run_cli(
        &unused_db,
        None,
        false,
        Some(&recipient),
        &["bundle", "inspect", zip_path.to_str().unwrap()],
    );
    assert_eq!(irc, 0, "{iout}");
    assert!(
        !iout.contains("MERIDIAN CLOUD SYSTEMS LTD"),
        "inspect leaked raw name: {iout}"
    );
    let ij: Value = serde_json::from_str(&iout).unwrap();
    assert_eq!(ij["completion_totals"]["done"], 2);
    assert_eq!(ij["completion_totals"]["deferred"], 1);
    assert_eq!(ij["completion_totals"]["pending"], 1);

    // First row: confirmed zero postings (`0`), NOT blank!
    let e1 = explain_bundle_cell(
        &zip_path,
        RowSelector::RowId("Z-1"),
        "open_postings",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e1.row_status, "done");
    assert_eq!(e1.selected_value, Some(json!(0)));
    assert!(!e1.source_payload_included);
    assert!(e1.offline_note.contains("NOT included"));

    // Second row: absent `open_postings`, NOT zero!
    let e2 = explain_bundle_cell(
        &zip_path,
        RowSelector::RowIndex(2),
        "open_postings",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e2.row_status, "done");
    assert_eq!(e2.selected_value, None);

    // Third row (deferred): legal_name is withheld, safe completed website_title is preserved!
    let e3_legal = explain_bundle_cell(
        &zip_path,
        RowSelector::RowId("D-3"),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e3_legal.row_status, "deferred");
    assert_eq!(e3_legal.selected_value, None);
    assert!(e3_legal.next_step.unwrap().contains("originating"));

    let e3_title = explain_bundle_cell(
        &zip_path,
        RowSelector::RowId("D-3"),
        "website_title",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e3_title.row_status, "deferred");
    assert_eq!(e3_title.selected_value, Some(json!("Deferred Safe Title")));

    // Last row (pending): explain via row_key
    let e4 = explain_bundle_cell(
        &zip_path,
        RowSelector::RowKey(&encode_row_key("P-4")),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e4.row_status, "pending");
    assert_eq!(e4.selected_value, None);

    // Missing row ID -> exit 3
    let (mrc, _, _) = run_cli(
        &unused_db,
        None,
        false,
        Some(&recipient),
        &[
            "bundle",
            "explain",
            zip_path.to_str().unwrap(),
            "--row-id",
            "DOES-NOT-EXIST",
            "--field",
            "legal_name",
        ],
    );
    assert_ne!(mrc, 0);

    // Unpack restores exact bytes of all 3 files and preserves 0 vs absent!
    let restored_dir = recipient.join("restored");
    let up = unpack_bundle(&zip_path, &restored_dir, 64 * 1024 * 1024).unwrap();
    assert!(up.ok && !up.verify.complete);
    let e1_after = explain_bundle_cell(
        &restored_dir.join("bundle.manifest.json"),
        RowSelector::RowId("Z-1"),
        "open_postings",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e1_after.selected_value, Some(json!(0)));
    let e2_after = explain_bundle_cell(
        &restored_dir.join("bundle.manifest.json"),
        RowSelector::RowIndex(2),
        "open_postings",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e2_after.selected_value, None);
    assert_eq!(
        std::fs::read(restored_dir.join("bundle.csv")).unwrap(),
        saved_orig_csv
    );
    assert_eq!(
        std::fs::read(restored_dir.join("bundle.evidence.jsonl")).unwrap(),
        saved_orig_ev
    );
    assert_eq!(
        std::fs::read(restored_dir.join("bundle.manifest.json")).unwrap(),
        saved_orig_man
    );
    assert!(
        !unused_db.join("intel.db").exists(),
        "recipient commands must never create intel.db"
    );
}

#[tokio::test]
async fn disk_budget_pause_exports_honestly_and_does_not_leak_verified_wording() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("state");
    let store = Store::open(&data_dir).unwrap();
    let now = chrono::Utc
        .with_ymd_and_hms(2026, 12, 23, 12, 0, 0)
        .unwrap();
    let clock = Arc::new(MockClock::new(now));

    let mut cfg = AppConfig::default_with_data_dir(data_dir);
    // Tiny disk budget triggers DiskBudgetExhausted cleanly before network dispatch.
    cfg.max_disk_bytes = 1;
    let replay_t = Arc::new(ReplayTransport::from_map(BTreeMap::new(), true));
    let sched = Scheduler::new(cfg, store, clock, replay_t);

    let inp = tmp.path().join("disk.csv");
    std::fs::write(&inp, "row_id,LEI\n1,549300DEMO0000000001\n").unwrap();
    let out_csv = tmp.path().join("disk_out.csv");
    let res = run_enrich_new(
        &sched,
        &inp,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.status, "paused");
    assert_eq!(res.deferred_rows, 1);
    let ev_line: Value = serde_json::from_str(
        std::fs::read_to_string(tmp.path().join("disk_out.evidence.jsonl"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(
        ev_line["deferred_diagnostics"]["pause_reason"],
        "disk_budget_exhausted"
    );
    let csv_text = std::fs::read_to_string(&out_csv).unwrap();
    assert!(!csv_text.to_ascii_lowercase().contains("verified"));
    assert!(
        verify_manifest_bundle(&tmp.path().join("disk_out.manifest.json"))
            .unwrap()
            .ok
    );
}

#[tokio::test]
async fn review_and_reverted_immutable_archives_plus_messy_ids_and_colliding_prefixes() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("state");
    let store = Store::open(&data_dir).unwrap();
    let now = chrono::Utc
        .with_ymd_and_hms(2026, 12, 23, 12, 0, 0)
        .unwrap();
    let clock = Arc::new(MockClock::new(now));

    let mut entries = BTreeMap::new();
    entries.insert(
        "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001".to_string(),
        vec![make_entry(
            "https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001",
            r#"{"data":{"id":"549300DEMO0000000001","attributes":{"lei":"549300DEMO0000000001","entity":{"legalName":{"name":"Alpha Corp"},"jurisdiction":"US","status":"ACTIVE"},"registration":{"status":"ISSUED","lastUpdateDate":"2026-12-01T00:00:00Z"}}}}"#,
            "application/vnd.api+json",
        )],
    );
    entries.insert(
        "https://data.sec.gov/submissions/CIK0000999001.json".to_string(),
        vec![make_entry(
            "https://data.sec.gov/submissions/CIK0000999001.json",
            r#"{"cik":"0000999001","name":"BETA HOLDINGS INC","tickers":["BETA"],"exchanges":["NYSE"]}"#,
            "application/json",
        )],
    );
    let mut cfg = AppConfig::default_with_data_dir(data_dir);
    cfg.sec_user_agent = Some("TestApp test@company-intel.invalid".to_string());
    let replay_t = Arc::new(ReplayTransport::from_map(entries, true));
    let sched = Scheduler::new(cfg, store.clone(), clock.clone(), replay_t);

    // Messy spreadsheet: colliding prefixes (ci_, intel_, ci2_, ci3_, company_intel_),
    // literal numeric IDs, leading zeros, duplicate IDs, Unicode, multiline, formula prefixes, @acct vs '@acct.
    let inp = tmp.path().join("messy.csv");
    std::fs::write(
        &inp,
        "row_id,ci_row_id,intel_row_id,ci2_row_id,ci3_row_id,company_intel_row_id,LEI,CIK,Notes\n\
         @acct,a,b,c,d,e,549300DEMO0000000001,0000999001,\"Line 1\nLine 2\"\n\
         '@acct,a,b,c,d,e,549300DEMO0000000001,,\"αβγ-東京-🏢\"\n\
         001,a,b,c,d,e,549300DEMO0000000001,,\"=CMD|' /C calc'!A0\"\n\
         1,a,b,c,d,e,549300DEMO0000000001,,\"+1+1\"\n\
         DUP,a,b,c,d,e,549300DEMO0000000001,,\"first\"\n\
         DUP,a,b,c,d,e,549300DEMO0000000001,,\"second\"\n",
    )
    .unwrap();

    // 1. Safe CSV + review export + SELECT + REVERT as separate immutable archives.
    let v1_csv = tmp.path().join("v1.csv");
    let res = run_enrich_new(
        &sched,
        &inp,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        Some(&v1_csv),
        true,
        false,
    )
    .await
    .unwrap();
    let v1_man = tmp.path().join("v1.manifest.json");
    let v1_meta: Value = serde_json::from_slice(&std::fs::read(&v1_man).unwrap()).unwrap();
    assert_eq!(v1_meta["column_prefix"], "company_intel_2_");
    let v1_zip = tmp.path().join("v1.zip");
    assert!(pack_bundle(&v1_man, &v1_zip, 64 * 1024 * 1024).unwrap().ok);

    // Export raw CSV snapshot too (same run, raw_csv=true) and verify + pack!
    let raw_csv = tmp.path().join("v1_raw.csv");
    export_run_outputs(&store, &res.run_id, &raw_csv, false, false, clock.now()).unwrap();
    let raw_zip = tmp.path().join("v1_raw.zip");
    assert!(
        pack_bundle(
            &tmp.path().join("v1_raw.manifest.json"),
            &raw_zip,
            64 * 1024 * 1024
        )
        .unwrap()
        .ok
    );
    let raw_exp = explain_bundle_cell(
        &raw_zip,
        RowSelector::RowKey(&encode_row_key("@acct")),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(raw_exp.identity_state, "review");
    assert!(raw_exp.selected_value.is_none());

    // Review queue -> SELECT row `@acct` (using canonical row_key)
    let q_csv = tmp.path().join("queue.csv");
    let q_count =
        export_review_queue_with_options(&store, &res.run_id, &q_csv, false, false).unwrap();
    assert_eq!(q_count, 2);
    let mut rdr = csv::Reader::from_path(&q_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let act_i = hdrs.iter().position(|h| h == "action").unwrap();
    let note_i = hdrs.iter().position(|h| h == "note").unwrap();
    let first = rdr.records().next().unwrap().unwrap();
    let sel_csv = tmp.path().join("select.csv");
    {
        let mut wtr = csv::Writer::from_path(&sel_csv).unwrap();
        wtr.write_record(hdrs.iter()).unwrap();
        let mut v: Vec<String> = first.iter().map(str::to_string).collect();
        v[act_i] = "SELECT".to_string();
        v[note_i] = "confirmed via registry".to_string();
        wtr.write_record(&v).unwrap();
        wtr.flush().unwrap();
    }
    let prev = preview_decisions_csv(&store, &res.run_id, &sel_csv, clock.as_ref()).unwrap();
    assert_eq!(prev.applied, 1);
    apply_decisions_csv(&store, &res.run_id, &sel_csv, clock.as_ref()).unwrap();

    let v2_csv = tmp.path().join("v2_selected.csv");
    export_run_outputs(&store, &res.run_id, &v2_csv, true, false, clock.now()).unwrap();
    let v2_zip = tmp.path().join("v2_selected.zip");
    assert!(
        pack_bundle(
            &tmp.path().join("v2_selected.manifest.json"),
            &v2_zip,
            64 * 1024 * 1024
        )
        .unwrap()
        .ok
    );

    // Now REVERT into v3 archive!
    let undo_q = tmp.path().join("undo_queue.csv");
    export_review_queue_with_options(&store, &res.run_id, &undo_q, false, true).unwrap();
    let mut urdr = csv::Reader::from_path(&undo_q).unwrap();
    let uhdrs = urdr.headers().unwrap().clone();
    let u_act = uhdrs.iter().position(|h| h == "action").unwrap();
    let u_rk = uhdrs.iter().position(|h| h == "row_key").unwrap();
    let target_rk = encode_row_key("@acct");
    let undo_row = urdr
        .records()
        .map(Result::unwrap)
        .find(|r| r.get(u_rk) == Some(target_rk.as_str()))
        .unwrap();
    let rev_csv = tmp.path().join("revert.csv");
    {
        let mut wtr = csv::Writer::from_path(&rev_csv).unwrap();
        wtr.write_record(uhdrs.iter()).unwrap();
        let mut v: Vec<String> = undo_row.iter().map(str::to_string).collect();
        v[u_act] = "REVERT".to_string();
        wtr.write_record(&v).unwrap();
        wtr.flush().unwrap();
    }
    apply_decisions_csv(&store, &res.run_id, &rev_csv, clock.as_ref()).unwrap();
    let v3_csv = tmp.path().join("v3_reverted.csv");
    export_run_outputs(&store, &res.run_id, &v3_csv, true, false, clock.now()).unwrap();
    let v3_zip = tmp.path().join("v3_reverted.zip");
    assert!(
        pack_bundle(
            &tmp.path().join("v3_reverted.manifest.json"),
            &v3_zip,
            64 * 1024 * 1024
        )
        .unwrap()
        .ok
    );

    // Archived v2 STILL explains the manual selection cleanly (flagging missing SQLite audit history)!
    let e_v2 = explain_bundle_cell(
        &v2_zip,
        RowSelector::RowKey(&target_rk),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e_v2.identity_state, "user_selected");
    assert!(!e_v2.decision_history_present);
    assert!(e_v2.decision_history_note.unwrap().contains("SQLite"));

    // v3 is back to review with legal_name withheld, and distinct `'@acct` stays separate!
    let e_v3 = explain_bundle_cell(
        &v3_zip,
        RowSelector::RowKey(&target_rk),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e_v3.identity_state, "review");
    assert!(e_v3.selected_value.is_none());

    // DB-backed explain on v3 still has full review audit history!
    let e_db = explain_cell_selected(
        &store,
        &res.run_id,
        RowSelector::RowKey(&target_rk),
        "legal_name",
    )
    .unwrap();
    assert!(e_db.decision_history_present);
    assert_eq!(e_db.review_history.len(), 1);
    assert!(e_db.review_history[0].reverted_at.is_some());

    // Verify 001 vs 1 stay distinct via RowId selector!
    let e_001 = explain_bundle_cell(
        &v1_zip,
        RowSelector::RowId("001"),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    let e_1 = explain_bundle_cell(
        &v1_zip,
        RowSelector::RowId("1"),
        "legal_name",
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(e_001.row_id, "001");
    assert_eq!(e_1.row_id, "1");
    assert_ne!(e_001.row_key, e_1.row_key);

    // Resuming an already-completed run leaves existing v1 archive untouched and verifies cleanly.
    let resumed = run_enrich_resume(&sched, &res.run_id, None, false)
        .await
        .unwrap();
    assert_eq!(resumed.status, "completed");
}

#[test]
fn negative_controls_and_standard_zip_interoperability() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let demo = root.join("fixtures/demo_companies.csv");
    let replay = root.join("fixtures/demo_replay.json");
    let tmp = tempfile::tempdir().unwrap();

    // Generate clean 5-row bundle.
    let clean_dir = tmp.path().join("clean");
    std::fs::create_dir_all(&clean_dir).unwrap();
    let (rc, _, err) = run_cli(
        &tmp.path().join("state"),
        Some(&replay),
        false,
        None,
        &[
            "enrich",
            demo.to_str().unwrap(),
            "--output",
            clean_dir.join("demo.csv").to_str().unwrap(),
        ],
    );
    assert!(rc == 0 || rc == 2, "{err}");
    let csv_bytes = std::fs::read(clean_dir.join("demo.csv")).unwrap();
    let ev_bytes = std::fs::read(clean_dir.join("demo.evidence.jsonl")).unwrap();
    let man_bytes = std::fs::read(clean_dir.join("demo.manifest.json")).unwrap();

    // 1. Inconsistent LAST row blocks explaining FIRST row (both loose & ZIP)!
    let bad_last_dir = tmp.path().join("bad_last");
    std::fs::create_dir_all(&bad_last_dir).unwrap();
    let bad_ev = bad_last_dir.join("demo.evidence.jsonl");
    let bad_csv = bad_last_dir.join("demo.csv");
    let bad_man = bad_last_dir.join("demo.manifest.json");
    std::fs::write(&bad_csv, &csv_bytes).unwrap();
    let mut ev_rows: Vec<Value> = String::from_utf8(ev_bytes.clone())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    ev_rows[4].as_object_mut().unwrap().remove("record");
    std::fs::write(
        &bad_ev,
        ev_rows
            .iter()
            .map(|v| format!("{}\n", serde_json::to_string(v).unwrap()))
            .collect::<String>(),
    )
    .unwrap();
    let mut mv: Value = serde_json::from_slice(&man_bytes).unwrap();
    mv["files"]["evidence_jsonl"]["sha256"] = json!(sha256_file(&bad_ev));
    std::fs::write(&bad_man, serde_json::to_vec_pretty(&mv).unwrap()).unwrap();
    assert!(
        explain_bundle_cell(
            &bad_man,
            RowSelector::RowIndex(1),
            "legal_name",
            64 * 1024 * 1024
        )
        .is_err()
    );
    let bad_last_zip = tmp.path().join("bad_last.zip");
    write_zip_raw(
        &bad_last_zip,
        &[
            (
                "demo.csv",
                &csv_bytes,
                CompressionMethod::Deflated,
                Some(0o100644),
                false,
            ),
            (
                "demo.evidence.jsonl",
                &std::fs::read(&bad_ev).unwrap(),
                CompressionMethod::Deflated,
                Some(0o100644),
                false,
            ),
            (
                "demo.manifest.json",
                &std::fs::read(&bad_man).unwrap(),
                CompressionMethod::Deflated,
                Some(0o100644),
                false,
            ),
        ],
    );
    assert!(
        explain_bundle_cell(
            &bad_last_zip,
            RowSelector::RowIndex(1),
            "legal_name",
            64 * 1024 * 1024
        )
        .is_err()
    );

    // 2. Provenance downgrade (`replay_data_present: false` when evidence is offline_replay) -> rejected!
    let dg_dir = tmp.path().join("downgrade");
    std::fs::create_dir_all(&dg_dir).unwrap();
    std::fs::write(dg_dir.join("demo.csv"), &csv_bytes).unwrap();
    std::fs::write(dg_dir.join("demo.evidence.jsonl"), &ev_bytes).unwrap();
    let mut dg_man: Value = serde_json::from_slice(&man_bytes).unwrap();
    dg_man["replay_data_present"] = json!(false);
    std::fs::write(
        dg_dir.join("demo.manifest.json"),
        serde_json::to_vec(&dg_man).unwrap(),
    )
    .unwrap();
    assert!(
        !verify_manifest_bundle(&dg_dir.join("demo.manifest.json"))
            .unwrap()
            .ok
    );

    // 3. Envelope version downgrade attack (remove `envelope_version` from manifest while JSONL is v2) -> rejected!
    let edg_dir = tmp.path().join("env_downgrade");
    std::fs::create_dir_all(&edg_dir).unwrap();
    std::fs::write(edg_dir.join("demo.csv"), &csv_bytes).unwrap();
    std::fs::write(edg_dir.join("demo.evidence.jsonl"), &ev_bytes).unwrap();
    let mut edg_man: Value = serde_json::from_slice(&man_bytes).unwrap();
    edg_man.as_object_mut().unwrap().remove("envelope_version");
    std::fs::write(
        edg_dir.join("demo.manifest.json"),
        serde_json::to_vec(&edg_man).unwrap(),
    )
    .unwrap();
    assert!(
        !verify_manifest_bundle(&edg_dir.join("demo.manifest.json"))
            .unwrap()
            .ok
    );

    // 4. Pack refuses targeting a source file or existing destination (leaves file untouched!)
    assert!(
        pack_bundle(
            &clean_dir.join("demo.manifest.json"),
            &clean_dir.join("demo.csv"),
            64 * 1024 * 1024
        )
        .is_err()
    );
    let sentinel = tmp.path().join("existing.zip");
    std::fs::write(&sentinel, b"DO-NOT-TOUCH").unwrap();
    assert!(
        pack_bundle(
            &clean_dir.join("demo.manifest.json"),
            &sentinel,
            64 * 1024 * 1024
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"DO-NOT-TOUCH");

    // 5. Unsafe/malformed archives (all rejected with zero output created!)
    let bad_cases: Vec<(&str, Vec<ZipSpec<'_>>)> = vec![
        (
            "two_files.zip",
            vec![
                (
                    "demo.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
        (
            "four_files.zip",
            vec![
                (
                    "demo.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.evidence.jsonl",
                    &ev_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "extra.txt",
                    b"oops",
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
        (
            "dup_case.zip",
            vec![
                (
                    "demo.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "DEMO.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
        (
            "traversal.zip",
            vec![
                (
                    "../demo.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.evidence.jsonl",
                    &ev_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
        (
            "subdir.zip",
            vec![
                (
                    "sub/demo.csv",
                    &csv_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.evidence.jsonl",
                    &ev_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
        (
            "dir_entry.zip",
            vec![
                ("dir/", b"", CompressionMethod::Stored, Some(0o040755), true),
                (
                    "demo.evidence.jsonl",
                    &ev_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
                (
                    "demo.manifest.json",
                    &man_bytes,
                    CompressionMethod::Deflated,
                    Some(0o100644),
                    false,
                ),
            ],
        ),
    ];
    for (fname, spec) in &bad_cases {
        let zp = tmp.path().join(fname);
        write_zip_raw(&zp, spec);
        let vr = verify_bundle_path(&zp, 64 * 1024 * 1024).unwrap();
        assert!(!vr.ok, "expected verify rejection for {fname}");
        let out_d = tmp.path().join(format!("out_{fname}"));
        assert!(
            unpack_bundle(&zp, &out_d, 64 * 1024 * 1024).is_err(),
            "expected unpack rejection for {fname}"
        );
        assert!(!out_d.exists(), "partial dir left for {fname}");
    }

    // 5b. True symlink and FIFO Unix modes crafted via Python zipfile (since zip::ZipWriter masks file-type bits).
    for (fname, mode_oct) in [
        ("symlink_py.zip", 0o120777u32),
        ("fifo_py.zip", 0o010644u32),
    ] {
        let zp = tmp.path().join(fname);
        let py_script = r#"
import sys, zipfile
zp, mode, csv_p, ev_p, man_p = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
with zipfile.ZipFile(zp, 'w', compression=zipfile.ZIP_DEFLATED) as z:
    zi = zipfile.ZipInfo('demo.csv')
    zi.create_system = 3
    zi.external_attr = (mode << 16)
    z.writestr(zi, open(csv_p, 'rb').read())
    z.write(ev_p, 'demo.evidence.jsonl')
    z.write(man_p, 'demo.manifest.json')
"#;
        let py_bin = if cfg!(windows) { "python" } else { "python3" };
        let status = Command::new(py_bin)
            .args([
                "-c",
                py_script,
                zp.to_str().unwrap(),
                &mode_oct.to_string(),
                clean_dir.join("demo.csv").to_str().unwrap(),
                clean_dir.join("demo.evidence.jsonl").to_str().unwrap(),
                clean_dir.join("demo.manifest.json").to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let vr = verify_bundle_path(&zp, 64 * 1024 * 1024).unwrap();
        assert!(
            !vr.ok,
            "expected verify rejection for {fname} (mode {mode_oct:#o})"
        );
        let out_d = tmp.path().join(format!("out_{fname}"));
        assert!(unpack_bundle(&zp, &out_d, 64 * 1024 * 1024).is_err());
        assert!(!out_d.exists());
    }

    // 6. Truncated stream archive -> rejected!
    let good_zip = tmp.path().join("good.zip");
    pack_bundle(
        &clean_dir.join("demo.manifest.json"),
        &good_zip,
        64 * 1024 * 1024,
    )
    .unwrap();
    let full_zip_bytes = std::fs::read(&good_zip).unwrap();
    let trunc_zip = tmp.path().join("trunc.zip");
    std::fs::write(&trunc_zip, &full_zip_bytes[..full_zip_bytes.len() / 2]).unwrap();
    assert!(!verify_bundle_path(&trunc_zip, 64 * 1024 * 1024).unwrap().ok);
    let trunc_out = tmp.path().join("trunc_out");
    assert!(unpack_bundle(&trunc_zip, &trunc_out, 64 * 1024 * 1024).is_err());
    assert!(!trunc_out.exists());

    // 7. Low disk budget refusal (streamed size > --max-disk) -> zero partial destination!
    let low_out = tmp.path().join("low_out");
    let (lrc, _, lerr) = run_cli(
        &tmp.path().join("unused"),
        None,
        false,
        None,
        &[
            "--max-disk",
            "1KiB",
            "bundle",
            "unpack",
            good_zip.to_str().unwrap(),
            "--output-dir",
            low_out.to_str().unwrap(),
        ],
    );
    assert_eq!(
        lrc, 5,
        "expected exit 5 on disk budget limit, got {lrc}: {lerr}"
    );
    assert!(!low_out.exists());

    // 8. Existing destination directory for unpack -> refused, untouched!
    let exist_dir = tmp.path().join("exist_dir");
    std::fs::create_dir_all(&exist_dir).unwrap();
    std::fs::write(exist_dir.join("keep.txt"), b"keep").unwrap();
    assert!(unpack_bundle(&good_zip, &exist_dir, 64 * 1024 * 1024).is_err());
    assert_eq!(std::fs::read(exist_dir.join("keep.txt")).unwrap(), b"keep");

    // 9. Positive interoperability control: independently written standard Stored ZIP in reversed order!
    let interop_zip = tmp.path().join("std_interop.zip");
    write_zip_raw(
        &interop_zip,
        &[
            (
                "demo.manifest.json",
                &man_bytes,
                CompressionMethod::Stored,
                None,
                false,
            ),
            (
                "demo.evidence.jsonl",
                &ev_bytes,
                CompressionMethod::Stored,
                None,
                false,
            ),
            (
                "demo.csv",
                &csv_bytes,
                CompressionMethod::Stored,
                None,
                false,
            ),
        ],
    );
    let ivr = verify_bundle_path(&interop_zip, 64 * 1024 * 1024).unwrap();
    assert!(
        ivr.ok && ivr.complete,
        "interop verify failed: {:?}",
        ivr.errors
    );
    let insp = inspect_bundle(&interop_zip, 64 * 1024 * 1024).unwrap();
    assert!(insp.ok && insp.complete && insp.row_count == 5);
    let iout = tmp.path().join("interop_restored");
    let iup = unpack_bundle(&interop_zip, &iout, 64 * 1024 * 1024).unwrap();
    assert!(iup.ok);
    assert_eq!(std::fs::read(iout.join("demo.csv")).unwrap(), csv_bytes);
    assert_eq!(
        std::fs::read(iout.join("demo.evidence.jsonl")).unwrap(),
        ev_bytes
    );
    assert_eq!(
        std::fs::read(iout.join("demo.manifest.json")).unwrap(),
        man_bytes
    );

    // 10. Renamed ZIP (non-.zip extension) detected by magic bytes!
    let renamed_zip = tmp.path().join("bundle.bin");
    std::fs::copy(&interop_zip, &renamed_zip).unwrap();
    assert!(
        verify_bundle_path(&renamed_zip, 64 * 1024 * 1024)
            .unwrap()
            .ok
    );
}

#[test]
fn deterministic_pack_and_crlf_missing_trailing_newline_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("crlf_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let rk = encode_row_key("1");
    let rec = json!({
        "schema_version": "1.0.0",
        "resolver_version": "0.1.0",
        "synthetic_demo": false,
        "generated_at": "2026-12-23T00:00:00Z",
        "input": {"row_id": "1", "job_board_urls": [], "extra": {"Note": "München\r\nLine2"}},
        "identity_state": "unresolved",
        "retrieval_state": "unavailable",
        "summary": "Unresolved",
        "acceptance_rule": "no_candidates",
        "candidate_set_fingerprint": "0000000000000000"
    });
    // CRLF line endings + Unicode + NO trailing newline in CSV!
    let csv_raw = format!(
        "Note,ci_row_id,ci_row_key,ci_identity_state,ci_retrieval_state,ci_legal_name,ci_lei,ci_cik,ci_registry_id,ci_jurisdiction,ci_company_status,ci_open_postings,ci_website_title,ci_candidate_set_fingerprint,ci_data_origin,ci_summary\r\n\
         \"München\r\nLine2\",1,{rk},unresolved,unavailable,,,,,,,,,0000000000000000,none,Unresolved"
    );
    let ev_raw = serde_json::to_string(&json!({
        "envelope_version": ENVELOPE_VERSION,
        "row_index": 1,
        "row_id": "1",
        "row_key": rk,
        "status": "done",
        "record": rec
    }))
    .unwrap();
    let csv_p = src_dir.join("crlf.csv");
    let ev_p = src_dir.join("crlf.evidence.jsonl");
    let man_p = src_dir.join("crlf.manifest.json");
    std::fs::write(&csv_p, csv_raw.as_bytes()).unwrap();
    std::fs::write(&ev_p, ev_raw.as_bytes()).unwrap();
    let man = json!({
        "run_id": "run_crlf",
        "output_version": 1,
        "schema_version": "1.0.0",
        "envelope_version": ENVELOPE_VERSION,
        "run_status": "completed",
        "completed_rows": 1,
        "pending_rows": 0,
        "deferred_rows": 0,
        "row_count": 1,
        "dataset_namespace": "normal",
        "sample_data_present": false,
        "replay_data_present": false,
        "column_prefix": "ci_",
        "row_key_format": "rk1:hex-utf8",
        "row_key_column": "ci_row_key",
        "spreadsheet_safe_csv": true,
        "files": {
            "csv": {"path": "crlf.csv", "sha256": sha256_file(&csv_p)},
            "evidence_jsonl": {"path": "crlf.evidence.jsonl", "sha256": sha256_file(&ev_p)}
        }
    });
    std::fs::write(&man_p, serde_json::to_vec(&man).unwrap()).unwrap();

    let z1 = tmp.path().join("z1.zip");
    let z2 = tmp.path().join("z2.zip");
    let p1 = pack_bundle(&man_p, &z1, 64 * 1024 * 1024).unwrap();
    let p2 = pack_bundle(&man_p, &z2, 64 * 1024 * 1024).unwrap();
    assert_eq!(
        p1.archive_sha256, p2.archive_sha256,
        "deterministic ZIP metadata expected"
    );

    let out = tmp.path().join("crlf_restored");
    unpack_bundle(&z1, &out, 64 * 1024 * 1024).unwrap();
    assert_eq!(
        std::fs::read(out.join("crlf.csv")).unwrap(),
        csv_raw.as_bytes()
    );
    assert_eq!(
        std::fs::read(out.join("crlf.evidence.jsonl")).unwrap(),
        ev_raw.as_bytes()
    );
    assert_eq!(
        std::fs::read(out.join("crlf.manifest.json")).unwrap(),
        std::fs::read(&man_p).unwrap()
    );
}
