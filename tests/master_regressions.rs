use assert_cmd::Command;
use company_intel::clock::MockClock;
use company_intel::config::AppConfig;
use company_intel::datasets::import_local_dataset_ns;
use company_intel::enrich::{
    ColumnMapping, dry_run_enrich_with_options, run_enrich_new, run_enrich_resume,
};
use company_intel::model::IdentityState;
use company_intel::pipeline::LookupOptions;
use company_intel::scheduler::Scheduler;
use company_intel::store::Store;
use company_intel::transport::{HttpRequest, HttpResponse, HttpTransport};
use rusqlite::Connection;
use std::collections::HashSet;
use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

struct FailOnCallTransport {
    calls: AtomicU64,
}

impl HttpTransport for FailOnCallTransport {
    fn get(
        &self,
        req: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = company_intel::error::Result<HttpResponse>> + Send + '_>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            panic!("unexpected outbound transport call to {}", req.url);
        })
    }
}

struct CountingMockTransport {
    calls: AtomicU64,
    status: u16,
    body: String,
}

impl HttpTransport for CountingMockTransport {
    fn get(
        &self,
        req: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = company_intel::error::Result<HttpResponse>> + Send + '_>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let status = self.status;
        let body = self.body.as_bytes().to_vec();
        Box::pin(async move {
            Ok(HttpResponse {
                status,
                final_url: req.url,
                content_type: Some("application/json".to_string()),
                etag: None,
                last_modified: None,
                retry_after: None,
                rate_limit_remaining: None,
                rate_limit_limit: None,
                rate_limit_reset: None,
                body,
            })
        })
    }
}

fn bin() -> Command {
    Command::cargo_bin("intel").unwrap()
}

fn uk_ref_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("AI_UK_PILOT/reference.csv")
}

fn uk_queries_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("AI_UK_PILOT/queries.csv")
}

fn ch_sample_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/companies_house_sample.csv")
}

fn sec_sample_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sec_tickers_sample.json")
}

/// 4C: Review batch atomicity, stale REVERT protection, duplicate/contradiction rejection,
/// preview writes nothing, no-clobber export, and explicit overwrite.
#[test]
fn review_atomicity_stale_revert_preview_and_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            uk_ref_path().to_str().unwrap(),
        ])
        .assert()
        .success();

    let enrich_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            uk_queries_path().to_str().unwrap(),
            "--sources",
            "companies-house-basic",
            "--output",
            d.join("out.csv").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(enrich_out.status.code(), Some(2));
    let enrich_json: serde_json::Value = serde_json::from_slice(&enrich_out.stdout).unwrap();
    let run_id = enrich_json["run_id"].as_str().unwrap().to_string();

    let queue_csv = d.join("queue.csv");
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--export",
            queue_csv.to_str().unwrap(),
        ])
        .assert()
        .success();

    let mut rdr = csv::Reader::from_path(&queue_csv).unwrap();
    let headers = rdr.headers().unwrap().clone();
    assert!(headers.iter().any(|h| h == "active_decision_id"));
    let all_rows: Vec<csv::StringRecord> = rdr.records().map(|r| r.unwrap()).collect();
    drop(rdr);
    let col = |name: &str| headers.iter().position(|h| h == name).unwrap();

    let first = all_rows[0].clone();
    let first_row_id = first.get(col("row_id")).unwrap().to_string();
    let second = all_rows
        .iter()
        .find(|r| r.get(col("row_id")).unwrap() != first_row_id)
        .unwrap()
        .clone();
    let second_row_id = second.get(col("row_id")).unwrap().to_string();

    let write_batch = |path: &Path, entries: &[Vec<String>]| {
        let mut wtr = csv::Writer::from_path(path).unwrap();
        wtr.write_record(headers.iter()).unwrap();
        for e in entries {
            wtr.write_record(e).unwrap();
        }
        wtr.flush().unwrap();
    };
    let row_vec = |r: &csv::StringRecord, action: &str, fp_override: Option<&str>| {
        let mut v: Vec<String> = r.iter().map(|s| s.to_string()).collect();
        v[col("action")] = action.to_string();
        if let Some(fp) = fp_override {
            v[col("candidate_set_fingerprint")] = fp.to_string();
        }
        v
    };

    // Helper to inspect persisted DB directly after CLI closes.
    let inspect = |rid: &str, row_id: &str| -> (String, i64, i64) {
        let conn = Connection::open(d.join("intel.db")).unwrap();
        conn.query_row(
            "SELECT identity_state, output_version,
                    (SELECT COUNT(*) FROM review_decisions WHERE run_id = ?1)
             FROM run_rows JOIN runs USING(run_id)
             WHERE run_id = ?1 AND row_id = ?2",
            rusqlite::params![rid, row_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };

    let (st0, ver0, dec0) = inspect(&run_id, &first_row_id);
    assert_eq!((st0.as_str(), ver0, dec0), ("review", 1, 0));

    // 1. Valid SELECT followed by stale fingerprint SELECT -> exit 3, ZERO partial mutations!
    let mixed_bad = d.join("mixed_bad.csv");
    write_batch(
        &mixed_bad,
        &[
            row_vec(&first, "SELECT", None),
            row_vec(&second, "SELECT", Some("stale_fp")),
        ],
    );
    let bad_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            mixed_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(3));
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 1, 0));
    assert_eq!(inspect(&run_id, &second_row_id), ("review".into(), 1, 0));

    // 2. Duplicate/contradictory actions for the same row -> exit 3, ZERO mutations!
    let dup_bad = d.join("dup_bad.csv");
    write_batch(
        &dup_bad,
        &[
            row_vec(&first, "SELECT", None),
            row_vec(&first, "REJECT", None),
        ],
    );
    let dup_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            dup_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(dup_out.status.code(), Some(3));
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 1, 0));

    // 3. Preview valid SELECT -> exit 0, reports proposed change, writes NOTHING!
    let good_sel = d.join("good_sel.csv");
    write_batch(&good_sel, &[row_vec(&first, "SELECT", None)]);
    let prev_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "review",
            &run_id,
            "--apply",
            good_sel.to_str().unwrap(),
            "--preview",
        ])
        .output()
        .unwrap();
    assert_eq!(prev_out.status.code(), Some(0));
    let prev_json: serde_json::Value = serde_json::from_slice(&prev_out.stdout).unwrap();
    assert_eq!(prev_json["preview"], true);
    assert_eq!(prev_json["applied"], 1);
    assert_eq!(prev_json["sample_changes"][0]["from_state"], "review");
    assert_eq!(prev_json["sample_changes"][0]["to_state"], "user_selected");
    // DB must remain completely untouched after preview!
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 1, 0));

    // 4. All-blank CSV leaves output_version unchanged.
    let blank_csv = d.join("blank.csv");
    write_batch(&blank_csv, &[row_vec(&first, "", None)]);
    let blank_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "review",
            &run_id,
            "--apply",
            blank_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(blank_out.status.code(), Some(0));
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 1, 0));

    // 5. Real SELECT applies atomically and bumps output_version to 2.
    let sel_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "review",
            &run_id,
            "--apply",
            good_sel.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sel_out.status.code(), Some(0));
    assert_eq!(
        inspect(&run_id, &first_row_id),
        ("user_selected".into(), 2, 1)
    );

    // 6. Stale REVERT (bad fingerprint OR stale active_decision_id) -> DENIED exit 3!
    let stale_rev_fp = d.join("stale_rev_fp.csv");
    write_batch(
        &stale_rev_fp,
        &[row_vec(&first, "REVERT", Some("stale_fp"))],
    );
    let sr1 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            stale_rev_fp.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sr1.status.code(), Some(3));
    assert_eq!(
        inspect(&run_id, &first_row_id),
        ("user_selected".into(), 2, 1)
    );

    // Old queue row has blank active_decision_id, but active decision #1 now exists -> DENIED!
    let stale_rev_old_q = d.join("stale_rev_old_q.csv");
    write_batch(&stale_rev_old_q, &[row_vec(&first, "REVERT", None)]);
    let sr2 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            stale_rev_old_q.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sr2.status.code(), Some(3));
    assert_eq!(
        inspect(&run_id, &first_row_id),
        ("user_selected".into(), 2, 1)
    );

    // 7. Valid REVERT with matching active_decision_id=1 restores exact review state once!
    let mut valid_rev_row = row_vec(&first, "REVERT", None);
    valid_rev_row[col("active_decision_id")] = "1".to_string();
    let valid_rev = d.join("valid_rev.csv");
    write_batch(&valid_rev, &[valid_rev_row]);
    let vr = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            valid_rev.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(vr.status.code(), Some(0));
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 3, 1));

    // Replaying the same REVERT is now denied!
    let vr2 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            valid_rev.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(vr2.status.code(), Some(3));
    assert_eq!(inspect(&run_id, &first_row_id), ("review".into(), 3, 1));

    // 8. Export review queue refuses to overwrite sentinel without --overwrite; succeeds with --overwrite.
    std::fs::write(&queue_csv, "KEEP THIS FILE").unwrap();
    let no_clobber = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--export",
            queue_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(no_clobber.status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(&queue_csv).unwrap(),
        "KEEP THIS FILE"
    );

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--export",
            queue_csv.to_str().unwrap(),
            "--overwrite",
        ])
        .assert()
        .success();
    assert_ne!(
        std::fs::read_to_string(&queue_csv).unwrap(),
        "KEEP THIS FILE"
    );

    // 9. `intel runs list`, `show`, and `export` work completely offline.
    let list_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "runs",
            "list",
        ])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let runs: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(runs[0]["run_id"], run_id);
    assert_eq!(runs[0]["dataset_namespace"], "normal");

    let reexport = d.join("reexported.csv");
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "runs",
            "export",
            &run_id,
            "--output",
            reexport.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(reexport.exists());
    assert!(d.join("reexported.evidence.jsonl").exists());
    assert!(d.join("reexported.manifest.json").exists());
}

/// Stage 1A: Normal <-> sample resume refused in both directions; matching resume uses pinned dataset version.
#[test]
fn dataset_namespace_resume_guards_and_version_pinning() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            uk_ref_path().to_str().unwrap(),
            "--effective-date",
            "2026-12-01",
        ])
        .assert()
        .success();
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--sample-dataset",
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            ch_sample_path().to_str().unwrap(),
            "--effective-date",
            "2026-12-01",
        ])
        .assert()
        .success();

    // Create a 2-row CSV where row 1 is local GB:00445790 (Tesco) and row 2 needs a remote GLEIF call
    // so --max-requests 0 finishes row 1 locally and pauses on row 2 deterministically!
    let csv_path = d.join("mixed.csv");
    std::fs::write(
        &csv_path,
        "row_id,name,country,registry,number\n1,,GB,GB,00445790\n2,Unindexed Remote Corp,US,,\n",
    )
    .unwrap();

    // Normal run completes row 1 (Tesco) and pauses on row 2 (budget exhausted before remote call).
    let norm_pause = bin()
        .args([
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            csv_path.to_str().unwrap(),
            "--max-requests",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(norm_pause.status.code(), Some(5));
    let np_json: serde_json::Value = serde_json::from_slice(&norm_pause.stdout).unwrap();
    let norm_rid = np_json["run_id"].as_str().unwrap().to_string();
    assert_eq!(np_json["completed_rows"], 1);
    assert_eq!(np_json["verified_rows"], 1);

    // Resuming normal run with --sample-dataset MUST fail closed!
    let sw1 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--sample-dataset",
            "enrich",
            "--resume",
            &norm_rid,
            "--output",
            d.join("sw1.csv").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(sw1.status.code(), Some(0));
    assert!(!d.join("sw1.csv").exists());

    // Sample run completes row 1 (Meridian sample) and pauses on row 2.
    let samp_pause = bin()
        .args([
            "--data-dir",
            d.to_str().unwrap(),
            "--sample-dataset",
            "--format",
            "json",
            "enrich",
            csv_path.to_str().unwrap(),
            "--max-requests",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(samp_pause.status.code(), Some(5));
    let sp_json: serde_json::Value = serde_json::from_slice(&samp_pause.stdout).unwrap();
    let samp_rid = sp_json["run_id"].as_str().unwrap().to_string();

    // Resuming sample run WITHOUT --sample-dataset MUST fail closed!
    let sw2 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "enrich",
            "--resume",
            &samp_rid,
            "--output",
            d.join("sw2.csv").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(sw2.status.code(), Some(0));
    assert!(!d.join("sw2.csv").exists());

    // Import a SECOND normal dataset with the SAME effective_date but different content!
    // Must disambiguate version so the pinned version 2026-12-01 stays intact!
    let alt_csv = d.join("alt_ref.csv");
    std::fs::write(
        &alt_csv,
        "CompanyName,CompanyNumber,CompanyStatus\nALTERNATE CORP LTD,00445790,Active\n",
    )
    .unwrap();
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            alt_csv.to_str().unwrap(),
            "--effective-date",
            "2026-12-01",
        ])
        .assert()
        .success();

    // Matching-mode resume on normal run still reads the pinned 2026-12-01 Tesco snapshot (not alternate!).
    let ok_exp = d.join("norm_ok.csv");
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "runs",
            "export",
            &norm_rid,
            "--output",
            ok_exp.to_str().unwrap(),
        ])
        .assert()
        .success();
    let norm_csv = std::fs::read_to_string(&ok_exp).unwrap();
    assert!(norm_csv.contains("TESCO PLC"));
    assert!(norm_csv.contains("ci_data_origin"));

    // Sample export visibly labels sample provenance in flat CSV & manifest!
    let samp_exp = d.join("samp_ok.csv");
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "runs",
            "export",
            &samp_rid,
            "--output",
            samp_exp.to_str().unwrap(),
        ])
        .assert()
        .success();
    let samp_csv = std::fs::read_to_string(&samp_exp).unwrap();
    assert!(samp_csv.contains("sample_fixture"));
    let samp_man: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("samp_ok.manifest.json")).unwrap()).unwrap();
    assert_eq!(samp_man["dataset_namespace"], "sample");
    assert_eq!(samp_man["sample_data_present"], true);
}

/// Stage 1B: Sample provenance preserved across CRLF, UTF-8 BOM, quoting, ZIP, and JSON reformatting.
/// Legitimate file overlapping one company number stays usable in normal namespace.
#[test]
fn sample_detection_survives_format_roundtrips_and_allows_legit_overlap() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let sample_bytes = std::fs::read(ch_sample_path()).unwrap();

    // 1. CRLF + UTF-8 BOM
    let mut crlf_bom = vec![0xEF, 0xBB, 0xBF];
    let text = String::from_utf8(sample_bytes.clone()).unwrap();
    crlf_bom.extend_from_slice(text.replace('\n', "\r\n").as_bytes());
    let crlf_path = tmp.path().join("renamed_crlf.csv");
    std::fs::write(&crlf_path, &crlf_bom).unwrap();
    assert!(
        import_local_dataset_ns(
            &store,
            "companies-house-basic",
            &crlf_path,
            None,
            10_000_000,
            false
        )
        .is_err()
    );

    // 2. ZIP-wrapped sample CSV
    let zip_path = tmp.path().join("wrapped_sample.zip");
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("inner/data.csv", opts).unwrap();
        zw.write_all(&crlf_bom).unwrap();
        zw.finish().unwrap();
    }
    assert!(
        import_local_dataset_ns(
            &store,
            "companies-house-basic",
            &zip_path,
            None,
            10_000_000,
            false
        )
        .is_err()
    );

    // 3. Pretty-printed / key-reordered SEC sample JSON
    let sec_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(sec_sample_path()).unwrap()).unwrap();
    let sec_pretty = serde_json::to_vec_pretty(&sec_val).unwrap();
    let sec_pretty_path = tmp.path().join("reformatted_sec.json");
    std::fs::write(&sec_pretty_path, &sec_pretty).unwrap();
    assert!(
        import_local_dataset_ns(
            &store,
            "sec-tickers",
            &sec_pretty_path,
            None,
            10_000_000,
            false
        )
        .is_err()
    );

    // 4. Legitimate user file overlapping one company number (00445790) MUST succeed in normal namespace!
    let legit_path = tmp.path().join("legit_overlap.csv");
    std::fs::write(
        &legit_path,
        "CompanyName,CompanyNumber,CompanyStatus\nTESCO PLC,00445790,Active\n",
    )
    .unwrap();
    let rep = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &legit_path,
        Some("2026-12-10"),
        10_000_000,
        false,
    )
    .unwrap();
    assert_eq!(rep.dataset_id, "companies-house-basic");
}

/// Stage 1C: SEC ticker sample import NEVER displaces normal control dataset (in either order or across reopen).
#[test]
fn sec_tickers_namespace_isolation_both_orders_and_v5_migration() {
    // Order 1: normal -> sample
    let tmp1 = tempfile::tempdir().unwrap();
    let ctrl = tmp1.path().join("ctrl.json");
    std::fs::write(
        &ctrl,
        r#"{"fields":["cik","name","ticker","exchange"],"data":[[888001,"TEST CONTROL ENTITY","CONTROL","Nasdaq"]]}"#,
    )
    .unwrap();
    {
        let store = Store::open(tmp1.path()).unwrap();
        import_local_dataset_ns(
            &store,
            "sec-tickers",
            &ctrl,
            Some("2026-12-01"),
            10_000_000,
            false,
        )
        .unwrap();
        import_local_dataset_ns(
            &store,
            "sec-tickers",
            &sec_sample_path(),
            Some("2026-12-01"),
            10_000_000,
            true,
        )
        .unwrap();
    }
    // Reopen SQLite and verify BOTH namespaces independently!
    let store1 = Store::open(tmp1.path()).unwrap();
    let normal_active = store1
        .active_dataset_ns("sec-tickers", "normal")
        .unwrap()
        .unwrap();
    let sample_active = store1
        .active_dataset_ns("sec-tickers", "sample")
        .unwrap()
        .unwrap();
    assert_eq!(normal_active.origin_kind, "user_supplied_local");
    assert_eq!(sample_active.origin_kind, "known_sample_fixture");
    assert_eq!(store1.lookup_sec_ticker("CONTROL").unwrap().len(), 1);
    assert!(store1.lookup_sec_ticker("SACME").unwrap().is_empty());
    assert_eq!(
        store1
            .lookup_sec_ticker_ns("SACME", "sample")
            .unwrap()
            .len(),
        1
    );
    assert!(
        store1
            .search_sec_tickers_by_name("SYNTHETIC ACME", 5)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store1
            .search_sec_tickers_by_name_ns("SYNTHETIC ACME", 5, "sample")
            .unwrap()
            .len(),
        1
    );

    // Order 2: sample -> normal
    let tmp2 = tempfile::tempdir().unwrap();
    let ctrl2 = tmp2.path().join("ctrl.json");
    std::fs::copy(&ctrl, &ctrl2).unwrap();
    let store2 = Store::open(tmp2.path()).unwrap();
    import_local_dataset_ns(
        &store2,
        "sec-tickers",
        &sec_sample_path(),
        Some("2026-12-01"),
        10_000_000,
        true,
    )
    .unwrap();
    assert!(store2.lookup_sec_ticker("CONTROL").unwrap().is_empty());
    assert!(
        store2
            .active_dataset_ns("sec-tickers", "normal")
            .unwrap()
            .is_none()
    );
    import_local_dataset_ns(
        &store2,
        "sec-tickers",
        &ctrl2,
        Some("2026-12-01"),
        10_000_000,
        false,
    )
    .unwrap();
    assert_eq!(store2.lookup_sec_ticker("CONTROL").unwrap().len(), 1);
    assert_eq!(
        store2
            .lookup_sec_ticker_ns("SACME", "sample")
            .unwrap()
            .len(),
        1
    );

    // v5 -> v6 migration reconciles legacy misclassified sample sec-tickers rows!
    let tmp3 = tempfile::tempdir().unwrap();
    let db_path = tmp3.path().join("intel.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (5, '2026-12-01', 'v5');
             CREATE TABLE runs (
                run_id TEXT PRIMARY KEY, input_path TEXT NOT NULL, input_sha256 TEXT NOT NULL,
                options_json TEXT NOT NULL, schema_version TEXT NOT NULL, resolver_version TEXT NOT NULL,
                dataset_versions_json TEXT NOT NULL, total_rows INTEGER NOT NULL, completed_rows INTEGER NOT NULL DEFAULT 0,
                verified_rows INTEGER NOT NULL DEFAULT 0, review_rows INTEGER NOT NULL DEFAULT 0,
                conflict_rows INTEGER NOT NULL DEFAULT 0, unresolved_rows INTEGER NOT NULL DEFAULT 0,
                requests_used INTEGER NOT NULL DEFAULT 0, max_requests INTEGER, status TEXT NOT NULL,
                output_version INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                cache_namespace TEXT NOT NULL DEFAULT 'live', is_synthetic INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE datasets (
                dataset_id TEXT NOT NULL, version TEXT NOT NULL, source_url TEXT NOT NULL,
                retrieved_at TEXT NOT NULL, effective_date TEXT, sha256 TEXT, byte_size INTEGER NOT NULL,
                row_count INTEGER NOT NULL, is_active INTEGER NOT NULL DEFAULT 0,
                dataset_namespace TEXT NOT NULL DEFAULT 'normal',
                origin_kind TEXT NOT NULL DEFAULT 'legacy_unverified',
                quarantined INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (dataset_id, version)
             );
             INSERT INTO datasets VALUES ('sec-tickers', 'sample:20261201', 'file://x', '2026-12-01', NULL, 'abc', 10, 1, 1, 'normal', 'legacy_unverified', 0);
             INSERT INTO runs VALUES ('legacy_run', 'x.csv', 'sha', '{}', '1.0.0', '0.1.0', '{}', 1, 1, 1, 0, 0, 0, 0, NULL, 'completed', 1, '2026-12-01', '2026-12-01', 'live', 0);",
        )
        .unwrap();
    }
    let store3 = Store::open(tmp3.path()).unwrap();
    let rec = store3
        .get_dataset("sec-tickers", "sample:20261201")
        .unwrap()
        .unwrap();
    assert_eq!(rec.dataset_namespace, "sample");
    assert!(rec.quarantined);
    let leg = store3.get_run("legacy_run").unwrap().unwrap();
    assert!(leg.dataset_namespace.is_none());
}

/// Section 6: Offline UK pilot dry-run reports 0-0 external requests and zero GLEIF transmission.
/// --max-requests 0 completes all 21 local UK pilot rows (12 verified, 3 review, 6 conflict, exit 2).
#[tokio::test]
async fn dry_run_uk_pilot_exact_and_zero_budget_local_completion() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &uk_ref_path(),
        Some("2026-12-01"),
        50_000_000,
        false,
    )
    .unwrap();

    let mut only_ch = HashSet::new();
    only_ch.insert("companies-house-basic".to_string());
    let rep = dry_run_enrich_with_options(
        &store,
        &uk_queries_path(),
        &ColumnMapping::default(),
        &[],
        Some(&only_ch),
        true,
        "normal",
        false,
    )
    .unwrap();
    assert_eq!(rep.total_rows, 21);
    assert_eq!(rep.estimated_requests_min, 0);
    assert_eq!(rep.estimated_requests_max, 0);
    assert!(rep.destination_services.is_empty());
    assert!(rep.fields_transmitted.is_empty());
    assert_eq!(rep.local_datasets_used.len(), 1);

    // Run with FailOnCallTransport AND max_requests = Some(0): ALL 21 local rows must complete!
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().to_path_buf());
    cfg.offline = true;
    cfg.max_requests = Some(0);
    let clock = Arc::new(MockClock::new(
        chrono::DateTime::parse_from_rfc3339("2026-12-23T05:00:00Z")
            .unwrap()
            .into(),
    ));
    let transport = Arc::new(FailOnCallTransport {
        calls: AtomicU64::new(0),
    });
    let sched = Scheduler::new(cfg, store.clone(), clock, transport.clone());
    let opts = LookupOptions {
        requested_fields: Vec::new(),
        enabled_sources: Some(only_ch),
        explain: false,
        pinned_datasets: None,
        pinned_dataset_shas: None,
    };
    let out_csv = tmp.path().join("uk_zero_budget.csv");
    let res = run_enrich_new(
        &sched,
        &uk_queries_path(),
        &ColumnMapping::default(),
        &opts,
        Some(&out_csv),
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
    assert_eq!(res.status, "completed");
    assert_eq!(res.completed_rows, 21);
    assert_eq!(res.verified_rows, 12);
    assert_eq!(res.review_rows, 3);
    assert_eq!(res.conflict_rows, 6);
    assert_eq!(res.requests_used, 0);

    // Online uncached request with max_requests = 0 pauses cleanly with 0 transport calls!
    let tmp_online = tempfile::tempdir().unwrap();
    let store_on = Store::open(tmp_online.path()).unwrap();
    let mut cfg_on = AppConfig::default_with_data_dir(tmp_online.path().to_path_buf());
    cfg_on.offline = false;
    cfg_on.max_requests = Some(0);
    let clock_on = Arc::new(MockClock::new(
        chrono::DateTime::parse_from_rfc3339("2026-12-23T05:00:00Z")
            .unwrap()
            .into(),
    ));
    let mock = Arc::new(CountingMockTransport {
        calls: AtomicU64::new(0),
        status: 200,
        body: r#"{"data":[]}"#.to_string(),
    });
    let sched_on = Scheduler::new(cfg_on, store_on.clone(), clock_on, mock.clone());
    let one_csv = tmp_online.path().join("one_remote.csv");
    std::fs::write(&one_csv, "row_id,name,country\n1,Acme Remote,US\n").unwrap();
    let paused = run_enrich_new(
        &sched_on,
        &one_csv,
        &ColumnMapping::default(),
        &LookupOptions::default(),
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(paused.status, "paused");
    assert_eq!(paused.completed_rows, 0);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);

    // Resume with budget 1 completes the deferred row with zero duplicate effects!
    let mut cfg_on2 = AppConfig::default_with_data_dir(tmp_online.path().to_path_buf());
    cfg_on2.offline = false;
    cfg_on2.max_requests = Some(1);
    let clock_on2 = Arc::new(MockClock::new(
        chrono::DateTime::parse_from_rfc3339("2026-12-23T05:00:01Z")
            .unwrap()
            .into(),
    ));
    let sched_on2 = Scheduler::new(cfg_on2, store_on.clone(), clock_on2, mock.clone());
    let resumed = run_enrich_resume(&sched_on2, &paused.run_id, None, false)
        .await
        .unwrap();
    assert_eq!(resumed.status, "completed");
    assert_eq!(resumed.completed_rows, 1);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    let row = store_on
        .get_row_by_id(&paused.run_id, "1")
        .unwrap()
        .unwrap();
    assert_eq!(
        row.record.unwrap().identity_state,
        IdentityState::Unresolved
    );
}

/// Section 9.4: Standalone `intel verify` checks exported bundle integrity with zero DB and zero network.
#[test]
fn verify_bundle_clean_and_tamper_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            uk_ref_path().to_str().unwrap(),
        ])
        .assert()
        .success();

    let bundle_dir = d.join("bundle");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let out_csv = bundle_dir.join("pilot.csv");
    let en = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            uk_queries_path().to_str().unwrap(),
            "--sources",
            "companies-house-basic",
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(en.status.code(), Some(2));
    let manifest = bundle_dir.join("pilot.manifest.json");

    // 1. Clean bundle verifies with ZERO database access (point --data-dir to an empty nonexistent path!).
    let empty_dir = d.join("no_db_here");
    let ok = bin()
        .args([
            "--offline",
            "--data-dir",
            empty_dir.to_str().unwrap(),
            "--format",
            "json",
            "verify",
            manifest.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["declared_row_count"], 21);
    assert_eq!(ok_json["csv_sha256_match"], true);
    assert_eq!(ok_json["jsonl_sha256_match"], true);
    assert_eq!(ok_json["row_id_order_match"], true);
    assert!(!empty_dir.join("intel.db").exists());

    // 2. Tampered CSV byte fails with CSV SHA-256 mismatch.
    let orig_csv = std::fs::read(&out_csv).unwrap();
    let mut tampered = orig_csv.clone();
    tampered.push(b'\n');
    std::fs::write(&out_csv, &tampered).unwrap();
    let bad_csv = bin()
        .args(["--format", "json", "verify", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_csv.status.code(), Some(3));
    let bad_json: serde_json::Value = serde_json::from_slice(&bad_csv.stdout).unwrap();
    assert_eq!(bad_json["csv_sha256_match"], false);
    std::fs::write(&out_csv, &orig_csv).unwrap();

    // 3. Truncated JSONL line fails with distinct error.
    let ev_path = bundle_dir.join("pilot.evidence.jsonl");
    let orig_ev = std::fs::read_to_string(&ev_path).unwrap();
    let mut trunc_ev = orig_ev.clone();
    trunc_ev.push_str("{broken json\n");
    std::fs::write(&ev_path, &trunc_ev).unwrap();
    let bad_ev = bin()
        .args(["--format", "json", "verify", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_ev.status.code(), Some(3));
    let bad_ev_json: serde_json::Value = serde_json::from_slice(&bad_ev.stdout).unwrap();
    assert_eq!(bad_ev_json["jsonl_sha256_match"], false);
    assert_eq!(bad_ev_json["row_id_order_match"], false);
    std::fs::write(&ev_path, &orig_ev).unwrap();

    // 4. Path traversal inside manifest is refused cleanly.
    let orig_man = std::fs::read_to_string(&manifest).unwrap();
    let mut man_val: serde_json::Value = serde_json::from_str(&orig_man).unwrap();
    man_val["files"]["csv"]["path"] = serde_json::json!("../escape.csv");
    std::fs::write(&manifest, serde_json::to_string_pretty(&man_val).unwrap()).unwrap();
    let trav = bin()
        .args(["--format", "json", "verify", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(trav.status.code(), Some(3));
    let trav_json: serde_json::Value = serde_json::from_slice(&trav.stdout).unwrap();
    assert!(
        trav_json["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("unsafe"))
    );
    std::fs::write(&manifest, &orig_man).unwrap();

    // 5. Missing companion file fails cleanly.
    std::fs::remove_file(&ev_path).unwrap();
    let miss = bin()
        .args(["--format", "json", "verify", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(3));
    let miss_json: serde_json::Value = serde_json::from_slice(&miss.stdout).unwrap();
    assert!(
        miss_json["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("missing companion"))
    );
}

/// Review flag validation, destination pre-check, late CSV truncation rollback, and explain missing_field_reason.
#[test]
fn review_flags_destination_precheck_truncated_csv_and_explain_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            uk_ref_path().to_str().unwrap(),
        ])
        .assert()
        .success();

    let en = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            uk_queries_path().to_str().unwrap(),
            "--sources",
            "companies-house-basic",
        ])
        .output()
        .unwrap();
    assert_eq!(en.status.code(), Some(2));
    let run_id = serde_json::from_slice::<serde_json::Value>(&en.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let q = d.join("q.csv");
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--export",
            q.to_str().unwrap(),
        ])
        .assert()
        .success();

    // Incompatible flags refused with exit 3.
    let f1 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--export",
            q.to_str().unwrap(),
            "--apply",
            q.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(f1.status.code(), Some(3));

    let f2 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            q.to_str().unwrap(),
            "--preview",
            "--output",
            d.join("no.csv").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(f2.status.code(), Some(3));

    // Read queue and build a valid SELECT row, then test destination conflict BEFORE DB mutation.
    let mut rdr = csv::Reader::from_path(&q).unwrap();
    let headers = rdr.headers().unwrap().clone();
    let first = rdr.records().next().unwrap().unwrap();
    let col = |name: &str| headers.iter().position(|h| h == name).unwrap();
    let first_rid = first.get(col("row_id")).unwrap().to_string();
    let mut sel_row: Vec<String> = first.iter().map(|s| s.to_string()).collect();
    sel_row[col("action")] = "SELECT".to_string();

    let sel_csv = d.join("sel.csv");
    {
        let mut wtr = csv::Writer::from_path(&sel_csv).unwrap();
        wtr.write_record(headers.iter()).unwrap();
        wtr.write_record(&sel_row).unwrap();
        wtr.flush().unwrap();
    }

    let existing_out = d.join("exists.csv");
    std::fs::write(&existing_out, "DO NOT TOUCH").unwrap();
    let blocked = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            sel_csv.to_str().unwrap(),
            "--output",
            existing_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(3));
    assert_eq!(
        std::fs::read_to_string(&existing_out).unwrap(),
        "DO NOT TOUCH"
    );
    let store = Store::open(d).unwrap();
    assert!(
        store
            .review_history(&run_id, &first_rid)
            .unwrap()
            .is_empty()
    );

    // Late truncated/malformed CSV after a valid SELECT row -> exit 3, ZERO DB mutation!
    let mut bad_tail = std::fs::read_to_string(&sel_csv).unwrap();
    bad_tail.push_str("\"unterminated quote\n");
    let trunc_csv = d.join("trunc.csv");
    std::fs::write(&trunc_csv, &bad_tail).unwrap();
    let tr = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "review",
            &run_id,
            "--apply",
            trunc_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(tr.status.code(), Some(3));
    assert!(
        store
            .review_history(&run_id, &first_rid)
            .unwrap()
            .is_empty()
    );

    // Explain withheld field on an ambiguous row includes actionable missing_field_reason!
    let exp = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "explain",
            &run_id,
            "--row",
            &first_rid,
            "--field",
            "legal_name",
        ])
        .output()
        .unwrap();
    assert_eq!(exp.status.code(), Some(2));
    let exp_json: serde_json::Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert!(
        exp_json["missing_field_reason"]
            .as_str()
            .unwrap()
            .contains("disputed_or_unaccepted_identity")
    );

    // `runs show` on nonexistent run returns helpful error.
    let nf = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "runs",
            "show",
            "run_does_not_exist",
        ])
        .output()
        .unwrap();
    assert_ne!(nf.status.code(), Some(0));
}

/// Pinned dataset disappearance and legacy pre-v6 run both fail closed on resume while history stays readable.
#[test]
fn missing_pinned_dataset_and_legacy_run_refuse_unsafe_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            uk_ref_path().to_str().unwrap(),
            "--effective-date",
            "2026-12-01",
        ])
        .assert()
        .success();

    let csv_path = d.join("mixed.csv");
    std::fs::write(
        &csv_path,
        "row_id,name,country,registry,number\n1,,GB,GB,00445790\n2,Remote Co,US,,\n",
    )
    .unwrap();
    let paused = bin()
        .args([
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            csv_path.to_str().unwrap(),
            "--max-requests",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(paused.status.code(), Some(5));
    let rid = serde_json::from_slice::<serde_json::Value>(&paused.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Delete the pinned snapshot row directly to simulate a missing pinned version.
    {
        let conn = Connection::open(d.join("intel.db")).unwrap();
        conn.execute(
            "DELETE FROM datasets WHERE dataset_id='companies-house-basic' AND version='2026-12-01'",
            [],
        )
        .unwrap();
    }
    let miss_res = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "enrich",
            "--resume",
            &rid,
        ])
        .output()
        .unwrap();
    assert_ne!(miss_res.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&miss_res.stderr).contains("no longer present"));

    // Simulate a legacy pre-v6 run (no dataset_namespace / dataset_pins in runs or options_json):
    // resume refuses, `runs show` still works!
    {
        let conn = Connection::open(d.join("intel.db")).unwrap();
        let opt_s: String = conn
            .query_row(
                "SELECT options_json FROM runs WHERE run_id = ?1",
                rusqlite::params![rid],
                |r| r.get(0),
            )
            .unwrap();
        let mut opt_v: serde_json::Value = serde_json::from_str(&opt_s).unwrap();
        if let Some(obj) = opt_v.as_object_mut() {
            obj.remove("dataset_namespace");
            obj.remove("dataset_pins");
        }
        conn.execute(
            "UPDATE runs SET dataset_namespace = NULL, dataset_pins_json = NULL, options_json = ?2 WHERE run_id = ?1",
            rusqlite::params![rid, serde_json::to_string(&opt_v).unwrap()],
        )
        .unwrap();
    }
    let leg_res = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "enrich",
            "--resume",
            &rid,
        ])
        .output()
        .unwrap();
    assert_ne!(leg_res.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&leg_res.stderr).contains("pre-v6"));

    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "runs",
            "show",
            &rid,
        ])
        .assert()
        .success();
}

/// Section 9.2: `intel runs diff` compares by stable row_id, ignores reordering/timestamps,
/// flags identity changes, separates field updates, and avoids treating outages as 3 jobs -> 0.
#[test]
fn runs_diff_reordering_field_change_identity_change_and_outage() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();

    let ref_v1 = d.join("ref_v1.csv");
    std::fs::write(
        &ref_v1,
        "CompanyName,CompanyNumber,CompanyStatus\nALPHA LTD,00001001,Active\nBETA LTD,00001002,Active\n",
    )
    .unwrap();
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            ref_v1.to_str().unwrap(),
            "--effective-date",
            "2026-12-01",
        ])
        .assert()
        .success();

    let q1 = d.join("q1.csv");
    std::fs::write(
        &q1,
        "row_id,country,registry,number\nR1,GB,GB,00001001\nR2,GB,GB,00001002\n",
    )
    .unwrap();
    let r1 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            q1.to_str().unwrap(),
            "--sources",
            "companies-house-basic",
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));
    let id1 = serde_json::from_slice::<serde_json::Value>(&r1.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Reordered identical input -> ZERO business changes!
    let q_reordered = d.join("q_reordered.csv");
    std::fs::write(
        &q_reordered,
        "row_id,country,registry,number\nR2,GB,GB,00001002\nR1,GB,GB,00001001\n",
    )
    .unwrap();
    let r2 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            q_reordered.to_str().unwrap(),
            "--sources",
            "companies-house-basic",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let id2 = serde_json::from_slice::<serde_json::Value>(&r2.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let d_same = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "runs",
            "diff",
            &id1,
            &id2,
        ])
        .output()
        .unwrap();
    assert_eq!(d_same.status.code(), Some(0));
    let ds_json: serde_json::Value = serde_json::from_slice(&d_same.stdout).unwrap();
    assert_eq!(ds_json["counts"]["unchanged"], 2);
    assert_eq!(ds_json["counts"]["needs_attention"], 0);

    // 2. Status change on ALPHA (field_updated) + different company number on R2 (identity_changed)!
    let ref_v2 = d.join("ref_v2.csv");
    std::fs::write(
        &ref_v2,
        "CompanyName,CompanyNumber,CompanyStatus\nALPHA LTD,00001001,Liquidation\nGAMMA LTD,00009999,Active\n",
    )
    .unwrap();
    bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            ref_v2.to_str().unwrap(),
            "--effective-date",
            "2026-12-02",
        ])
        .assert()
        .success();

    let q_changed = d.join("q_changed.csv");
    std::fs::write(
        &q_changed,
        "row_id,country,registry,number\nR1,GB,GB,00001001\nR2,GB,GB,00009999\n",
    )
    .unwrap();
    let r3 = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            q_changed.to_str().unwrap(),
            "--sources",
            "companies-house-basic",
        ])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(0));
    let id3 = serde_json::from_slice::<serde_json::Value>(&r3.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let d_chg = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "runs",
            "diff",
            &id1,
            &id3,
        ])
        .output()
        .unwrap();
    assert_eq!(d_chg.status.code(), Some(0));
    let dc_json: serde_json::Value = serde_json::from_slice(&d_chg.stdout).unwrap();
    assert_eq!(dc_json["counts"]["field_updated"], 1);
    assert_eq!(dc_json["counts"]["identity_changed"], 1);
    assert_eq!(dc_json["counts"]["needs_attention"], 1);

    // 3. Retrieval outage / missing field must be classified as unavailable_due_to_retrieval_failure!
    let store = Store::open(d).unwrap();
    let mut old_rec = store
        .get_row_by_id(&id1, "R1")
        .unwrap()
        .unwrap()
        .record
        .unwrap();
    let mut new_rec = old_rec.clone();
    old_rec.fields.insert(
        "open_postings".to_string(),
        company_intel::model::Evidence {
            evidence_id: "ev_jobs_old".to_string(),
            subject_id: "greenhouse:alpha".to_string(),
            subject_kind: company_intel::model::SubjectKind::JobBoard,
            field_name: "open_postings".to_string(),
            value: serde_json::json!(3),
            source_name: "jobs-greenhouse".to_string(),
            record_ref: "greenhouse:alpha".to_string(),
            locator: "jobs".to_string(),
            observed_at: chrono::Utc::now(),
            effective_date: None,
            dataset_or_digest: None,
            retrieval_mode: company_intel::model::RetrievalMode::Live,
            freshness: company_intel::model::Freshness::Fresh,
            selection_reason: "test".to_string(),
            excerpt: None,
            rule_version: None,
            input_evidence_ids: Vec::new(),
            content_retained: true,
        },
    );
    new_rec.retrieval_state = company_intel::model::RetrievalState::Partial;
    new_rec.fields.remove("open_postings");
    {
        let conn = Connection::open(d.join("intel.db")).unwrap();
        conn.execute(
            "UPDATE run_rows SET record_json = ?3, retrieval_state = ?4 WHERE run_id = ?1 AND row_id = ?2",
            rusqlite::params![
                id1,
                "R1",
                serde_json::to_string(&old_rec).unwrap(),
                old_rec.retrieval_state.as_str()
            ],
        )
        .unwrap();
        conn.execute(
            "UPDATE run_rows SET record_json = ?3, retrieval_state = ?4 WHERE run_id = ?1 AND row_id = ?2",
            rusqlite::params![
                id2,
                "R1",
                serde_json::to_string(&new_rec).unwrap(),
                new_rec.retrieval_state.as_str()
            ],
        )
        .unwrap();
    }
    let d_out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "runs",
            "diff",
            &id1,
            &id2,
        ])
        .output()
        .unwrap();
    assert_eq!(d_out.status.code(), Some(0));
    let do_json: serde_json::Value = serde_json::from_slice(&d_out.stdout).unwrap();
    assert_eq!(do_json["counts"]["unavailable_due_to_retrieval_failure"], 1);
    assert_eq!(do_json["counts"]["field_updated"], 0);
}

/// Section 9.6: Messy spreadsheet diagnostics in `enrich --dry-run` detect BOM, duplicate IDs,
/// formula cells, embedded newlines, numeric coercion, invalid domains, and output prefix collisions.
#[test]
fn dry_run_messy_spreadsheet_diagnostics() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let messy = d.join("messy.csv");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(
        concat!(
            "row_id,name,domain,country,registry,number,ci_legal_name\n",
            "DUP,\"Café, Inc.\",not a domain,GB,GB,445790,=SUM(A1:A2)\n",
            "DUP,\"Line1\nLine2\",valid.example.com,GB,GB,00445790,existing\n",
            "R3,,,,GB,,blank\n",
        )
        .as_bytes(),
    );
    std::fs::write(&messy, &bytes).unwrap();

    let out = bin()
        .args([
            "--offline",
            "--data-dir",
            d.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            messy.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["total_rows"], 3);
    assert_eq!(j["estimated_requests_min"], 0);
    assert_eq!(j["estimated_requests_max"], 0);
    let q = &j["input_quality"];
    assert_eq!(q["bom_detected"], true);
    assert_eq!(q["output_column_prefix"], "intel_");
    assert_eq!(q["repeated_row_ids"], 1);
    assert_eq!(q["empty_identifier_rows"], 1);
    assert_eq!(q["embedded_newline_rows"], 1);
    assert_eq!(q["formula_like_cells"], 1);
    assert_eq!(q["numeric_coercion_warnings"], 1);
    assert_eq!(q["invalid_domains_sample"][0], "not a domain");
}
