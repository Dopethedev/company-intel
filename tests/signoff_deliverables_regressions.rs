use assert_cmd::Command;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use zip::ZipArchive;

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn build_demo_zip_bundle(root: &Path) -> PathBuf {
    let state_dir = root.join("producer_state");
    let out_csv = root.join("results.csv");
    let out_manifest = root.join("results.manifest.json");
    let out_zip = root.join("results.zip");

    let output = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            state_dir.to_str().unwrap(),
            "--replay",
            fixture_path("fixtures/demo_replay.json").to_str().unwrap(),
            "enrich",
            fixture_path("fixtures/demo_companies.csv")
                .to_str()
                .unwrap(),
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(0) | Some(2)),
        "enrich failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let pack = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "bundle",
            "pack",
            out_manifest.to_str().unwrap(),
            "--output",
            out_zip.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pack.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    out_zip
}

#[test]
fn report_pdf_and_brief_html_are_db_free_valid_and_preserve_withholding() {
    let dir = TempDir::new().unwrap();
    let zip_path = build_demo_zip_bundle(dir.path());
    let recipient_db_dir = dir.path().join("must_not_exist_db");

    // 1. Accepted company -> standalone 1-page sign-off PDF
    let pdf_path = dir.path().join("meridian.pdf");
    let res = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            recipient_db_dir.to_str().unwrap(),
            "--format",
            "json",
            "report",
            zip_path.to_str().unwrap(),
            "--row-index",
            "1",
            "--output",
            pdf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "report pdf failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let summary: Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["output_kind"], "pdf");
    assert_eq!(summary["identity_state"], "verified");
    assert_eq!(summary["synthetic_demo"], true);
    assert!(
        !recipient_db_dir.exists(),
        "recipient DB dir must not be created"
    );

    let pdf_bytes = fs::read(&pdf_path).unwrap();
    assert!(pdf_bytes.starts_with(b"%PDF-1.4\n"));
    assert!(pdf_bytes.ends_with(b"%%EOF\n"));
    let actual_sha = hex::encode(Sha256::digest(&pdf_bytes));
    assert_eq!(summary["sha256"].as_str().unwrap(), actual_sha);
    let pdf_text = String::from_utf8_lossy(&pdf_bytes);
    assert!(pdf_text.contains("COMPANY DUE-DILIGENCE SIGN-OFF BRIEF"));
    assert!(pdf_text.contains("Meridian Cloud Systems Ltd"));
    assert!(pdf_text.contains("SYNTHETIC / REPLAY / SAMPLE DATA"));
    assert!(pdf_text.contains("Verified Facts, Sources & Dates"));
    assert!(pdf_text.contains("COMPLIANCE / PROCUREMENT SIGN-OFF"));
    assert!(pdf_text.contains("gleif"));

    // 2. Unaccepted row (review) -> PDF must withhold legal facts
    let review_pdf = dir.path().join("review_row.pdf");
    let rev_res = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            recipient_db_dir.to_str().unwrap(),
            "--format",
            "json",
            "report",
            zip_path.to_str().unwrap(),
            "--row-index",
            "2",
            "--output",
            review_pdf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rev_res.status.success());
    let rev_text = String::from_utf8_lossy(&fs::read(&review_pdf).unwrap()).into_owned();
    assert!(rev_text.contains("NEEDS REVIEW"));
    assert!(rev_text.contains("Legal facts withheld"));

    // 3. Compact 1-page print-optimized HTML (--brief)
    let brief_path = dir.path().join("meridian_brief.html");
    let brief_res = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            recipient_db_dir.to_str().unwrap(),
            "--format",
            "json",
            "report",
            zip_path.to_str().unwrap(),
            "--row-index",
            "1",
            "--output",
            brief_path.to_str().unwrap(),
            "--brief",
        ])
        .output()
        .unwrap();
    assert!(brief_res.status.success());
    let brief_sum: Value = serde_json::from_slice(&brief_res.stdout).unwrap();
    assert_eq!(brief_sum["output_kind"], "brief_html");
    let brief_html = fs::read_to_string(&brief_path).unwrap();
    assert!(brief_html.contains("COMPANY DUE-DILIGENCE SIGN-OFF BRIEF"));
    assert!(brief_html.contains("COMPLIANCE / PROCUREMENT SIGN-OFF"));
    assert!(brief_html.contains("@page{size:auto;margin:10mm;}"));
    assert!(brief_html.contains("default-src 'none'"));

    // 4. Refuses to overwrite existing output file (exit 3)
    let clobber = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "report",
            zip_path.to_str().unwrap(),
            "--row-index",
            "1",
            "--output",
            pdf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(clobber.status.code(), Some(3));
    assert!(!recipient_db_dir.exists());
}

#[test]
fn bundle_xlsx_and_packet_generate_verified_deliverables_with_formula_safety() {
    let dir = TempDir::new().unwrap();
    let zip_path = build_demo_zip_bundle(dir.path());
    let recipient_db_dir = dir.path().join("recipient_no_db");

    // 1. Standalone 4-tab Excel workbook
    let xlsx_path = dir.path().join("signoff.xlsx");
    let xres = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            recipient_db_dir.to_str().unwrap(),
            "--format",
            "json",
            "bundle",
            "xlsx",
            zip_path.to_str().unwrap(),
            "--output",
            xlsx_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        xres.status.success(),
        "bundle xlsx failed: {}",
        String::from_utf8_lossy(&xres.stderr)
    );
    let xsum: Value = serde_json::from_slice(&xres.stdout).unwrap();
    assert_eq!(xsum["ok"], true);
    assert_eq!(xsum["total_rows"], 5);
    assert_eq!(xsum["accepted_rows"], 2);
    assert_eq!(xsum["review_or_flagged_rows"], 3);
    assert!(xsum["facts_exported"].as_u64().unwrap() >= 10);
    assert!(!recipient_db_dir.exists());

    // Inspect the ZIP/OOXML structure directly
    let file = fs::File::open(&xlsx_path).unwrap();
    let mut za = ZipArchive::new(file).unwrap();
    for required in [
        "[Content_Types].xml",
        "_rels/.rels",
        "docProps/core.xml",
        "docProps/app.xml",
        "xl/workbook.xml",
        "xl/_rels/workbook.xml.rels",
        "xl/styles.xml",
        "xl/worksheets/sheet1.xml",
        "xl/worksheets/sheet2.xml",
        "xl/worksheets/sheet3.xml",
        "xl/worksheets/sheet4.xml",
    ] {
        let mut entry = za
            .by_name(required)
            .unwrap_or_else(|e| panic!("missing OOXML part {required}: {e}"));
        let mut s = String::new();
        entry.read_to_string(&mut s).unwrap();
        assert!(!s.is_empty());
        assert!(
            !s.contains("<f>"),
            "workbook must never emit executable formulas"
        );
    }
    let mut sheet2 = String::new();
    za.by_name("xl/worksheets/sheet2.xml")
        .unwrap()
        .read_to_string(&mut sheet2)
        .unwrap();
    assert!(sheet2.contains("Meridian Cloud Systems Ltd"));
    assert!(sheet2.contains("[Identity withheld]"));
    assert!(sheet2.contains("state=\"frozen\""));
    assert!(sheet2.contains("<autoFilter"));

    let mut sheet3 = String::new();
    za.by_name("xl/worksheets/sheet3.xml")
        .unwrap()
        .read_to_string(&mut sheet3)
        .unwrap();
    assert!(sheet3.contains("gleif"));
    assert!(sheet3.contains("549300DEMO0000000001"));
    assert!(
        !sheet3.contains("Northstar"),
        "unaccepted review row must not appear in Facts and Sources"
    );

    // 2. Full compliance packet folder (summary.xlsx + 1 PDF per row + PACKET_MANIFEST.json)
    let packet_dir = dir.path().join("deliverable_packet");
    let pres = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            recipient_db_dir.to_str().unwrap(),
            "--format",
            "json",
            "bundle",
            "packet",
            zip_path.to_str().unwrap(),
            "--output-dir",
            packet_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pres.status.success(),
        "bundle packet failed: {}",
        String::from_utf8_lossy(&pres.stderr)
    );
    let psum: Value = serde_json::from_slice(&pres.stdout).unwrap();
    assert_eq!(psum["ok"], true);
    assert_eq!(psum["pdf_count"], 5);
    assert!(packet_dir.join("summary.xlsx").is_file());
    assert!(packet_dir.join("PACKET_MANIFEST.json").is_file());
    assert!(!recipient_db_dir.exists());

    // Verify every listed PDF exists, is a valid PDF, and matches its manifest SHA-256
    let manifest_val: Value =
        serde_json::from_slice(&fs::read(packet_dir.join("PACKET_MANIFEST.json")).unwrap())
            .unwrap();
    let pdfs = manifest_val["pdfs"].as_array().unwrap();
    assert_eq!(pdfs.len(), 5);
    for entry in pdfs {
        let rel = entry["relative_path"].as_str().unwrap();
        let bytes = fs::read(packet_dir.join(rel)).unwrap();
        assert!(bytes.starts_with(b"%PDF-1.4\n"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            entry["sha256"].as_str().unwrap()
        );
    }

    // 3. Refuses to overwrite existing packet directory (exit 3)
    let clobber_dir = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "bundle",
            "packet",
            zip_path.to_str().unwrap(),
            "--output-dir",
            packet_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(clobber_dir.status.code(), Some(3));

    // 4. Tiny --max-disk fails cleanly (exit 5) without creating partial output dir
    let tight_dir = dir.path().join("tight_packet");
    let tight = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--max-disk",
            "1KiB",
            "bundle",
            "packet",
            zip_path.to_str().unwrap(),
            "--output-dir",
            tight_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(tight.status.code(), Some(5));
    assert!(!tight_dir.exists());
}

#[tokio::test]
async fn local_ui_serves_dropzone_and_authenticated_pdf_xlsx_and_packet_downloads() {
    use company_intel::clock::shared_system_clock;
    use company_intel::config::AppConfig;
    use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
    use company_intel::store::Store;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;

    // Verify `intel ui --help` alias & `--open` flag exist
    let help = Command::cargo_bin("intel")
        .unwrap()
        .args(["ui", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("--open"));

    let tmp = TempDir::new().unwrap();
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().join("state"));
    cfg.offline = true;
    let store = Store::open(&cfg.data_dir).unwrap();
    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock: shared_system_clock(),
        replay_path: Some(fixture_path("fixtures/demo_replay.json")),
        token: "uitoken987654".to_string(),
        port: 49998,
    });

    let mut auth = HashMap::new();
    auth.insert("host".into(), "127.0.0.1:49998".into());
    auth.insert("x-intel-token".into(), "uitoken987654".into());

    // 1. UI HTML includes 3-step quick bar, dropzone, and local privacy badge
    let home = handle_http_request_for_test(
        state.clone(),
        "GET",
        "/?token=uitoken987654",
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(home.status, 200);
    let home_html = String::from_utf8_lossy(&home.body);
    assert!(home_html.contains("csvDropzone"));
    assert!(home_html.contains("100% Local"));
    assert!(home_html.contains("Download Excel (.xlsx)"));
    assert!(home_html.contains("Download Sign-Off Packet (.zip)"));

    // 2. Run synthetic demo
    let demo =
        handle_http_request_for_test(state.clone(), "POST", "/api/demo", auth.clone(), vec![])
            .await;
    assert_eq!(demo.status, 200);
    let dv: Value = serde_json::from_slice(&demo.body).unwrap();
    let rid = dv["run"]["run_id"].as_str().unwrap().to_string();

    // 3. Unauthenticated download attempts are blocked (403)
    for ep in [
        format!("/api/runs/{rid}/report?row_index=1&kind=pdf"),
        format!("/api/runs/{rid}/xlsx"),
        format!("/api/runs/{rid}/packet.zip"),
    ] {
        let unauth =
            handle_http_request_for_test(state.clone(), "GET", &ep, HashMap::new(), vec![]).await;
        assert_eq!(unauth.status, 403, "unauth GET {ep} must be 403");
    }

    // 4. 1-Page Sign-Off PDF download
    let pdf_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/report?row_index=1&kind=pdf"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(pdf_resp.status, 200);
    assert_eq!(pdf_resp.content_type, "application/pdf");
    assert!(pdf_resp.body.starts_with(b"%PDF-1.4\n"));
    assert!(pdf_resp.body.ends_with(b"%%EOF\n"));
    assert!(
        pdf_resp
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Content-Disposition" && v.contains(".pdf"))
    );

    // 5. Compact Brief HTML view
    let brief_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/report?row_index=1&kind=brief"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(brief_resp.status, 200);
    assert!(
        String::from_utf8_lossy(&brief_resp.body).contains("COMPLIANCE / PROCUREMENT SIGN-OFF")
    );

    // 6. 4-Tab Excel .xlsx download
    let xlsx_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/xlsx"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(xlsx_resp.status, 200);
    assert!(xlsx_resp.content_type.contains("spreadsheetml.sheet"));
    let mut xzip = ZipArchive::new(Cursor::new(xlsx_resp.body)).unwrap();
    assert!(xzip.by_name("xl/workbook.xml").is_ok());
    assert!(xzip.by_name("xl/worksheets/sheet3.xml").is_ok());

    // 7. Complete Sign-Off Packet .zip download
    let pack_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/packet.zip"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(pack_resp.status, 200);
    assert_eq!(pack_resp.content_type, "application/zip");
    let mut pzip = ZipArchive::new(Cursor::new(pack_resp.body)).unwrap();
    assert!(pzip.by_name("summary.xlsx").is_ok());
    assert!(pzip.by_name("PACKET_MANIFEST.json").is_ok());
    let mut pdf_count = 0usize;
    for i in 0..pzip.len() {
        let entry = pzip.by_index(i).unwrap();
        if entry.name().starts_with("pdfs/") && entry.name().ends_with(".pdf") {
            pdf_count += 1;
        }
    }
    assert_eq!(pdf_count, 5);
}

#[tokio::test]
async fn local_ui_first_screen_and_messy_sample_vendor_list_work_offline() {
    use company_intel::clock::shared_system_clock;
    use company_intel::config::AppConfig;
    use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
    use company_intel::store::Store;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().join("state"));
    cfg.offline = true;
    let store = Store::open(&cfg.data_dir).unwrap();
    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock: shared_system_clock(),
        replay_path: None,
        token: "messytoken12345".to_string(),
        port: 49997,
    });

    let mut auth = HashMap::new();
    auth.insert("host".into(), "127.0.0.1:49997".into());
    auth.insert("x-intel-token".into(), "messytoken12345".into());

    // 1. Landing HTML leads with plain-English privacy guarantee, dropzone, and Audit Folder CTA,
    // while hiding power-user tools inside a collapsed <details> element.
    let home = handle_http_request_for_test(
        state.clone(),
        "GET",
        "/?token=messytoken12345",
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(home.status, 200);
    let html = String::from_utf8_lossy(&home.body);
    assert!(html.contains("Your vendor list never leaves this computer."));
    assert!(html.contains("Download Audit Folder (.zip)"));
    assert!(html.contains("Try messy sample list (5 vendors)"));
    assert!(html.contains("<details id=\"advancedTools\" class=\"advanced\">"));
    assert!(!html.contains("<details id=\"advancedTools\" class=\"advanced\" open"));

    // 2. Sample CSV download requires auth and includes the messy vendor test rows.
    let unauth_csv = handle_http_request_for_test(
        state.clone(),
        "GET",
        "/api/sample-messy.csv",
        HashMap::new(),
        vec![],
    )
    .await;
    assert_eq!(unauth_csv.status, 403);

    let csv_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        "/api/sample-messy.csv",
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(csv_resp.status, 200);
    let csv_text = String::from_utf8_lossy(&csv_resp.body);
    assert!(csv_text.contains("Meridian Cloud Systems Ltd"));
    assert!(csv_text.contains("Northstar Labs"));
    assert!(csv_text.contains("Apex Logistics"));
    assert!(csv_text.contains("Beacon Precision Parts Ltd"));
    assert!(csv_text.contains("Synthetic Acme Holdings Inc"));

    // 3. Running POST /api/sample-messy works 100% offline with zero replay_path configured
    // and produces 2 verified, 2 similar-name review rows, and 1 missing-filing unresolved row.
    let sample_resp = handle_http_request_for_test(
        state.clone(),
        "POST",
        "/api/sample-messy",
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(sample_resp.status, 200);
    let sv: Value = serde_json::from_slice(&sample_resp.body).unwrap();
    assert_eq!(sv["synthetic_demo"], true);
    assert_eq!(sv["sample_kind"], "messy_vendor_list");
    let run = &sv["run"];
    assert_eq!(run["total_rows"], 5);
    assert_eq!(run["verified_rows"], 2);
    assert_eq!(run["review_rows"], 2);
    assert_eq!(run["unresolved_rows"], 1);
    let rid = run["run_id"].as_str().unwrap().to_string();

    // 4. Verified SEC row (V-005) exposes filer_name under legal_name so the UI never shows "No matching filing found" on Verified rows.
    let rows_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/rows?page=1&limit=25"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(rows_resp.status, 200);
    let rows_val: Value = serde_json::from_slice(&rows_resp.body).unwrap();
    let v5 = rows_val["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["row_id"] == "V-005")
        .expect("V-005 row present");
    assert_eq!(v5["identity_state"], "verified");
    assert_eq!(v5["legal_name"], "SYNTHETIC ACME HOLDINGS INC");

    // 5. Review queue surfaces both similar-name suppliers with input query AND candidate distinguishing facts (city, reg number, status).
    let rev_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/review"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(rev_resp.status, 200);
    let rv: Value = serde_json::from_slice(&rev_resp.body).unwrap();
    let rev_items = rv["items"].as_array().unwrap();
    assert_eq!(rev_items.len(), 2);
    assert!(
        rev_items
            .iter()
            .all(|it| it["candidates"].as_array().unwrap().len() == 2)
    );
    let northstar = rev_items
        .iter()
        .find(|it| it["row_id"] == "V-002")
        .expect("V-002 review item present");
    assert_eq!(northstar["query"], "Northstar Labs");
    let ns_cities: Vec<&str> = northstar["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["city"].as_str())
        .collect();
    assert!(ns_cities.contains(&"Leeds") && ns_cities.contains(&"Bristol"));
    assert!(
        northstar["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["registry_number"].as_str().is_some() && c["company_status"] == "ACTIVE")
    );

    // 5. Audit Folder (.zip) builds cleanly with summary.xlsx, manifest, and all 5 vendor PDFs.
    let zip_resp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/packet.zip"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(zip_resp.status, 200);
    let mut pzip = ZipArchive::new(Cursor::new(zip_resp.body)).unwrap();
    assert!(pzip.by_name("summary.xlsx").is_ok());
    assert!(pzip.by_name("PACKET_MANIFEST.json").is_ok());
    let mut pdf_count = 0usize;
    for i in 0..pzip.len() {
        let entry = pzip.by_index(i).unwrap();
        if entry.name().starts_with("pdfs/") && entry.name().ends_with(".pdf") {
            pdf_count += 1;
        }
    }
    assert_eq!(pdf_count, 5);
}

#[tokio::test]
async fn xlsx_input_works_end_to_end_in_cli_and_local_ui_and_shutdown_is_guarded() {
    use company_intel::clock::shared_system_clock;
    use company_intel::config::AppConfig;
    use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
    use company_intel::store::Store;
    use company_intel::xlsx::parse_xlsx_bytes_to_csv;
    use std::collections::HashMap;
    use std::io::{Cursor, Write};
    use std::sync::Arc;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    // Build a realistic .xlsx workbook with sharedStrings (including rich text + XML entities),
    // sparse columns (blank Website/CIK cells), and inlineStr cells.
    let mut xlsx_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut xlsx_cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#).unwrap();

        zw.start_file("xl/workbook.xml", opts).unwrap();
        zw.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Vendors" sheetId="1" r:id="rId1"/></sheets></workbook>"#).unwrap();

        zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
        zw.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#).unwrap();

        zw.start_file("xl/sharedStrings.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="9" uniqueCount="9">
  <si><t>row_id</t></si>
  <si><t>Company</t></si>
  <si><t>Website</t></si>
  <si><t>Country</t></si>
  <si><t>LEI</t></si>
  <si><r><t>Meridian Cloud </t></r><r><t>Systems Ltd</t></r></si>
  <si><t>meridian-cloud.example</t></si>
  <si><t>GB</t></si>
  <si><t>549300DEMO0000000001</t></si>
</sst>"#,
        )
        .unwrap();

        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1" t="s"><v>1</v></c>
      <c r="C1" t="s"><v>2</v></c>
      <c r="D1" t="s"><v>3</v></c>
      <c r="E1" t="s"><v>4</v></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>X-1</t></is></c>
      <c r="B2" t="s"><v>5</v></c>
      <c r="C2" t="s"><v>6</v></c>
      <c r="D2" t="s"><v>7</v></c>
      <c r="E2" t="s"><v>8</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>X-2</t></is></c>
      <c r="B3" t="inlineStr"><is><t>Northstar Labs</t></is></c>
      <c r="D3" t="s"><v>7</v></c>
    </row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let xlsx_bytes = xlsx_cur.into_inner();

    // 1. Direct parser check: resolves sheet name, rich text, sparse columns, and rejects bad non-ZIP bytes.
    let parsed = parse_xlsx_bytes_to_csv(&xlsx_bytes).unwrap();
    assert_eq!(parsed.sheet_name, "Vendors");
    assert_eq!(parsed.row_count, 2);
    assert!(parsed.csv_text.contains("Meridian Cloud Systems Ltd"));
    assert!(parsed.csv_text.contains("X-2,Northstar Labs,,GB,"));
    assert!(parse_xlsx_bytes_to_csv(b"not-a-zip-file").is_err());

    // 2. CLI `intel enrich vendors.xlsx --dry-run` AND full `intel enrich vendors.xlsx` work directly!
    let tmp = TempDir::new().unwrap();
    let xlsx_path = tmp.path().join("vendors.xlsx");
    std::fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let state_dir = tmp.path().join("cli_state");
    let out_csv = tmp.path().join("out.csv");

    let dry = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            state_dir.to_str().unwrap(),
            "--replay",
            fixture_path("fixtures/demo_replay.json").to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            xlsx_path.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dry.status.code(),
        Some(0),
        "xlsx dry-run stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["total_rows"], 2);

    let run = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            state_dir.to_str().unwrap(),
            "--replay",
            fixture_path("fixtures/demo_replay.json").to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            xlsx_path.to_str().unwrap(),
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        matches!(run.status.code(), Some(0) | Some(2)),
        "xlsx enrich failed ({:?}): {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(run_json["total_rows"], 2);
    assert_eq!(run_json["verified_rows"], 1);
    assert_eq!(run_json["review_rows"], 1);

    // 3. Local UI endpoints accept base64 .xlsx via /api/xlsx/convert and /api/enrich/start,
    // and /api/shutdown enforces auth + CSRF origin checks.
    let ui_state_dir = tmp.path().join("ui_state");
    let mut cfg = AppConfig::default_with_data_dir(ui_state_dir);
    cfg.offline = true;
    let store = Store::open(&cfg.data_dir).unwrap();
    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock: shared_system_clock(),
        replay_path: Some(fixture_path("fixtures/demo_replay.json")),
        token: "xlsxtoken999".to_string(),
        port: 49996,
    });
    let mut auth = HashMap::new();
    auth.insert("host".into(), "127.0.0.1:49996".into());
    auth.insert("x-intel-token".into(), "xlsxtoken999".into());

    // Minimal standard base64 encoder for test payload
    let b64 = {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for ch in xlsx_bytes.chunks(3) {
            let b0 = ch[0] as u32;
            let b1 = *ch.get(1).unwrap_or(&0) as u32;
            let b2 = *ch.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            s.push(TBL[((n >> 18) & 63) as usize] as char);
            s.push(TBL[((n >> 12) & 63) as usize] as char);
            s.push(if ch.len() > 1 {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            s.push(if ch.len() > 2 {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        s
    };

    let conv = handle_http_request_for_test(
        state.clone(),
        "POST",
        "/api/xlsx/convert",
        auth.clone(),
        serde_json::to_vec(&serde_json::json!({ "xlsx_base64": b64 })).unwrap(),
    )
    .await;
    assert_eq!(conv.status, 200);
    let cv: Value = serde_json::from_slice(&conv.body).unwrap();
    assert_eq!(cv["sheet"]["sheet_name"], "Vendors");
    assert_eq!(cv["sheet"]["row_count"], 2);

    let start = handle_http_request_for_test(
        state.clone(),
        "POST",
        "/api/enrich/start",
        auth.clone(),
        serde_json::to_vec(&serde_json::json!({ "xlsx_base64": b64 })).unwrap(),
    )
    .await;
    assert_eq!(start.status, 200);
    let stv: Value = serde_json::from_slice(&start.body).unwrap();
    assert_eq!(stv["run"]["total_rows"], 2);
    assert_eq!(stv["run"]["verified_rows"], 1);
    assert_eq!(stv["run"]["review_rows"], 1);

    // Shutdown requires auth & rejects cross-origin CSRF
    let sd_unauth = handle_http_request_for_test(
        state.clone(),
        "POST",
        "/api/shutdown",
        HashMap::new(),
        vec![],
    )
    .await;
    assert_eq!(sd_unauth.status, 403);

    let mut bad_orig = auth.clone();
    bad_orig.insert("origin".into(), "https://evil.example".into());
    let sd_csrf =
        handle_http_request_for_test(state.clone(), "POST", "/api/shutdown", bad_orig, vec![])
            .await;
    assert_eq!(sd_csrf.status, 403);

    let sd_ok =
        handle_http_request_for_test(state.clone(), "POST", "/api/shutdown", auth.clone(), vec![])
            .await;
    assert_eq!(sd_ok.status, 200);
    let sdv: Value = serde_json::from_slice(&sd_ok.body).unwrap();
    assert_eq!(sdv["shutting_down"], true);
}
