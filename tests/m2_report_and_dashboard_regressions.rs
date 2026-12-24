use assert_cmd::cargo::cargo_bin_cmd;
use company_intel::clock::shared_system_clock;
use company_intel::config::AppConfig;
use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
use company_intel::store::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

fn demo_csv() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv")
}

fn demo_replay() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

#[test]
fn offline_html_report_escapes_xss_redacts_paused_rows_and_refuses_clobber() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let recipient = tmp.path().join("recipient");

    // 1. Paused run report with XSS attempt inside row_id / notes.
    let xss_csv = tmp.path().join("xss.csv");
    fs::write(
        &xss_csv,
        "row_id,LEI,notes\n\"<img src=x onerror=alert(1)>\",549300DEMO0000000001,\"<script>alert(2)</script>\"\n",
    )
    .unwrap();
    let paused_csv = tmp.path().join("paused.csv");
    let paused_man = tmp.path().join("paused.manifest.json");
    let paused_zip = tmp.path().join("paused.zip");

    let mut c = cargo_bin_cmd!("intel");
    c.args([
        "--data-dir",
        db.to_str().unwrap(),
        "--replay",
        demo_replay().to_str().unwrap(),
        "--max-requests",
        "0",
        "--format",
        "json",
        "enrich",
        xss_csv.to_str().unwrap(),
        "--output",
        paused_csv.to_str().unwrap(),
    ]);
    assert_eq!(c.output().unwrap().status.code(), Some(5));

    let mut pk = cargo_bin_cmd!("intel");
    pk.args([
        "--data-dir",
        recipient.to_str().unwrap(),
        "--offline",
        "bundle",
        "pack",
        paused_man.to_str().unwrap(),
        "--output",
        paused_zip.to_str().unwrap(),
    ]);
    assert_eq!(pk.output().unwrap().status.code(), Some(0));

    let paused_html = tmp.path().join("paused.html");
    let mut rep = cargo_bin_cmd!("intel");
    rep.args([
        "--data-dir",
        recipient.to_str().unwrap(),
        "--offline",
        "--format",
        "json",
        "report",
        paused_zip.to_str().unwrap(),
        "--row-index",
        "1",
        "--output",
        paused_html.to_str().unwrap(),
    ]);
    let out = rep.output().unwrap();
    assert_eq!(out.status.code(), Some(2), "paused report should exit 2");
    let html = fs::read_to_string(&paused_html).unwrap();
    assert!(html.contains("PAUSED / INCOMPLETE SNAPSHOT"));
    assert!(html.contains("SYNTHETIC / REPLAY / SAMPLE DATA"));
    assert!(!html.contains("<img src=x"), "XSS not escaped: {html}");
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(
        !html.contains("549300DEMO0000000001"),
        "paused report leaked LEI!"
    );
    assert!(!html.contains("https://fonts."), "remote font leaked!");
    assert!(!recipient.join("intel.db").exists(), "report created DB!");

    // No-clobber check.
    let mut clobber = cargo_bin_cmd!("intel");
    clobber.args([
        "--data-dir",
        recipient.to_str().unwrap(),
        "--offline",
        "report",
        paused_zip.to_str().unwrap(),
        "--row-index",
        "1",
        "--output",
        paused_html.to_str().unwrap(),
    ]);
    assert_eq!(clobber.output().unwrap().status.code(), Some(3));

    // Complete demo report.
    let full_csv = tmp.path().join("full.csv");
    let full_man = tmp.path().join("full.manifest.json");
    let mut e2 = cargo_bin_cmd!("intel");
    e2.args([
        "--data-dir",
        db.to_str().unwrap(),
        "--replay",
        demo_replay().to_str().unwrap(),
        "enrich",
        demo_csv().to_str().unwrap(),
        "--output",
        full_csv.to_str().unwrap(),
    ]);
    assert!(matches!(e2.output().unwrap().status.code(), Some(0 | 2)));
    let full_html = tmp.path().join("full.html");
    let mut rep2 = cargo_bin_cmd!("intel");
    rep2.args([
        "--data-dir",
        recipient.to_str().unwrap(),
        "--offline",
        "--format",
        "json",
        "report",
        full_man.to_str().unwrap(),
        "--row-index",
        "1",
        "--output",
        full_html.to_str().unwrap(),
    ]);
    assert_eq!(rep2.output().unwrap().status.code(), Some(0));
    let html2 = fs::read_to_string(&full_html).unwrap();
    assert!(html2.contains("VERIFIED"));
    assert!(html2.contains("Meridian"));
    assert!(html2.contains("Content-Security-Policy"));
}

#[tokio::test]
async fn dashboard_enforces_security_boundaries_and_runs_end_to_end_demo_flow() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = AppConfig::default_with_data_dir(tmp.path().join("state"));
    cfg.offline = true;
    let store = Store::open(&cfg.data_dir).unwrap();
    let state = Arc::new(DashboardState {
        config: cfg,
        store,
        clock: shared_system_clock(),
        replay_path: Some(demo_replay()),
        token: "testtoken123456".to_string(),
        port: 49999,
    });

    // 1. Missing token -> 403.
    let r_unauth =
        handle_http_request_for_test(state.clone(), "GET", "/", HashMap::new(), vec![]).await;
    assert_eq!(r_unauth.status, 403);

    // 2. Bad Host header -> 403 (DNS rebinding guard).
    let mut bad_host = HashMap::new();
    bad_host.insert("host".into(), "evil.example:49999".into());
    bad_host.insert("x-intel-token".into(), "testtoken123456".into());
    let r_host =
        handle_http_request_for_test(state.clone(), "GET", "/api/status", bad_host, vec![]).await;
    assert_eq!(r_host.status, 403);

    // 3. Cross-origin POST -> 403 (CSRF guard).
    let mut bad_orig = HashMap::new();
    bad_orig.insert("origin".into(), "https://evil.example".into());
    bad_orig.insert("x-intel-token".into(), "testtoken123456".into());
    let r_orig =
        handle_http_request_for_test(state.clone(), "POST", "/api/demo", bad_orig, vec![]).await;
    assert_eq!(r_orig.status, 403);

    // 4. Authorized HTML page sets CSP + HttpOnly SameSite=Strict cookie.
    let mut auth = HashMap::new();
    auth.insert("host".into(), "127.0.0.1:49999".into());
    auth.insert("x-intel-token".into(), "testtoken123456".into());
    let r_home = handle_http_request_for_test(
        state.clone(),
        "GET",
        "/?token=testtoken123456",
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_home.status, 200);
    assert!(
        r_home
            .extra_headers
            .iter()
            .any(|(k, _)| k == "Content-Security-Policy")
    );
    assert!(
        r_home
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Set-Cookie" && v.contains("SameSite=Strict"))
    );

    // 5. Run synthetic demo -> list runs -> filter rows -> explain -> HTML report -> review -> diff -> export.
    let r_demo =
        handle_http_request_for_test(state.clone(), "POST", "/api/demo", auth.clone(), vec![])
            .await;
    assert_eq!(r_demo.status, 200);
    let dv: Value = serde_json::from_slice(&r_demo.body).unwrap();
    assert_eq!(dv["synthetic_demo"], true);
    let rid = dv["run"]["run_id"].as_str().unwrap().to_string();

    let r_rows = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/rows?page=1&limit=25&state=verified"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_rows.status, 200);
    let rv: Value = serde_json::from_slice(&r_rows.body).unwrap();
    assert!(rv["data"]["total"].as_u64().unwrap() >= 1);

    let r_rep = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/report?row_index=1"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_rep.status, 200);
    assert!(String::from_utf8_lossy(&r_rep.body).contains("SYNTHETIC"));

    let r_exp = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/explain?row_index=1&field=legal_name"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_exp.status, 200);

    let r_rev = handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{rid}/review"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_rev.status, 200);

    let r_ex = handle_http_request_for_test(
        state.clone(),
        "POST",
        &format!("/api/runs/{rid}/export"),
        auth.clone(),
        vec![],
    )
    .await;
    assert_eq!(r_ex.status, 200);
    let exv: Value = serde_json::from_slice(&r_ex.body).unwrap();
    assert_eq!(exv["verify"]["ok"], true);

    // 6. CLI `intel search` returns matching rows cleanly in JSONL!
    let mut sc = cargo_bin_cmd!("intel");
    sc.args([
        "--data-dir",
        state.config.data_dir.to_str().unwrap(),
        "--offline",
        "--format",
        "jsonl",
        "search",
        "--run-id",
        &rid,
        "--state",
        "verified",
    ]);
    let sout = sc.output().unwrap();
    assert_eq!(sout.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8(sout.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(!lines.is_empty());
}
