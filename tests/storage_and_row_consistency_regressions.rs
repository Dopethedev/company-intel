use company_intel::config::AppConfig;
use company_intel::dashboard::{DashboardState, handle_http_request_for_test};
use company_intel::store::Store;
use company_intel::store::compaction::{
    MAX_COMPACTED_BLOB_BYTES, deflate_bytes, inflate_bytes_bounded, sha256_hex,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const DEMO_LEI: &str = "549300DEMO0000000001";
const DEMO_CIK: &str = "0000999001";

fn intel_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_intel"))
}

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn run_cli(data_dir: &Path, replay: bool, args: &[&str]) -> Output {
    let mut cmd = Command::new(intel_bin());
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--format")
        .arg("json");
    if replay {
        cmd.arg("--replay")
            .arg(fixture_path("fixtures/demo_replay.json"));
    } else {
        cmd.arg("--offline");
    }
    cmd.args(args);
    cmd.output().expect("spawn intel binary")
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
}

fn sha256_file(path: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(path).unwrap()))
}

fn pack_prototype_blob(raw: &[u8]) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("r", opts).unwrap();
        zw.write_all(raw).unwrap();
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn seed_three_row_run(state_dir: &Path, work_dir: &Path, name: &str, paused: bool) -> String {
    let input_csv = work_dir.join(format!("{name}-input.csv"));
    std::fs::write(
        &input_csv,
        format!(
            "row_id,LEI,CIK,Company,Country\n\
             cloud,{DEMO_LEI},,,GB\n\
             acme,,{DEMO_CIK},,US\n\
             amb,,,Northstar Labs,GB\n"
        ),
    )
    .unwrap();
    let out_csv = work_dir.join(format!("{name}.csv"));
    let mut args = vec![
        "enrich",
        input_csv.to_str().unwrap(),
        "--output",
        out_csv.to_str().unwrap(),
    ];
    if paused {
        args.push("--max-requests");
        args.push("1");
    }
    let out = run_cli(state_dir, true, &args);
    let code = out.status.code().unwrap_or(-1);
    if paused {
        assert_eq!(
            code,
            5,
            "paused seed stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        assert!(
            matches!(code, 0 | 2),
            "seed failed rc={code} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    parse_json(&out)["run_id"].as_str().unwrap().to_string()
}

fn copy_db_snapshot(src_dir: &Path, dst_dir: &Path) {
    std::fs::create_dir_all(dst_dir).unwrap();
    let src_conn = Connection::open(src_dir.join("intel.db")).unwrap();
    src_conn
        .execute(
            "VACUUM INTO ?1",
            params![dst_dir.join("intel.db").to_str().unwrap()],
        )
        .unwrap();
}

#[test]
fn stored_row_consistency_across_all_workflows_and_corruption_variants() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let run_id = seed_three_row_run(&src, tmp.path(), "base", false);
    let run_id_2 = seed_three_row_run(&src, tmp.path(), "base2", false);

    // Add watchlist entry against clean source before copying variants.
    assert_eq!(
        run_cli(&src, false, &["watch", "create", "w1"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            &src,
            false,
            &[
                "watch", "add", "w1", "--run-id", &run_id, "--row-id", "cloud"
            ]
        )
        .status
        .code(),
        Some(0)
    );

    // Distinguish missing run from corruption on clean store.
    let missing_run = run_cli(
        &src,
        false,
        &[
            "explain",
            "run_does_not_exist",
            "--row-id",
            "cloud",
            "--field",
            "legal_name",
        ],
    );
    assert_eq!(missing_run.status.code(), Some(4));
    let missing_err = String::from_utf8_lossy(&missing_run.stderr);
    assert!(
        missing_err.contains("not found") && !missing_err.contains("integrity error"),
        "missing run diagnostic should say not found, got: {missing_err}"
    );

    let variants = [
        "valid-proto",
        "inline-swap",
        "transposed",
        "same-row-wrong-input",
        "state-mismatch",
        "retrieval-state-mismatch",
        "missing",
        "both",
        "bad-hash",
        "orphan-compacted",
        "malformed-side-table",
        "done-with-pause-reason",
    ];

    for label in variants {
        let var_dir = tmp.path().join(label);
        copy_db_snapshot(&src, &var_dir);
        // Copy watchlist so watch check works too.
        std::fs::create_dir_all(var_dir.join("watchlists")).unwrap();
        std::fs::copy(
            src.join("watchlists/w1.json"),
            var_dir.join("watchlists/w1.json"),
        )
        .unwrap();

        {
            let db = Connection::open(var_dir.join("intel.db")).unwrap();
            let raw1: String = db
                .query_row(
                    "SELECT record_json FROM run_rows WHERE run_id = ?1 AND row_index = 1",
                    params![&run_id],
                    |r| r.get(0),
                )
                .unwrap();
            let raw2: String = db
                .query_row(
                    "SELECT record_json FROM run_rows WHERE run_id = ?1 AND row_index = 2",
                    params![&run_id],
                    |r| r.get(0),
                )
                .unwrap();

            if label == "malformed-side-table" {
                db.execute_batch(
                    "CREATE TABLE run_rows_compacted_v7 (run_id TEXT, wrong_col TEXT);",
                )
                .unwrap();
            } else if label != "inline-swap"
                && label != "retrieval-state-mismatch"
                && label != "done-with-pause-reason"
            {
                db.execute_batch(
                    "CREATE TABLE run_rows_compacted_v7 (
                        run_id TEXT NOT NULL,
                        row_index INTEGER NOT NULL,
                        raw_sha256 TEXT NOT NULL,
                        compressed_blob BLOB NOT NULL,
                        PRIMARY KEY (run_id, row_index)
                    );",
                )
                .unwrap();
            }

            match label {
                "valid-proto" => {
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(raw1.as_bytes()),
                            pack_prototype_blob(raw1.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "inline-swap" => {
                    db.execute(
                        "UPDATE run_rows SET record_json = ?2 WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id, &raw2],
                    )
                    .unwrap();
                }
                "transposed" => {
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(raw2.as_bytes()),
                            pack_prototype_blob(raw2.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "same-row-wrong-input" => {
                    let mut obj: Value = serde_json::from_str(&raw2).unwrap();
                    obj["input"]["row_id"] = json!("cloud");
                    let payload = serde_json::to_string(&obj).unwrap();
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(payload.as_bytes()),
                            pack_prototype_blob(payload.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "state-mismatch" => {
                    let mut obj: Value = serde_json::from_str(&raw1).unwrap();
                    obj["identity_state"] = json!("unresolved");
                    let payload = serde_json::to_string(&obj).unwrap();
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(payload.as_bytes()),
                            pack_prototype_blob(payload.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "retrieval-state-mismatch" => {
                    let mut obj: Value = serde_json::from_str(&raw1).unwrap();
                    obj["retrieval_state"] = json!("partial");
                    let payload = serde_json::to_string(&obj).unwrap();
                    db.execute(
                        "UPDATE run_rows SET record_json = ?2 WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id, &payload],
                    )
                    .unwrap();
                }
                "done-with-pause-reason" => {
                    let mut obj: Value = serde_json::from_str(&raw1).unwrap();
                    obj["pause_reason"] = json!("budget_exhausted");
                    let payload = serde_json::to_string(&obj).unwrap();
                    db.execute(
                        "UPDATE run_rows SET record_json = ?2 WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id, &payload],
                    )
                    .unwrap();
                }
                "missing" => {
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                }
                "both" => {
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(raw2.as_bytes()),
                            pack_prototype_blob(raw2.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "bad-hash" => {
                    db.execute(
                        "UPDATE run_rows SET record_json = NULL WHERE run_id = ?1 AND row_index = 1",
                        params![&run_id],
                    )
                    .unwrap();
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 1, ?2, ?3)",
                        params![
                            &run_id,
                            "0".repeat(64),
                            pack_prototype_blob(raw1.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "orphan-compacted" => {
                    db.execute(
                        "INSERT INTO run_rows_compacted_v7 VALUES (?1, 99, ?2, ?3)",
                        params![
                            &run_id,
                            sha256_hex(raw1.as_bytes()),
                            pack_prototype_blob(raw1.as_bytes())
                        ],
                    )
                    .unwrap();
                }
                "malformed-side-table" => {}
                _ => unreachable!(),
            }
        }

        let is_good = label == "valid-proto";
        let exp = run_cli(
            &var_dir,
            false,
            &[
                "explain",
                &run_id,
                "--row-id",
                "cloud",
                "--field",
                "legal_name",
            ],
        );
        let srch = run_cli(&var_dir, false, &["search", "--run-id", &run_id]);
        let exp_csv = tmp.path().join(format!("out-{label}.csv"));
        let expt = run_cli(
            &var_dir,
            false,
            &[
                "runs",
                "export",
                &run_id,
                "--output",
                exp_csv.to_str().unwrap(),
            ],
        );
        let diff = run_cli(&var_dir, false, &["runs", "diff", &run_id, &run_id_2]);
        let tl = run_cli(
            &var_dir,
            false,
            &[
                "history", "timeline", "--run-id", &run_id, "--row-id", "cloud",
            ],
        );
        let jh = run_cli(
            &var_dir,
            false,
            &[
                "history",
                "jobs",
                "--old-run",
                &run_id,
                "--new-run",
                &run_id_2,
                "--row-id",
                "cloud",
            ],
        );
        let wchk = run_cli(
            &var_dir,
            false,
            &["watch", "check", "w1", "--run-id", &run_id],
        );
        let ta = run_cli(&var_dir, false, &["runs", "audit-tickers", &run_id]);
        let rq = tmp.path().join(format!("rq-{label}.csv"));
        let rev_exp = run_cli(
            &var_dir,
            false,
            &["review", &run_id, "--export", rq.to_str().unwrap()],
        );
        let aud = run_cli(&var_dir, false, &["storage", "audit"]);

        if is_good {
            assert_eq!(exp.status.code(), Some(0));
            assert_eq!(
                parse_json(&exp)["selected_value"],
                "Meridian Cloud Systems Ltd"
            );
            assert_eq!(srch.status.code(), Some(0));
            assert_eq!(parse_json(&srch)["total"], 3);
            assert_eq!(expt.status.code(), Some(0));
            assert!(exp_csv.exists());
            assert_eq!(diff.status.code(), Some(0));
            assert_eq!(tl.status.code(), Some(0));
            assert_eq!(jh.status.code(), Some(0));
            assert_eq!(wchk.status.code(), Some(0));
            assert_eq!(ta.status.code(), Some(0));
            assert_eq!(rev_exp.status.code(), Some(0));
            assert_eq!(aud.status.code(), Some(0));
            assert_eq!(parse_json(&aud)["ok"], true);
        } else {
            for (op, out) in [
                ("explain", &exp),
                ("search", &srch),
                ("export", &expt),
                ("diff", &diff),
                ("timeline", &tl),
                ("jobs-history", &jh),
                ("watch-check", &wchk),
                ("audit-tickers", &ta),
                ("review-export", &rev_exp),
            ] {
                let rc = out.status.code().unwrap_or(-1);
                assert!(
                    matches!(rc, 3 | 4),
                    "variant={label} op={op} expected exit 3 or 4, got {rc} stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                );
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    !stderr.contains(DEMO_LEI)
                        && !stderr.contains(DEMO_CIK)
                        && !stderr.contains("Meridian Cloud")
                        && !stderr.contains("Northstar"),
                    "variant={label} op={op} leaked raw row data in stderr: {stderr}"
                );
            }
            assert!(!exp_csv.exists(), "variant={label} published CSV on error");
            assert!(
                !rq.exists(),
                "variant={label} published review queue on error"
            );
            assert_eq!(
                aud.status.code(),
                Some(3),
                "variant={label} audit expected exit 3"
            );
            let aud_j = parse_json(&aud);
            assert_eq!(aud_j["ok"], false, "variant={label} audit ok must be false");
            assert!(
                aud_j["issues"].as_array().is_some_and(|a| !a.is_empty()),
                "variant={label} audit must report issues"
            );
            let aud_s = String::from_utf8_lossy(&aud.stdout);
            assert!(
                !aud_s.contains(DEMO_LEI)
                    && !aud_s.contains(DEMO_CIK)
                    && !aud_s.contains("Northstar")
                    && !aud_s.contains(tmp.path().to_str().unwrap()),
                "variant={label} audit leaked raw data/path: {aud_s}"
            );
        }
    }

    // Verify dashboard HTTP API returns HTTP 500 (never 200 or 404) on a corrupt stored row!
    let bad_dir = tmp.path().join("inline-swap");
    let store = Store::open(&bad_dir).unwrap();
    let state = Arc::new(DashboardState {
        config: AppConfig::default_with_data_dir(bad_dir.clone()),
        store,
        clock: company_intel::clock::shared_system_clock(),
        replay_path: None,
        token: "testtok".to_string(),
        port: 0,
    });
    let mut hdrs = HashMap::new();
    hdrs.insert("x-intel-token".to_string(), "testtok".to_string());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let r_rows = rt.block_on(handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{run_id}/rows"),
        hdrs.clone(),
        Vec::new(),
    ));
    assert_eq!(r_rows.status, 500);
    let r_row = rt.block_on(handle_http_request_for_test(
        state.clone(),
        "GET",
        &format!("/api/runs/{run_id}/row/1"),
        hdrs.clone(),
        Vec::new(),
    ));
    assert_eq!(r_row.status, 500);
    let r_rep = rt.block_on(handle_http_request_for_test(
        state,
        "GET",
        &format!("/api/runs/{run_id}/report?row_index=1"),
        hdrs,
        Vec::new(),
    ));
    assert_eq!(r_rep.status, 500);
}

#[test]
fn portable_bundle_verification_nested_input_and_csv_matrix() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let rec_dir = tmp.path().join("recipient");

    // Complex CSV exercising: formula chars, duplicate IDs, blank IDs, embedded newlines,
    // Unicode, quoted fields, empty values, custom --map, and prefix collision (`ci_row_id`!).
    let complex_csv = tmp.path().join("complex.csv");
    std::fs::write(
        &complex_csv,
        format!(
            "MyKey,ci_row_id,EntityLei,EntityCik,OrgName,Notes,Country\n\
             =formula1,orig_ci_1,{DEMO_LEI},,,\"München, Line1\nLine2\",GB\n\
             dup_id,orig_ci_2,,{DEMO_CIK},,\"+CMD|'/C calc'\",US\n\
             dup_id,orig_ci_3,,,Northstar Labs,\"@SUM(1,2)\",GB\n\
             ,orig_ci_4,,,\"Quoted \"\"Co\"\"\",,GB\n"
        ),
    )
    .unwrap();

    for (mode_label, raw_mode) in [("safe", false), ("raw", true)] {
        let out_csv = tmp.path().join(format!("out-{mode_label}.csv"));
        let mut args = vec![
            "enrich",
            complex_csv.to_str().unwrap(),
            "--map",
            "row_id=MyKey,lei=EntityLei,cik=EntityCik,name=OrgName,country=Country",
            "--output",
            out_csv.to_str().unwrap(),
        ];
        if raw_mode {
            args.push("--raw-csv");
        }
        let res = run_cli(&state, true, &args);
        assert!(
            matches!(res.status.code(), Some(0 | 2)),
            "enrich {mode_label} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let man_path = tmp.path().join(format!("out-{mode_label}.manifest.json"));
        let man_json: Value = serde_json::from_slice(&std::fs::read(&man_path).unwrap()).unwrap();
        // Prefix collision avoided (`ci_row_id` already exists, so prefix must not be `ci_`).
        assert_ne!(man_json["column_prefix"], "ci_");
        assert_eq!(man_json["spreadsheet_safe_csv"], !raw_mode);

        // Clean loose verification passes.
        let v = run_cli(&rec_dir, false, &["verify", man_path.to_str().unwrap()]);
        assert_eq!(
            v.status.code(),
            Some(0),
            "clean {mode_label} verify failed: {}",
            String::from_utf8_lossy(&v.stdout)
        );
        assert_eq!(parse_json(&v)["ok"], true);

        // Clean pack -> ZIP verify -> inspect -> explain -> unpack -> report all pass.
        let zip_path = tmp.path().join(format!("out-{mode_label}.zip"));
        let pk = run_cli(
            &rec_dir,
            false,
            &[
                "bundle",
                "pack",
                man_path.to_str().unwrap(),
                "--output",
                zip_path.to_str().unwrap(),
            ],
        );
        assert_eq!(pk.status.code(), Some(0));
        assert_eq!(
            run_cli(&rec_dir, false, &["verify", zip_path.to_str().unwrap()])
                .status
                .code(),
            Some(0)
        );
        assert_eq!(
            run_cli(
                &rec_dir,
                false,
                &["bundle", "inspect", zip_path.to_str().unwrap()]
            )
            .status
            .code(),
            Some(0)
        );
        assert_eq!(
            run_cli(
                &rec_dir,
                false,
                &[
                    "bundle",
                    "explain",
                    zip_path.to_str().unwrap(),
                    "--row-index",
                    "1",
                    "--field",
                    "legal_name"
                ]
            )
            .status
            .code(),
            Some(0)
        );
        let rep_html = tmp.path().join(format!("rep-{mode_label}.html"));
        let rp = run_cli(
            &rec_dir,
            false,
            &[
                "report",
                zip_path.to_str().unwrap(),
                "--row-index",
                "1",
                "--output",
                rep_html.to_str().unwrap(),
            ],
        );
        assert_eq!(rp.status.code(), Some(0));
        assert!(rep_html.exists());
    }

    // Tamper ROW 2 (leaving row 1 completely valid!) with consistent manifest SHA-256,
    // and confirm EVERY portable operation rejects BOTH loose manifest and ZIP!
    for tamper_kind in ["row_id", "extra"] {
        let bdir = tmp.path().join(format!("tamper-{tamper_kind}"));
        std::fs::create_dir_all(&bdir).unwrap();
        for ext in [".csv", ".evidence.jsonl", ".manifest.json"] {
            std::fs::copy(
                tmp.path().join(format!("out-safe{ext}")),
                bdir.join(format!("b{ext}")),
            )
            .unwrap();
        }
        let ev_p = bdir.join("b.evidence.jsonl");
        let man_p = bdir.join("b.manifest.json");
        let mut lines: Vec<String> = std::fs::read_to_string(&ev_p)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let mut row2: Value = serde_json::from_str(&lines[1]).unwrap();
        if tamper_kind == "row_id" {
            row2["record"]["input"]["row_id"] = json!("wrong_row_2");
        } else {
            row2["record"]["input"]["extra"]["Notes"] = json!("tampered");
        }
        lines[1] = serde_json::to_string(&row2).unwrap();
        std::fs::write(&ev_p, format!("{}\n", lines.join("\n"))).unwrap();

        let mut man: Value = serde_json::from_slice(&std::fs::read(&man_p).unwrap()).unwrap();
        man["files"]["csv"]["path"] = json!("b.csv");
        man["files"]["evidence_jsonl"]["path"] = json!("b.evidence.jsonl");
        man["files"]["evidence_jsonl"]["sha256"] = json!(sha256_file(&ev_p));
        std::fs::write(&man_p, serde_json::to_vec_pretty(&man).unwrap()).unwrap();

        // Also build a tampered ZIP containing these exact 3 files!
        let bad_zip = bdir.join("bad.zip");
        {
            let f = std::fs::File::create(&bad_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for fname in ["b.csv", "b.evidence.jsonl", "b.manifest.json"] {
                zw.start_file(fname, opts).unwrap();
                zw.write_all(&std::fs::read(bdir.join(fname)).unwrap())
                    .unwrap();
            }
            zw.finish().unwrap();
        }

        // Check ALL 7 operations on valid row 1 against BOTH loose manifest and ZIP!
        let clean_man = tmp.path().join("out-safe.manifest.json");
        for (src_kind, target) in [("loose", man_p.as_path()), ("zip", bad_zip.as_path())] {
            let v = run_cli(&rec_dir, false, &["verify", target.to_str().unwrap()]);
            assert_eq!(v.status.code(), Some(3), "{tamper_kind}/{src_kind} verify");
            assert_eq!(parse_json(&v)["ok"], false);

            let ins = run_cli(
                &rec_dir,
                false,
                &["bundle", "inspect", target.to_str().unwrap()],
            );
            assert_eq!(
                ins.status.code(),
                Some(3),
                "{tamper_kind}/{src_kind} inspect"
            );

            // Requesting VALID row 1 must STILL fail because row 2 is bad!
            let bexp = run_cli(
                &rec_dir,
                false,
                &[
                    "bundle",
                    "explain",
                    target.to_str().unwrap(),
                    "--row-index",
                    "1",
                    "--field",
                    "legal_name",
                ],
            );
            assert_eq!(
                bexp.status.code(),
                Some(3),
                "{tamper_kind}/{src_kind} explain row 1"
            );

            let out_html = bdir.join(format!("rep-{src_kind}.html"));
            let rp = run_cli(
                &rec_dir,
                false,
                &[
                    "report",
                    target.to_str().unwrap(),
                    "--row-index",
                    "1",
                    "--output",
                    out_html.to_str().unwrap(),
                ],
            );
            assert_eq!(
                rp.status.code(),
                Some(3),
                "{tamper_kind}/{src_kind} report row 1"
            );
            assert!(!out_html.exists());

            let diff_out = bdir.join(format!("changes-{src_kind}.jsonl"));
            let bd = run_cli(
                &rec_dir,
                false,
                &[
                    "bundle",
                    "diff",
                    clean_man.to_str().unwrap(),
                    target.to_str().unwrap(),
                    "--changes-out",
                    diff_out.to_str().unwrap(),
                ],
            );
            assert_eq!(bd.status.code(), Some(3), "{tamper_kind}/{src_kind} diff");
            assert!(!diff_out.exists());

            if src_kind == "loose" {
                let packed = bdir.join("packed.zip");
                let pk = run_cli(
                    &rec_dir,
                    false,
                    &[
                        "bundle",
                        "pack",
                        target.to_str().unwrap(),
                        "--output",
                        packed.to_str().unwrap(),
                    ],
                );
                assert_eq!(pk.status.code(), Some(3), "{tamper_kind}/loose pack");
                assert!(!packed.exists());
            } else {
                let unp = bdir.join("unpacked");
                let up = run_cli(
                    &rec_dir,
                    false,
                    &[
                        "bundle",
                        "unpack",
                        target.to_str().unwrap(),
                        "--output-dir",
                        unp.to_str().unwrap(),
                    ],
                );
                assert_eq!(up.status.code(), Some(3), "{tamper_kind}/zip unpack");
                assert!(!unp.exists());
            }
        }
    }

    assert!(!rec_dir.join("intel.db").exists());
}

#[test]
fn storage_audit_readonly_permissions_wal_writer_unrelated_and_unsupported_schema() {
    let tmp = TempDir::new().unwrap();

    // 1. Missing --data-dir rejected (exit 3) so default state dir is never touched!
    let no_dir = Command::new(intel_bin())
        .args(["--offline", "--format", "json", "storage", "audit"])
        .env_remove("INTEL_DATA_DIR")
        .output()
        .unwrap();
    assert_eq!(no_dir.status.code(), Some(3));

    // 2. Missing source directory -> exit 4 without creating dir or DB.
    let missing = tmp.path().join("does-not-exist");
    let out_missing = run_cli(&missing, false, &["storage", "audit"]);
    assert_eq!(out_missing.status.code(), Some(4));
    assert!(!missing.exists());

    // 3. Unrelated directory (exists, no intel.db) -> exit 4 without creating DB.
    let unrelated = tmp.path().join("unrelated");
    std::fs::create_dir_all(&unrelated).unwrap();
    std::fs::write(unrelated.join("notes.txt"), b"hello").unwrap();
    let out_unrel = run_cli(&unrelated, false, &["storage", "audit"]);
    assert_eq!(out_unrel.status.code(), Some(4));
    assert!(!unrelated.join("intel.db").exists());

    // 4. Unsupported future schema (v8) -> audit exits 3 with ok=false and unsupported_schema_version;
    //    Store::open also refuses cleanly!
    let v8_dir = tmp.path().join("v8_future");
    let _rid = seed_three_row_run(&v8_dir, tmp.path(), "v8", false);
    {
        let c = Connection::open(v8_dir.join("intel.db")).unwrap();
        c.execute(
            "INSERT INTO schema_migrations (version, applied_at, description) VALUES (8, '2026-12-23T00:00:00Z', 'future')",
            [],
        )
        .unwrap();
    }
    let out_v8 = run_cli(&v8_dir, false, &["storage", "audit"]);
    assert_eq!(out_v8.status.code(), Some(3));
    let v8_j = parse_json(&out_v8);
    assert_eq!(v8_j["ok"], false);
    assert!(
        v8_j["issue_counts_by_code"]["unsupported_schema_version"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(Store::open(&v8_dir).is_err());

    // 5. Paused ledger audits cleanly (ok=true, exit 0) in json, jsonl, and human formats!
    let paused_dir = tmp.path().join("paused");
    let _prid = seed_three_row_run(&paused_dir, tmp.path(), "paused", true);
    for fmt in ["json", "jsonl", "human"] {
        let p = Command::new(intel_bin())
            .args([
                "--data-dir",
                paused_dir.to_str().unwrap(),
                "--offline",
                "--format",
                fmt,
                "storage",
                "audit",
            ])
            .output()
            .unwrap();
        assert_eq!(p.status.code(), Some(0), "paused audit format={fmt} failed");
        let stdout = String::from_utf8_lossy(&p.stdout);
        assert!(
            !stdout.contains(DEMO_LEI)
                && !stdout.contains(DEMO_CIK)
                && !stdout.contains("Northstar")
                && !stdout.contains(tmp.path().to_str().unwrap()),
            "audit format={fmt} leaked sensitive value or path"
        );
    }

    // 6. Live concurrent WAL writer: committed WAL frames are observed while uncommitted writes are NOT,
    //    and neither intel.db nor intel.db-wal is modified by audit or compact-copy!
    let wal_dir = tmp.path().join("wal_live");
    let wal_rid = seed_three_row_run(&wal_dir, tmp.path(), "wal_seed", false);
    {
        let writer = Connection::open(wal_dir.join("intel.db")).unwrap();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        // Disable auto-checkpoint so new commits stay in WAL!
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        // Commit a harmless metadata update in WAL.
        writer
            .execute(
                "UPDATE runs SET output_version = output_version + 1 WHERE run_id = ?1",
                params![&wal_rid],
            )
            .unwrap();
        // Hold an active uncommitted write transaction concurrently!
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        writer
            .execute(
                "UPDATE runs SET total_rows = 9999 WHERE run_id = ?1",
                params![&wal_rid],
            )
            .unwrap();

        let db_sha_before = sha256_file(&wal_dir.join("intel.db"));
        let wal_path = wal_dir.join("intel.db-wal");
        let wal_sha_before = wal_path.exists().then(|| sha256_file(&wal_path));

        let aud = run_cli(&wal_dir, false, &["storage", "audit"]);
        assert_eq!(
            aud.status.code(),
            Some(0),
            "concurrent WAL audit failed: stdout={} stderr={}",
            String::from_utf8_lossy(&aud.stdout),
            String::from_utf8_lossy(&aud.stderr)
        );
        assert_eq!(parse_json(&aud)["ok"], true);
        assert_eq!(parse_json(&aud)["rows_checked"], 3);

        let wal_copy = tmp.path().join("wal_compact_copy");
        let cp = run_cli(
            &wal_dir,
            false,
            &[
                "storage",
                "compact-copy",
                "--output-dir",
                wal_copy.to_str().unwrap(),
            ],
        );
        assert_eq!(
            cp.status.code(),
            Some(0),
            "concurrent WAL compact-copy failed: {}",
            String::from_utf8_lossy(&cp.stderr)
        );
        assert_eq!(sha256_file(&wal_dir.join("intel.db")), db_sha_before);
        assert_eq!(
            wal_path.exists().then(|| sha256_file(&wal_path)),
            wal_sha_before
        );

        // Verify the compact copy saw the committed WAL output_version bump and NOT the uncommitted total_rows=9999!
        let check_conn = Connection::open(wal_copy.join("intel.db")).unwrap();
        let (tot, out_ver): (i64, i64) = check_conn
            .query_row(
                "SELECT total_rows, output_version FROM runs WHERE run_id = ?1",
                params![&wal_rid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(tot, 3);
        assert!(out_ver >= 2);

        writer.execute_batch("ROLLBACK;").unwrap();
    }

    // 7. Permission failure on Unix (skip only if running as root uid=0).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let uid_check = Command::new("id").arg("-u").output().ok();
        let is_root = uid_check
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
        if !is_root {
            let perm_dir = tmp.path().join("no_perm");
            copy_db_snapshot(&v8_dir, &perm_dir);
            let db_p = perm_dir.join("intel.db");
            std::fs::set_permissions(&db_p, std::fs::Permissions::from_mode(0o000)).unwrap();
            let p = run_cli(&perm_dir, false, &["storage", "audit"]);
            // Restore permissions before assertion so TempDir cleanup always succeeds.
            let _ = std::fs::set_permissions(&db_p, std::fs::Permissions::from_mode(0o644));
            assert_eq!(p.status.code(), Some(4));
        }
    }
}

fn dump_table_rows(conn: &Connection, sql: &str) -> Vec<Vec<String>> {
    let mut stmt = conn.prepare(sql).unwrap();
    let cols = stmt.column_count();
    stmt.query_map([], |r| {
        let mut row = Vec::with_capacity(cols);
        for i in 0..cols {
            let v = r.get_ref(i)?;
            let s = match v {
                rusqlite::types::ValueRef::Null => "<NULL>".to_string(),
                rusqlite::types::ValueRef::Integer(n) => format!("I:{n}"),
                rusqlite::types::ValueRef::Real(f) => format!("R:{f}"),
                rusqlite::types::ValueRef::Text(t) => format!("T:{}", String::from_utf8_lossy(t)),
                rusqlite::types::ValueRef::Blob(b) => format!("B:{}", hex::encode(b)),
            };
            row.push(s);
        }
        Ok(row)
    })
    .unwrap()
    .map(|r| r.unwrap())
    .collect()
}

#[test]
fn storage_compact_and_restore_roundtrip_independent_table_diff_and_workflows() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");

    // Seed sample dataset + completed run + paused run + watchlist + transient lock + unrelated file.
    assert_eq!(
        run_cli(
            &src,
            false,
            &[
                "--sample-dataset",
                "datasets",
                "update",
                "sec-tickers",
                "--from",
                fixture_path("fixtures/sec_tickers_sample.json")
                    .to_str()
                    .unwrap(),
            ]
        )
        .status
        .code(),
        Some(0)
    );
    let rid_paused = seed_three_row_run(&src, tmp.path(), "runp", true);
    let rid1 = seed_three_row_run(&src, tmp.path(), "run1", false);

    assert_eq!(
        run_cli(&src, false, &["watch", "create", "core"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            &src,
            false,
            &[
                "watch", "add", "core", "--run-id", &rid1, "--row-id", "cloud"
            ]
        )
        .status
        .code(),
        Some(0)
    );
    // Add unrelated neighboring file & transient lock to verify exclusion!
    std::fs::write(src.join("unrelated_secret.env"), b"SECRET=123").unwrap();
    std::fs::write(src.join("watchlists/core.lock"), b"").unwrap();

    // Destination safety checks: empty existing dir, alias, nested, symlink parent, tiny disk budget.
    let empty_existing = tmp.path().join("empty_existing");
    std::fs::create_dir(&empty_existing).unwrap();
    let p_empty = run_cli(
        &src,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            empty_existing.to_str().unwrap(),
        ],
    );
    assert_eq!(p_empty.status.code(), Some(3));
    assert!(std::fs::read_dir(&empty_existing).unwrap().next().is_none());

    let p_alias = run_cli(
        &src,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            src.to_str().unwrap(),
        ],
    );
    assert_eq!(p_alias.status.code(), Some(3));

    let nested = src.join("nested_out");
    let p_nested = run_cli(
        &src,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            nested.to_str().unwrap(),
        ],
    );
    assert_eq!(p_nested.status.code(), Some(3));
    assert!(!nested.exists());

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside_real");
        std::fs::create_dir(&outside).unwrap();
        let sym_parent = tmp.path().join("sym_parent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();
        let escaped = sym_parent.join("out_copy");
        let p_sym = run_cli(
            &src,
            false,
            &[
                "storage",
                "compact-copy",
                "--output-dir",
                escaped.to_str().unwrap(),
            ],
        );
        assert_eq!(p_sym.status.code(), Some(3));
        assert!(!escaped.exists());
    }

    let too_small = tmp.path().join("too_small");
    let p_disk = run_cli(
        &src,
        false,
        &[
            "--max-disk",
            "1KiB",
            "storage",
            "compact-copy",
            "--output-dir",
            too_small.to_str().unwrap(),
        ],
    );
    assert!(matches!(p_disk.status.code(), Some(3 | 5)));
    assert!(!too_small.exists());

    // Capture full independent logical table snapshot of source BEFORE copy.
    let src_watch_bytes = std::fs::read(src.join("watchlists/core.json")).unwrap();
    let src_tables = {
        let c = Connection::open(src.join("intel.db")).unwrap();
        (
            dump_table_rows(&c, "SELECT * FROM runs ORDER BY run_id"),
            dump_table_rows(&c, "SELECT * FROM run_rows ORDER BY run_id, row_index"),
            dump_table_rows(&c, "SELECT * FROM review_decisions ORDER BY id"),
            dump_table_rows(&c, "SELECT * FROM http_cache ORDER BY cache_key"),
            dump_table_rows(&c, "SELECT * FROM provider_state ORDER BY provider"),
            dump_table_rows(&c, "SELECT * FROM datasets ORDER BY dataset_id, version"),
            dump_table_rows(
                &c,
                "SELECT * FROM sec_tickers ORDER BY dataset_version, cik, ticker",
            ),
        )
    };

    // 1. Create v7 compact copy.
    let compact_dir = tmp.path().join("compact_v7");
    let cp = run_cli(
        &src,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            compact_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        cp.status.code(),
        Some(0),
        "compact-copy stderr={}",
        String::from_utf8_lossy(&cp.stderr)
    );
    let cp_j = parse_json(&cp);
    assert_eq!(cp_j["ok"], true);
    assert_eq!(cp_j["output_schema_version"], 7);
    assert_eq!(cp_j["watchlists_copied"], 1);
    assert!(!compact_dir.join("unrelated_secret.env").exists());
    assert!(!compact_dir.join("watchlists/core.lock").exists());
    assert_eq!(
        std::fs::read(compact_dir.join("watchlists/core.json")).unwrap(),
        src_watch_bytes
    );
    // No leftover staging directories beside destination.
    let leftover_stages: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(".intel-storage-stage-"))
        })
        .collect();
    assert!(
        leftover_stages.is_empty(),
        "leftover stages found: {leftover_stages:?}"
    );

    // 2. Restore untouched compact copy -> ordinary v6 copy and compare EVERY logical table!
    let restored_dir = tmp.path().join("restored_v6");
    let rs = run_cli(
        &compact_dir,
        false,
        &[
            "storage",
            "restore-copy",
            "--output-dir",
            restored_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        rs.status.code(),
        Some(0),
        "restore-copy stderr={}",
        String::from_utf8_lossy(&rs.stderr)
    );
    let rs_j = parse_json(&rs);
    assert_eq!(rs_j["ok"], true);
    assert_eq!(rs_j["output_schema_version"], 6);
    assert_eq!(
        std::fs::read(restored_dir.join("watchlists/core.json")).unwrap(),
        src_watch_bytes
    );

    {
        let rc = Connection::open(restored_dir.join("intel.db")).unwrap();
        let max_v: i64 = rc
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(max_v, 6);
        let has_v7_tbl: i64 = rc
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'run_rows_compacted_v7'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_v7_tbl, 0);

        let restored_tables = (
            dump_table_rows(&rc, "SELECT * FROM runs ORDER BY run_id"),
            dump_table_rows(&rc, "SELECT * FROM run_rows ORDER BY run_id, row_index"),
            dump_table_rows(&rc, "SELECT * FROM review_decisions ORDER BY id"),
            dump_table_rows(&rc, "SELECT * FROM http_cache ORDER BY cache_key"),
            dump_table_rows(&rc, "SELECT * FROM provider_state ORDER BY provider"),
            dump_table_rows(&rc, "SELECT * FROM datasets ORDER BY dataset_id, version"),
            dump_table_rows(
                &rc,
                "SELECT * FROM sec_tickers ORDER BY dataset_version, cik, ticker",
            ),
        );
        assert_eq!(restored_tables.0, src_tables.0, "runs table mismatch");
        assert_eq!(restored_tables.1, src_tables.1, "run_rows table mismatch");
        assert_eq!(
            restored_tables.2, src_tables.2,
            "review_decisions table mismatch"
        );
        assert_eq!(restored_tables.3, src_tables.3, "http_cache table mismatch");
        assert_eq!(
            restored_tables.4, src_tables.4,
            "provider_state table mismatch"
        );
        assert_eq!(restored_tables.5, src_tables.5, "datasets table mismatch");
        assert_eq!(
            restored_tables.6, src_tables.6,
            "sec_tickers table mismatch"
        );
    }

    // Export from compact copy and restored copy match baseline CSV + JSONL byte-for-byte + verify!
    for (tag, dir) in [("compact", &compact_dir), ("restored", &restored_dir)] {
        let out_c = tmp.path().join(format!("reexp-{tag}.csv"));
        assert_eq!(
            run_cli(
                dir,
                false,
                &["runs", "export", &rid1, "--output", out_c.to_str().unwrap()]
            )
            .status
            .code(),
            Some(0)
        );
        assert_eq!(
            std::fs::read(&out_c).unwrap(),
            std::fs::read(tmp.path().join("run1.csv")).unwrap()
        );
        assert_eq!(
            std::fs::read(tmp.path().join(format!("reexp-{tag}.evidence.jsonl"))).unwrap(),
            std::fs::read(tmp.path().join("run1.evidence.jsonl")).unwrap()
        );
        let v = run_cli(
            &tmp.path().join("rec_verify"),
            false,
            &[
                "verify",
                tmp.path()
                    .join(format!("reexp-{tag}.manifest.json"))
                    .to_str()
                    .unwrap(),
            ],
        );
        assert_eq!(v.status.code(), Some(0));
        assert_eq!(parse_json(&v)["ok"], true);
    }

    // 3. Mutate ONLY `compact_dir`: review SELECT + REVERT, resume paused run, run mixed workflows,
    //    then run repeated compact-copy on mixed compacted+inline rows!
    let rq_csv = tmp.path().join("compact_rq.csv");
    assert_eq!(
        run_cli(
            &compact_dir,
            false,
            &["review", &rid1, "--export", rq_csv.to_str().unwrap()]
        )
        .status
        .code(),
        Some(0)
    );
    // Pick first candidate for row `amb` (creates an inline row alongside compacted rows!).
    let dec_csv = tmp.path().join("compact_dec.csv");
    {
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(true)
            .from_path(&rq_csv)
            .unwrap();
        let hdrs = rdr.headers().unwrap().clone();
        let act_i = hdrs.iter().position(|h| h == "action").unwrap();
        let note_i = hdrs.iter().position(|h| h == "note").unwrap();
        let mut wtr = csv::Writer::from_path(&dec_csv).unwrap();
        wtr.write_record(&hdrs).unwrap();
        let mut picked = false;
        for rec in rdr.records() {
            let mut row: Vec<String> = rec.unwrap().iter().map(str::to_string).collect();
            if !picked {
                row[act_i] = "SELECT".into();
                row[note_i] = "picked in compact copy".into();
                picked = true;
            }
            wtr.write_record(&row).unwrap();
        }
        wtr.flush().unwrap();
    }
    assert_eq!(
        run_cli(
            &compact_dir,
            false,
            &["review", &rid1, "--apply", dec_csv.to_str().unwrap()]
        )
        .status
        .code(),
        Some(0)
    );
    // Resume paused run ONLY on compact_dir!
    let resumed_csv = tmp.path().join("compact_resumed.csv");
    let res_out = run_cli(
        &compact_dir,
        true,
        &[
            "enrich",
            "--resume",
            &rid_paused,
            "--output",
            resumed_csv.to_str().unwrap(),
        ],
    );
    assert!(matches!(res_out.status.code(), Some(0 | 2)));
    assert_eq!(parse_json(&res_out)["completed_rows"], 3);

    // Mixed compacted + newly inline rows audit cleanly AND support repeated compact-copy!
    let mixed_aud = run_cli(&compact_dir, false, &["storage", "audit"]);
    assert_eq!(mixed_aud.status.code(), Some(0));
    let ma_j = parse_json(&mixed_aud);
    assert_eq!(ma_j["ok"], true);
    assert!(ma_j["inline_payload_rows"].as_u64().unwrap() >= 1);
    assert!(ma_j["compacted_payload_rows"].as_u64().unwrap() >= 1);

    // Run search, timeline, diff, audit-tickers, watch check on the mixed compact copy!
    assert_eq!(
        run_cli(&compact_dir, false, &["search", "--run-id", &rid1])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            &compact_dir,
            false,
            &[
                "history", "timeline", "--run-id", &rid1, "--row-id", "cloud"
            ]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&compact_dir, false, &["runs", "diff", &rid1, &rid_paused])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&compact_dir, false, &["runs", "audit-tickers", &rid1])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            &compact_dir,
            false,
            &["watch", "check", "core", "--run-id", &rid_paused]
        )
        .status
        .code(),
        Some(0)
    );

    // Repeated compact-copy turns mixed copy into 100% compacted v7 again!
    let compact2 = tmp.path().join("compact_v7_second");
    let cp2 = run_cli(
        &compact_dir,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            compact2.to_str().unwrap(),
        ],
    );
    assert_eq!(cp2.status.code(), Some(0));
    let aud2 = run_cli(&compact2, false, &["storage", "audit"]);
    assert_eq!(aud2.status.code(), Some(0));
    assert_eq!(parse_json(&aud2)["inline_payload_rows"], 0);
    assert_eq!(parse_json(&aud2)["compacted_payload_rows"], 6);

    // Confirm original `src` was NEVER mutated by any operation on the copies!
    let src_tables_after = {
        let c = Connection::open(src.join("intel.db")).unwrap();
        (
            dump_table_rows(&c, "SELECT * FROM runs ORDER BY run_id"),
            dump_table_rows(&c, "SELECT * FROM run_rows ORDER BY run_id, row_index"),
            dump_table_rows(&c, "SELECT * FROM review_decisions ORDER BY id"),
        )
    };
    assert_eq!(src_tables_after.0, src_tables.0);
    assert_eq!(src_tables_after.1, src_tables.1);
    assert_eq!(src_tables_after.2, src_tables.2);
}

#[test]
fn storage_compact_copy_real_interrupted_subprocess_recovery() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src_big");

    // Seed 600 synthetic rows so compact-copy performs multiple bounded batches.
    let big_csv = tmp.path().join("big.csv");
    let mut csv_s = String::from("row_id,LEI,CIK,Country\n");
    for i in 1..=600 {
        if i % 2 == 0 {
            csv_s.push_str(&format!("r{i},{DEMO_LEI},,GB\n"));
        } else {
            csv_s.push_str(&format!("r{i},,{DEMO_CIK},US\n"));
        }
    }
    std::fs::write(&big_csv, csv_s).unwrap();
    let enrich_out = run_cli(&src, true, &["enrich", big_csv.to_str().unwrap()]);
    assert_eq!(enrich_out.status.code(), Some(0));

    let src_rows_before = {
        let c = Connection::open(src.join("intel.db")).unwrap();
        dump_table_rows(&c, "SELECT * FROM run_rows ORDER BY run_id, row_index")
    };

    // Spawn an actual subprocess and interrupt (SIGKILL) it mid-flight!
    let dst = tmp.path().join("recovered_copy");
    let mut child = Command::new(intel_bin())
        .args([
            "--data-dir",
            src.to_str().unwrap(),
            "--offline",
            "--format",
            "json",
            "storage",
            "compact-copy",
            "--output-dir",
            dst.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    let _ = child.kill();
    let _ = child.wait();

    // Source MUST remain completely intact whether the process was killed early or had just finished.
    let src_rows_after_kill = {
        let c = Connection::open(src.join("intel.db")).unwrap();
        dump_table_rows(&c, "SELECT * FROM run_rows ORDER BY run_id, row_index")
    };
    assert_eq!(src_rows_after_kill, src_rows_before);

    // If killed before publication, `dst` is absent and a fresh subprocess recovers cleanly!
    let target_dir = if dst.exists() {
        // Process finished before 25ms kill — verify it is completely valid, and also test fresh copy.
        let aud = run_cli(&dst, false, &["storage", "audit"]);
        assert_eq!(aud.status.code(), Some(0));
        assert_eq!(parse_json(&aud)["ok"], true);
        tmp.path().join("recovered_copy_fresh")
    } else {
        dst
    };

    let rec = run_cli(
        &src,
        false,
        &[
            "storage",
            "compact-copy",
            "--output-dir",
            target_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(rec.status.code(), Some(0));
    assert_eq!(parse_json(&rec)["ok"], true);
    let aud = run_cli(&target_dir, false, &["storage", "audit"]);
    assert_eq!(aud.status.code(), Some(0));
    assert_eq!(parse_json(&aud)["rows_checked"], 600);
    assert_eq!(parse_json(&aud)["compacted_payload_rows"], 600);
}

#[test]
fn decompression_bounds_and_malformed_compacted_blobs() {
    // 1. Valid deflate + inflate roundtrip.
    let raw = br#"{"hello":"world"}"#;
    let blob = deflate_bytes(raw).unwrap();
    let sha = sha256_hex(raw);
    let (decoded, len) = inflate_bytes_bounded(&blob, &sha, Some(raw.len() as u64)).unwrap();
    assert_eq!(decoded, raw);
    assert_eq!(len, raw.len() as u64);

    // 2. Invalid digest format.
    assert_eq!(
        inflate_bytes_bounded(&blob, "not-a-hex-digest", None)
            .unwrap_err()
            .0,
        "invalid_compacted_digest"
    );
    // 3. Digest mismatch.
    assert_eq!(
        inflate_bytes_bounded(&blob, &"0".repeat(64), None)
            .unwrap_err()
            .0,
        "compacted_digest_mismatch"
    );
    // 4. Declared length mismatch.
    assert_eq!(
        inflate_bytes_bounded(&blob, &sha, Some(raw.len() as u64 + 1))
            .unwrap_err()
            .0,
        "compacted_length_mismatch"
    );
    // 5. Empty blob & non-ZIP garbage.
    assert_eq!(
        inflate_bytes_bounded(&[], &sha, None).unwrap_err().0,
        "corrupt_compacted_blob"
    );
    assert_eq!(
        inflate_bytes_bounded(b"not a zip", &sha, None)
            .unwrap_err()
            .0,
        "corrupt_compacted_blob"
    );
    // 6. Multi-entry ZIP rejected.
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("r", opts).unwrap();
        zw.write_all(raw).unwrap();
        zw.start_file("extra", opts).unwrap();
        zw.write_all(b"x").unwrap();
        zw.finish().unwrap();
    }
    assert_eq!(
        inflate_bytes_bounded(&cur.into_inner(), &sha, None)
            .unwrap_err()
            .0,
        "invalid_compacted_archive"
    );
    // 7. Oversized compressed blob rejected BEFORE opening ZIP archive.
    let huge = vec![0u8; MAX_COMPACTED_BLOB_BYTES + 1];
    assert_eq!(
        inflate_bytes_bounded(&huge, &sha, None).unwrap_err().0,
        "compacted_blob_too_large"
    );
}
