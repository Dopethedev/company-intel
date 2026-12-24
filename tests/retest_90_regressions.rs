use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

fn demo_csv() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_companies.csv")
}

fn demo_replay() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

fn parse_jsonl(stdout: &str) -> Vec<Value> {
    if stdout.trim().is_empty() {
        return Vec::new();
    }
    stdout
        .trim_end_matches(['\r', '\n'])
        .split('\n')
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|e| panic!("invalid JSONL line: {e}\nline={line}"))
        })
        .collect()
}

fn run_cmd(data_dir: &std::path::Path, format: &str, args: &[&str], replay: bool) -> (i32, String) {
    let mut cmd = cargo_bin_cmd!("intel");
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--format")
        .arg(format);
    if replay {
        cmd.arg("--replay").arg(demo_replay());
    } else {
        cmd.arg("--offline");
    }
    cmd.args(args);
    let out = cmd.output().expect("run intel");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    (code, stdout)
}

#[test]
fn jsonl_empty_runs_list_emits_zero_lines() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");

    let (jc, jout) = run_cmd(&db, "json", &["runs", "list"], false);
    assert_eq!(jc, 0);
    let jval: Value = serde_json::from_str(&jout).unwrap();
    assert_eq!(jval, serde_json::json!([]));

    let (lc, lout) = run_cmd(&db, "jsonl", &["runs", "list"], false);
    assert_eq!(lc, 0);
    assert!(
        parse_jsonl(&lout).is_empty(),
        "expected 0 lines, got: {lout:?}"
    );
}

#[test]
fn jsonl_matches_json_semantics_across_all_cli_commands() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let recipient = tmp.path().join("recipient");
    let demo = demo_csv();
    let demo_s = demo.to_str().unwrap();

    // 1. Multiline quoted Unicode CSV input exercises newline escaping in JSONL.
    let messy_csv = tmp.path().join("messy.csv");
    fs::write(
        &messy_csv,
        "\u{feff}row_id,LEI,notes\r\nMünchen-1,549300DEMO0000000001,\"line one\nline two, \"\"quoted\"\"\"\r\n",
    )
    .unwrap();
    let messy_s = messy_csv.to_str().unwrap();

    // Dry-run
    let (c1, j1) = run_cmd(&db, "json", &["enrich", messy_s, "--dry-run"], false);
    let (c2, l1) = run_cmd(&db, "jsonl", &["enrich", messy_s, "--dry-run"], false);
    assert_eq!((c1, c2), (0, 0));
    let lines = parse_jsonl(&l1);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0], serde_json::from_str::<Value>(&j1).unwrap());

    // Enrich (demo, completed with review/unresolved -> exit 2)
    let out_j = tmp.path().join("demo_j.csv");
    let out_l = tmp.path().join("demo_l.csv");
    let (c1, j_enr) = run_cmd(
        &db,
        "json",
        &["enrich", demo_s, "--output", out_j.to_str().unwrap()],
        true,
    );
    let (c2, l_enr) = run_cmd(
        &db,
        "jsonl",
        &["enrich", demo_s, "--output", out_l.to_str().unwrap()],
        true,
    );
    assert!(matches!(c1, 0 | 2) && matches!(c2, 0 | 2));
    let jv: Value = serde_json::from_str(&j_enr).unwrap();
    let lv = parse_jsonl(&l_enr);
    assert_eq!(lv.len(), 1);
    assert_eq!(lv[0]["status"], jv["status"]);
    assert_eq!(lv[0]["total_rows"], jv["total_rows"]);
    let rid = jv["run_id"].as_str().unwrap();

    // runs list (multiple items: 2 runs -> 2 JSONL lines!)
    let (_, j_list) = run_cmd(&db, "json", &["runs", "list"], false);
    let (_, l_list) = run_cmd(&db, "jsonl", &["runs", "list"], false);
    let list_json: Vec<Value> = serde_json::from_str(&j_list).unwrap();
    let list_jsonl = parse_jsonl(&l_list);
    assert_eq!(list_json.len(), 2);
    assert_eq!(list_jsonl, list_json);

    // runs show
    let (_, j_show) = run_cmd(&db, "json", &["runs", "show", rid], false);
    let (_, l_show) = run_cmd(&db, "jsonl", &["runs", "show", rid], false);
    assert_eq!(
        parse_jsonl(&l_show),
        vec![serde_json::from_str::<Value>(&j_show).unwrap()]
    );

    // runs export
    let ex_j = tmp.path().join("ex_j.csv");
    let ex_l = tmp.path().join("ex_l.csv");
    let (_, j_ex) = run_cmd(
        &db,
        "json",
        &["runs", "export", rid, "--output", ex_j.to_str().unwrap()],
        false,
    );
    let (_, l_ex) = run_cmd(
        &db,
        "jsonl",
        &["runs", "export", rid, "--output", ex_l.to_str().unwrap()],
        false,
    );
    let ex_jv: Value = serde_json::from_str(&j_ex).unwrap();
    let ex_lv = parse_jsonl(&l_ex);
    assert_eq!(ex_lv.len(), 1);
    assert_eq!(ex_lv[0]["run_id"], ex_jv["run_id"]);
    assert_eq!(ex_lv[0]["total_rows"], ex_jv["total_rows"]);

    // runs diff
    let (_, j_diff) = run_cmd(&db, "json", &["runs", "diff", rid, rid], false);
    let (_, l_diff) = run_cmd(&db, "jsonl", &["runs", "diff", rid, rid], false);
    assert_eq!(
        parse_jsonl(&l_diff),
        vec![serde_json::from_str::<Value>(&j_diff).unwrap()]
    );

    // explain
    let (_, j_exp) = run_cmd(
        &db,
        "json",
        &["explain", rid, "--row-index", "1", "--field", "legal_name"],
        false,
    );
    let (_, l_exp) = run_cmd(
        &db,
        "jsonl",
        &["explain", rid, "--row-index", "1", "--field", "legal_name"],
        false,
    );
    assert_eq!(
        parse_jsonl(&l_exp),
        vec![serde_json::from_str::<Value>(&j_exp).unwrap()]
    );

    // review --export
    let q_j = tmp.path().join("queue_j.csv");
    let q_l = tmp.path().join("queue_l.csv");
    let (qc1, j_q) = run_cmd(
        &db,
        "json",
        &["review", rid, "--export", q_j.to_str().unwrap()],
        false,
    );
    let (qc2, l_q) = run_cmd(
        &db,
        "jsonl",
        &["review", rid, "--export", q_l.to_str().unwrap()],
        false,
    );
    assert_eq!((qc1, qc2), (0, 0));
    let q_jv: Value = serde_json::from_str(&j_q).unwrap();
    let q_lv = parse_jsonl(&l_q);
    assert_eq!(q_lv.len(), 1);
    assert_eq!(q_lv[0]["exported_rows"], q_jv["exported_rows"]);

    // sources / datasets / cache stats
    for args in [
        &["sources", "status"][..],
        &["datasets", "list"][..],
        &["cache", "stats"][..],
    ] {
        let (sc1, sj) = run_cmd(&db, "json", args, false);
        let (sc2, sl) = run_cmd(&db, "jsonl", args, false);
        assert_eq!((sc1, sc2), (0, 0), "args={args:?}");
        assert_eq!(
            parse_jsonl(&sl),
            vec![serde_json::from_str::<Value>(&sj).unwrap()],
            "args={args:?}"
        );
    }

    // cache prune (mutating: run twice on already-pruned cache so both are 0, or compare shape)
    let (pc1, pj) = run_cmd(
        &db,
        "json",
        &["cache", "prune", "--target-free", "999GiB"],
        false,
    );
    let (pc2, pl) = run_cmd(
        &db,
        "jsonl",
        &["cache", "prune", "--target-free", "999GiB"],
        false,
    );
    assert_eq!((pc1, pc2), (0, 0));
    let pjv: Value = serde_json::from_str(&pj).unwrap();
    let plv = parse_jsonl(&pl);
    assert_eq!(plv.len(), 1);
    assert_eq!(plv[0]["target_free_bytes"], pjv["target_free_bytes"]);
    assert!(plv[0]["freed_bytes"].is_u64());

    // datasets update --dry-run (collection!)
    let (_, j_du) = run_cmd(&db, "json", &["datasets", "update", "--dry-run"], false);
    let (_, l_du) = run_cmd(&db, "jsonl", &["datasets", "update", "--dry-run"], false);
    let du_j: Vec<Value> = serde_json::from_str(&j_du).unwrap();
    assert_eq!(parse_jsonl(&l_du), du_j);

    // verify + bundle pack/inspect/verify/explain/unpack
    let man_j = tmp.path().join("demo_j.manifest.json");
    let man_s = man_j.to_str().unwrap();
    let (_, j_ver) = run_cmd(&recipient, "json", &["verify", man_s], false);
    let (_, l_ver) = run_cmd(&recipient, "jsonl", &["verify", man_s], false);
    assert_eq!(
        parse_jsonl(&l_ver),
        vec![serde_json::from_str::<Value>(&j_ver).unwrap()]
    );

    let zip_j = tmp.path().join("bundle_j.zip");
    let zip_l = tmp.path().join("bundle_l.zip");
    let (_, j_pk) = run_cmd(
        &recipient,
        "json",
        &["bundle", "pack", man_s, "--output", zip_j.to_str().unwrap()],
        false,
    );
    let (_, l_pk) = run_cmd(
        &recipient,
        "jsonl",
        &["bundle", "pack", man_s, "--output", zip_l.to_str().unwrap()],
        false,
    );
    let pk_jv: Value = serde_json::from_str(&j_pk).unwrap();
    let pk_lv = parse_jsonl(&l_pk);
    assert_eq!(pk_lv.len(), 1);
    assert_eq!(pk_lv[0]["archive_sha256"], pk_jv["archive_sha256"]);

    for args in [
        &["bundle", "verify", zip_j.to_str().unwrap()][..],
        &["bundle", "inspect", zip_j.to_str().unwrap()][..],
        &[
            "bundle",
            "explain",
            zip_j.to_str().unwrap(),
            "--row-index",
            "1",
            "--field",
            "legal_name",
        ][..],
    ] {
        let (_, bj) = run_cmd(&recipient, "json", args, false);
        let (_, bl) = run_cmd(&recipient, "jsonl", args, false);
        assert_eq!(
            parse_jsonl(&bl),
            vec![serde_json::from_str::<Value>(&bj).unwrap()],
            "args={args:?}"
        );
    }

    let un_j = tmp.path().join("un_j");
    let un_l = tmp.path().join("un_l");
    let (_, j_un) = run_cmd(
        &recipient,
        "json",
        &[
            "bundle",
            "unpack",
            zip_j.to_str().unwrap(),
            "--output-dir",
            un_j.to_str().unwrap(),
        ],
        false,
    );
    let (_, l_un) = run_cmd(
        &recipient,
        "jsonl",
        &[
            "bundle",
            "unpack",
            zip_j.to_str().unwrap(),
            "--output-dir",
            un_l.to_str().unwrap(),
        ],
        false,
    );
    let un_jv: Value = serde_json::from_str(&j_un).unwrap();
    let un_lv = parse_jsonl(&l_un);
    assert_eq!(un_lv.len(), 1);
    assert_eq!(un_lv[0]["restored_bytes"], un_jv["restored_bytes"]);
    assert_eq!(un_lv[0]["members"], un_jv["members"]);

    // benchmark (identity only)
    let (_, j_bm) = run_cmd(&db, "json", &["benchmark"], false);
    let (_, l_bm) = run_cmd(&db, "jsonl", &["benchmark"], false);
    assert_eq!(
        parse_jsonl(&l_bm),
        vec![serde_json::from_str::<Value>(&j_bm).unwrap()]
    );

    // Verify Unicode line separator escaping in to_compact_jsonl_line.
    let tricky = serde_json::json!({"text": "a\u{2028}b\u{2029}c\nd\r\ne"});
    let line = company_intel::render::to_compact_jsonl_line(&tricky).unwrap();
    assert!(!line.contains('\n') && !line.contains('\u{2028}') && !line.contains('\u{2029}'));
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), tricky);
}
