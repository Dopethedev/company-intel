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
