use assert_cmd::cargo::cargo_bin_cmd;
use company_intel::model::{
    ConflictDetail, IdentityState, IntelRecord, LookupInput, RetrievalState,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const LEI_M: &str = "549300DEMO0000000001";
const LEI_N1: &str = "549300NORTH000000001";
const LEI_N2: &str = "549300NORTH000000002";
const CIK_ACME: &str = "0000999001";

fn demo_replay() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/demo_replay.json")
}

fn ch_sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/companies_house_sample.csv")
}

fn run_json(
    data_dir: &Path,
    args: &[&str],
    replay: Option<&Path>,
    sample: bool,
    expected: &[i32],
) -> Value {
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
    if sample {
        cmd.arg("--sample-dataset");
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
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}) for {args:?}:\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn make_run(
    db: &Path,
    dir: &Path,
    label: &str,
    csv_body: &str,
    replay: Option<&Path>,
    budget: Option<&str>,
    mapping: Option<&str>,
    sample: bool,
) -> (String, PathBuf) {
    let inp = dir.join(format!("{label}.input.csv"));
    let out_csv = dir.join(format!("{label}.csv"));
    fs::write(&inp, csv_body).unwrap();
    let mut args = vec![
        "enrich",
        inp.to_str().unwrap(),
        "--output",
        out_csv.to_str().unwrap(),
    ];
    if let Some(m) = mapping {
        args.push("--map");
        args.push(m);
    }
    if let Some(b) = budget {
        args.insert(0, b);
        args.insert(0, "--max-requests");
    }
    let expected: &[i32] = if budget.is_some() { &[5] } else { &[0, 2] };
    let v = run_json(db, &args, replay, sample, expected);
    (
        v["run_id"].as_str().unwrap().to_string(),
        dir.join(format!("{label}.manifest.json")),
    )
}

#[test]
fn paused_rows_are_redacted_and_never_unchanged_in_self_diff() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let rp = demo_replay();
    let body =
        format!("row_id,LEI,Website,CIK\na,{LEI_M},meridian-cloud.example,\nb,,,{CIK_ACME}\n");
    let (paused, _) = make_run(
        &db,
        tmp.path(),
        "paused",
        &body,
        Some(&rp),
        Some("1"),
        None,
        false,
    );
    let (clean, _) = make_run(
        &db,
        tmp.path(),
        "clean",
        &body,
        Some(&rp),
        None,
        None,
        false,
    );

    let fwd = run_json(&db, &["runs", "diff", &clean, &paused], None, false, &[0]);
    let rev = run_json(&db, &["runs", "diff", &paused, &clean], None, false, &[0]);
    let selfd = run_json(&db, &["runs", "diff", &paused, &paused], None, false, &[0]);

    for (name, r, side) in [("fwd", &fwd, "new"), ("rev", &rev, "old")] {
        assert_eq!(r["counts"]["incomplete"], 2, "{name}: {r}");
        assert_eq!(r["counts"]["needs_attention"], 2, "{name}: {r}");
        assert_eq!(r["counts"]["field_updated"], 0, "{name}: {r}");
        assert_eq!(r["counts"]["unchanged"], 0, "{name}: {r}");
        assert_eq!(r["complete"], false, "{name}: {r}");
        let entry = r["sample_changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["row_id"] == "a")
            .unwrap();
        assert!(
            entry[format!("{side}_scoped_id")].is_null(),
            "{name}: {entry}"
        );
        assert!(
            entry["field_changes"]
                .as_array()
                .is_none_or(|a| a.is_empty()),
            "{name}: {entry}"
        );
        assert!(
            !entry.to_string().contains(LEI_M),
            "{name}: leaked LEI: {entry}"
        );
    }
    assert_eq!(selfd["counts"]["incomplete"], 2, "selfd: {selfd}");
    assert_eq!(selfd["counts"]["unchanged"], 0, "selfd: {selfd}");
    assert!(
        !selfd.to_string().contains(LEI_M),
        "selfd leaked LEI: {selfd}"
    );
}

#[test]
fn alignment_proof_blocks_unstable_reorders_and_accepts_literal_mapped_ids() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let rp = demo_replay();
    let row_a = format!("a,{LEI_M},meridian-cloud.example,");
    let row_b = format!("b,,,{CIK_ACME}");

    // Generated, duplicate, blank reorders -> alignment_uncertain (2), 0 identity_changed.
    for (tag, hdr, r1, r2) in [
        ("gen", "LEI,Website,CIK\n", &row_a[2..], &row_b[2..]),
        (
            "dup",
            "row_id,LEI,Website,CIK\n",
            row_a.as_str(),
            &format!("a{}", &row_b[1..]),
        ),
        ("blk", "row_id,LEI,Website,CIK\n", &row_a[1..], &row_b[1..]),
    ] {
        let (old, _) = make_run(
            &db,
            tmp.path(),
            &format!("{tag}1"),
            &format!("{hdr}{r1}\n{r2}\n"),
            Some(&rp),
            None,
            None,
            false,
        );
        let (new, _) = make_run(
            &db,
            tmp.path(),
            &format!("{tag}2"),
            &format!("{hdr}{r2}\n{r1}\n"),
            Some(&rp),
            None,
            None,
            false,
        );
        let d = run_json(&db, &["runs", "diff", &old, &new], None, false, &[0]);
        assert_eq!(d["counts"]["alignment_uncertain"], 2, "{tag}: {d}");
        assert_eq!(d["counts"]["identity_changed"], 0, "{tag}: {d}");
        assert_eq!(d["counts"]["needs_attention"], 2, "{tag}: {d}");
    }

    // Explicit unique literals r1 and literal__dup2 mapped via ExternalRef -> unchanged, no false warnings.
    let hdr = "ExternalRef,LEI,Website,CIK\n";
    let u = format!("r1{}", &row_a[1..]);
    let v = format!("literal__dup2{}", &row_b[1..]);
    let (lit1, _) = make_run(
        &db,
        tmp.path(),
        "lit1",
        &format!("{hdr}{u}\n{v}\n"),
        Some(&rp),
        None,
        Some("row_id=ExternalRef"),
        false,
    );
    let (lit2, _) = make_run(
        &db,
        tmp.path(),
        "lit2",
        &format!("{hdr}{v}\n{u}\n"),
        Some(&rp),
        None,
        Some("row_id=ExternalRef"),
        false,
    );
    // Delete original input files to prove diff never reopens them!
    fs::remove_file(tmp.path().join("lit1.input.csv")).unwrap();
    fs::remove_file(tmp.path().join("lit2.input.csv")).unwrap();
    let d = run_json(&db, &["runs", "diff", &lit1, &lit2], None, false, &[0]);
    assert_eq!(d["counts"]["unchanged"], 2, "{d}");
    let warns = d["warnings"].to_string().to_ascii_lowercase();
    assert!(
        !warns.contains("auto-generated") && !warns.contains("duplicate suffix"),
        "{d}"
    );
}

#[test]
fn identity_relation_candidates_retrieval_and_priority_changes_out() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("state");
    let rp = demo_replay();

    // Load sample CH dataset.
    run_json(
        &db,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            ch_sample().to_str().unwrap(),
        ],
        None,
        true,
        &[0],
    );

    // Same UK register gaining/losing LEI stays identity_relation=same.
    let (uk, _) = make_run(
        &db,
        tmp.path(),
        "uk",
        "row_id,country,registry,number,LEI\na,GB,GB,00445790,\n",
        Some(&rp),
        None,
        None,
        true,
    );
    let (uk_plus, _) = make_run(
        &db,
        tmp.path(),
        "ukp",
        &format!("row_id,country,registry,number,LEI\na,GB,GB,00445790,{LEI_M}\n"),
        Some(&rp),
        None,
        None,
        true,
    );
    for (name, a, b) in [("add", &uk, &uk_plus), ("lose", &uk_plus, &uk)] {
        let d = run_json(&db, &["runs", "diff", a, b], None, false, &[0]);
        assert_eq!(d["counts"]["identity_changed"], 0, "{name}: {d}");
        assert_eq!(d["counts"]["field_updated"], 1, "{name}: {d}");
        assert_eq!(
            d["sample_changes"][0]["identity_relation"], "same",
            "{name}: {d}"
        );
    }

    // Verified Meridian vs user_selected Northstar -> identity_changed beats corrected_by_reviewer.
    let (one, _) = make_run(
        &db,
        tmp.path(),
        "one",
        &format!("row_id,LEI,Website,CIK\na,{LEI_M},meridian-cloud.example,\n"),
        Some(&rp),
        None,
        None,
        false,
    );
    let (rev_run, _) = make_run(
        &db,
        tmp.path(),
        "rev",
        "row_id,Company,Country\na,Northstar Labs,GB\n",
        Some(&rp),
        None,
        None,
        false,
    );
    let queue_csv = tmp.path().join("queue.csv");
    run_json(
        &db,
        &["review", &rev_run, "--export", queue_csv.to_str().unwrap()],
        None,
        false,
        &[0],
    );
    let mut rdr = csv::Reader::from_path(&queue_csv).unwrap();
    let hdrs = rdr.headers().unwrap().clone();
    let chosen_row = rdr
        .records()
        .map(|r| r.unwrap())
        .find(|r| r.iter().any(|c| c.contains(LEI_N1)))
        .unwrap();
    let dec_csv = tmp.path().join("dec.csv");
    let mut wtr = csv::Writer::from_path(&dec_csv).unwrap();
    wtr.write_record(&hdrs).unwrap();
    let mut rec_out: Vec<String> = chosen_row.iter().map(str::to_string).collect();
    let action_i = hdrs.iter().position(|h| h == "action").unwrap();
    rec_out[action_i] = "SELECT".to_string();
    wtr.write_record(&rec_out).unwrap();
    wtr.flush().unwrap();
    run_json(
        &db,
        &["review", &rev_run, "--apply", dec_csv.to_str().unwrap()],
        None,
        false,
        &[0],
    );

    for (name, a, b) in [("v2s", &one, &rev_run), ("s2v", &rev_run, &one)] {
        let d = run_json(&db, &["runs", "diff", a, b], None, false, &[0]);
        assert_eq!(d["counts"]["identity_changed"], 1, "{name}: {d}");
        assert_eq!(d["counts"]["needs_attention"], 1, "{name}: {d}");
    }

    // 60-row late critical change appears in bounded preview + ordered --changes-out + no-clobber!
    let mut edit_fx: Value = serde_json::from_slice(&fs::read(&rp).unwrap()).unwrap();
    let res_obj = edit_fx["responses"].as_object_mut().unwrap();
    let url = res_obj.keys().find(|k| k.contains(LEI_M)).unwrap().clone();
    res_obj.get_mut(&url).unwrap()["body"]["data"]["attributes"]["entity"]["legalName"]["name"] =
        Value::String("Meridian Cloud Partners Ltd".to_string());
    let cloned_s = res_obj[&url]
        .to_string()
        .replace(LEI_M, LEI_N2)
        .replace("00445790", "00123457")
        .replace("Meridian Cloud Partners Ltd", "Northstar Labs Limited");
    res_obj.insert(
        url.replace(LEI_M, LEI_N2),
        serde_json::from_str(&cloned_s).unwrap(),
    );
    let fx_new = tmp.path().join("many_new.json");
    fs::write(&fx_new, serde_json::to_string(&edit_fx).unwrap()).unwrap();

    let mut old_lines = vec!["row_id,LEI".to_string()];
    let mut new_lines = vec!["row_id,LEI".to_string()];
    for i in 1..=60 {
        old_lines.push(format!("line-{i},{LEI_M}"));
        new_lines.push(format!("line-{i},{}", if i == 60 { LEI_N2 } else { LEI_M }));
    }
    let (m_old, m_old_man) = make_run(
        &db,
        tmp.path(),
        "mold",
        &format!("{}\n", old_lines.join("\n")),
        Some(&rp),
        None,
        None,
        false,
    );
    let (m_new, m_new_man) = make_run(
        &db,
        tmp.path(),
        "mnew",
        &format!("{}\n", new_lines.join("\n")),
        Some(&fx_new),
        None,
        None,
        false,
    );

    let changes_out = tmp.path().join("changes.jsonl");
    let d = run_json(
        &db,
        &[
            "runs",
            "diff",
            &m_old,
            &m_new,
            "--changes-out",
            changes_out.to_str().unwrap(),
        ],
        None,
        false,
        &[0],
    );
    assert_eq!(d["counts"]["field_updated"], 59, "{d}");
    assert_eq!(d["counts"]["identity_changed"], 1, "{d}");
    assert_eq!(d["changes_truncated"], true, "{d}");
    assert_eq!(d["sample_changes"].as_array().unwrap().len(), 50);
    assert!(
        d["sample_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["row_id"] == "line-60" && e["category"] == "identity_changed"),
        "line-60 missing from preview: {d}"
    );
    assert_eq!(d["changes_written"], 60);
    let lines: Vec<Value> = fs::read_to_string(&changes_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 60);
    assert_eq!(lines[0]["row_id"], "line-1");
    assert_eq!(lines[59]["row_id"], "line-60");
    assert_eq!(lines[59]["category"], "identity_changed");

    // No-clobber sentinel check (exit 3, unchanged bytes).
    let before = fs::read(&changes_out).unwrap();
    let mut cmd = cargo_bin_cmd!("intel");
    cmd.args([
        "--data-dir",
        db.to_str().unwrap(),
        "--offline",
        "runs",
        "diff",
        &m_old,
        &m_new,
        "--changes-out",
        changes_out.to_str().unwrap(),
    ]);
    let clobber = cmd.output().unwrap();
    assert_eq!(clobber.status.code(), Some(3));
    assert_eq!(fs::read(&changes_out).unwrap(), before);

    // Portable bundle diff (ZIP vs ZIP + mixed + invalid second input fails closed, no recipient DB).
    let recipient = tmp.path().join("recipient");
    let z_old = tmp.path().join("mold.zip");
    let z_new = tmp.path().join("mnew.zip");
    run_json(
        &recipient,
        &[
            "bundle",
            "pack",
            m_old_man.to_str().unwrap(),
            "--output",
            z_old.to_str().unwrap(),
        ],
        None,
        false,
        &[0],
    );
    run_json(
        &recipient,
        &[
            "bundle",
            "pack",
            m_new_man.to_str().unwrap(),
            "--output",
            z_new.to_str().unwrap(),
        ],
        None,
        false,
        &[0],
    );
    let pd = run_json(
        &recipient,
        &[
            "bundle",
            "diff",
            z_old.to_str().unwrap(),
            z_new.to_str().unwrap(),
        ],
        None,
        false,
        &[0],
    );
    assert_eq!(pd["counts"], d["counts"]);
    let bad_zip = tmp.path().join("bad.zip");
    fs::write(&bad_zip, &fs::read(&z_old).unwrap()[..120]).unwrap();
    let bad_out = tmp.path().join("bad_changes.jsonl");
    let mut bcmd = cargo_bin_cmd!("intel");
    bcmd.args([
        "--data-dir",
        recipient.to_str().unwrap(),
        "--offline",
        "bundle",
        "diff",
        z_old.to_str().unwrap(),
        bad_zip.to_str().unwrap(),
        "--changes-out",
        bad_out.to_str().unwrap(),
    ]);
    assert_eq!(bcmd.output().unwrap().status.code(), Some(3));
    assert!(!bad_out.exists());
    assert!(!recipient.join("intel.db").exists());
}

#[test]
fn conflict_details_set_preserves_distinct_right_values_sharing_field_and_left_value() {
    let now = chrono::Utc::now();
    let mut a = IntelRecord::empty(LookupInput::default(), now, true);
    a.identity_state = IdentityState::Conflict;
    a.retrieval_state = RetrievalState::Complete;
    a.conflicts = vec![
        ConflictDetail {
            field: "registry_id".into(),
            left_source: "gleif".into(),
            left_value: "GB:00445790".into(),
            right_source: "site".into(),
            right_value: "GB:00111111".into(),
            reason: "mismatch".into(),
        },
        ConflictDetail {
            field: "registry_id".into(),
            left_source: "gleif".into(),
            left_value: "GB:00445790".into(),
            right_source: "ch".into(),
            right_value: "GB:00222222".into(),
            reason: "mismatch".into(),
        },
    ];
    let mut b = a.clone();
    b.conflicts[0].right_value = "GB:00333333".into();
    // Same second conflict still shares field+left_value; old BTreeMap overwrote first!
    let d = company_intel::diff::compare_records_for_test("row1", &a, &b);
    assert_eq!(
        d.as_ref().map(|e| e.category.as_str()),
        Some("conflict_details_changed")
    );
}
