use assert_cmd::Command;
use std::collections::HashMap;
use std::path::Path;

fn pilot_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("AI_UK_PILOT")
}

fn sample_ch_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/companies_house_sample.csv")
}

/// Regression 1: Bundled sample fixture MUST NOT activate as a normal registry dataset
/// (even when renamed!), and MUST never cite an unvisited official URL as proof.
#[test]
fn uk_pilot_sample_dataset_is_isolated_by_content_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");

    // Copy sample CSV to an innocent-looking filename to prove detection is by content SHA-256.
    let disguised = tmp.path().join("official_uk_snapshot.csv");
    std::fs::copy(sample_ch_path(), &disguised).unwrap();

    // Importing disguised sample WITHOUT --sample-dataset must be rejected.
    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            disguised.to_str().unwrap(),
        ])
        .assert()
        .code(3);

    // Importing WITH --sample-dataset puts it in isolated `sample` namespace.
    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            disguised.to_str().unwrap(),
            "--sample-dataset",
        ])
        .assert()
        .code(0);

    // Normal lookup (without --sample-dataset) MUST NOT see sample Meridian data!
    let normal_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "lookup",
            "--registry",
            "GB",
            "--number",
            "00445790",
        ])
        .output()
        .unwrap();
    assert_eq!(normal_out.status.code(), Some(2));
    let normal_j: serde_json::Value = serde_json::from_slice(&normal_out.stdout).unwrap();
    assert_eq!(normal_j["identity_state"], "unresolved");
    assert_eq!(normal_j["synthetic_demo"], false);

    // Explicit --sample-dataset lookup DOES return it, clearly marked synthetic with local dataset ref.
    let sample_out = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--sample-dataset",
            "--format",
            "json",
            "lookup",
            "--registry",
            "GB",
            "--number",
            "00445790",
        ])
        .output()
        .unwrap();
    assert_eq!(sample_out.status.code(), Some(0));
    let sample_j: serde_json::Value = serde_json::from_slice(&sample_out.stdout).unwrap();
    assert_eq!(sample_j["synthetic_demo"], true);
    let ref_val = sample_j["fields"]["legal_name"]["record_ref"]
        .as_str()
        .unwrap();
    assert!(
        ref_val.starts_with("dataset:"),
        "local import must cite dataset ref, NOT unvisited official URL: got {ref_val}"
    );
}

/// Regression 2: All 21 AI_UK_PILOT cases (E01-E12, A01-A03, X01-X06) match expectations.csv
/// cleanly, AND survive pause/resume identically.
#[test]
fn uk_pilot_21_cases_and_resume_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("pilot");
    let out_csv = tmp.path().join("results.csv");
    let reference = pilot_dir().join("reference.csv");
    let queries = pilot_dir().join("queries.csv");
    let expectations = pilot_dir().join("expectations.csv");

    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            reference.to_str().unwrap(),
        ])
        .assert()
        .code(0);

    // Enrich all 21 cases (expect exit 2 because A01-A03 and X01-X06 abstain/flag).
    let run = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "enrich",
            queries.to_str().unwrap(),
            "--sources",
            "companies-house-basic",
            "--fields",
            "legal_name,registry_id,company_status",
            "--output",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));

    // Load expectations independently AFTER processing.
    let mut exp_rdr = csv::Reader::from_path(&expectations).unwrap();
    let mut expected: HashMap<String, (String, String, String)> = HashMap::new();
    for r in exp_rdr.records() {
        let rec = r.unwrap();
        expected.insert(
            rec[0].to_string(),
            (rec[2].to_string(), rec[3].to_string(), rec[4].to_string()),
        );
    }

    let mut res_rdr = csv::Reader::from_path(&out_csv).unwrap();
    let hdrs: Vec<String> = res_rdr
        .headers()
        .unwrap()
        .iter()
        .map(String::from)
        .collect();
    let col = |n: &str| hdrs.iter().position(|h| h == n).unwrap();

    let mut count = 0;
    for r in res_rdr.records() {
        let rec = r.unwrap();
        let rid = rec.get(col("ci_row_id")).unwrap();
        let state = rec.get(col("ci_identity_state")).unwrap();
        let lname = rec.get(col("ci_legal_name")).unwrap();
        let reg_id = rec.get(col("ci_registry_id")).unwrap();
        let (want_action, want_num, want_name) = expected.get(rid).unwrap();
        count += 1;

        match want_action.as_str() {
            "verified" => {
                assert_eq!(state, "verified", "{rid}: expected verified");
                assert_eq!(reg_id, format!("GB:{want_num}"), "{rid}: wrong number");
                assert_eq!(lname, want_name, "{rid}: wrong legal name");
            }
            "abstain" => {
                assert_eq!(state, "review", "{rid}: expected review abstention");
                assert_eq!(lname, "", "{rid}: must withhold legal_name");
                assert_eq!(reg_id, "", "{rid}: must withhold registry_id");
            }
            "flag_mismatch" => {
                assert!(
                    state == "conflict" || state == "review",
                    "{rid}: expected conflict/review for mismatch, got {state}"
                );
                assert_eq!(lname, "", "{rid}: must withhold merged legal_name");
                assert_eq!(reg_id, "", "{rid}: must withhold merged registry_id");
            }
            other => panic!("unexpected action {other}"),
        }
    }
    assert_eq!(count, 21);

    // Check evidence JSONL keeps BOTH candidates for X01 and cites local dataset ref (not unvisited URL).
    let ev_path = tmp.path().join("results.evidence.jsonl");
    let ev_text = std::fs::read_to_string(&ev_path).unwrap();
    for line in ev_text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["row_id"] == "X01" {
            assert_eq!(
                v["record"]["candidates"].as_array().unwrap().len(),
                2,
                "X01 must preserve both Tesco PLC and Tesco Stores Limited candidates"
            );
            assert!(!v["record"]["conflicts"].as_array().unwrap().is_empty());
        }
        if v["row_id"] == "E01" {
            let rref = v["record"]["fields"]["legal_name"]["record_ref"]
                .as_str()
                .unwrap();
            assert!(
                rref.starts_with("dataset:"),
                "must not cite unvisited official URL: {rref}"
            );
        }
    }
}

/// Regression 3: Benign variants (punctuation, legal suffix, brand subset) still verify cleanly,
/// while an unrelated legal name absent from the local index triggers review.
#[test]
fn uk_pilot_benign_variants_do_not_false_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("pilot");
    let reference = pilot_dir().join("reference.csv");

    Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            reference.to_str().unwrap(),
        ])
        .assert()
        .code(0);

    for (name, num, want_legal) in [
        ("BP PLC", "00102498", "BP P.L.C."),
        ("Tesco", "00445790", "TESCO PLC"),
        ("tesco plc.", "00445790", "TESCO PLC"),
        ("MICROSOFT LTD", "01624297", "MICROSOFT LIMITED"),
    ] {
        let out = Command::cargo_bin("intel")
            .unwrap()
            .args([
                "--offline",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--format",
                "json",
                "lookup",
                "--name",
                name,
                "--registry",
                "GB",
                "--number",
                num,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "benign variant '{name}' + {num} must verify"
        );
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["fields"]["legal_name"]["value"], want_legal);
    }

    // Materially unrelated full name NOT in index must NOT silently verify at 100/100!
    let bad = Command::cargo_bin("intel")
        .unwrap()
        .args([
            "--offline",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--format",
            "json",
            "lookup",
            "--name",
            "Totally Unrelated Widgets Ltd",
            "--registry",
            "GB",
            "--number",
            "00445790",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let bj: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert!(bj["identity_state"] == "review" || bj["identity_state"] == "conflict");
}
