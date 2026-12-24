use assert_cmd::cargo::cargo_bin_cmd;
use company_intel::datasets::{
    MultipartDownloadPart, MultipartPart, activate_multipart_ch, dry_run_activate_multipart_ch,
    import_local_dataset_ns, preview_multipart_download, stage_multipart_download,
};
use company_intel::normalize::{
    RegisterScope, classify_register_scope, normalize_and_validate_ch_company_number,
};
use company_intel::scheduler::Scheduler;
use company_intel::sources::companies_house;
use company_intel::store::Store;
use company_intel::store::datasets::ChCompanyRow;
use company_intel::store::storage_ops::{audit_storage_dir, compact_copy_storage};
use company_intel::transport::{ReplayEntry, ReplayTransport};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

const FULL_HEADER: &str = "CompanyName,CompanyNumber,CompanyStatus,CompanyCategory,CountryOfOrigin,RegAddress.PostTown,RegAddress.Country,RegAddress.PostCode,IncorporationDate,SICCode.SicText_1\n";

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cur = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn make_part(
    index: u32,
    total: u32,
    date: &str,
    filename: &str,
    data: &[u8],
) -> MultipartDownloadPart {
    MultipartDownloadPart {
        part: MultipartPart {
            part_index: index,
            total_parts: total,
            snapshot_date: date.to_string(),
            filename: filename.to_string(),
        },
        url: format!("https://download.companieshouse.gov.uk/{filename}"),
        expected_sha256: hex::encode(Sha256::digest(data)),
        expected_bytes: data.len() as u64,
    }
}

type SnapshotMetaRow = (String, String, i64, i64, String);

fn sql_snapshot_summary(data_dir: &Path) -> (Vec<SnapshotMetaRow>, i64) {
    let db = data_dir.join("intel.db");
    if !db.exists() {
        return (Vec::new(), 0);
    }
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT version, dataset_namespace, row_count, is_active, COALESCE(sha256, '')
             FROM datasets
             WHERE dataset_id = 'companies-house-basic'
             ORDER BY version ASC",
        )
        .unwrap();
    let ds: Vec<(String, String, i64, i64, String)> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM ch_companies", [], |r| r.get(0))
        .unwrap();
    (ds, rows)
}

fn intel_json(data_dir: &Path, sample: bool, args: &[&str]) -> (i32, Value, String) {
    let mut cmd = cargo_bin_cmd!("intel");
    cmd.arg("--offline")
        .arg("--format")
        .arg("json")
        .arg("--data-dir")
        .arg(data_dir);
    if sample {
        cmd.arg("--sample-dataset");
    }
    cmd.args(args);
    let out = cmd.output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let val = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    (code, val, stderr)
}

#[test]
fn single_file_all_field_conflicts_library_invariants_and_unindexed_policy() {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();

    // Seed initial active snapshot so every failure proves rollback/preservation.
    let seed = tmp.path().join("seed.csv");
    std::fs::write(
        &seed,
        format!("{FULL_HEADER}Seed Co Ltd,00008001,Active,Private Limited Company,United Kingdom,Cardiff,Wales,CF10 1AA,01/01/2015,62020 - Consulting\n"),
    )
    .unwrap();
    let seed_rep = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &seed,
        Some("2026-02-01"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(seed_rep.row_count, Some(1));
    assert_eq!(seed_rep.input_rows, Some(1));
    assert_eq!(seed_rep.duplicate_rows, Some(0));
    let before_sql = sql_snapshot_summary(tmp.path());

    // Base row and 9 single-field conflict variants covering EVERY retained business column.
    let base_cols = [
        "Aurora Systems Ltd",
        "00006100",
        "Active",
        "Private Limited Company",
        "United Kingdom",
        "Leeds",
        "England",
        "LS1 1AA",
        "12/03/2018",
        "62012 - Software",
    ];
    let conflict_variants: &[(&str, usize, &str)] = &[
        ("company_name", 0, "Different Aurora Ltd"),
        ("company_status", 2, "Dissolved"),
        ("company_category", 3, "PLC"),
        ("country_of_origin", 4, "Jersey"),
        ("reg_address_post_town", 5, "Manchester"),
        ("reg_address_country", 6, "Scotland"),
        ("reg_address_postcode", 7, "M1 1AA"),
        ("incorporation_date", 8, "13/03/2018"),
        ("sic_code_1", 9, "62020 - Consulting"),
    ];

    for (field_label, col_idx, alt_val) in conflict_variants {
        let mut row2 = base_cols;
        row2[1] = "6100"; // Unpadded equivalent of 00006100!
        row2[*col_idx] = alt_val;

        let csv_path = tmp.path().join(format!("conflict_{field_label}.csv"));
        let csv_text = format!("{FULL_HEADER}{}\n{}\n", base_cols.join(","), row2.join(","));
        std::fs::write(&csv_path, &csv_text).unwrap();

        let err = import_local_dataset_ns(
            &store,
            "companies-house-basic",
            &csv_path,
            Some("2026-03-01"),
            64 * 1024 * 1024,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err.exit_code().as_i32(),
            3,
            "conflict on {field_label} must exit 3: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains(field_label) && msg.contains("part 1") && msg.contains("row 2"),
            "error must report differing field & part/row without leaking raw values: {msg}"
        );
        assert!(
            !msg.contains("Aurora Systems Ltd") && !msg.contains(alt_val),
            "routine conflict diagnostic must exclude raw company values: {msg}"
        );
        assert_eq!(sql_snapshot_summary(tmp.path()), before_sql);
    }

    // Library-level Store::activate_ch_snapshot_ns MUST also reject conflicts (never last-writer-wins).
    let lib_conflict = vec![
        ChCompanyRow {
            dataset_version: "v_lib".into(),
            company_number: "00006100".into(),
            company_name: "Alpha A Ltd".into(),
            company_status: Some("Active".into()),
            company_category: None,
            country_of_origin: None,
            reg_address_post_town: Some("Leeds".into()),
            reg_address_country: None,
            reg_address_postcode: None,
            incorporation_date: None,
            sic_code_1: Some("62012".into()),
        },
        ChCompanyRow {
            dataset_version: "v_lib".into(),
            company_number: "6100".into(),
            company_name: "Beta B Ltd".into(),
            company_status: Some("Active".into()),
            company_category: None,
            country_of_origin: None,
            reg_address_post_town: Some("Leeds".into()),
            reg_address_country: None,
            reg_address_postcode: None,
            incorporation_date: None,
            sic_code_1: Some("62012".into()),
        },
    ];
    let lib_err = store
        .activate_ch_snapshot_ns(
            "v_lib",
            "sample",
            "sample_isolated_local",
            "local://lib",
            "2026-03-01T00:00:00Z",
            Some("2026-03-01"),
            Some(&"a".repeat(64)),
            100,
            &lib_conflict,
        )
        .unwrap_err();
    assert_eq!(lib_err.exit_code().as_i32(), 3);
    assert_eq!(sql_snapshot_summary(tmp.path()), before_sql);

    // Documented unindexed-column policy: extra unindexed column differences collapse as exact duplicates
    // when all 10 retained business fields match after trimming/canonicalization.
    let unindexed_csv = tmp.path().join("unindexed.csv");
    std::fs::write(
        &unindexed_csv,
        "CompanyName,CompanyNumber,CompanyStatus,Mortgages.NumMortCharges\n\
         Aurora Systems Ltd,00006100,Active,0\n\
          Aurora Systems Ltd ,6100, Active ,99\n",
    )
    .unwrap();
    let ok_rep = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &unindexed_csv,
        Some("2026-03-02"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(ok_rep.input_rows, Some(2));
    assert_eq!(ok_rep.duplicate_rows, Some(1));
    assert_eq!(ok_rep.row_count, Some(1));
}

#[test]
fn valid_bom_crlf_multiline_aliases_blank_lines_prefixes_and_zip_errors() {
    // Supported genuine UK prefixes beyond SC/NI (OC, FC, RC, CE, SO, SL, LP, R0, IP...R)
    // and strict rejection of CH / Swiss UID / malformed tokens.
    for valid in [
        "6100", "00445790", "SC123458", "NI000123", "OC301234", "FC012345", "RC000123", "CE012345",
        "SO301234", "SL012345", "LP012345", "R0000123", "IP01234R", "RS0001FI", "SP1847RS",
        "SP015CUS", "SP15BENS", "IP2725OR", "IPIP2960",
    ] {
        assert!(
            normalize_and_validate_ch_company_number(valid).is_ok(),
            "genuine UK number '{valid}' must be accepted"
        );
    }
    for invalid in [
        "",
        "   ",
        "CHE-105.909.036",
        "GB:00006100",
        "123456789",
        "SC12",
        "SC1234AB",
        "IP1A2B3C",
        "BAD!1234",
    ] {
        assert!(
            normalize_and_validate_ch_company_number(invalid).is_err(),
            "invalid number '{invalid}' must be rejected"
        );
    }
    assert_eq!(classify_register_scope("CH"), RegisterScope::AmbiguousCh);

    // Valid UTF-8 BOM + CRLF + quoted comma + quoted multiline + reordered aliases + extra column + blank lines.
    let mut raw = Vec::from(&[0xEF, 0xBB, 0xBF][..]);
    raw.extend_from_slice(
        "sic_code_1,company_number,post_town,ExtraUnindexed,company_name,company_status\r\n\
         \"62012 - Software, Cloud\",6100,Leeds,ignore1,\"Café Iris\r\nLine 2 Ltd\",Active\r\n\
         \r\n\
            \r\n\
         62020 - Consulting,OC301234,Edinburgh,ignore2,\"North, West & Co LLP\",Active\r\n\
         63110,R0000123,Belfast,ignore3,Ulster Legacy Ltd,Active\r\n"
            .as_bytes(),
    );
    let expected_sha = hex::encode(Sha256::digest(&raw));
    let expected_len = raw.len() as u64;

    let tmp = TempDir::new().unwrap();
    let csv_path = tmp.path().join("bom_crlf.csv");
    std::fs::write(&csv_path, &raw).unwrap();
    let zip_path = tmp.path().join("bom_crlf.zip");
    std::fs::write(&zip_path, make_zip_bytes(&[("nested/data.csv", &raw)])).unwrap();

    // Dry-run on fresh missing state dir must NOT create the dir and must match exact BOM+CRLF digest.
    let fresh_state = tmp.path().join("fresh_dry");
    let (code, val, stderr) = intel_json(
        &fresh_state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            zip_path.to_str().unwrap(),
            "--effective-date",
            "2026-03-01",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!fresh_state.exists());
    assert_eq!(val["row_count"], 3);
    assert_eq!(val["input_rows"], 3);
    assert_eq!(val["duplicate_rows"], 0);
    assert_eq!(val["byte_size"], expected_len);
    assert_eq!(val["sha256"], expected_sha);

    // Import and verify multiline name preserved in SQLite & JSON discovery.
    let store = Store::open(tmp.path()).unwrap();
    let rep = import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &zip_path,
        Some("2026-03-01"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(rep.sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(rep.row_count, Some(3));
    let (row, _) = store
        .lookup_ch_by_number("00006100", rep.version.as_deref())
        .unwrap()
        .unwrap();
    assert_eq!(row.company_name, "Café Iris\r\nLine 2 Ltd");

    // ZIP error matrix: non-CSV member, empty ZIP, zip-slip, corrupt CRC-32, unsupported extension.
    let non_csv_zip = tmp.path().join("non_csv.zip");
    std::fs::write(&non_csv_zip, make_zip_bytes(&[("readme.txt", b"hello")])).unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&non_csv_zip, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    let mixed_zip = tmp.path().join("mixed.zip");
    std::fs::write(
        &mixed_zip,
        make_zip_bytes(&[("good.csv", &raw), ("extra.txt", b"unexpected")]),
    )
    .unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&mixed_zip, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    let empty_zip = tmp.path().join("empty.zip");
    std::fs::write(&empty_zip, make_zip_bytes(&[])).unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&empty_zip, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    let slip_zip = tmp.path().join("slip.zip");
    std::fs::write(&slip_zip, make_zip_bytes(&[("../escape.csv", &raw)])).unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&slip_zip, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    // Corrupt CRC-32 inside an uncompressed STORED ZIP entry (forces CRC check failure at EOF!).
    let bad_crc_zip = tmp.path().join("bad_crc.zip");
    let mut stored_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut stored_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("good.csv", opts).unwrap();
        zw.write_all(b"CompanyName,CompanyNumber\nGood Ltd,00006100\n")
            .unwrap();
        zw.finish().unwrap();
    }
    let mut corrupt = stored_buf.into_inner();
    // Flip a byte inside the stored payload ("Good Ltd" -> "Food Ltd") without updating CRC-32!
    let pos = corrupt
        .windows(8)
        .position(|w| w == b"Good Ltd")
        .expect("stored payload present");
    corrupt[pos] = b'F';
    std::fs::write(&bad_crc_zip, &corrupt).unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&bad_crc_zip, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    // Unsupported file extension rejected with exit 3.
    let txt_path = tmp.path().join("snapshot.txt");
    std::fs::write(&txt_path, &raw).unwrap();
    assert_eq!(
        companies_house::parse_snapshot_file(&txt_path, "v", 1_000_000)
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );

    // Competing optional alias header and wide row rejected with exit 3.
    let dup_opt = b"CompanyName,CompanyNumber,CompanyStatus,company_status\nDemo Ltd,00006100,Active,Active\n";
    assert_eq!(
        companies_house::parse_ch_csv(dup_opt, "v")
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );
    let wide_row = b"CompanyName,CompanyNumber\nDemo Ltd,00006100,Extra\n";
    assert_eq!(
        companies_house::parse_ch_csv(wide_row, "v")
            .unwrap_err()
            .exit_code()
            .as_i32(),
        3
    );
}

#[test]
fn property_style_row_order_permutation_invariance_and_bad_final_row() {
    let header = "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n";
    let base_rows = [
        "Alpha Software Ltd,00006100,Active,Leeds,62012 - Software\n",
        "Beta Analytics Ltd,SC123458,Active,Edinburgh,62020 - Consulting\n",
        "Gamma Holdings Ltd,NI000123,Inactive,Belfast,63110 - Data\n",
        "Delta Systems LLP,OC301234,Active,London,62012 - Software\n",
        "Alpha Software Ltd,6100,Active,Leeds,62012 - Software\n", // exact duplicate across formatting
    ];
    let perms: [[usize; 5]; 6] = [
        [0, 1, 2, 3, 4],
        [4, 3, 2, 1, 0],
        [2, 0, 4, 1, 3],
        [3, 4, 1, 0, 2],
        [1, 2, 3, 4, 0],
        [4, 0, 2, 3, 1],
    ];

    let mut reference_discover: Option<Value> = None;
    for (pi, perm) in perms.iter().enumerate() {
        let tmp = TempDir::new().unwrap();
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();

        let p1_data = format!("{header}{}{}", base_rows[perm[0]], base_rows[perm[1]]).into_bytes();
        let p2_csv = format!(
            "{header}{}{}{}",
            base_rows[perm[2]], base_rows[perm[3]], base_rows[perm[4]]
        )
        .into_bytes();
        let p2_zip = make_zip_bytes(&[("part2.csv", &p2_csv)]);
        std::fs::write(stage.join("p1.csv"), &p1_data).unwrap();
        std::fs::write(stage.join("p2.zip"), &p2_zip).unwrap();

        let parts = vec![
            make_part(2, 2, "2026-03-01", "p2.zip", &p2_zip),
            make_part(1, 2, "2026-03-01", "p1.csv", &p1_data),
        ];
        let store = Store::open(tmp.path()).unwrap();
        let rep = activate_multipart_ch(
            &store,
            "companies-house-basic",
            &parts,
            &stage,
            64 * 1024 * 1024,
            true,
        )
        .unwrap();
        assert_eq!(rep.input_rows, 5, "perm {pi}");
        assert_eq!(rep.duplicate_rows, 1, "perm {pi}");
        assert_eq!(rep.row_count, 4, "perm {pi}");

        let (code, disc, _) = intel_json(tmp.path(), true, &["discover", "companies-house-basic"]);
        assert_eq!(code, 0);
        let rows_val = disc["rows"].clone();
        if let Some(ref expected) = reference_discover {
            assert_eq!(
                &rows_val, expected,
                "permutation {pi} altered persisted discovery rows"
            );
        } else {
            reference_discover = Some(rows_val);
        }
    }

    // Bad final row (contradiction on the very last row of the last part) must roll back everything.
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let seed = tmp.path().join("seed.csv");
    std::fs::write(
        &seed,
        format!("{header}Keep Co Ltd,00008001,Active,Cardiff,62020\n"),
    )
    .unwrap();
    import_local_dataset_ns(
        &store,
        "companies-house-basic",
        &seed,
        Some("2026-02-01"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    let before = sql_snapshot_summary(tmp.path());

    let stage = tmp.path().join("stage_bad_last");
    std::fs::create_dir_all(&stage).unwrap();
    let p1 = format!("{header}{}{}", base_rows[0], base_rows[1]).into_bytes();
    let p2_bad = format!(
        "{header}{}{}Alpha Software Ltd,00006100,Dissolved,Leeds,62012 - Software\n",
        base_rows[2], base_rows[3]
    )
    .into_bytes();
    std::fs::write(stage.join("p1.csv"), &p1).unwrap();
    std::fs::write(stage.join("p2.csv"), &p2_bad).unwrap();
    let parts = vec![
        make_part(1, 2, "2026-03-01", "p1.csv", &p1),
        make_part(2, 2, "2026-03-01", "p2.csv", &p2_bad),
    ];
    let err = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap_err();
    assert_eq!(err.exit_code().as_i32(), 3);
    assert!(err.to_string().contains("part 2 row 3"), "err: {err}");
    assert_eq!(sql_snapshot_summary(tmp.path()), before);
}

#[test]
fn multipart_schema_mismatch_symlink_unlisted_sample_repartition_quarantine_and_short_suffix_collision()
 {
    let tmp = TempDir::new().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let stage = tmp.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();

    // 1. Incompatible part schemas by parsed column meaning rejected.
    let p1 = b"CompanyName,CompanyNumber,CompanyStatus\nAlpha Ltd,00006100,Active\n";
    let p2 = b"CompanyName,CompanyNumber,RegAddress.PostTown\nBeta Ltd,SC123458,Leeds\n";
    std::fs::write(stage.join("s1.csv"), p1).unwrap();
    std::fs::write(stage.join("s2.csv"), p2).unwrap();
    let bad_schema_parts = vec![
        make_part(1, 2, "2026-03-01", "s1.csv", p1),
        make_part(2, 2, "2026-03-01", "s2.csv", p2),
    ];
    let err = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &bad_schema_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap_err();
    assert_eq!(err.exit_code().as_i32(), 3);
    assert!(
        err.to_string().contains("incompatible CSV schema"),
        "err: {err}"
    );

    // 2. Staged symlink rejected (never followed) & unlisted sibling files ignored.
    #[cfg(unix)]
    {
        let target = tmp.path().join("real_target.csv");
        let p2_ok = b"CompanyName,CompanyNumber,CompanyStatus\nBeta Ltd,SC123458,Active\n";
        std::fs::write(&target, p2_ok).unwrap();
        let link_path = stage.join("link_p2.csv");
        std::os::unix::fs::symlink(&target, &link_path).unwrap();
        let sym_parts = vec![
            make_part(1, 2, "2026-03-01", "s1.csv", p1),
            make_part(2, 2, "2026-03-01", "link_p2.csv", p2_ok),
        ];
        let err = activate_multipart_ch(
            &store,
            "companies-house-basic",
            &sym_parts,
            &stage,
            64 * 1024 * 1024,
            true,
        )
        .unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 3);
    }

    // 3. Unlisted file in staging_dir is NOT activated; dry-run & activation match exact digest & counts.
    let p2_ok = b"company_status,company_number,company_name\nActive,SC123458,Beta Ltd\n"; // different alias/order, SAME meaning!
    std::fs::write(stage.join("p2_ok.csv"), p2_ok).unwrap();
    std::fs::write(
        stage.join("unlisted_extra.csv"),
        b"CompanyName,CompanyNumber,CompanyStatus\nSneaky Ltd,00009999,Active\n",
    )
    .unwrap();
    let ok_parts = vec![
        make_part(1, 2, "2026-03-01", "s1.csv", p1),
        make_part(2, 2, "2026-03-01", "p2_ok.csv", p2_ok),
    ];
    let dry = dry_run_activate_multipart_ch(
        tmp.path(),
        "companies-house-basic",
        &ok_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    let act1 = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &ok_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(dry.sha256, act1.sha256);
    assert_eq!(dry.row_count, act1.row_count);
    assert_eq!(act1.row_count, 2);
    assert!(
        store
            .lookup_ch_by_number("00009999", Some(&act1.version))
            .unwrap()
            .is_none()
    );

    // 4. Activate v2 on same date, then re-activate v1 -> reactivates without rewriting rows!
    let p2_v2 = b"CompanyName,CompanyNumber,CompanyStatus\nBeta Updated Ltd,SC123458,Active\n";
    std::fs::write(stage.join("p2_v2.csv"), p2_v2).unwrap();
    let v2_parts = vec![
        make_part(1, 2, "2026-03-01", "s1.csv", p1),
        make_part(2, 2, "2026-03-01", "p2_v2.csv", p2_v2),
    ];
    let act2 = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &v2_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_ne!(act2.version, act1.version);
    assert_eq!(sql_snapshot_summary(tmp.path()).1, 4);

    let react1 = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &ok_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(react1.version, act1.version);
    assert!(react1.reused_existing && !react1.already_active);
    assert_eq!(sql_snapshot_summary(tmp.path()).1, 4);

    // 5. Simulate a 12-char short-suffix collision in SQLite with a DIFFERENT full sha256:
    // allocating a new version MUST check the full stored digest and pick a longer suffix!
    let p2_v3 = b"CompanyName,CompanyNumber,CompanyStatus\nGamma Third Ltd,NI000123,Active\n";
    std::fs::write(stage.join("p2_v3.csv"), p2_v3).unwrap();
    let v3_parts = vec![
        make_part(1, 2, "2026-03-01", "s1.csv", p1),
        make_part(2, 2, "2026-03-01", "p2_v3.csv", p2_v3),
    ];
    let dry3 = dry_run_activate_multipart_ch(
        tmp.path(),
        "companies-house-basic",
        &v3_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    let short12_ver = format!("sample:2026-03-01+{}", &dry3.sha256[..12]);
    let fake_other_full_sha = format!(
        "{}ffffffffffffffffffffffffffffffffffffffffffffffffffff",
        &dry3.sha256[..12]
    );
    store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active, dataset_namespace, origin_kind, quarantined
                ) VALUES ('companies-house-basic', ?1, 'test', '2026-03-01T00:00:00Z', '2026-03-01',
                          ?2, 10, 1, 0, 'sample', 'sample_isolated_local', 0)",
                params![short12_ver, fake_other_full_sha],
            )?;
            Ok(())
        })
        .unwrap();
    let act3 = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &v3_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_ne!(
        act3.version, short12_ver,
        "must not collide on 12-char short suffix"
    );
    assert_eq!(
        act3.version,
        format!("sample:2026-03-01+{}", &dry3.sha256[..16])
    );

    // 6. Quarantined version cannot be reused or reactivated.
    store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE datasets SET quarantined = 1, is_active = 0 WHERE dataset_id = 'companies-house-basic' AND version = ?1",
                params![act2.version],
            )?;
            Ok(())
        })
        .unwrap();
    let q_err = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &v2_parts,
        &stage,
        64 * 1024 * 1024,
        true,
    )
    .unwrap_err();
    assert_eq!(q_err.exit_code().as_i32(), 3);

    // 7. Split, reordered, duplicated bundled sample fixture denied in normal namespace, allowed in sample.
    let sample_bytes = std::fs::read("fixtures/companies_house_sample.csv").unwrap();
    let sample_lines: Vec<String> = String::from_utf8(sample_bytes)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    let part_a = format!(
        "{}\r\n{}\r\n{}\r\n",
        sample_lines[0], sample_lines[4], sample_lines[2]
    )
    .into_bytes();
    let part_b_csv = format!(
        "{}\n{}\n{}\n{}\n",
        sample_lines[0], sample_lines[3], sample_lines[1], sample_lines[2]
    )
    .into_bytes();
    let part_b_zip = make_zip_bytes(&[("repacked.csv", &part_b_csv)]);
    let sdir = tmp.path().join("sample_split");
    std::fs::create_dir_all(&sdir).unwrap();
    std::fs::write(sdir.join("a.csv"), &part_a).unwrap();
    std::fs::write(sdir.join("b.zip"), &part_b_zip).unwrap();
    let split_parts = vec![
        make_part(1, 2, "2026-03-05", "a.csv", &part_a),
        make_part(2, 2, "2026-03-05", "b.zip", &part_b_zip),
    ];
    let normal_err = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &split_parts,
        &sdir,
        64 * 1024 * 1024,
        false,
    )
    .unwrap_err();
    assert_eq!(normal_err.exit_code().as_i32(), 3);
    assert!(
        store
            .active_dataset_ns("companies-house-basic", "normal")
            .unwrap()
            .is_none()
    );
    let sample_ok = activate_multipart_ch(
        &store,
        "companies-house-basic",
        &split_parts,
        &sdir,
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    assert_eq!(sample_ok.origin_kind, "known_sample_fixture");
    assert_eq!(sample_ok.row_count, 4);
    assert_eq!(sample_ok.duplicate_rows, 1);
}

#[test]
fn online_staging_retry_preserves_siblings_and_replaces_mismatch_atomically() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let p1 = b"CompanyName,CompanyNumber\nAlpha Ltd,00006100\n";
        let p2 = b"CompanyName,CompanyNumber\nBeta Ltd,SC123458\n";
        let parts = vec![
            make_part(1, 2, "2026-03-01", "one.csv", p1),
            make_part(2, 2, "2026-03-01", "two.csv", p2),
        ];
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("one.csv"), p1).unwrap();
        std::fs::write(stage.join("two.csv"), b"stale-local-bytes").unwrap();

        // 1. Failing online retry (corrupt response body) leaves stale-local-bytes untouched & preserves sibling one.csv.
        let mut bad_map = BTreeMap::new();
        bad_map.insert(
            parts[1].url.clone(),
            vec![ReplayEntry {
                status: 200,
                content_type: Some("text/csv".into()),
                etag: None,
                last_modified: None,
                retry_after: None,
                body: Value::Null,
                body_text: Some("bad-remote-bytes".into()),
                final_url: None,
            }],
        );
        let cfg = company_intel::config::AppConfig::default_with_data_dir(tmp.path().to_path_buf());
        let sched_bad = Scheduler::new(
            cfg.clone(),
            store.clone(),
            company_intel::clock::shared_system_clock(),
            Arc::new(ReplayTransport::from_map(bad_map, false)),
        );
        assert!(
            stage_multipart_download(&sched_bad, &parts, &stage, 1024 * 1024)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(stage.join("one.csv")).unwrap(), p1);
        assert_eq!(
            std::fs::read(stage.join("two.csv")).unwrap(),
            b"stale-local-bytes"
        );

        // 2. Verified online retry replaces mismatching two.csv atomically while resuming one.csv!
        let mut good_map = BTreeMap::new();
        good_map.insert(
            parts[1].url.clone(),
            vec![ReplayEntry {
                status: 200,
                content_type: Some("text/csv".into()),
                etag: None,
                last_modified: None,
                retry_after: None,
                body: Value::Null,
                body_text: Some(std::str::from_utf8(p2).unwrap().to_string()),
                final_url: None,
            }],
        );
        let sched_good = Scheduler::new(
            cfg,
            store,
            company_intel::clock::shared_system_clock(),
            Arc::new(ReplayTransport::from_map(good_map, false)),
        );
        let res = stage_multipart_download(&sched_good, &parts, &stage, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(res.parts_resumed_from_staging, 1);
        assert_eq!(res.parts_fetched, 1);
        assert_eq!(std::fs::read(stage.join("two.csv")).unwrap(), p2);
    });
}

#[test]
fn disk_budget_boundary_and_real_sigkill_interruption_preserve_prior_snapshot() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");

    // Seed small valid snapshot first.
    let seed = tmp.path().join("seed.csv");
    std::fs::write(
        &seed,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\nOld Guard Ltd,00008001,Active,Cardiff,62020\n",
    )
    .unwrap();
    let (code, _, stderr) = intel_json(
        &state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            seed.to_str().unwrap(),
            "--effective-date",
            "2026-02-01",
        ],
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let before = sql_snapshot_summary(&state);

    // Tight --max-disk exits 5 with no partial snapshot and zero staging leftovers.
    let big_csv = tmp.path().join("big.csv");
    let mut big = String::from(
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n",
    );
    for i in 1..=2_500u64 {
        big.push_str(&format!(
            "Budget Test Company {i:05} Limited,{i:08},Active,Leeds,62012 - Software\n"
        ));
    }
    std::fs::write(&big_csv, &big).unwrap();

    let mut cmd = cargo_bin_cmd!("intel");
    let out = cmd
        .args([
            "--offline",
            "--format",
            "json",
            "--data-dir",
            state.to_str().unwrap(),
            "--sample-dataset",
            "--max-disk",
            "200KiB",
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            big_csv.to_str().unwrap(),
            "--effective-date",
            "2026-03-01",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(5),
        "disk budget exhaustion must exit 5; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(sql_snapshot_summary(&state), before);
    if state.join("staging").exists() {
        assert_eq!(
            std::fs::read_dir(state.join("staging")).unwrap().count(),
            0,
            "staging directory must have zero leftovers after budget failure"
        );
    }

    // Real SIGKILL against an in-flight large import subprocess leaves old snapshot completely usable!
    let huge_csv = tmp.path().join("huge.csv");
    let mut huge = String::from(
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n",
    );
    for i in 1..=40_000u64 {
        huge.push_str(&format!(
            "Sigkill Test Enterprise {i:06} Ltd,{i:08},Active,Leeds,62012 - Software\n"
        ));
    }
    std::fs::write(&huge_csv, &huge).unwrap();
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_intel"));
    let mut child = Command::new(&bin_path)
        .args([
            "--offline",
            "--format",
            "json",
            "--data-dir",
            state.to_str().unwrap(),
            "--sample-dataset",
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            huge_csv.to_str().unwrap(),
            "--effective-date",
            "2026-03-05",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let _ = child.kill();
    let _ = child.wait();

    // Regardless of whether SIGKILL landed before or after commit, DB must pass audit and remain consistent.
    let audit = audit_storage_dir(&state).unwrap();
    assert!(
        audit.ok,
        "storage audit failed after SIGKILL: {:?}",
        audit.issues
    );
    let (code, disc, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--limit", "5"],
    );
    assert_eq!(code, 0);
    assert!(disc["matched_count"].as_u64().unwrap() >= 1);
}

#[test]
fn discover_filters_unicode_pagination_export_enrich_pins_v7_compact_and_concurrency() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");

    // 1. Missing dataset exits 3 with helpful import guidance and does NOT create state dir.
    let (code, _, stderr) = intel_json(&state, true, &["discover", "companies-house-basic"]);
    assert_eq!(code, 3);
    assert!(stderr.contains("datasets update"), "stderr: {stderr}");
    assert!(
        !state.exists(),
        "discover must never create missing state dir"
    );

    // 2. Import v1 with Unicode, NULL fields, formula-starting name, ANSI control chars, and diverse SICs.
    let v1_csv = tmp.path().join("v1.csv");
    std::fs::write(
        &v1_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Café Iris Demo Ltd,00006100,Active,Leeds,62012 - Software\n\
         Sable 100% _Demo Ltd,SC123458,Active,  LEEDS ,62012\n\
         Blue Inactive Ltd,NI000123,Inactive,Leeds,62012 - Software\n\
         =Formula\x1b[31mRed Ltd,00006500,Active,London,62020 - Consulting\n\
         Null Town Ltd,00006600,Active,,620120 - NotFiveDigitMatch\n\
         Null Status Ltd,00006700,,Leeds,\n",
    )
    .unwrap();
    let (code, v1_rep, stderr) = intel_json(
        &state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            v1_csv.to_str().unwrap(),
            "--effective-date",
            "2026-03-01",
        ],
    );
    assert_eq!(code, 0, "stderr: {stderr}");

    // 3. Literal `%`, `_`, Unicode decomposed `CAFE\u{0301}`, NULL exclusion, exact status/SIC, blank/invalid filters.
    let (c, d, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--q", "100%"],
    );
    assert_eq!(c, 0);
    assert_eq!(d["matched_count"], 1);
    assert_eq!(d["rows"][0]["number"], "SC123458");

    let (c, d, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--q", "_demo"],
    );
    assert_eq!(c, 0);
    assert_eq!(d["matched_count"], 1);
    assert_eq!(d["rows"][0]["number"], "SC123458");

    let (c, d, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--q", "CAFE\u{0301}"],
    );
    assert_eq!(c, 0);
    assert_eq!(d["matched_count"], 1);
    assert_eq!(d["rows"][0]["number"], "00006100");

    // 62012 must NOT match 620120 or NULL SIC!
    let (c, d, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--sic", "62012"],
    );
    assert_eq!(c, 0);
    assert_eq!(d["matched_count"], 3);

    // Human output must sanitize ANSI escape sequence while JSON preserves original name.
    let human = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--data-dir",
            state.to_str().unwrap(),
            "--sample-dataset",
            "discover",
            "companies-house-basic",
            "--q",
            "Formula",
        ])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_str = String::from_utf8_lossy(&human.stdout);
    assert!(human_str.contains("[SAMPLE / SYNTHETIC DATASET"));
    assert!(
        !human_str.contains('\x1b'),
        "human output must strip ANSI escapes"
    );

    let (c, d_json, _) = intel_json(
        &state,
        true,
        &["discover", "companies-house-basic", "--q", "Formula"],
    );
    assert_eq!(c, 0);
    assert_eq!(d_json["rows"][0]["listed_name"], "=Formula\x1b[31mRed Ltd");

    // Invalid filter & pagination rejections (all exit 3).
    for bad_args in [
        vec!["discover", "unknown-dataset"],
        vec!["discover", "companies-house-basic", "--q", "   "],
        vec!["discover", "companies-house-basic", "--town", ""],
        vec!["discover", "companies-house-basic", "--status", "  "],
        vec!["discover", "companies-house-basic", "--sic", "6201"],
        vec!["discover", "companies-house-basic", "--sic", "62012A"],
        vec!["discover", "companies-house-basic", "--page", "0"],
        vec!["discover", "companies-house-basic", "--limit", "0"],
        vec!["discover", "companies-house-basic", "--limit", "101"],
        vec![
            "discover",
            "companies-house-basic",
            "--page",
            "18446744073709551615",
            "--limit",
            "2",
        ],
    ] {
        let (code, _, _) = intel_json(&state, true, &bad_args);
        assert_eq!(code, 3, "expected exit 3 for {bad_args:?}");
    }

    // Out-of-range valid page returns empty rows with accurate matched_count and exit 0.
    let (c, d_empty_page, _) = intel_json(
        &state,
        true,
        &[
            "discover",
            "companies-house-basic",
            "--status",
            "Active",
            "--page",
            "50",
            "--limit",
            "2",
        ],
    );
    assert_eq!(c, 0);
    assert_eq!(d_empty_page["matched_count"], 4);
    assert_eq!(d_empty_page["rows"].as_array().unwrap().len(), 0);

    // Failed export to nonexistent parent dir leaves no partial file and exits 3.
    let bad_export = tmp.path().join("no_such_dir").join("out.csv");
    let (c, _, _) = intel_json(
        &state,
        true,
        &[
            "discover",
            "companies-house-basic",
            "--export",
            bad_export.to_str().unwrap(),
        ],
    );
    assert_eq!(c, 3);
    assert!(!bad_export.exists());

    // 4. Export shortlist under v1, start a paused run (pinned to v1!), THEN activate v2!
    let shortlist = tmp.path().join("shortlist.csv");
    let (c, exp_val, _) = intel_json(
        &state,
        true,
        &[
            "discover",
            "companies-house-basic",
            "--town",
            "Leeds",
            "--status",
            "Active",
            "--sic",
            "62012",
            "--export",
            shortlist.to_str().unwrap(),
        ],
    );
    assert_eq!(c, 0);
    assert_eq!(exp_val["exported_count"], 2);

    // Seed a 2-row enrich run with 1 local UK row + 1 remote row with --max-requests 0 so it pauses on row 2 while pinned to v1!
    let mixed_in = tmp.path().join("mixed_in.csv");
    std::fs::write(
        &mixed_in,
        "row_id,registry,number,name,country\n\
         r1,GB,00006100,,GB\n\
         r2,,,Remote Placeholder Corp,US\n",
    )
    .unwrap();
    let paused_out = tmp.path().join("paused.csv");
    let mut pause_cmd = cargo_bin_cmd!("intel");
    let pause_res = pause_cmd
        .args([
            "--offline",
            "--format",
            "json",
            "--data-dir",
            state.to_str().unwrap(),
            "--sample-dataset",
            "--max-requests",
            "0",
            "enrich",
            mixed_in.to_str().unwrap(),
            "--sources",
            "companies-house-basic,gleif",
            "--output",
            paused_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(pause_res.status.code() == Some(0) || pause_res.status.code() == Some(2));
    let paused_json: Value = serde_json::from_slice(&pause_res.stdout).unwrap();
    let pinned_run_id = paused_json["run_id"].as_str().unwrap().to_string();

    // Activate v2 changing 00006100's name & status!
    let v2_csv = tmp.path().join("v2.csv");
    std::fs::write(
        &v2_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Café Iris Renamed V2 Ltd,00006100,Liquidation,Leeds,62012 - Software\n\
         Sable 100% _Demo Ltd,SC123458,Active,Leeds,62012 - Software\n",
    )
    .unwrap();
    let (c, v2_rep, _) = intel_json(
        &state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            v2_csv.to_str().unwrap(),
            "--effective-date",
            "2026-04-01",
        ],
    );
    assert_eq!(c, 0);
    assert_ne!(v2_rep["version"], v1_rep["version"]);

    // Enriching the earlier shortlist NOW pins active v2 (not v1) and verifies cleanly!
    let new_res_csv = tmp.path().join("new_results.csv");
    let (c, _, stderr) = intel_json(
        &state,
        true,
        &[
            "enrich",
            shortlist.to_str().unwrap(),
            "--sources",
            "companies-house-basic",
            "--output",
            new_res_csv.to_str().unwrap(),
        ],
    );
    assert_eq!(c, 0, "stderr: {stderr}");
    let new_mf: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("new_results.manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        new_mf["dataset_pins"]["companies-house-basic"]["version"],
        v2_rep["version"]
    );
    let (vc, vv, _) = intel_json(
        &state,
        true,
        &[
            "verify",
            tmp.path()
                .join("new_results.manifest.json")
                .to_str()
                .unwrap(),
        ],
    );
    assert_eq!(vc, 0);
    assert_eq!(vv["ok"], true);

    // Compact working copy (v7) preserves snapshots, discovery, runs, and pinned v1 lookup!
    let v7_dir = tmp.path().join("v7_compact");
    let crep = compact_copy_storage(&state, &v7_dir, 256 * 1024 * 1024).unwrap();
    assert!(crep.ok);
    assert_eq!(crep.output_schema_version, 7);

    let (dc7, dv7, _) = intel_json(
        &v7_dir,
        true,
        &["discover", "companies-house-basic", "--town", "Leeds"],
    );
    assert_eq!(dc7, 0);
    assert_eq!(dv7["version"], v2_rep["version"]);
    assert_eq!(dv7["matched_count"], 2);

    // Re-exporting the older v1-pinned run from the v7 copy still shows v1's pin & original legal name!
    let reexp = tmp.path().join("reexp_v7.csv");
    let (rc7, _, stderr) = intel_json(
        &v7_dir,
        true,
        &[
            "runs",
            "export",
            &pinned_run_id,
            "--output",
            reexp.to_str().unwrap(),
        ],
    );
    assert_eq!(rc7, 0, "stderr: {stderr}");
    let reexp_mf: Value =
        serde_json::from_slice(&std::fs::read(tmp.path().join("reexp_v7.manifest.json")).unwrap())
            .unwrap();
    assert_eq!(
        reexp_mf["dataset_pins"]["companies-house-basic"]["version"],
        v1_rep["version"]
    );

    // Activating a new snapshot on the v7 store works and keeps v7 storage audit green!
    let v3_csv = tmp.path().join("v3.csv");
    std::fs::write(
        &v3_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Compact V7 Co Ltd,00007777,Active,York,62020\n",
    )
    .unwrap();
    let (uc7, _, stderr) = intel_json(
        &v7_dir,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            v3_csv.to_str().unwrap(),
            "--effective-date",
            "2026-05-01",
        ],
    );
    assert_eq!(uc7, 0, "stderr: {stderr}");
    assert!(audit_storage_dir(&v7_dir).unwrap().ok);

    // 5. Concurrency: two writers updating the same date simultaneously + concurrent discover reader!
    let conc_dir = tmp.path().join("concurrent_state");
    let seed_c = tmp.path().join("conc_seed.csv");
    std::fs::write(
        &seed_c,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Seed Conc Ltd,00001001,Active,Leeds,62012\n",
    )
    .unwrap();
    let (c, _, _) = intel_json(
        &conc_dir,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            seed_c.to_str().unwrap(),
            "--effective-date",
            "2026-03-01",
        ],
    );
    assert_eq!(c, 0);

    let w1_csv = tmp.path().join("w1.csv");
    let w2_csv = tmp.path().join("w2.csv");
    let mut s1 = String::from(
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n",
    );
    let mut s2 = String::from(
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n",
    );
    for i in 1..=300u64 {
        s1.push_str(&format!(
            "Writer One {i:04} Ltd,{i:08},Active,Leeds,62012\n"
        ));
        s2.push_str(&format!(
            "Writer Two {i:04} Ltd,{:08},Active,York,62020\n",
            i + 1000
        ));
    }
    std::fs::write(&w1_csv, &s1).unwrap();
    std::fs::write(&w2_csv, &s2).unwrap();

    let barrier = Arc::new(Barrier::new(3));
    let d1 = conc_dir.clone();
    let d2 = conc_dir.clone();
    let d3 = conc_dir.clone();
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let b3 = barrier.clone();

    let t1 = std::thread::spawn(move || {
        b1.wait();
        intel_json(
            &d1,
            true,
            &[
                "datasets",
                "update",
                "companies-house-basic",
                "--from",
                w1_csv.to_str().unwrap(),
                "--effective-date",
                "2026-03-01",
            ],
        )
    });
    let t2 = std::thread::spawn(move || {
        b2.wait();
        intel_json(
            &d2,
            true,
            &[
                "datasets",
                "update",
                "companies-house-basic",
                "--from",
                w2_csv.to_str().unwrap(),
                "--effective-date",
                "2026-03-01",
            ],
        )
    });
    let t3 = std::thread::spawn(move || {
        b3.wait();
        let mut results = Vec::new();
        for _ in 0..5 {
            let (code, val, _) = intel_json(
                &d3,
                true,
                &["discover", "companies-house-basic", "--limit", "5"],
            );
            results.push((code, val["matched_count"].as_u64().unwrap_or(0)));
        }
        results
    });

    let (c1, r1, e1) = t1.join().unwrap();
    let (c2, r2, e2) = t2.join().unwrap();
    let reader_obs = t3.join().unwrap();

    assert_eq!(c1, 0, "writer 1 failed: {e1}");
    assert_eq!(c2, 0, "writer 2 failed: {e2}");
    assert_ne!(
        r1["version"], r2["version"],
        "concurrent same-date distinct updates must allocate distinct versions"
    );
    for (rc, count) in reader_obs {
        assert_eq!(rc, 0, "concurrent reader must always succeed cleanly");
        assert!(
            count == 1 || count == 300,
            "reader must observe a consistent atomic snapshot (1 or 300 rows, got {count})"
        );
    }
    let (ds_list, total_ch_rows) = sql_snapshot_summary(&conc_dir);
    assert_eq!(
        ds_list.len(),
        3,
        "seed + writer1 + writer2 must all be retained"
    );
    assert_eq!(
        ds_list.iter().filter(|d| d.3 == 1).count(),
        1,
        "exactly one active version"
    );
    assert_eq!(total_ch_rows, 1 + 300 + 300);
    assert!(audit_storage_dir(&conc_dir).unwrap().ok);
}

#[test]
fn multipart_preview_contract_and_true_paused_run_preserves_v1_pin_across_v6_and_v7_resume() {
    // 1. Multipart preview contract: valid over-budget succeeds with fits_budget=false;
    //    impossible dates, blank/duplicate/case-colliding names, zero bytes, and u64 overflow fail with exit 3.
    let d1 = b"CompanyName,CompanyNumber\nAlpha Ltd,00006100\n";
    let d2 = b"CompanyName,CompanyNumber\nBeta Ltd,SC123458\n";
    let good = vec![
        make_part(2, 2, "2026-03-01", "two.csv", d2),
        make_part(1, 2, "2026-03-01", "one.csv", d1),
    ];
    let over = preview_multipart_download(&good, 10).unwrap();
    assert!(!over.fits_budget);
    assert_eq!(over.total_expected_bytes, (d1.len() + d2.len()) as u64);

    for bad_parts in [
        {
            let mut x = good.clone();
            x[0].part.filename = "ONE.CSV".into();
            x
        },
        {
            let mut x = good.clone();
            x[0].part.filename = "   ".into();
            x
        },
        {
            let mut x = good.clone();
            for p in &mut x {
                p.part.snapshot_date = "2026-02-30".into();
            }
            x
        },
        {
            let mut x = good.clone();
            x[0].expected_bytes = 0;
            x
        },
        {
            let mut x = good.clone();
            x[0].expected_bytes = u64::MAX;
            x
        },
    ] {
        assert_eq!(
            preview_multipart_download(&bad_parts, u64::MAX)
                .unwrap_err()
                .exit_code()
                .as_i32(),
            3
        );
    }

    // 2. True paused run (exit 5) preserves v1 Companies House pin across v2 activation and resume on v6 and v7!
    let tmp = TempDir::new().unwrap();
    let state_v6 = tmp.path().join("state_v6");

    let v1_csv = tmp.path().join("v1.csv");
    std::fs::write(
        &v1_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Original Pin One Ltd,00006100,Active,Leeds,62012\n\
         Original Pin Two Ltd,SC123458,Active,Leeds,62012\n",
    )
    .unwrap();
    let (c, v1_rep, e) = intel_json(
        &state_v6,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            v1_csv.to_str().unwrap(),
            "--effective-date",
            "2026-03-01",
        ],
    );
    assert_eq!(c, 0, "stderr: {e}");

    // Input: row 1 uses replay (1 request -> budget exhausted), row 2 is local UK SC123458 (stays pending!).
    let input_csv = tmp.path().join("pause_input.csv");
    std::fs::write(
        &input_csv,
        "row_id,registry,number,lei\n\
         r_remote,,,549300SYNTH000000001\n\
         r_uk,GB,SC123458,\n",
    )
    .unwrap();
    let replay_path = Path::new("fixtures/demo_replay.json");
    let pause_out = tmp.path().join("paused_run.csv");
    let pause_cmd = cargo_bin_cmd!("intel")
        .args([
            "--format",
            "json",
            "--data-dir",
            state_v6.to_str().unwrap(),
            "--sample-dataset",
            "--sequential",
            "--replay",
            replay_path.to_str().unwrap(),
            "--max-requests",
            "0",
            "enrich",
            input_csv.to_str().unwrap(),
            "--sources",
            "gleif,companies-house-basic",
            "--output",
            pause_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        pause_cmd.status.code(),
        Some(5),
        "expected pause exit 5; stdout={} stderr={}",
        String::from_utf8_lossy(&pause_cmd.stdout),
        String::from_utf8_lossy(&pause_cmd.stderr)
    );
    let pause_json: Value = serde_json::from_slice(&pause_cmd.stdout).unwrap();
    let run_id = pause_json["run_id"].as_str().unwrap().to_string();
    assert_eq!(pause_json["status"], "paused");

    // Activate v2 renaming SC123458 to "Changed V2 Name Ltd" AFTER the run paused!
    let v2_csv = tmp.path().join("v2.csv");
    std::fs::write(
        &v2_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n\
         Changed V2 One Ltd,00006100,Dissolved,Leeds,62012\n\
         Changed V2 Two Ltd,SC123458,Dissolved,Leeds,62012\n",
    )
    .unwrap();
    let (c, v2_rep, e) = intel_json(
        &state_v6,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            v2_csv.to_str().unwrap(),
            "--effective-date",
            "2026-04-01",
        ],
    );
    assert_eq!(c, 0, "stderr: {e}");
    assert_ne!(v2_rep["version"], v1_rep["version"]);

    // Fork a v7 compact working copy BEFORE resuming so we test resume on BOTH v6 and v7!
    let state_v7 = tmp.path().join("state_v7");
    let crep = compact_copy_storage(&state_v6, &state_v7, 256 * 1024 * 1024).unwrap();
    assert!(crep.ok);
    assert_eq!(crep.output_schema_version, 7);

    for (label, dir) in [("v6", &state_v6), ("v7", &state_v7)] {
        let out_csv = tmp.path().join(format!("resumed_{label}.csv"));
        let res = cargo_bin_cmd!("intel")
            .args([
                "--format",
                "json",
                "--data-dir",
                dir.to_str().unwrap(),
                "--sample-dataset",
                "--sequential",
                "--replay",
                replay_path.to_str().unwrap(),
                "--max-requests",
                "10",
                "enrich",
                "--resume",
                &run_id,
                "--output",
                out_csv.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            res.status.code() == Some(0) || res.status.code() == Some(2),
            "{label} resume failed: code={:?} stderr={}",
            res.status.code(),
            String::from_utf8_lossy(&res.stderr)
        );
        let csv_text = std::fs::read_to_string(&out_csv).unwrap();
        assert!(
            csv_text.contains("Original Pin Two Ltd"),
            "{label} resumed run must read pinned v1 (not v2): {csv_text}"
        );
        assert!(
            !csv_text.contains("Changed V2 Two Ltd"),
            "{label} resumed run leaked newer v2 snapshot: {csv_text}"
        );
        let mf_path = tmp.path().join(format!("resumed_{label}.manifest.json"));
        let mf: Value = serde_json::from_slice(&std::fs::read(&mf_path).unwrap()).unwrap();
        assert_eq!(
            mf["dataset_pins"]["companies-house-basic"]["version"],
            v1_rep["version"]
        );
        let (vc, vv, _) = intel_json(dir, true, &["verify", mf_path.to_str().unwrap()]);
        assert_eq!(vc, 0);
        assert_eq!(vv["ok"], true);
        assert!(audit_storage_dir(dir).unwrap().ok);
    }
}

#[test]
fn ch_official_1500_byte_wrapped_continuation_line_reassembles_while_true_truncation_still_fails() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");

    // Simulate official UK Companies House BasicCompanyData export wrapping a long row right
    // before a comma separator (leaving a leading-comma continuation line + blank line).
    let wrapped_csv = tmp.path().join("wrapped.csv");
    std::fs::write(
        &wrapped_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1,ConfStmtNextDueDate,ConfStmtLastMadeUpDate\n\
         \"Wrapped Long Name Ltd\",\"09056746\",\"Active\",\"BRADFORD\",\"93199 - Other sports\"\n\
         ,\"10/06/2027\",\"27/05/2026\"\n\
         \n\
         \"Normal Next Ltd\",\"12506772\",\"Active\",\"LEEDS\",\"62012 - Software\",\"19/04/2027\",\"05/04/2026\"\n",
    )
    .unwrap();
    let (code, val, stderr) = intel_json(
        &state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            wrapped_csv.to_str().unwrap(),
            "--effective-date",
            "2026-12-24",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "wrapped continuation should succeed: {stderr}");
    assert_eq!(val["row_count"], 2);

    // Genuinely truncated row (next line is a normal row, not a leading-comma continuation) MUST still fail!
    let bad_csv = tmp.path().join("truncated.csv");
    std::fs::write(
        &bad_csv,
        "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1,ConfStmtNextDueDate,ConfStmtLastMadeUpDate\n\
         \"Broken Truncated Ltd\",\"09056746\",\"Active\",\"BRADFORD\"\n\
         \"Normal Next Ltd\",\"12506772\",\"Active\",\"LEEDS\",\"62012 - Software\",\"19/04/2027\",\"05/04/2026\"\n",
    )
    .unwrap();
    let (bad_code, _, bad_err) = intel_json(
        &state,
        true,
        &[
            "datasets",
            "update",
            "companies-house-basic",
            "--from",
            bad_csv.to_str().unwrap(),
            "--effective-date",
            "2026-12-24",
            "--dry-run",
        ],
    );
    assert_eq!(bad_code, 3);
    assert!(bad_err.contains("inconsistent CSV column count"));
}
