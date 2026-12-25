use assert_cmd::Command;
use company_intel::sources::sanctions::{
    parse_eu_fsf_csv, parse_eu_fsf_xml, parse_ofac_csv, parse_ofac_xml, parse_uk_fcdo_csv,
    parse_uk_fcdo_xml, parse_un_xml, score_sanctions_name_match,
};
use company_intel::sources::vies::normalize_eu_vat;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn intel_json(data_dir: &std::path::Path, args: &[&str], expected_code: i32) -> Value {
    let out = Command::cargo_bin("intel")
        .unwrap()
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    assert_eq!(
        code,
        expected_code,
        "expected exit {expected_code}, got {code}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn sanctions_parsers_cover_all_four_official_lists_and_reject_xxe() {
    let sdn = "101,\"SAMPLE EMBARGOED LLC\",\"-0-\",\"TESTPROG\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"Remark\"\n";
    let alt = "101,501,\"a.k.a.\",\"SHADOW ALIAS LTD\",\"-0-\"\n";
    let ofac_csv = parse_ofac_csv(sdn.as_bytes(), Some(alt.as_bytes())).unwrap();
    assert_eq!(ofac_csv.len(), 1);
    assert_eq!(ofac_csv[0].aliases, vec!["SHADOW ALIAS LTD"]);

    let ofac_xml = br#"<sdnList><sdnEntry><uid>77</uid><lastName>Omega Maritime Co</lastName><sdnType>Entity</sdnType><programList><program>TEST</program></programList><akaList><aka><lastName>Omega Ship</lastName></aka></akaList><addressList><address><country>Cyprus</country></address></addressList></sdnEntry></sdnList>"#;
    let parsed_ofac_xml = parse_ofac_xml(ofac_xml).unwrap();
    assert_eq!(parsed_ofac_xml.len(), 1);
    assert_eq!(parsed_ofac_xml[0].aliases, vec!["Omega Ship"]);

    let eu_xml = br#"<export><sanctionEntity euReferenceNumber="EU.55.1"><subjectType code="enterprise"/><regulation numberTitle="Reg 2025/1" publicationDate="2025-01-01"/><nameAlias wholeName="Nordic Shell BV"/><address countryIso2Code="NL"/></sanctionEntity></export>"#;
    assert_eq!(parse_eu_fsf_xml(eu_xml).unwrap()[0].countries, vec!["NL"]);

    let eu_csv = "Entity_EU_ReferenceNumber;Naal_Wholename;Entity_SubjectType;Entity_Regulation_NumberTitle;Addr_CountryIso2Code\nEU.88.2;Euro Synth SA;Enterprise;Reg 2025/9;FR\nEU.88.2;Euro Synth Alias;Enterprise;Reg 2025/9;FR\n";
    let parsed_eu_csv = parse_eu_fsf_csv(eu_csv.as_bytes()).unwrap();
    assert_eq!(parsed_eu_csv.len(), 1);
    assert_eq!(parsed_eu_csv[0].aliases, vec!["Euro Synth Alias"]);

    let uk_xml = br#"<Designations><Designation><UniqueID>UK001</UniqueID><IndividualEntityShip>Entity</IndividualEntityShip><RegimeName>Test</RegimeName><Names><Name><Name6>Albion Blocked Ltd</Name6><NameType>Primary Name</NameType></Name></Names></Designation></Designations>"#;
    assert_eq!(parse_uk_fcdo_xml(uk_xml).unwrap()[0].entry_id, "UK001");

    let uk_csv = "Unique ID,Name 1,Name 6,Name Type,\"Individual, Entity or Ship\",Regime Name\nUK002,,Albion Two Ltd,Primary Name,Entity,Test\n";
    assert_eq!(parse_uk_fcdo_csv(uk_csv.as_bytes()).unwrap().len(), 1);

    let un_xml = br#"<CONSOLIDATED_LIST><INDIVIDUALS><INDIVIDUAL><DATAID>1</DATAID><REFERENCE_NUMBER>QDi.001</REFERENCE_NUMBER><FIRST_NAME>Ali</FIRST_NAME><SECOND_NAME>Synth</SECOND_NAME><INDIVIDUAL_ALIAS><ALIAS_NAME>A. Synth</ALIAS_NAME></INDIVIDUAL_ALIAS></INDIVIDUAL></INDIVIDUALS><ENTITIES><ENTITY><DATAID>2</DATAID><REFERENCE_NUMBER>QDe.002</REFERENCE_NUMBER><FIRST_NAME>Global Synth Co</FIRST_NAME></ENTITY></ENTITIES></CONSOLIDATED_LIST>"#;
    assert_eq!(parse_un_xml(un_xml).unwrap().len(), 2);

    // XXE rejected
    let xxe = b"<!DOCTYPE x [<!ENTITY a 'boom'>]><CONSOLIDATED_LIST/>";
    assert!(parse_un_xml(xxe).is_err());

    // Fuzzy & core matching sanity
    assert_eq!(
        score_sanctions_name_match("Omega Maritime Limited", "Omega Maritime Co").map(|x| x.0),
        Some("exact_core_name")
    );
    assert!(score_sanctions_name_match("Apple Inc", "Omega Maritime Co").is_none());
}

#[test]
fn sanctions_end_to_end_namespace_isolation_and_formula_safe_csv() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let sample_ofac = fixture("sanctions_ofac_sample.csv");

    // 1. Refused in normal namespace without --sample-dataset.
    let bad = Command::cargo_bin("intel")
        .unwrap()
        .arg("--data-dir")
        .arg(&db)
        .args([
            "datasets",
            "update",
            "sanctions-ofac",
            "--from",
            sample_ofac.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(3));

    // 2. Empty normal namespace reports incomplete_lists_missing (exit 2, NEVER 0!).
    let missing = intel_json(&db, &["--offline", "sanctions", "check", "Apple Inc"], 2);
    assert_eq!(missing["status"], "incomplete_lists_missing");
    assert_eq!(missing["lists_missing"].as_array().unwrap().len(), 4);

    // 3. Import into isolated sample namespace.
    let imp = intel_json(
        &db,
        &[
            "--sample-dataset",
            "datasets",
            "update",
            "sanctions-ofac",
            "--from",
            sample_ofac.to_str().unwrap(),
            "--effective-date",
            "2026-12-25",
        ],
        0,
    );
    assert_eq!(imp["row_count"], 3);
    assert_eq!(imp["origin_kind"], "known_sample_fixture");

    // 4. Exact core match flags human review (exit 2).
    let hit = intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "sanctions",
            "check",
            "Synthetic Blocked Trading",
        ],
        2,
    );
    assert_eq!(hit["status"], "possible_exact_match");
    assert_eq!(hit["matches"][0]["entry_id"], "990001");
    assert_eq!(hit["lists_missing"].as_array().unwrap().len(), 3);

    // 5. Fuzzy typo still flags (exit 2).
    let fuz = intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "sanctions",
            "check",
            "Synthetic Shadow Logistcs",
        ],
        2,
    );
    assert_eq!(fuz["status"], "possible_fuzzy_match");

    // 6. Clean vendor returns no_match_in_loaded_lists (exit 0) AND lists missing EU/UK/UN.
    let clean = intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "sanctions",
            "check",
            "Unrelated Bakery Ltd",
            "--lists",
            "ofac",
        ],
        0,
    );
    assert_eq!(clean["status"], "no_match_in_loaded_lists");

    // 7. Batch screen protects against CSV formula injection.
    let in_csv = tmp.path().join("vendors.csv");
    let out_csv = tmp.path().join("screened.csv");
    fs::write(
        &in_csv,
        "Company,Country\n=SUM(1,2),GB\nSynthetic Blocked Trading Ltd,US\n",
    )
    .unwrap();
    intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "sanctions",
            "screen",
            in_csv.to_str().unwrap(),
            "--output",
            out_csv.to_str().unwrap(),
        ],
        2,
    );
    let out_text = fs::read_to_string(&out_csv).unwrap();
    assert!(out_text.contains("'=SUM(1"));
    assert!(out_text.contains("possible_exact_match"));
}

#[test]
fn sanctions_parse_command_with_alt_csv_is_db_free() {
    let tmp = TempDir::new().unwrap();
    let sdn = tmp.path().join("sdn.csv");
    let alt = tmp.path().join("alt.csv");
    fs::write(
        &sdn,
        "42,\"PRIMARY SYNTHETIC CO\",\"-0-\",\"TEST\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\"\n",
    )
    .unwrap();
    fs::write(&alt, "42,99,\"a.k.a.\",\"HIDDEN ALIAS CORP\",\"-0-\"\n").unwrap();
    let res = intel_json(
        &tmp.path().join("unused-db"),
        &[
            "sanctions",
            "parse",
            "--list",
            "ofac",
            "--from",
            sdn.to_str().unwrap(),
            "--alt",
            alt.to_str().unwrap(),
            "--query",
            "Hidden Alias Corp",
        ],
        2,
    );
    assert_eq!(res["matches"][0]["is_alias"], true);
    assert_eq!(res["matches"][0]["entry_id"], "42");
    assert!(!tmp.path().join("unused-db").exists());
}

#[test]
fn eu_vies_vat_offline_replay_outage_and_validation() {
    assert_eq!(
        normalize_eu_vat("GR 094014201", None).unwrap().full,
        "EL094014201"
    );
    assert!(normalize_eu_vat("DE123456789", Some("FR")).is_err());

    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let replay = fixture("vies_sample_replay.json");

    // Offline without replay pauses cleanly (exit 5, never falsely invalid).
    let off = intel_json(&db, &["--offline", "vat", "NL123456789B01"], 5);
    assert_eq!(off["status"], "deferred");

    // Conflicting country hint exits 3 locally.
    let bad = intel_json(
        &db,
        &["--offline", "vat", "DE123456789", "--country", "FR"],
        3,
    );
    assert_eq!(bad["status"], "invalid_input");

    // Replay valid NL VAT returns exit 0 with proof identifier.
    let valid = intel_json(
        &db,
        &[
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "vat",
            "nl 123.456.789-B01",
        ],
        0,
    );
    assert_eq!(valid["status"], "valid");
    assert_eq!(valid["normalized_vat"], "NL123456789B01");
    assert_eq!(valid["legal_name"], "SYNTHETIC DEMO BV");
    assert_eq!(valid["request_identifier"], "WAPI-SYNTH-0001");

    // Replay MS_UNAVAILABLE with isValid=false and "---" MUST be unavailable (never invalid or "---").
    let down = intel_json(
        &db,
        &[
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "vat",
            "DE123456789",
        ],
        2,
    );
    assert_eq!(down["status"], "unavailable");
    assert!(down["is_valid"].is_null());
    assert!(down["legal_name"].is_null());
    assert_eq!(down["details_withheld_by_member_state"], true);

    // Batch CSV mode.
    let vcsv = tmp.path().join("vats.csv");
    fs::write(&vcsv, "vat,country\nNL123456789B01,NL\nDE123456789,DE\n").unwrap();
    let batch = intel_json(
        &db,
        &[
            "--offline",
            "--replay",
            replay.to_str().unwrap(),
            "vat",
            "--from",
            vcsv.to_str().unwrap(),
        ],
        2,
    );
    assert_eq!(batch.as_array().unwrap().len(), 2);
}

#[test]
fn uk_psc_zip_import_isolation_and_sanctions_owner_crosscheck() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let psc_sample = fixture("ch_psc_sample.jsonl");
    let ofac_sample = fixture("sanctions_ofac_sample.csv");

    // 1. Refused in normal namespace.
    let bad = Command::cargo_bin("intel")
        .unwrap()
        .arg("--data-dir")
        .arg(&db)
        .args([
            "datasets",
            "update",
            "companies-house-psc",
            "--from",
            psc_sample.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(3));

    // 2. Pack sample inside a ZIP with a duplicate line to verify ZIP + dedup handling.
    let raw = fs::read_to_string(&psc_sample).unwrap();
    let first_line = raw.lines().next().unwrap();
    let duped = format!("{raw}\n{first_line}\n");
    let psc_zip = tmp.path().join("psc_sample.zip");
    {
        let f = fs::File::create(&psc_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("psc.jsonl", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(duped.as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    let imp = intel_json(
        &db,
        &[
            "--sample-dataset",
            "datasets",
            "update",
            "companies-house-psc",
            "--from",
            psc_zip.to_str().unwrap(),
            "--effective-date",
            "2026-12-25",
        ],
        0,
    );
    assert_eq!(imp["input_rows"], 5);
    assert_eq!(imp["duplicate_rows"], 1);
    assert_eq!(imp["row_count"], 4);
    assert_eq!(imp["origin_kind"], "known_sample_fixture");

    // 3. Normal namespace does NOT see sample PSC snapshot.
    let norm_miss = intel_json(&db, &["--offline", "psc", "00445790"], 2);
    assert_eq!(norm_miss["psc"]["dataset_loaded"], false);

    // 4. Sample namespace pads 445790 -> 00445790, hides ceased RLE unless --include-ceased.
    let act = intel_json(&db, &["--offline", "--sample-dataset", "psc", "445790"], 0);
    assert_eq!(act["psc"]["company_number"], "00445790");
    assert_eq!(act["psc"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(act["psc"]["ceased_omitted"], 1);
    assert_eq!(act["psc"]["entries"][0]["dob_year_month"], "1980-05");

    let all = intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "psc",
            "00445790",
            "--include-ceased",
        ],
        0,
    );
    assert_eq!(all["psc"]["entries"].as_array().unwrap().len(), 2);

    // 5. Super-secure PSC handled cleanly.
    let sup = intel_json(
        &db,
        &["--offline", "--sample-dataset", "psc", "08888888"],
        0,
    );
    assert!(
        sup["psc"]["entries"][0]["name"]
            .as_str()
            .unwrap()
            .contains("suppressed")
    );

    // 6. Cross-screen PSC owner against OFAC sample snapshot flags hit (exit 2).
    intel_json(
        &db,
        &[
            "--sample-dataset",
            "datasets",
            "update",
            "sanctions-ofac",
            "--from",
            ofac_sample.to_str().unwrap(),
        ],
        0,
    );
    let cross = intel_json(
        &db,
        &[
            "--offline",
            "--sample-dataset",
            "psc",
            "09999999",
            "--check-sanctions",
        ],
        2,
    );
    assert_eq!(cross["sanctions_owner_hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        cross["sanctions_owner_hits"][0]["matches"][0]["entry_id"],
        "990001"
    );

    // 7. Catalog & sources expose all 3 new capabilities.
    let srcs = intel_json(&db, &["sources", "status"], 0);
    let src_text = srcs.to_string();
    assert!(src_text.contains("eu-vies"));
    assert!(src_text.contains("companies-house-psc"));
    assert!(src_text.contains("sanctions"));
    let ds_list = intel_json(&db, &["datasets", "list"], 0);
    let ds_text = ds_list.to_string();
    assert!(ds_text.contains("companies-house-psc"));
    assert!(ds_text.contains("sanctions-ofac"));
    assert!(ds_text.contains("sanctions-eu"));
    assert!(ds_text.contains("sanctions-uk"));
    assert!(ds_text.contains("sanctions-un"));
}
