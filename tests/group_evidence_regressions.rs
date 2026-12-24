use assert_cmd::cargo::cargo_bin_cmd;
use company_intel::sources::gleif_l2::parse_gleif_level2_csv;
use serde_json::Value;
use tempfile::TempDir;

const A: &str = "549300TEST0000000001";
const B: &str = "549300TEST0000000002";
const C: &str = "549300TEST0000000003";
const D: &str = "549300TEST0000000004";
const E: &str = "549300TEST0000000005";
const DIRECT: &str = "IS_DIRECTLY_CONSOLIDATED_BY";
const ULT: &str = "IS_ULTIMATELY_CONSOLIDATED_BY";
const REL: &str = "RELATIONSHIP_PERIOD";
const ACC: &str = "ACCOUNTING_PERIOD";
const FILE_P: &str = "DOCUMENT_FILING_PERIOD";
const HDR: &str = "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Registration.RegistrationStatus,Relationship.Period.1.periodType,Relationship.Period.1.startDate,Relationship.Period.1.endDate,Relationship.Period.2.periodType,Relationship.Period.2.startDate,Relationship.Period.2.endDate,Relationship.Period.3.periodType,Relationship.Period.3.startDate,Relationship.Period.3.endDate";

#[allow(clippy::too_many_arguments)]
fn edge_row(
    child: &str,
    parent: &str,
    kind: &str,
    status: &str,
    reg: &str,
    p1: (&str, &str, &str),
    p2: (&str, &str, &str),
    p3: (&str, &str, &str),
) -> String {
    format!(
        "{child},{parent},{kind},{status},{reg},{},{},{},{},{},{},{},{},{}",
        p1.0, p1.1, p1.2, p2.0, p2.1, p2.2, p3.0, p3.1, p3.2
    )
}

#[test]
fn periods_are_grouped_by_slot_and_type_not_position() {
    let ongoing = (REL, "2018-04-01T00:00:00.000Z", "");
    let books = (ACC, "2023-01-01T00:00:00.000Z", "2023-12-31T00:00:00.000Z");
    let filing = (
        FILE_P,
        "2024-02-01T00:00:00.000Z",
        "2024-02-02T00:00:00.000Z",
    );
    let blank = ("", "", "");
    let ended = (REL, "2018-04-01T00:00:00.000Z", "2020-12-31T00:00:00.000Z");

    for periods in [
        (books, ongoing, blank),
        (filing, books, ongoing),
        (blank, books, ongoing),
    ] {
        let csv = format!(
            "\u{feff}{HDR}\r\n{}\r\n",
            edge_row(
                A,
                B,
                DIRECT,
                "ACTIVE",
                "PUBLISHED",
                periods.0,
                periods.1,
                periods.2
            )
        );
        let g = parse_gleif_level2_csv(csv.as_bytes(), None).unwrap();
        assert_eq!(g.relationships.len(), 1, "active relationship lost");
        assert_eq!(
            g.relationships[0].start_date.as_deref(),
            Some("2018-04-01T00:00:00.000Z")
        );
        assert!(g.relationships[0].end_date.is_none());
    }

    // Accounting period alone leaves relationship start/end absent.
    let books_only = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", books, blank, blank)
    );
    let g_books = parse_gleif_level2_csv(books_only.as_bytes(), None).unwrap();
    assert_eq!(g_books.relationships.len(), 1);
    assert!(g_books.relationships[0].start_date.is_none());
    assert!(g_books.relationships[0].end_date.is_none());

    // Inactive relationship keeps actual relationship end date (2020-12-31), never books (2023-12-31).
    let inactive = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "INACTIVE", "PUBLISHED", books, ended, blank)
    );
    let g_hist = parse_gleif_level2_csv(inactive.as_bytes(), None).unwrap();
    assert_eq!(g_hist.historical_relationships.len(), 1);
    assert_eq!(
        g_hist.historical_relationships[0].end_date.as_deref(),
        Some("2020-12-31T00:00:00.000Z")
    );
}

#[test]
fn eligibility_rejects_null_missing_invented_contradictory_and_invalid_dates() {
    let ongoing = (REL, "2018-04-01T00:00:00.000Z", "");
    let books = (ACC, "2023-01-01T00:00:00.000Z", "2023-12-31T00:00:00.000Z");
    let blank = ("", "", "");

    for (label, status, reg, p1) in [
        ("null_annulled", "NULL", "ANNULLED", ongoing),
        ("null_duplicate", "NULL", "DUPLICATE", ongoing),
        ("missing_status", "", "PUBLISHED", ongoing),
        ("invented_status", "PROBABLY_ACTIVE", "PUBLISHED", ongoing),
        ("active_retired", "ACTIVE", "RETIRED", ongoing),
        ("active_pending", "ACTIVE", "PENDING_VALIDATION", ongoing),
        (
            "invalid_leap",
            "ACTIVE",
            "PUBLISHED",
            (REL, "2023-02-29", ""),
        ),
        (
            "nonexistent_day",
            "INACTIVE",
            "PUBLISHED",
            (REL, "2020-01-01", "2020-02-30"),
        ),
        (
            "reversed_period",
            "INACTIVE",
            "PUBLISHED",
            (REL, "2021-01-01", "2020-01-01"),
        ),
        (
            "active_closed_period",
            "ACTIVE",
            "PUBLISHED",
            (REL, "2018-01-01", "2020-12-31"),
        ),
    ] {
        let csv = format!(
            "{HDR}\n{}\n",
            edge_row(A, B, DIRECT, status, reg, p1, books, blank)
        );
        let g = parse_gleif_level2_csv(csv.as_bytes(), None).unwrap();
        assert!(
            g.relationships.is_empty(),
            "{label}: must not confirm active relationship"
        );
        assert!(
            g.historical_relationships.is_empty(),
            "{label}: must not enter historical relationships"
        );
        assert!(
            g.cycle_edges_flagged.is_empty(),
            "{label}: non-cycle defect must not be flagged as a graph cycle"
        );
    }

    // Valid leap day 2024-02-29 succeeds!
    let leap_ok = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2024-02-29", ""),
            blank,
            blank
        )
    );
    let g_leap = parse_gleif_level2_csv(leap_ok.as_bytes(), None).unwrap();
    assert_eq!(g_leap.relationships.len(), 1);
}

#[test]
fn headers_and_dotted_exceptions_validate_strictly() {
    let bad_rr = "garbage\n123\n";
    assert!(parse_gleif_level2_csv(bad_rr.as_bytes(), None).is_err());

    let empty_rr = "";
    assert!(parse_gleif_level2_csv(empty_rr.as_bytes(), None).is_err());

    let dup_child = format!(
        "{HDR},child_lei\n{}, {C}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2018-04-01", ""),
            ("", "", ""),
            ("", "", "")
        )
    );
    assert!(parse_gleif_level2_csv(dup_child.as_bytes(), None).is_err());

    let mixed_periods = "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,start_date,Relationship.Period.1.periodType,Relationship.Period.1.startDate\n";
    assert!(parse_gleif_level2_csv(mixed_periods.as_bytes(), None).is_err());

    let ok_rr = format!(
        "\u{feff}{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2018-04-01", ""),
            ("", "", ""),
            ("", "", "")
        )
    );
    let bad_exc = "garbage\nbad\n";
    assert!(parse_gleif_level2_csv(ok_rr.as_bytes(), Some(bad_exc.as_bytes())).is_err());

    let dotted_exc = format!(
        "\u{feff}LEI,Exception.Category,Exception.Reason\r\n{A},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC\r\n{A},ultimate_accounting_consolidation_parent,non_public\r\n"
    );
    let g = parse_gleif_level2_csv(ok_rr.as_bytes(), Some(dotted_exc.as_bytes())).unwrap();
    assert_eq!(g.exceptions.len(), 1);
    assert_eq!(g.exceptions[0].lei, A);
    assert_eq!(
        g.exceptions[0].exception_category,
        "ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT"
    );
    assert_eq!(g.exceptions[0].exception_reason, "NON_PUBLIC");
}

#[test]
fn cross_type_cycles_competing_parents_and_contradictory_exceptions_are_quarantined() {
    let ongoing = (REL, "2018-04-01", "");
    let blank = ("", "", "");

    // Mixed direct + ultimate cycle: A -> B (DIRECT), B -> A (ULT), C -> D (DIRECT)
    let mixed = format!(
        "{HDR}\n{}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(B, A, ULT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(C, D, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
    );
    let g_mix = parse_gleif_level2_csv(mixed.as_bytes(), None).unwrap();
    assert_eq!(g_mix.relationships.len(), 1);
    assert_eq!(g_mix.relationships[0].child_lei, C);
    assert_eq!(g_mix.disputed_relationships.len(), 2);

    // Competing parents of same role -> both withheld
    let comp = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(A, C, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
    );
    let g_comp = parse_gleif_level2_csv(comp.as_bytes(), None).unwrap();
    assert!(g_comp.relationships.is_empty());
    assert_eq!(g_comp.disputed_relationships.len(), 2);

    // Same-role contradictory exception -> positive claim withheld for review
    let single = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
    );
    let exc_same = format!(
        "LEI,Exception.Category,Exception.Reason\n{A},DIRECT_ACCOUNTING_CONSOLIDATION_PARENT,NO_LEI\n"
    );
    let g_exc = parse_gleif_level2_csv(single.as_bytes(), Some(exc_same.as_bytes())).unwrap();
    assert!(g_exc.relationships.is_empty());
    assert_eq!(g_exc.disputed_relationships.len(), 1);
    assert_eq!(g_exc.exceptions.len(), 1);

    // Legitimate direct and ultimate pointing to the SAME entity remain confirmed!
    let same_parent_roles = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(A, B, ULT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
    );
    let g_same = parse_gleif_level2_csv(same_parent_roles.as_bytes(), None).unwrap();
    assert_eq!(g_same.relationships.len(), 2);
    assert!(g_same.disputed_relationships.is_empty());
}

#[test]
fn cli_comparison_and_scoped_cycle_details_work_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let ongoing = (REL, "2018-04-01T00:00:00.000Z", "");
    let books = (ACC, "2023-01-01T00:00:00.000Z", "2023-12-31T00:00:00.000Z");
    let blank = ("", "", "");

    let before = tmp.path().join("before.csv");
    let after = tmp.path().join("after.csv");
    std::fs::write(
        &before,
        format!(
            "\u{feff}{HDR}\n{}\n{}\n{}\n",
            edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, books, blank),
            edge_row(A, E, ULT, "ACTIVE", "PUBLISHED", ongoing, books, blank),
            edge_row(B, E, DIRECT, "ACTIVE", "PUBLISHED", ongoing, books, blank),
        ),
    )
    .unwrap();
    std::fs::write(
        &after,
        format!(
            "\u{feff}{HDR}\n{}\n{}\n{}\n",
            edge_row(A, C, DIRECT, "ACTIVE", "PUBLISHED", books, ongoing, blank),
            edge_row(A, E, ULT, "ACTIVE", "PUBLISHED", ongoing, books, blank),
            edge_row(C, E, DIRECT, "ACTIVE", "PUBLISHED", ongoing, books, blank),
        ),
    )
    .unwrap();

    let out = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--data-dir",
            tmp.path().join("unused").to_str().unwrap(),
            "--format",
            "json",
            "groups",
            "--from",
            after.to_str().unwrap(),
            "--compare-from",
            before.to_str().unwrap(),
            "--lei",
            A,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["comparison"]["direct"]["state"], "changed");
    assert_eq!(v["comparison"]["direct"]["before_parent_lei"], B);
    assert_eq!(v["comparison"]["direct"]["after_parent_lei"], C);
    assert_eq!(v["comparison"]["ultimate"]["state"], "unchanged");
    assert_eq!(v["comparison"]["ultimate"]["before_parent_lei"], E);
    assert_eq!(v["comparison"]["ultimate"]["after_parent_lei"], E);

    // Ensure private absolute path is NOT echoed in comparison inputs.
    let raw = String::from_utf8_lossy(&out.stdout);
    assert!(!raw.contains(tmp.path().to_str().unwrap()));

    // Scoped query for unrelated entity D hides cycle details from A-B-C loop.
    let loop_p = tmp.path().join("loop.csv");
    std::fs::write(
        &loop_p,
        format!(
            "{HDR}\n{}\n{}\n{}\n{}\n",
            edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
            edge_row(B, C, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
            edge_row(C, A, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
            edge_row(D, E, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        ),
    )
    .unwrap();
    let out_d = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "json",
            "groups",
            "--from",
            loop_p.to_str().unwrap(),
            "--lei",
            D,
        ])
        .output()
        .unwrap();
    assert_eq!(out_d.status.code(), Some(0));
    let vd: Value = serde_json::from_slice(&out_d.stdout).unwrap();
    assert!(vd["cycle_edges_flagged"].as_array().unwrap().is_empty());
    assert_eq!(vd["direct_parents"][0]["parent_lei"], E);
}

#[test]
fn sparse_period_indices_shuffled_columns_multiline_quoted_and_repeated_headers() {
    let ongoing = (REL, "2018-04-01T00:00:00.000Z", "");
    let books = (ACC, "2023-01-01T00:00:00.000Z", "2023-12-31T00:00:00.000Z");

    // 30-digit sparse index must NOT allocate proportional to the index integer.
    let sparse_hdr = "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Registration.RegistrationStatus,Relationship.Period.999999999999999999999999999999.periodType,Relationship.Period.999999999999999999999999999999.startDate,Relationship.Period.999999999999999999999999999999.endDate";
    let sparse_csv = format!(
        "{sparse_hdr}\n{A},{B},{DIRECT},ACTIVE,PUBLISHED,{},{},{}\n",
        ongoing.0, ongoing.1, ongoing.2
    );
    let g_sparse = parse_gleif_level2_csv(sparse_csv.as_bytes(), None).unwrap();
    assert_eq!(g_sparse.relationships.len(), 1);
    assert_eq!(
        g_sparse.relationships[0].start_date.as_deref(),
        Some(ongoing.1)
    );
    assert_eq!(
        g_sparse.relationships[0].typed_periods[0]
            .source_slot
            .as_deref(),
        Some("999999999999999999999999999999")
    );

    // Leading-zero slot duplicate (01 vs 1) rejected as ambiguous column mapping.
    let dup_slot = "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Relationship.Period.01.periodType,Relationship.Period.01.startDate,Relationship.Period.1.startDate\n";
    assert!(parse_gleif_level2_csv(dup_slot.as_bytes(), None).is_err());

    // Shuffled columns, multi-line quoted unrelated column, repeated header, fund link, and unknown type.
    let shuf_hdr = "Notes,Registration.RegistrationStatus,Relationship.Period.2.startDate,Relationship.Period.2.endDate,Relationship.Period.2.periodType,Relationship.EndNode.NodeID,Relationship.RelationshipStatus,Relationship.StartNode.NodeID,Relationship.RelationshipType,Relationship.Period.1.periodType,Relationship.Period.1.startDate,Relationship.Period.1.endDate";
    let shuf_csv = format!(
        "{shuf_hdr}\n\
\"line 1\nline 2\",PUBLISHED,{},{},{},{B},ACTIVE,{A},{DIRECT},{},{},{}\n\
{shuf_hdr}\n\
fund,PUBLISHED,,,,{E},ACTIVE,{D},IS_FUND-MANAGED_BY,,,\n\
typo,PUBLISHED,,,,{D},ACTIVE,{C},IS_DIRECTLY_CONSOLIDATD_BY,,,\n",
        ongoing.1, ongoing.2, ongoing.0, books.0, books.1, books.2
    );
    let g_shuf = parse_gleif_level2_csv(shuf_csv.as_bytes(), None).unwrap();
    assert_eq!(g_shuf.relationships.len(), 1);
    assert_eq!(g_shuf.relationships[0].child_lei, A);
    assert_eq!(g_shuf.relationships[0].parent_lei, B);
    assert_eq!(
        g_shuf
            .unsupported_relationship_types
            .get("IS_FUND-MANAGED_BY"),
        Some(&1)
    );
    assert_eq!(
        g_shuf
            .unknown_relationship_types
            .get("IS_DIRECTLY_CONSOLIDATD_BY"),
        Some(&1)
    );
    assert!(
        g_shuf
            .diagnostics
            .iter()
            .any(|d| d.code == "repeated_header"),
        "expected repeated_header diagnostic"
    );
    assert!(
        !g_shuf.coverage_incomplete,
        "valid-LEI typo and fund link must not trigger unscoped global corruption"
    );
}

#[test]
fn timestamps_offsets_multiple_periods_overlaps_and_lapsed_policy() {
    let blank = ("", "", "");
    let ongoing = (REL, "2018-04-01T00:00:00Z", "");

    // Leap years, offsets, leap seconds, naive timestamps.
    for (label, p1, expect_ok) in [
        ("leap_2000", (REL, "2000-02-29", ""), true),
        ("nonleap_1900", (REL, "1900-02-29", ""), false),
        ("leap_second", (REL, "2023-06-30T23:59:60Z", ""), false),
        ("naive_ts", (REL, "2023-01-01T00:00:00", ""), false),
        ("offset_valid", (REL, "2023-01-01T00:00:00+05:45", ""), true),
        (
            "bad_accounting_date",
            (ACC, "2023-02-29", "2023-12-31"),
            false,
        ),
    ] {
        let csv = format!(
            "{HDR}\n{}\n",
            edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", p1, blank, blank)
        );
        let g = parse_gleif_level2_csv(csv.as_bytes(), None).unwrap();
        assert_eq!(
            g.relationships.len() == 1,
            expect_ok,
            "{label}: unexpected acceptance"
        );
        assert!(g.cycle_edges_flagged.is_empty());
    }

    // Offset-aware reversed check: 2023-01-01T00:00:00-05:00 (=05:00Z) > 2023-01-01T04:00:00Z.
    let rev_off = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "INACTIVE",
            "PUBLISHED",
            (REL, "2023-01-01T00:00:00-05:00", "2023-01-01T04:00:00Z"),
            blank,
            blank
        )
    );
    let g_rev = parse_gleif_level2_csv(rev_off.as_bytes(), None).unwrap();
    assert!(g_rev.historical_relationships.is_empty());
    assert!(
        g_rev
            .diagnostics
            .iter()
            .any(|d| d.code == "reversed_period")
    );

    // Equivalent Z vs +00:00 deduplicates regardless of slot order.
    let eq_1 = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2023-01-01T00:00:00Z", ""),
            (REL, "2023-01-01T00:00:00+00:00", ""),
            blank
        )
    );
    let eq_2 = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2023-01-01T00:00:00+00:00", ""),
            (REL, "2023-01-01T00:00:00Z", ""),
            blank
        )
    );
    let g_eq1 = parse_gleif_level2_csv(eq_1.as_bytes(), None).unwrap();
    let g_eq2 = parse_gleif_level2_csv(eq_2.as_bytes(), None).unwrap();
    assert_eq!(g_eq1.relationships.len(), 1);
    assert_eq!(g_eq1.relationships, g_eq2.relationships);

    // Two distinct open starts on ACTIVE row -> disputed (ambiguous_relationship_periods).
    let two_open = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2018-04-01", ""),
            (REL, "2020-01-01", ""),
            blank
        )
    );
    let g_two = parse_gleif_level2_csv(two_open.as_bytes(), None).unwrap();
    assert!(g_two.relationships.is_empty());
    assert!(
        g_two.disputed_relationships[0]
            .review_reasons
            .contains(&"ambiguous_relationship_periods".to_string())
    );

    // Multiple distinct closed historical periods on INACTIVE row + missing start endpoint.
    let crlf_ann = format!(
        "\u{feff}{HDR}\r\n{}\r\n{}\r\n",
        edge_row(A, B, DIRECT, "NULL", "ANNULLED", ongoing, blank, blank),
        edge_row(C, D, DIRECT, "NULL", "DUPLICATE", ongoing, blank, blank),
    );
    let g_crlf = parse_gleif_level2_csv(crlf_ann.as_bytes(), None).unwrap();
    assert_eq!(g_crlf.excluded_relationships[0].row_number, Some(2));
    assert_eq!(g_crlf.excluded_relationships[1].row_number, Some(3));

    let multi_hist = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "INACTIVE",
            "PUBLISHED",
            (REL, "2019-01-01", "2020-12-31"),
            (REL, "2015-01-01", "2017-12-31"),
            blank
        ),
        edge_row(
            C,
            D,
            DIRECT,
            "INACTIVE",
            "PUBLISHED",
            (REL, "", "2021-06-30"),
            blank,
            blank
        )
    );
    let g_mh = parse_gleif_level2_csv(multi_hist.as_bytes(), None).unwrap();
    assert_eq!(g_mh.historical_relationships.len(), 3);
    assert!(
        g_mh.historical_relationships
            .iter()
            .any(|r| r.child_lei == C
                && r.start_date.is_none()
                && r.end_date.as_deref() == Some("2021-06-30"))
    );

    // LAPSED registration retained with freshness caveat.
    let lapsed = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "LAPSED", ongoing, blank, blank)
    );
    let g_lap = parse_gleif_level2_csv(lapsed.as_bytes(), None).unwrap();
    assert_eq!(g_lap.relationships.len(), 1);
    assert_eq!(g_lap.relationships[0].freshness.as_deref(), Some("lapsed"));
    assert!(
        g_lap
            .diagnostics
            .iter()
            .any(|d| d.code == "lapsed_registration")
    );

    // ACTIVE/PUBLISHED vs ACTIVE/LAPSED on same triple -> conflicting_active_records.
    let both_reg = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(A, B, DIRECT, "ACTIVE", "LAPSED", ongoing, blank, blank),
    );
    let g_br = parse_gleif_level2_csv(both_reg.as_bytes(), None).unwrap();
    assert!(g_br.relationships.is_empty());
    assert!(
        g_br.disputed_relationships[0]
            .review_reasons
            .contains(&"conflicting_active_records".to_string())
    );

    // Overlapping INACTIVE vs non-overlapping INACTIVE, plus overlapping ANNULLED vs DUPLICATE.
    let overlap_hist = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2018-04-01", ""),
            blank,
            blank
        ),
        edge_row(
            A,
            B,
            DIRECT,
            "INACTIVE",
            "PUBLISHED",
            (REL, "2018-04-01", "2020-12-31"),
            blank,
            blank
        ),
    );
    let g_oh = parse_gleif_level2_csv(overlap_hist.as_bytes(), None).unwrap();
    assert!(g_oh.relationships.is_empty());
    assert!(
        g_oh.disputed_relationships[0]
            .review_reasons
            .contains(&"active_vs_inactive_overlap".to_string())
    );

    let overlap_ann = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(A, B, DIRECT, "NULL", "ANNULLED", ongoing, blank, blank),
    );
    let g_oa = parse_gleif_level2_csv(overlap_ann.as_bytes(), None).unwrap();
    assert!(g_oa.relationships.is_empty());
    assert!(
        g_oa.disputed_relationships[0]
            .review_reasons
            .contains(&"active_vs_annulled_overlap".to_string())
    );

    let overlap_dup = format!(
        "{HDR}\n{}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank),
        edge_row(A, B, DIRECT, "NULL", "DUPLICATE", ongoing, blank, blank),
    );
    let g_od = parse_gleif_level2_csv(overlap_dup.as_bytes(), None).unwrap();
    assert_eq!(g_od.relationships.len(), 1);
    assert!(
        g_od.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_record_alongside_active")
    );
}

#[test]
fn comparison_edge_cases_fingerprints_reversals_incomplete_human_jsonl_and_errors() {
    use company_intel::sources::gleif_l2::{
        compare_gleif_level2_snapshots, parse_gleif_level2_reader_with_fingerprints,
    };

    let tmp = TempDir::new().unwrap();
    let ongoing = (REL, "2018-04-01T00:00:00.000Z", "");
    let books = (ACC, "2023-01-01T00:00:00.000Z", "2023-12-31T00:00:00.000Z");
    let blank = ("", "", "");

    let parse_str = |s: &str, exc: Option<&str>, role: &str| {
        parse_gleif_level2_reader_with_fingerprints(s.as_bytes(), exc.map(str::as_bytes), role)
            .unwrap()
    };

    // Identical snapshots -> unchanged/unknown, same SHA-256.
    let s_ab = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "ACTIVE", "PUBLISHED", ongoing, books, blank)
    );
    let (g1, fp1) = parse_str(&s_ab, None, "before");
    let (g2, fp2) = parse_str(&s_ab, None, "after");
    let c_same = compare_gleif_level2_snapshots(A, &g1, &fp1, &g2, &fp2).unwrap();
    assert_eq!(c_same.direct.state, "unchanged");
    assert_eq!(c_same.ultimate.state, "unknown");
    assert_eq!(c_same.inputs.before.sha256, c_same.inputs.after.sha256);

    // Reversed comparison flips newly_observed <-> no_longer_observed.
    let s_empty_hdr = format!("{HDR}\n");
    let (ge, fpe) = parse_str(&s_empty_hdr, None, "after");
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &ge, &fpe)
            .unwrap()
            .direct
            .state,
        "no_longer_observed"
    );
    assert_eq!(
        compare_gleif_level2_snapshots(A, &ge, &fpe, &g1, &fp1)
            .unwrap()
            .direct
            .state,
        "newly_observed"
    );

    // Unrelated ancient inactive record (2010..2012) does NOT explain 2018 active disappearance.
    let s_old_hist = format!(
        "{HDR}\n{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "INACTIVE",
            "PUBLISHED",
            (REL, "2010-01-01", "2012-12-31"),
            blank,
            blank
        )
    );
    let (gh, fph) = parse_str(&s_old_hist, None, "after");
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &gh, &fph)
            .unwrap()
            .direct
            .state,
        "no_longer_observed"
    );

    // Corrupt row in after snapshot withholds absence-based no_longer_observed -> review.
    let s_corrupt = format!("{HDR}\nBAD_ROW_TOO_SHORT\n");
    let (gc, fpc) = parse_str(&s_corrupt, None, "after");
    assert!(gc.coverage_incomplete);
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &gc, &fpc)
            .unwrap()
            .direct
            .state,
        "review"
    );

    // Corrupt exceptions file -> review.
    let bad_exc = "LEI,Exception.Category,Exception.Reason\nNOT_A_LEI,DIRECT_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC\n";
    let (gbe, fpbe) = parse_str(&s_empty_hdr, Some(bad_exc), "after");
    assert!(gbe.exceptions_coverage_incomplete);
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &gbe, &fpbe)
            .unwrap()
            .direct
            .state,
        "review"
    );

    // Unknown exception category scoped to A forces review for A, leaving B clean.
    let s_b = format!(
        "{HDR}\n{}\n",
        edge_row(B, C, DIRECT, "ACTIVE", "PUBLISHED", ongoing, blank, blank)
    );
    let unk_exc = format!("LEI,Exception.Category,Exception.Reason\n{A},UNKNOWN_CAT,NON_PUBLIC\n");
    let (gu, fpu) = parse_str(&s_b, Some(&unk_exc), "after");
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &gu, &fpu)
            .unwrap()
            .direct
            .state,
        "review"
    );
    let (gb0, fpb0) = parse_str(&s_b, None, "before");
    assert_eq!(
        compare_gleif_level2_snapshots(B, &gb0, &fpb0, &gu, &fpu)
            .unwrap()
            .direct
            .state,
        "unchanged"
    );

    // Annulled record in after snapshot -> review (not reported_inactive or no_longer_observed).
    let s_ann = format!(
        "{HDR}\n{}\n",
        edge_row(A, B, DIRECT, "NULL", "ANNULLED", ongoing, blank, blank)
    );
    let (ga, fpa) = parse_str(&s_ann, None, "after");
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &ga, &fpa)
            .unwrap()
            .direct
            .state,
        "review"
    );

    // >250 bad rows for unrelated entities must NOT drop entity-level review flag on A.
    let mut big_bad = format!("{HDR}\n");
    for i in 0..250u32 {
        let fake_lei = format!("549300BAD{:011}", i);
        big_bad.push_str(&format!(
            "{}\n",
            edge_row(
                &fake_lei,
                C,
                DIRECT,
                "ACTIVE",
                "PUBLISHED",
                (REL, "2023-02-29", ""),
                blank,
                blank
            )
        ));
    }
    big_bad.push_str(&format!(
        "{}\n",
        edge_row(
            A,
            B,
            DIRECT,
            "ACTIVE",
            "PUBLISHED",
            (REL, "2023-02-29", ""),
            blank,
            blank
        )
    ));
    let (gbig, fpbig) = parse_str(&big_bad, None, "after");
    assert!(gbig.diagnostics_truncated);
    assert_eq!(
        compare_gleif_level2_snapshots(A, &g1, &fp1, &gbig, &fpbig)
            .unwrap()
            .direct
            .state,
        "review"
    );

    // Fingerprint binding + CLI human/JSONL + invalid invocation exit 3 checks.
    let p_before = tmp.path().join("before.csv");
    let p_after = tmp.path().join("after.csv");
    let p_after_v2 = tmp.path().join("after_v2.csv");
    let p_exc = tmp.path().join("exc.csv");
    let p_empty = tmp.path().join("empty.csv");
    std::fs::write(&p_before, &s_ab).unwrap();
    std::fs::write(&p_after, &s_ab).unwrap();
    std::fs::write(&p_after_v2, format!("{s_ab}\n")).unwrap();
    std::fs::write(
        &p_exc,
        format!("LEI,Exception.Category,Exception.Reason\n{A},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC\n{A},ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NO_KNOWN_PERSON\n"),
    )
    .unwrap();
    std::fs::write(&p_empty, "").unwrap();

    // Human output is plain text (not JSON) and hides absolute temp paths.
    let human = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "human",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--exceptions",
            p_exc.to_str().unwrap(),
            "--compare-from",
            p_before.to_str().unwrap(),
            "--lei",
            A,
        ])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(0));
    let htxt = String::from_utf8(human.stdout).unwrap();
    assert!(htxt.contains("Direct accounting parent:"));
    assert!(htxt.contains("Ultimate accounting parent:"));
    assert!(htxt.contains("Comparison (caller-supplied before -> after):"));
    assert!(htxt.contains("NON_PUBLIC"));
    assert!(htxt.contains("NO_KNOWN_PERSON"));
    assert!(!htxt.contains(tmp.path().to_str().unwrap()));

    // JSONL output is strictly 1 object line and fingerprint changes when 1 byte is appended.
    let j1 = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--compare-from",
            p_before.to_str().unwrap(),
            "--lei",
            A,
        ])
        .output()
        .unwrap();
    let j2 = cargo_bin_cmd!("intel")
        .args([
            "--offline",
            "--format",
            "jsonl",
            "groups",
            "--from",
            p_after_v2.to_str().unwrap(),
            "--compare-from",
            p_before.to_str().unwrap(),
            "--lei",
            A,
        ])
        .output()
        .unwrap();
    assert_eq!(j1.status.code(), Some(0));
    assert_eq!(j2.status.code(), Some(0));
    let j1_s = String::from_utf8(j1.stdout).unwrap();
    let j2_s = String::from_utf8(j2.stdout).unwrap();
    assert_eq!(j1_s.lines().count(), 1);
    let v1: Value = serde_json::from_str(&j1_s).unwrap();
    let v2: Value = serde_json::from_str(&j2_s).unwrap();
    assert_ne!(
        v1["comparison"]["inputs"]["after"]["sha256"],
        v2["comparison"]["inputs"]["after"]["sha256"]
    );

    // Exit 3 error contracts.
    for args in [
        vec![
            "--offline",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--compare-exceptions",
            p_exc.to_str().unwrap(),
        ],
        vec![
            "--offline",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--compare-from",
            p_before.to_str().unwrap(),
        ],
        vec!["--offline", "groups", "--from", p_empty.to_str().unwrap()],
        vec![
            "--offline",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--exceptions",
            p_empty.to_str().unwrap(),
        ],
        vec![
            "--offline",
            "groups",
            "--from",
            p_after.to_str().unwrap(),
            "--exceptions",
            tmp.path().join("missing.csv").to_str().unwrap(),
        ],
        vec![
            "--offline",
            "groups",
            "--from",
            tmp.path().to_str().unwrap(),
        ],
    ] {
        let out = cargo_bin_cmd!("intel").args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for {args:?}, got {:?}",
            out.status.code()
        );
    }
}

#[test]
fn iterative_tarjan_handles_deep_chain_bridges_and_duplicates() {
    // 5,000-node acyclic chain (zero stack overflow, all 4,999 edges confirmed).
    let mut chain = String::from("child_lei,parent_lei,relationship_type,relationship_status\n");
    for i in 0..4999u32 {
        chain.push_str(&format!(
            "549300CH{:012},549300CH{:012},{DIRECT},ACTIVE\n",
            i,
            i + 1
        ));
    }
    let g_chain = parse_gleif_level2_csv(chain.as_bytes(), None).unwrap();
    assert_eq!(g_chain.relationships.len(), 4999);
    assert!(g_chain.disputed_relationships.is_empty());

    // Cycle with external incoming and outgoing bridges: D -> A -> B -> C -> A, plus B -> E -> F.
    // Note: B has only 1 outgoing DIRECT edge? Wait: B->C (DIRECT) and B->E (ULT) so B doesn't trigger
    // competing parents! Verifies bridge edges D->A, B->E, E->F survive while A->B, B->C, C->A are quarantined.
    let bridge = format!(
        "child_lei,parent_lei,relationship_type,relationship_status\n\
{D},{A},{DIRECT},ACTIVE\n\
{A},{B},{DIRECT},ACTIVE\n\
{B},{C},{DIRECT},ACTIVE\n\
{C},{A},{DIRECT},ACTIVE\n\
{B},{E},{ULT},ACTIVE\n\
{E},{F_LEI},{DIRECT},ACTIVE\n",
        F_LEI = "549300TEST0000000006"
    );
    let g_br = parse_gleif_level2_csv(bridge.as_bytes(), None).unwrap();
    assert_eq!(g_br.relationships.len(), 3);
    assert_eq!(g_br.disputed_relationships.len(), 3);
    assert!(g_br.reported_children(A).iter().any(|r| r.child_lei == D));
    assert!(
        g_br.reported_children(B).is_empty()
            || g_br.reported_children(B).iter().all(|r| r.child_lei != A)
    );
    assert_eq!(g_br.ultimate_parents(B)[0].parent_lei, E);

    // 1,000 exact duplicate copies collapse cleanly.
    let mut dups = String::from("child_lei,parent_lei,relationship_type,relationship_status\n");
    for _ in 0..1000 {
        dups.push_str(&format!("{A},{B},{DIRECT},ACTIVE\n"));
    }
    let g_dup = parse_gleif_level2_csv(dups.as_bytes(), None).unwrap();
    assert_eq!(g_dup.relationships.len(), 1);
    assert_eq!(g_dup.duplicate_edges_skipped, 999);
}

#[test]
fn gleif_repex_2_1_numbered_exception_reasons_parse_and_reject_mixed_or_duplicate_slots() {
    let rr = format!(
        "child_lei,parent_lei,relationship_type,relationship_status\n{A},{B},{DIRECT},ACTIVE\n"
    );
    let repex_2_1 = format!(
        "\"LEI\",\"Exception.Category\",\"Exception.Reason.1\",\"Exception.Reason.2\",\"Exception.Reason.3\",\"Exception.Reference.1\"\n\
         \"{A}\",\"ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT\",\"NON_CONSOLIDATING\",\"NO_KNOWN_PERSON\",\"\",\"\"\n\
         \"{C}\",\"DIRECT_ACCOUNTING_CONSOLIDATION_PARENT\",\"\",\"\",\"\",\"\"\n"
    );
    let g = parse_gleif_level2_csv(rr.as_bytes(), Some(repex_2_1.as_bytes())).unwrap();
    let ex_a = g.exceptions_for(A);
    assert_eq!(ex_a.len(), 2);
    assert!(
        ex_a.iter()
            .any(|e| e.exception_reason == "NON_CONSOLIDATING")
    );
    assert!(ex_a.iter().any(|e| e.exception_reason == "NO_KNOWN_PERSON"));
    assert!(
        g.diagnostics
            .iter()
            .any(|d| d.code == "missing_exception_fields" && d.scope_lei.as_deref() == Some(C))
    );

    // Mixing single Exception.Reason with numbered Exception.Reason.1 fails closed.
    let mixed = format!(
        "LEI,Exception.Category,Exception.Reason,Exception.Reason.1\n{A},DIRECT_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC,NON_CONSOLIDATING\n"
    );
    assert!(parse_gleif_level2_csv(rr.as_bytes(), Some(mixed.as_bytes())).is_err());

    // Duplicate numbered slot fails closed.
    let dup_slot = format!(
        "LEI,Exception.Category,Exception.Reason.1,Exception.Reason.1\n{A},DIRECT_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC,NON_CONSOLIDATING\n"
    );
    assert!(parse_gleif_level2_csv(rr.as_bytes(), Some(dup_slot.as_bytes())).is_err());
}
