#!/usr/bin/env python3
"""Permanent CI regression tests for release policy, entity deduplication,
multi-ID contradiction handling, four-role binding, substantive validation,
and the offline readiness evidence inventory report.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import eval_common as ec  # noqa: E402
import rank_report  # noqa: E402
import readiness  # noqa: E402
import score  # noqa: E402
import validate  # noqa: E402


def _find_intel_bin() -> Path | None:
    env_bin = os.environ.get("INTEL_BIN")
    if env_bin and Path(env_bin).exists():
        return Path(env_bin)
    names = ("intel.exe", "intel") if os.name == "nt" else ("intel", "intel.exe")
    for profile in ("release", "debug"):
        for name in names:
            cand = ROOT / "target" / profile / name
            if cand.exists():
                return cand
    return None


def _write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def _policy_sample(unique: int = 150, conflicts: int = 1) -> tuple[list[dict[str, str]], dict[str, dict[str, Any]]]:
    labels: list[dict[str, str]] = []
    predictions: dict[str, dict[str, Any]] = {}
    for i in range(200):
        cid = f"POL{i:03d}"
        if i < 150:
            gold = "resolvable"
            ident = f"GB:{91000000 + (i % unique)}"
            icls = "exact_id"
            fam = f"Policy Family {i % unique}"
            state = "verified"
        elif i < 150 + conflicts:
            gold = "conflict"
            ident = ""
            icls = "contradiction"
            fam = f"Policy Conflict {i}"
            state = "review"
        else:
            gold = "ambiguous"
            ident = ""
            icls = "name_only"
            fam = f"Policy Ambig {i}"
            state = "review"
        labels.append(
            {
                "case_id": cid,
                "disposition": gold,
                "expected_scoped_id": ident,
                "input_class": icls,
                "corporate_family": fam,
                "status": "checked",
            }
        )
        predictions[cid] = {
            "identity_state": state,
            "predicted_scoped_id": ident,
            "predicted_scoped_ids": [ident] if ident else [],
        }
    return labels, predictions


def _gate(res: dict[str, Any], **overrides: Any) -> tuple[bool, bool, list[str]]:
    flags: dict[str, Any] = {
        "bundle_ok": True,
        "joins_ok": True,
        "provenance_ok": True,
        "held_out_eligible": True,
        "eval_binding_ok": True,
    }
    flags.update(overrides)
    return score._evaluate_release_readiness(res=res, **flags)


class ReleasePolicyTests(unittest.TestCase):
    def test_conflict_gate_distinguishes_untested_unexercised_abstained_and_merged(self) -> None:
        # 0 conflicts with 50 ambiguous -> size_ok=True, ready=False, explicit conflict reason.
        labels0, preds0 = _policy_sample(unique=150, conflicts=0)
        res0 = score.score_dataset(labels0, preds0, [], [])
        size0, ready0, reasons0 = _gate(res0)
        self.assertTrue(size0)
        self.assertFalse(ready0)
        self.assertEqual(res0["counts"]["conflict_suite_status"], "untested")
        self.assertTrue(any("conflict" in r.lower() for r in reasons0))

        # 1 conflict returning appropriate automatic abstention ("review") -> passes!
        labels1, preds1 = _policy_sample(unique=150, conflicts=1)
        res1 = score.score_dataset(labels1, preds1, [], [])
        size1, ready1, reasons1 = _gate(res1)
        self.assertTrue(size1)
        self.assertTrue(ready1, reasons1)
        self.assertEqual(res1["counts"]["conflict_suite_status"], "tested")
        self.assertEqual(res1["counts"]["conflict_cases_exercised"], 1)
        self.assertEqual(res1["counts"]["conflict_abstained"], 1)

        # Conflict returning "unresolved" or "conflict" also counts as exercised abstention.
        for abstain_state in ("conflict", "unresolved"):
            p = dict(preds1)
            p["POL150"] = {"identity_state": abstain_state, "predicted_scoped_id": "", "predicted_scoped_ids": []}
            r = score.score_dataset(labels1, p, [], [])
            self.assertTrue(_gate(r)[1], abstain_state)
            self.assertEqual(r["counts"]["conflict_cases_exercised"], 1)

        # Automatic merge on conflict -> blocks release.
        p_merge = dict(preds1)
        p_merge["POL150"] = dict(preds1["POL000"])
        r_merge = score.score_dataset(labels1, p_merge, [], [])
        self.assertFalse(_gate(r_merge)[1])
        self.assertEqual(r_merge["counts"]["conflict_auto_merges"], 1)

        # Missing conflict prediction -> NOT exercised, distinct reason.
        p_miss = {k: v for k, v in preds1.items() if k != "POL150"}
        r_miss = score.score_dataset(labels1, p_miss, [], [])
        self.assertEqual(r_miss["counts"]["conflict_cases_exercised"], 0)
        self.assertEqual(r_miss["counts"]["conflict_missing_predictions"], 1)
        self.assertEqual(r_miss["counts"]["conflict_suite_status"], "unexercised")
        _, ready_m, reasons_m = _gate(r_miss)
        self.assertFalse(ready_m)
        self.assertTrue(any("missing=1" in x for x in reasons_m))

        # Incomplete (deferred / pending) conflict -> NOT exercised, distinct reason.
        for inc_state in ("pending", "deferred"):
            p_inc = dict(preds1)
            p_inc["POL150"] = {"identity_state": inc_state, "predicted_scoped_id": "", "predicted_scoped_ids": []}
            r_inc = score.score_dataset(labels1, p_inc, [], [])
            self.assertEqual(r_inc["counts"]["conflict_cases_exercised"], 0)
            self.assertEqual(r_inc["counts"]["conflict_incomplete"], 1)
            _, ready_i, reasons_i = _gate(r_inc)
            self.assertFalse(ready_i)
            self.assertTrue(any("incomplete=1" in x for x in reasons_i))

        # Manual user_selected on conflict -> NOT exercised!
        p_man = dict(preds1)
        p_man["POL150"] = {"identity_state": "user_selected", "predicted_scoped_id": "", "predicted_scoped_ids": []}
        r_man = score.score_dataset(labels1, p_man, [], [])
        self.assertEqual(r_man["counts"]["conflict_cases_exercised"], 0)
        self.assertEqual(r_man["counts"]["conflict_manual_selected"], 1)
        self.assertFalse(_gate(r_man)[1])

        # Duplicate conflict prediction -> NOT exercised!
        r_dup = score.score_dataset(labels1, preds1, duplicates=["POL150"], malformed=[])
        self.assertEqual(r_dup["counts"]["conflict_cases_exercised"], 0)
        self.assertEqual(r_dup["counts"]["conflict_duplicate_predictions"], 1)
        self.assertFalse(_gate(r_dup)[1])

        # Provisional or disputed conflict label -> NOT counted as checked or exercised!
        for non_checked in ("provisional", "disputed"):
            lbl_nc = [dict(row) for row in labels1]
            lbl_nc[150]["status"] = non_checked
            r_nc = score.score_dataset(lbl_nc, preds1, [], [])
            self.assertEqual(r_nc["counts"]["gold_conflict"], 0)
            self.assertEqual(r_nc["counts"]["conflict_cases_exercised"], 0)
            self.assertFalse(_gate(r_nc)[1])

    def test_exact_integer_thresholds_and_malformed_counter_rejection(self) -> None:
        base = score.score_dataset(*_policy_sample(unique=150, conflicts=1), [], [])

        # Exact boundary equality passes; rounding-up failures fail!
        cases = [
            ("precision_exact_eq", 198, 200, 240, True),
            ("coverage_exact_eq", 120, 120, 150, True),
            ("precision_round_fail", 19898, 20099, 21000, False),
            ("coverage_round_fail", 320003, 320003, 400004, False),
        ]
        for name, tp, total, gold, expected in cases:
            t = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
            t["counts"].update(
                tp_auto=tp,
                all_auto_accepts=total,
                gold_resolvable=gold,
                distinct_resolvable_entities=gold,
                fp_auto_wrong_entity=total - tp,
                abstained=gold - total + 50,
                checked_labels_scored=gold + 50,
                total_labels=gold + 50,
                unique_corporate_families=gold + 50,
            )
            t["metrics"].update(
                auto_precision=round(tp / total, 6),
                resolvable_auto_coverage=round(tp / gold, 6),
            )
            _, ready, reasons = _gate(t)
            self.assertEqual(ready, expected, f"{name}: reasons={reasons}")

        # Missing distinct_resolvable_entities must NEVER default to gold_resolvable!
        missing_distinct = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        del missing_distinct["counts"]["distinct_resolvable_entities"]
        s_md, r_md, reasons_md = _gate(missing_distinct)
        self.assertFalse(s_md)
        self.assertFalse(r_md)
        self.assertTrue(any("distinct_resolvable_entities" in x for x in reasons_md))

        # Booleans passed as integers must be rejected!
        bool_test = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        bool_test["counts"]["conflict_cases_exercised"] = True
        self.assertFalse(_gate(bool_test)[1])

        # Negative counter must be rejected!
        neg_test = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        neg_test["counts"]["fp_auto_wrong_entity"] = -1
        self.assertFalse(_gate(neg_test)[1])

        # Contradictory counters (tp_auto > all_auto_accepts, distinct > gold) must be rejected!
        contra1 = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        contra1["counts"]["distinct_resolvable_entities"] = 151
        self.assertFalse(_gate(contra1)[1])

        contra2 = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        contra2["counts"]["tp_auto"] = 151
        self.assertFalse(_gate(contra2)[1])

        # Undefined metric / zero denominator must be rejected!
        undef = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        undef["metrics"]["auto_precision"] = None
        self.assertFalse(_gate(undef)[1])

        zero_denom = {"counts": dict(base["counts"]), "metrics": dict(base["metrics"])}
        zero_denom["counts"].update(tp_auto=0, all_auto_accepts=0, abstained=200)
        zero_denom["metrics"]["auto_precision"] = None
        self.assertFalse(_gate(zero_denom)[1])

    def test_multi_id_accepted_contradiction_policy_vs_aliases_and_supplementary(self) -> None:
        labels = [
            {
                "case_id": "C1",
                "disposition": "resolvable",
                "expected_scoped_id": "LEI:549300ALPHA000000001",
                "input_class": "exact_id",
                "corporate_family": "Alpha Group",
                "status": "checked",
            },
            {
                "case_id": "C2",
                "disposition": "resolvable",
                "expected_scoped_id": "LEI:549300BETA0000000002",
                "input_class": "exact_id",
                "corporate_family": "Beta Group",
                "status": "checked",
            },
        ]
        equiv = ec.build_equivalence_components(
            [
                ("LEI:549300ALPHA000000001", "GB:01833679"),
                ("GB:01833679", "RA000585:01833679"),
                ("LEI:549300BETA0000000002", "CIK:0000999002"),
            ]
        )

        # 1. Legitimate authorized aliases -> full credit (tp_auto).
        p_ok = {
            "C1": {
                "identity_state": "verified",
                "predicted_scoped_id": "LEI:549300ALPHA000000001",
                "predicted_scoped_ids": ["LEI:549300ALPHA000000001", "GB:01833679", "RA000585:01833679"],
            },
            "C2": {
                "identity_state": "verified",
                "predicted_scoped_id": "CIK:0000999002",
                "predicted_scoped_ids": ["CIK:0000999002"],
            },
        }
        r_ok = score.score_dataset(labels, p_ok, [], [], equiv=equiv)
        self.assertEqual(r_ok["counts"]["tp_auto"], 2)
        self.assertEqual(r_ok["counts"]["fp_auto_contradictory_ids"], 0)

        # 2. Correct LEI + conflicting GB number (same scope as authorized GB:01833679) -> BLOCKED!
        p_conflict_scope = {
            "C1": {
                "identity_state": "verified",
                "predicted_scoped_id": "LEI:549300ALPHA000000001",
                "predicted_scoped_ids": ["LEI:549300ALPHA000000001", "GB:02723534"],
            },
            "C2": p_ok["C2"],
        }
        r_cs = score.score_dataset(labels, p_conflict_scope, [], [], equiv=equiv)
        self.assertEqual(r_cs["counts"]["tp_auto"], 1)
        self.assertEqual(r_cs["counts"]["fp_auto_wrong_entity"], 1)
        self.assertEqual(r_cs["counts"]["fp_auto_contradictory_ids"], 1)
        self.assertEqual(r_cs["details"][0]["outcome"], "fp_contradictory_accepted_ids")
        self.assertIn("GB:02723534", r_cs["details"][0]["contradictory_ids"])

        # 3. Correct LEI for Alpha + documented CIK belonging to Beta -> BLOCKED!
        p_cross_entity = {
            "C1": {
                "identity_state": "verified",
                "predicted_scoped_id": "LEI:549300ALPHA000000001",
                "predicted_scoped_ids": ["LEI:549300ALPHA000000001", "CIK:0000999002"],
            },
            "C2": p_ok["C2"],
        }
        r_ce = score.score_dataset(labels, p_cross_entity, [], [], equiv=equiv)
        self.assertEqual(r_ce["counts"]["tp_auto"], 1)
        self.assertEqual(r_ce["counts"]["fp_auto_contradictory_ids"], 1)
        self.assertEqual(r_ce["details"][0]["outcome"], "fp_contradictory_accepted_ids")

        # 4. Uncorroborated supplementary ID in an unrelated scope -> NOT a proven contradiction!
        p_supp = {
            "C1": {
                "identity_state": "verified",
                "predicted_scoped_id": "LEI:549300ALPHA000000001",
                "predicted_scoped_ids": ["LEI:549300ALPHA000000001", "CIK:0000777777"],
            },
            "C2": p_ok["C2"],
        }
        r_supp = score.score_dataset(labels, p_supp, [], [], equiv=equiv)
        self.assertEqual(r_supp["counts"]["tp_auto"], 2)
        self.assertEqual(r_supp["counts"]["fp_auto_contradictory_ids"], 0)
        self.assertEqual(r_supp["counts"]["tp_auto_with_uncorroborated_supplementary_id"], 1)
        self.assertEqual(r_supp["details"][0]["supplementary_uncorroborated_ids"], ["CIK:0000777777"])

        # 5. rank_report.py agrees: unrelated runner-up candidate never triggers contradiction,
        # while conflicting accepted fields DO fail auto_correct.
        records = {
            "C1": {
                "identity_state": "verified",
                "acceptance_rule": "exact_authoritative_id",
                "fields": {
                    "lei": {"value": "549300ALPHA000000001"},
                    "registry_id": {"value": "GB:02723534"},
                },
                "candidates": [
                    {"candidate_id": "c1", "lei": "549300ALPHA000000001", "score": 100},
                    {"candidate_id": "c_other", "registry": "GB", "registry_number": "99999999", "score": 50},
                ],
            },
            "C2": {
                "identity_state": "verified",
                "acceptance_rule": "exact_authoritative_id",
                "fields": {"cik": {"value": "0000999002"}},
                "candidates": [
                    {"candidate_id": "c2", "cik": "0000999002", "score": 100},
                    {"candidate_id": "c_noise", "registry": "GB", "registry_number": "01833679", "score": 40},
                ],
            },
        }
        rr = rank_report.analyze_rankings(labels, records, equiv)
        self.assertEqual(rr["counts"]["auto_correct"], 1)
        self.assertEqual(rr["counts"]["auto_incorrect"], 1)


class ValidatorAndEquivalenceTests(unittest.TestCase):
    def test_transitive_aliases_reordering_scopes_subsidiaries_and_questionable_joins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            eq1 = d / "eq1.csv"
            eq2 = d / "eq2.csv"
            # Two-hop link split across two files + duplicated edge + same-scope questionable join.
            _write_csv(
                eq1,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [
                    {"scoped_id_a": "LEI:AAA11111111111111111", "scoped_id_b": "GB:12345678", "source_url": "https://example.invalid/1"},
                    {"scoped_id_a": "GB:12345678", "scoped_id_b": "LEI:AAA11111111111111111", "source_url": "https://example.invalid/dup"},
                ],
            )
            _write_csv(
                eq2,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [
                    {"scoped_id_a": "GB:12345678", "scoped_id_b": "RA000585:12345678", "source_url": "https://example.invalid/2"},
                ],
            )
            comp_ab, stats_ab = ec.load_equivalences_files([eq1, eq2])
            comp_ba, _ = ec.load_equivalences_files([eq2, eq1])
            self.assertEqual(comp_ab, comp_ba)
            self.assertEqual(stats_ab["duplicate_links_skipped"], 1)
            self.assertEqual(
                ec.canonical_entity_id("LEI:AAA11111111111111111", comp_ab),
                ec.canonical_entity_id("RA000585:12345678", comp_ab),
            )
            # Different registry scopes with identical numeric portion stay distinct unless linked!
            self.assertNotEqual(
                ec.canonical_entity_id("GB:12345678", comp_ab),
                ec.canonical_entity_id("DE:12345678", comp_ab),
            )

            # Subsidiaries in same corporate family stay distinct entities; family normalization matches variants.
            lbl = d / "labels.csv"
            ev = d / "evidence.csv"
            q = d / "queries.csv"
            _write_csv(
                lbl,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [
                    {"case_id": "S1", "disposition": "resolvable", "expected_scoped_id": "LEI:AAA11111111111111111", "input_class": "exact_id", "corporate_family": "Acme-Group", "status": "checked"},
                    {"case_id": "S2", "disposition": "resolvable", "expected_scoped_id": "RA000585:12345678", "input_class": "name_only", "corporate_family": "acme_group", "status": "checked"},
                    {"case_id": "S3", "disposition": "resolvable", "expected_scoped_id": "DE:12345678", "input_class": "exact_id", "corporate_family": "  ACME   GROUP ", "status": "checked"},
                    {"case_id": "S4", "disposition": "resolvable", "expected_scoped_id": "FR:987654321", "input_class": "exact_id", "corporate_family": "Other Corp", "status": "provisional"},
                    {"case_id": "X1", "disposition": "conflict", "expected_scoped_id": "", "input_class": "contradiction", "corporate_family": "constructed_pair_1", "status": "provisional"},
                ],
            )
            _write_csv(
                ev,
                ["case_id", "source_url", "scoped_id", "corporate_family"],
                [
                    {"case_id": "S1", "source_url": "https://example.invalid/s1", "scoped_id": "LEI:AAA11111111111111111", "corporate_family": "Acme-Group"},
                    {"case_id": "S2", "source_url": "https://example.invalid/s2", "scoped_id": "GB:12345678", "corporate_family": "acme_group"},
                    {"case_id": "S3", "source_url": "https://example.invalid/s3", "scoped_id": "DE:12345678", "corporate_family": "Acme Group"},
                    {"case_id": "S4", "source_url": "https://example.invalid/s4", "scoped_id": "FR:987654321", "corporate_family": "Other Corp"},
                    # Inspected pair references alias GB:12345678 (two hops from RA000585:12345678 & LEI:AAA...)
                    {"case_id": "X1", "source_url": "https://example.invalid/x1", "scoped_id": "GB:12345678", "corporate_family": "constructed_pair_1"},
                ],
            )
            _write_csv(
                q,
                ["case_id", "name"],
                [{"case_id": cid, "name": cid} for cid in ("S1", "S2", "S3", "S4", "X1")],
            )

            # Without inspection: S1+S2 collapse to 1 entity, S3 is distinct entity in same family -> 2 entities, 1 family!
            rep = validate.validate_evaluation_set(
                lbl, ev, q, None, equivalences_path=eq1, extra_equivalences_paths=[eq2]
            )
            self.assertTrue(rep["ok"], rep["errors"])
            self.assertEqual(rep["counts"]["distinct_eligible_resolvable_entities"], 2)
            self.assertEqual(rep["counts"]["distinct_eligible_resolvable_families"], 1)
            self.assertEqual(rep["counts"]["blind_eligible_checked_resolvable"], 3)

            # With X1 inspected: alias GB:12345678 transitively exposes 'acme group' and excludes S1, S2, AND S3!
            rep_insp = validate.validate_evaluation_set(
                lbl, ev, q, None, equivalences_path=eq1, extra_equivalences_paths=[eq2], extra_inspected_cases={"X1"}
            )
            self.assertTrue(rep_insp["ok"])
            self.assertEqual(rep_insp["exposed_development_families"], ["acme group"])
            self.assertEqual(rep_insp["contaminated_checked_cases"], ["S1", "S2", "S3"])
            self.assertEqual(rep_insp["counts"]["distinct_eligible_resolvable_entities"], 0)

            # Questionable same-scope equivalence join & cross-family join exposed for review!
            eq_bad_join = d / "eq_q.csv"
            _write_csv(
                eq_bad_join,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [
                    {"scoped_id_a": "GB:12345678", "scoped_id_b": "GB:99999999", "source_url": "https://example.invalid/q1"},
                    {"scoped_id_a": "DE:12345678", "scoped_id_b": "FR:987654321", "source_url": "https://example.invalid/q2"},
                ],
            )
            rep_q = validate.validate_evaluation_set(lbl, ev, q, None, equivalences_path=eq_bad_join)
            reasons_q = {j["reason"] for j in rep_q["questionable_joins"]}
            self.assertIn("same_scope_distinct_ids_linked", reasons_q)
            self.assertIn("equivalence_spans_multiple_corporate_families", reasons_q)

            # Unscoped expected_scoped_id rejected!
            lbl_unscoped = d / "labels_unscoped.csv"
            _write_csv(
                lbl_unscoped,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [{"case_id": "U1", "disposition": "resolvable", "expected_scoped_id": "12345678", "input_class": "exact_id", "corporate_family": "Unscoped Co", "status": "checked"}],
            )
            rep_u = validate.validate_evaluation_set(lbl_unscoped)
            self.assertFalse(rep_u["ok"])
            self.assertTrue(any("missing registry scope" in e for e in rep_u["errors"]))

            # Excluded pilot ID hidden behind an equivalence alias is still caught!
            lbl_pilot_alias = d / "labels_pilot_alias.csv"
            eq_pilot_alias = d / "eq_pilot_alias.csv"
            _write_csv(
                lbl_pilot_alias,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [{"case_id": "PA1", "disposition": "resolvable", "expected_scoped_id": "LEI:549300ALIAS000000001", "input_class": "exact_id", "corporate_family": "Clean Alias Name", "status": "checked"}],
            )
            _write_csv(
                eq_pilot_alias,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [{"scoped_id_a": "LEI:549300ALIAS000000001", "scoped_id_b": "GB:00445790", "source_url": "https://example.invalid/pilot-alias"}],
            )
            rep_pa = validate.validate_evaluation_set(lbl_pilot_alias, equivalences_path=eq_pilot_alias)
            self.assertFalse(rep_pa["ok"])
            self.assertTrue(any("excluded development/pilot entity" in e for e in rep_pa["errors"]))

    def test_validator_size_deduplication_150_unique_vs_repeated_vs_aliased(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name, unique, with_alias, expected_size in (
                ("unique_150", 150, False, True),
                ("repeated_1", 1, False, False),
                ("aliased_149", 150, True, False),
            ):
                sub = d / name
                sub.mkdir()
                labels, _ = _policy_sample(unique=unique, conflicts=1)
                if with_alias:
                    labels[149]["expected_scoped_id"] = "RA000585:91000000"
                    labels[149]["corporate_family"] = labels[0]["corporate_family"]
                lp = sub / "labels.csv"
                ep = sub / "evidence.csv"
                qp = sub / "queries.csv"
                eqp = sub / "equivalences.csv"
                _write_csv(lp, list(labels[0].keys()), labels)
                _write_csv(
                    ep,
                    ["case_id", "source_url", "scoped_id"],
                    [
                        {
                            "case_id": r["case_id"],
                            "source_url": f"https://example.invalid/{r['case_id']}",
                            "scoped_id": "GB:91000000" if (with_alias and r["case_id"] == "POL149") else r["expected_scoped_id"],
                        }
                        for r in labels
                    ],
                )
                _write_csv(qp, ["case_id", "name"], [{"case_id": r["case_id"], "name": r["case_id"]} for r in labels])
                _write_csv(
                    eqp,
                    ["scoped_id_a", "scoped_id_b", "source_url"],
                    [{"scoped_id_a": "GB:91000000", "scoped_id_b": "RA000585:91000000", "source_url": "https://example.invalid/alias"}]
                    if with_alias
                    else [],
                )
                frozen = {p.name: {"sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in (lp, ep, qp, eqp)}
                mp = sub / "manifest.json"
                mp.write_text(json.dumps({"frozen_files": frozen}), encoding="utf-8")
                rep = validate.validate_evaluation_set(lp, ep, qp, mp, eqp)
                self.assertTrue(rep["ok"], f"{name}: {rep['errors']}")
                self.assertEqual(rep["meets_v1_size_target"], expected_size, name)
                if name == "repeated_1":
                    self.assertEqual(rep["counts"]["distinct_eligible_resolvable_entities"], 1)
                elif name == "aliased_149":
                    self.assertEqual(rep["counts"]["distinct_eligible_resolvable_entities"], 149)

                # Four-role binding checks: present, different, missing, unreadable directory, malformed manifest.
                meta = {"input_sha256": frozen["queries.csv"]["sha256"]}
                ok_all, reasons_all = score._verify_eval_binding(mp, lp, meta, eqp)
                self.assertTrue(ok_all, reasons_all)
                for target in (qp, ep):
                    orig = target.read_bytes()
                    target.write_bytes(orig + b"\n")
                    ok_diff, r_diff = score._verify_eval_binding(mp, lp, meta, eqp)
                    self.assertFalse(ok_diff)
                    self.assertTrue(any("disagrees" in x for x in r_diff))
                    target.unlink()
                    ok_abs, r_abs = score._verify_eval_binding(mp, lp, meta, eqp)
                    self.assertFalse(ok_abs)
                    self.assertTrue(any("missing" in x for x in r_abs))
                    target.mkdir()
                    ok_dir, r_dir = score._verify_eval_binding(mp, lp, meta, eqp)
                    self.assertFalse(ok_dir)
                    self.assertTrue(any("unreadable" in x for x in r_dir))
                    target.rmdir()
                    target.write_bytes(orig)

                bad_m = sub / "bad_manifest.json"
                bad_m.write_text("{broken", encoding="utf-8")
                ok_bad, r_bad = score._verify_eval_binding(bad_m, lp, meta, eqp)
                self.assertFalse(ok_bad)
                self.assertTrue(any("malformed" in x for x in r_bad))

                # Relocated explicit --queries / --evidence paths supported!
                reloc = sub / "reloc"
                reloc.mkdir()
                q_rel = reloc / "custom_q.csv"
                e_rel = reloc / "custom_e.csv"
                q_rel.write_bytes(qp.read_bytes())
                e_rel.write_bytes(ep.read_bytes())
                ok_exp, r_exp = score._verify_eval_binding(mp, lp, meta, eqp, queries_path=q_rel, evidence_path=e_rel)
                self.assertTrue(ok_exp, r_exp)

    def test_end_to_end_cli_substantive_validation_missing_files_and_synthetic_eval_manifest(self) -> None:
        intel_bin = _find_intel_bin()
        if intel_bin is None:
            self.skipTest("intel binary not built yet")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            state = d / "state"
            base = [str(intel_bin), "--offline", "--data-dir", str(state), "--format", "json"]
            env = {**os.environ, "INTEL_DATA_DIR": str(state)}
            ch = d / "ch.csv"
            ch.write_text(
                "CompanyNumber,CompanyName,CompanyStatus\n"
                "09992222,VALID CLEAN LTD,Active\n"
                "00445790,TESCO PLC,Active\n",
                encoding="utf-8",
            )
            subprocess.run(base + ["datasets", "update", "companies-house-basic", "--from", str(ch)], check=True, capture_output=True, env=env)

            def run_case(name: str, num: str, fam: str, extra_eman: dict[str, Any] | None = None, unlink_file: str | None = None, leak_query: bool = False, history_cases: list[str] | None = None) -> tuple[int, dict[str, Any]]:
                sub = d / name
                sub.mkdir()
                q = sub / "queries.csv"
                lbl = sub / "labels.csv"
                ev = sub / "evidence.csv"
                eq = sub / "equivalences.csv"
                if leak_query:
                    q.write_text(f"case_id,registry,number,disposition\nK1,GB,{num},resolvable\n", encoding="utf-8")
                else:
                    q.write_text(f"case_id,registry,number\nK1,GB,{num}\n", encoding="utf-8")
                lbl.write_text(
                    "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\n"
                    f"K1,resolvable,GB:{num},exact_id,{fam},checked\n",
                    encoding="utf-8",
                )
                ev.write_text(f"case_id,source_url,scoped_id\nK1,https://example.invalid/k1,GB:{num}\n", encoding="utf-8")
                eq.write_text(f"scoped_id_a,scoped_id_b,source_url\nGB:{num},RA000585:{num},https://example.invalid/eq\n", encoding="utf-8")
                out_csv = sub / "pred.csv"
                subprocess.run(
                    base + ["enrich", str(q), "--map", "row_id=case_id", "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(out_csv)],
                    check=True, capture_output=True, env=env,
                )
                eman = {
                    "frozen_files": {
                        "queries.csv": {"sha256": hashlib.sha256(q.read_bytes()).hexdigest()},
                        "labels.csv": {"sha256": hashlib.sha256(lbl.read_bytes()).hexdigest()},
                        "evidence.csv": {"sha256": hashlib.sha256(ev.read_bytes()).hexdigest()},
                        "equivalences.csv": {"sha256": hashlib.sha256(eq.read_bytes()).hexdigest()},
                    }
                }
                if extra_eman:
                    eman.update(extra_eman)
                ep = sub / "manifest.json"
                ep.write_text(json.dumps(eman), encoding="utf-8")
                if history_cases:
                    (sub / "runs").mkdir()
                    (sub / "runs" / "history.json").write_text(
                        json.dumps({"development_inspected_cases": history_cases}), encoding="utf-8"
                    )
                if unlink_file:
                    (sub / unlink_file).unlink()
                p = subprocess.run(
                    [
                        sys.executable, "-B", str(EVAL_DIR / "score.py"),
                        "--labels", str(lbl),
                        "--predictions", str(out_csv),  # tests companion-discovered --predictions path too!
                        "--equivalences", str(eq),
                        "--eval-manifest", str(ep),
                        "--held-out-verified",
                    ],
                    capture_output=True,
                    text=True,
                )
                return p.returncode, json.loads(p.stdout)

            # Excluded pilot entity (Tesco GB:00445790) blocked by substantive validation despite matching hashes!
            rc_p, j_p = run_case("pilot_excluded", "00445790", "Tesco")
            self.assertEqual(rc_p, 3)
            self.assertTrue(j_p["bundle_verdict"]["evaluation_binding_ok"])
            self.assertFalse(j_p["bundle_verdict"]["evaluation_validation_ok"])
            self.assertFalse(j_p["bundle_verdict"]["held_out_eligible"])
            self.assertFalse(j_p["system"]["eligible_for_release_metrics"])
            self.assertFalse(j_p["system_jsonl"]["eligible_for_release_metrics"])

            # Missing frozen evidence.csv blocked even with matching digest in manifest!
            rc_ev, j_ev = run_case("missing_ev", "09992222", "Clean Fam", unlink_file="evidence.csv")
            self.assertEqual(rc_ev, 3)
            self.assertFalse(j_ev["bundle_verdict"]["evaluation_binding_ok"])
            self.assertTrue(any("missing frozen evidence" in r for r in j_ev["bundle_verdict"]["evaluation_binding_reasons"]))

            # Missing frozen queries.csv blocked even when bundle input_sha256 matches manifest digest!
            rc_q, j_q = run_case("missing_q", "09992222", "Clean Fam", unlink_file="queries.csv")
            self.assertEqual(rc_q, 3)
            self.assertFalse(j_q["bundle_verdict"]["evaluation_binding_ok"])
            self.assertTrue(any("missing frozen queries" in r for r in j_q["bundle_verdict"]["evaluation_binding_reasons"]))

            # Label leakage in queries.csv blocked by substantive validation!
            rc_l, j_l = run_case("leak_q", "09992222", "Clean Fam", leak_query=True)
            self.assertEqual(rc_l, 3)
            self.assertFalse(j_l["bundle_verdict"]["evaluation_validation_ok"])
            self.assertFalse(j_l["bundle_verdict"]["held_out_eligible"])

            # Inspected history contamination blocked!
            rc_h, j_h = run_case("inspected_hist", "09992222", "Clean Fam", history_cases=["K1"])
            self.assertEqual(rc_h, 3)
            self.assertFalse(j_h["bundle_verdict"]["evaluation_validation_ok"])
            self.assertFalse(j_h["bundle_verdict"]["held_out_eligible"])

            # Explicitly marked synthetic eval manifest blocked from blind claims!
            rc_s, j_s = run_case("syn_manifest", "09992222", "Clean Fam", extra_eman={"purpose": "synthetic_policy_unit_test_only"})
            self.assertEqual(rc_s, 3)
            self.assertFalse(j_s["bundle_verdict"]["evaluation_validation_ok"])
            self.assertFalse(j_s["bundle_verdict"]["held_out_eligible"])

            # Clean small positive control: non-strict exits 0 (held_out_eligible=True, release_ready=False),
            # while --strict exits 3, and explicit --queries/--evidence works when relocated!
            rc_clean, j_clean = run_case("clean_pos", "09992222", "Clean Fam")
            self.assertEqual(rc_clean, 0)
            self.assertTrue(j_clean["bundle_verdict"]["held_out_eligible"])
            self.assertFalse(j_clean["bundle_verdict"]["release_ready"])

            clean_sub = d / "clean_pos"
            p_strict = subprocess.run(
                [
                    sys.executable, "-B", str(EVAL_DIR / "score.py"),
                    "--labels", str(clean_sub / "labels.csv"),
                    "--predictions", str(clean_sub / "pred.csv"),
                    "--equivalences", str(clean_sub / "equivalences.csv"),
                    "--eval-manifest", str(clean_sub / "manifest.json"),
                    "--held-out-verified",
                    "--strict",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_strict.returncode, 3)

            # CSV/JSONL disagreement via companion-discovered --predictions leaves NEITHER system nor system_jsonl green!
            dis = d / "csv_jsonl_disagree"
            shutil.copytree(clean_sub, dis)
            jlines = [json.loads(ln) for ln in (dis / "pred.evidence.jsonl").read_text(encoding="utf-8").splitlines()]
            jlines[0]["record"]["identity_state"] = "review"
            (dis / "pred.evidence.jsonl").write_text("\n".join(json.dumps(x) for x in jlines) + "\n", encoding="utf-8")
            mobj = json.loads((dis / "pred.manifest.json").read_text(encoding="utf-8"))
            mobj["files"]["evidence_jsonl"]["sha256"] = hashlib.sha256((dis / "pred.evidence.jsonl").read_bytes()).hexdigest()
            (dis / "pred.manifest.json").write_text(json.dumps(mobj), encoding="utf-8")
            p_dis = subprocess.run(
                [
                    sys.executable, "-B", str(EVAL_DIR / "score.py"),
                    "--labels", str(dis / "labels.csv"),
                    "--predictions", str(dis / "pred.csv"),
                    "--equivalences", str(dis / "equivalences.csv"),
                    "--eval-manifest", str(dis / "manifest.json"),
                    "--held-out-verified",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_dis.returncode, 3)
            j_dis = json.loads(p_dis.stdout)
            self.assertFalse(j_dis["bundle_verdict"]["parity_ok"])
            self.assertFalse(j_dis["bundle_verdict"]["ok"])
            self.assertFalse(j_dis["system"]["eligible_for_release_metrics"])
            self.assertFalse(j_dis["system_jsonl"]["eligible_for_release_metrics"])


class ReadinessReportTests(unittest.TestCase):
    def test_historical_inventory_determinism_cwd_independence_and_exit_codes(self) -> None:
        script = str(EVAL_DIR / "readiness.py")
        # Run from project root and from an unrelated working directory twice -> byte-identical!
        r_human = subprocess.run([sys.executable, "-B", script], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(r_human.returncode, 0, r_human.stderr)
        self.assertIn("37/150", r_human.stdout)
        self.assertIn("10/50", r_human.stdout)
        self.assertIn("untested", r_human.stdout)
        self.assertNotIn(str(ROOT), r_human.stdout)

        r1 = subprocess.run([sys.executable, "-B", script, "--format", "json"], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        with tempfile.TemporaryDirectory() as unrelated:
            r2 = subprocess.run([sys.executable, "-B", script, "--format", "json"], cwd=unrelated, capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r1.stdout, r2.stdout, "readiness.py output must be deterministic across working directories")
        self.assertNotIn(str(ROOT), r1.stdout)

        data = json.loads(r1.stdout)
        self.assertTrue(data["ok"])
        self.assertFalse(data["inventory_meets_v1_targets"])
        self.assertFalse(data["release_certified"])

        v1c = data["cohorts"]["v1_frozen"]["counts"]
        self.assertEqual(v1c["total_labels"], 58)
        self.assertEqual(v1c["checked_resolvable_before_exclusions"], 26)
        self.assertEqual(v1c["eligible_resolvable_rows"], 24)
        self.assertEqual(v1c["distinct_eligible_resolvable_entities"], 12)
        self.assertEqual(v1c["eligible_non_resolvable_rows"], 0)
        self.assertEqual(data["cohorts"]["v1_frozen"]["exclusions"]["contaminated_checked_cases"], ["HE-N03", "HE-R03"])
        self.assertEqual(len(data["cohorts"]["v1_frozen"]["exclusions"]["exposed_development_families"]), 6)
        self.assertFalse(data["cohorts"]["v1_frozen"]["history"]["historical_predictions_retained"])

        v2c = data["cohorts"]["v2_prospective"]["counts"]
        self.assertEqual(v2c["total_labels"], 85)
        self.assertEqual(v2c["eligible_resolvable_rows"], 75)
        self.assertEqual(v2c["distinct_eligible_resolvable_entities"], 25)
        self.assertEqual(v2c["eligible_non_resolvable_rows"], 10)
        self.assertEqual(v2c["eligible_ambiguous_rows"], 10)

        comb = data["combined_historical_inventory"]
        self.assertTrue(comb["disjoint_across_cohorts"])
        self.assertEqual(comb["eligible_resolvable_rows"], 99)
        self.assertEqual(comb["distinct_eligible_resolvable_entities"], 37)
        self.assertEqual(comb["eligible_non_resolvable_rows"], 10)
        self.assertEqual(comb["conflict_suite_status"], "untested")
        self.assertEqual(comb["domain_bearing_eligible_rows"], 0)
        self.assertEqual(comb["domain_validation_status"], "measured_zero_absent")
        self.assertTrue(comb["international_coverage_gap"])
        self.assertEqual(comb["jurisdictions_by_distinct_resolvable_entity"], {"GB": 37})

        gap = data["conditional_remaining_gap"]
        self.assertEqual(gap["min_additional_distinct_resolvable_entities"], 113)
        self.assertEqual(gap["min_additional_non_resolvable_cases"], 40)
        self.assertEqual(gap["min_additional_checked_conflicts_minimum"], 1)

        # Strict mode on current insufficient historical inventory MUST exit 2!
        r_strict = subprocess.run([sys.executable, "-B", script, "--format", "json", "--strict"], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(r_strict.returncode, 2)
        self.assertEqual(r_strict.stdout, r1.stdout)

    def test_prospective_pre_prediction_overlap_check_and_malformed_exit_3(self) -> None:
        script = str(EVAL_DIR / "readiness.py")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # 1. Prospective cohort with:
            #    - P1: clean brand-new DE domain-bearing entity (reuses raw case_id HE-R01 to test collision handling!)
            #    - P2: overlaps v1 inspected family (Unilever)
            #    - P3: overlaps v1 Vodafone via transitive cross-file alias (RA000585:01833679 == GB:01833679)
            #    - P4: overlaps v2 family (Relx)
            #    - P5: clean brand-new checked conflict case
            pdir = d / "prospective"
            pdir.mkdir()
            _write_csv(
                pdir / "labels.csv",
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [
                    {"case_id": "HE-R01", "disposition": "resolvable", "expected_scoped_id": "DE:HRB999999", "input_class": "name_domain", "corporate_family": "Fresh German Co", "status": "checked"},
                    {"case_id": "P2", "disposition": "resolvable", "expected_scoped_id": "NL:11111111", "input_class": "exact_id", "corporate_family": "Unilever", "status": "checked"},
                    {"case_id": "P3", "disposition": "resolvable", "expected_scoped_id": "RA000585:01833679", "input_class": "exact_id", "corporate_family": "Renamed Holding", "status": "checked"},
                    {"case_id": "P4", "disposition": "resolvable", "expected_scoped_id": "US:99999999", "input_class": "exact_id", "corporate_family": "RELX", "status": "checked"},
                    {"case_id": "P5", "disposition": "conflict", "expected_scoped_id": "", "input_class": "contradiction", "corporate_family": "Organic Conflict One", "status": "checked"},
                ],
            )
            _write_csv(
                pdir / "queries.csv",
                ["case_id", "name", "domain", "country"],
                [
                    {"case_id": "HE-R01", "name": "Fresh German GmbH", "domain": "fresh-german.example", "country": "DE"},
                    {"case_id": "P2", "name": "Unilever Sub", "domain": "", "country": "NL"},
                    {"case_id": "P3", "name": "Renamed Holding", "domain": "", "country": "GB"},
                    {"case_id": "P4", "name": "Relx US", "domain": "", "country": "US"},
                    {"case_id": "P5", "name": "Conflict Query", "domain": "", "country": "DE"},
                ],
            )
            _write_csv(
                pdir / "evidence.csv",
                ["case_id", "source_url", "jurisdiction", "scoped_id"],
                [
                    {"case_id": "HE-R01", "source_url": "https://example.invalid/p1", "jurisdiction": "DE", "scoped_id": "DE:HRB999999"},
                    {"case_id": "P2", "source_url": "https://example.invalid/p2", "jurisdiction": "NL", "scoped_id": "NL:11111111"},
                    {"case_id": "P3", "source_url": "https://example.invalid/p3", "jurisdiction": "GB", "scoped_id": "RA000585:01833679"},
                    {"case_id": "P4", "source_url": "https://example.invalid/p4", "jurisdiction": "US", "scoped_id": "US:99999999"},
                    {"case_id": "P5", "source_url": "https://example.invalid/p5", "jurisdiction": "DE", "scoped_id": ""},
                ],
            )
            _write_csv(
                pdir / "equivalences.csv",
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [
                    # Links RA000585:01833679 -> GB:01833679 which v1/equivalences.csv links to Vodafone's LEI!
                    {"scoped_id_a": "RA000585:01833679", "scoped_id_b": "GB:01833679", "source_url": "https://example.invalid/alias-v1"},
                ],
            )
            rp = subprocess.run(
                [sys.executable, "-B", script, "--format", "json", "--prospective-dir", str(pdir)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            jp = json.loads(rp.stdout)
            ov = jp["prospective_check"]["pre_prediction_overlap_check"]
            self.assertFalse(ov["clean_disjoint_from_prior_exposures"])
            self.assertEqual(ov["overlapping_case_count"], 3)
            self.assertEqual({x["case_id"] for x in ov["overlapping_cases"]}, {"P2", "P3", "P4"})
            self.assertEqual(ov["raw_case_id_collisions_with_prior_cohorts"], ["HE-R01"])
            # HE-R01 (Fresh German Co) & P5 (conflict) remain net new!
            self.assertEqual(ov["net_new_distinct_resolvable_entities"], 1)
            self.assertEqual(ov["net_new_eligible_conflict_rows"], 1)
            self.assertEqual(jp["prospective_check"]["projected_combined_with_historical_if_disjoint"]["distinct_eligible_resolvable_entities"], 38)

            # 2. Malformed eval-dir (missing files / tampered manifest) MUST exit 3!
            bad_eval = d / "bad_eval"
            bad_eval.mkdir()
            (bad_eval / "manifest.json").write_text("{not json", encoding="utf-8")
            rb = subprocess.run(
                [sys.executable, "-B", script, "--format", "json", "--eval-dir", str(bad_eval)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(rb.returncode, 3)
            jb = json.loads(rb.stdout)
            self.assertTrue(jb["malformed_inputs"])
            self.assertFalse(jb["ok"])

            # 3. Positive-control disposable full-target inventory exits 0 under --strict while release_certified stays False!
            full_eval = d / "full_eval"
            v2_sub = full_eval / "v2_prospective"
            full_eval.mkdir()
            v2_sub.mkdir()

            def write_cohort(cdir: Path, prefix: str, n_res: int, n_amb: int, n_conf: int, jur: str, with_domain: bool) -> None:
                lrows, qrows, erows = [], [], []
                for i in range(n_res):
                    cid = f"{prefix}R{i:03d}"
                    sid = f"{jur}:{80000000 + i}"
                    lrows.append({"case_id": cid, "disposition": "resolvable", "expected_scoped_id": sid, "input_class": "name_domain" if (with_domain and i == 0) else "exact_id", "corporate_family": f"{prefix}Fam{i}", "status": "checked"})
                    qrows.append({"case_id": cid, "name": f"{prefix} Co {i}", "domain": f"co{i}.example" if (with_domain and i == 0) else "", "country": jur})
                    erows.append({"case_id": cid, "source_url": f"https://example.invalid/{cid}", "jurisdiction": jur, "scoped_id": sid})
                for i in range(n_amb):
                    cid = f"{prefix}A{i:03d}"
                    lrows.append({"case_id": cid, "disposition": "ambiguous", "expected_scoped_id": "", "input_class": "name_only", "corporate_family": f"{prefix}Amb{i}", "status": "checked"})
                    qrows.append({"case_id": cid, "name": f"{prefix} Amb {i}", "domain": "", "country": jur})
                    erows.append({"case_id": cid, "source_url": f"https://example.invalid/{cid}", "jurisdiction": jur, "scoped_id": ""})
                for i in range(n_conf):
                    cid = f"{prefix}X{i:03d}"
                    lrows.append({"case_id": cid, "disposition": "conflict", "expected_scoped_id": "", "input_class": "contradiction", "corporate_family": f"{prefix}Conf{i}", "status": "checked"})
                    qrows.append({"case_id": cid, "name": f"{prefix} Conf {i}", "domain": "", "country": jur})
                    erows.append({"case_id": cid, "source_url": f"https://example.invalid/{cid}", "jurisdiction": jur, "scoped_id": ""})
                _write_csv(cdir / "labels.csv", ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"], lrows)
                _write_csv(cdir / "queries.csv", ["case_id", "name", "domain", "country"], qrows)
                _write_csv(cdir / "evidence.csv", ["case_id", "source_url", "jurisdiction", "scoped_id"], erows)
                _write_csv(cdir / "equivalences.csv", ["scoped_id_a", "scoped_id_b", "source_url"], [])
                ff = {
                    fn: {"sha256": hashlib.sha256((cdir / fn).read_bytes()).hexdigest()}
                    for fn in ("labels.csv", "queries.csv", "evidence.csv", "equivalences.csv")
                }
                (cdir / "manifest.json").write_text(json.dumps({"frozen_files": ff}), encoding="utf-8")

            write_cohort(full_eval, "V1", 75, 25, 0, "GB", False)
            write_cohort(v2_sub, "V2", 75, 23, 2, "DE", True)
            rf = subprocess.run(
                [sys.executable, "-B", script, "--format", "json", "--strict", "--eval-dir", str(full_eval)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(rf.returncode, 0, rf.stdout + rf.stderr)
            jf = json.loads(rf.stdout)
            self.assertTrue(jf["inventory_meets_v1_targets"])
            self.assertFalse(jf["release_certified"])

            # 4. Cross-cohort entity overlap inside disposable --eval-dir is deduplicated and surfaced!
            ov_eval = d / "ov_eval"
            ov_v2 = ov_eval / "v2_prospective"
            ov_eval.mkdir()
            ov_v2.mkdir()
            write_cohort(ov_eval, "A", 2, 1, 0, "GB", False)
            write_cohort(ov_v2, "B", 2, 1, 0, "GB", False)
            # Link B's GB:80000000 to A's GB:80000000 (same scoped ID -> 2+2 rows, 2 distinct entities!).
            ro = subprocess.run(
                [sys.executable, "-B", script, "--format", "json", "--eval-dir", str(ov_eval)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(ro.returncode, 0, ro.stdout + ro.stderr)
            jo = json.loads(ro.stdout)
            self.assertFalse(jo["combined_historical_inventory"]["disjoint_across_cohorts"])
            self.assertEqual(jo["combined_historical_inventory"]["eligible_resolvable_rows"], 4)
            self.assertEqual(jo["combined_historical_inventory"]["distinct_eligible_resolvable_entities"], 2)
            self.assertEqual(len(jo["combined_historical_inventory"]["cross_cohort_overlaps"]["entity_overlaps"]), 2)


if __name__ == "__main__":
    unittest.main()
