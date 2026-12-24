#!/usr/bin/env python3
"""Unit and end-to-end CLI integration tests for evaluation/score.py and evaluation/validate.py."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).parent))
import rank_report  # noqa: E402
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


class ScoreTests(unittest.TestCase):
    def _write_csv(self, path: Path, headers: list[str], rows: list[list[str]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(headers)
            w.writerows(rows)

    def test_synthetic_self_test_catches_wrong_accept_abstention_and_conflict_merge(self) -> None:
        """SYNTHETIC SELF-TEST ONLY — verifies wrong answers lower precision and trigger merge flags."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            labels_path = d / "labels.csv"
            preds_path = d / "preds.csv"
            self._write_csv(
                labels_path,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [
                    ["SYN-1", "resolvable", "GB:00000001", "exact_id", "fam_a", "checked"],
                    ["SYN-2", "resolvable", "GB:00000002", "name_only", "fam_b", "checked"],
                    ["SYN-3", "resolvable", "GB:00000003", "name_only", "fam_c", "checked"],
                    ["SYN-4", "conflict", "", "contradiction", "fam_d", "checked"],
                    ["SYN-5", "ambiguous", "", "name_only", "fam_e", "checked"],
                    ["SYN-6", "resolvable", "GB:00000006", "name_only", "fam_f", "provisional"],
                ],
            )
            self._write_csv(
                preds_path,
                ["case_id", "identity_state", "predicted_scoped_id"],
                [
                    ["SYN-1", "verified", "GB:00000001"],
                    ["SYN-2", "verified", "GB:99999999"],
                    ["SYN-3", "review", ""],
                    ["SYN-4", "verified", "GB:00000004"],
                    ["SYN-5", "review", ""],
                    ["SYN-5", "conflict", ""],
                    ["EXTRA-1", "verified", "GB:12345678"],
                ],
            )
            labels, errs = score.load_labels(labels_path)
            self.assertEqual(errs, [])
            preds, dups, malf, mode, _ = score.load_predictions(preds_path)
            self.assertEqual(mode, "standalone_csv")
            res = score.score_dataset(labels, preds, dups, malf)
            c = res["counts"]
            m = res["metrics"]
            self.assertFalse(res["eligible_for_release_metrics"])
            self.assertEqual(c["checked_labels_scored"], 5)
            self.assertEqual(c["provisional_or_disputed_excluded"], 1)
            self.assertEqual(c["tp_auto"], 1)
            self.assertEqual(c["fp_auto_wrong_entity"], 1)
            self.assertEqual(c["fp_auto_non_resolvable"], 1)
            self.assertEqual(c["conflict_auto_merges"], 1)
            self.assertEqual(c["abstained"], 2)
            self.assertEqual(c["duplicate_predictions"], 1)
            self.assertEqual(c["extra_predictions"], 1)
            self.assertAlmostEqual(m["auto_precision"], 1 / 3, places=5)
            self.assertAlmostEqual(m["resolvable_auto_coverage"], 1 / 3, places=5)
            self.assertIsNotNone(m["auto_precision_ci95"]["lower"])

    def test_zero_denominator_reports_unavailable(self) -> None:
        ci = score.wilson_95(0, 0)
        self.assertIsNone(ci["lower"])
        self.assertIsNone(ci["upper"])
        self.assertIn("unavailable", ci["note"])

    def test_manual_selection_kept_separate_from_auto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lp = d / "labels.csv"
            pp = d / "preds.csv"
            self._write_csv(
                lp,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [["M-1", "resolvable", "GB:00000011", "name_only", "fam_m", "checked"]],
            )
            self._write_csv(
                pp,
                ["case_id", "identity_state", "predicted_scoped_id"],
                [["M-1", "user_selected", "GB:00000011"]],
            )
            labels, _ = score.load_labels(lp)
            preds, dups, malf, _, _ = score.load_predictions(pp)
            res = score.score_dataset(labels, preds, dups, malf)
            self.assertTrue(res["eligible_for_release_metrics"])
            self.assertEqual(res["counts"]["all_auto_accepts"], 0)
            self.assertEqual(res["counts"]["manual_selected_excluded_from_auto"], 1)
            self.assertIsNone(res["metrics"]["auto_precision"])

    def test_standalone_refuses_prefixed_intel_csv_and_unknown_state_marks_ineligible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            intel_csv = d / "out.csv"
            self._write_csv(
                intel_csv,
                ["case_id", "ci_identity_state", "intel_identity_state", "intel_row_id"],
                [["D1", "verified", "review", "D1"]],
            )
            with self.assertRaises(ValueError):
                score.load_standalone_baseline_csv(intel_csv)

            lp = d / "labels.csv"
            bp = d / "base.csv"
            self._write_csv(
                lp,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [["U-1", "resolvable", "GB:00000099", "exact_id", "fam_u", "checked"]],
            )
            self._write_csv(
                bp,
                ["case_id", "identity_state", "predicted_scoped_id"],
                [["U-1", "mystery_state", "GB:00000099"]],
            )
            labels, _ = score.load_labels(lp)
            preds, dups, malf, _, _ = score.load_predictions(bp)
            res = score.score_dataset(labels, preds, dups, malf)
            self.assertFalse(res["eligible_for_release_metrics"])
            self.assertEqual(res["counts"]["unknown_identity_states"], 1)
            self.assertEqual(res["counts"]["missing_predictions"], 1)
            self.assertEqual(res["metrics"]["resolvable_auto_coverage"], 0.0)

    def test_row_key_decoding_and_equivalence_links_require_source_url(self) -> None:
        for raw in ("@acct", "'@acct", "+001", "'+001", "=1+1", "αβγ-東京"):
            rk = "rk1:" + raw.encode("utf-8").hex()
            self.assertEqual(score.decode_row_key(rk), raw)
        with self.assertRaises(ValueError):
            score.decode_row_key("bad:00")
        with self.assertRaises(ValueError):
            score.decode_row_key("rk1:zz")

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            eq_bad = d / "eq_bad.csv"
            self._write_csv(
                eq_bad,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [["LEI:549300ABC", "GB:00009999", ""]],
            )
            with self.assertRaises(ValueError):
                score.load_equivalences(eq_bad)

            eq_ok = d / "eq_ok.csv"
            self._write_csv(
                eq_ok,
                ["scoped_id_a", "scoped_id_b", "source_url"],
                [["LEI:549300ABC", "GB:00009999", "https://api.gleif.org/api/v1/lei-records/549300ABC"]],
            )
            eq = score.load_equivalences(eq_ok)
            self.assertTrue(score._id_matches("GB:00009999", ["LEI:549300ABC"], eq))
            self.assertFalse(score._id_matches("GB:00008888", ["LEI:549300ABC"], eq))

    def test_end_to_end_cli_bundle_scoring_parity_for_tests_1_and_2(self) -> None:
        intel_bin = _find_intel_bin()
        if intel_bin is None:
            self.skipTest("intel binary not built yet")
        ref_csv = ROOT / "AI_UK_PILOT" / "reference.csv"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            state = d / "state"
            base = [str(intel_bin), "--offline", "--data-dir", str(state), "--format", "json"]
            env = {**os.environ, "INTEL_DATA_DIR": str(state)}
            subprocess.run(
                base + ["datasets", "update", "companies-house-basic", "--from", str(ref_csv)],
                check=True,
                capture_output=True,
                env=env,
            )

            # Test 1: User input already contains ci_identity_state=verified, ci_registry_id=GB:00445790.
            # Resolver selects intel_ prefix and returns intel_identity_state=review.
            # Both CSV and JSONL MUST score as abstained_review (NEVER fp_on_ambiguous!).
            t1_in = d / "t1.csv"
            t1_lbl = d / "t1_labels.csv"
            t1_out = d / "t1_out.csv"
            t1_in.write_text(
                "row_id,name,country,ci_identity_state,ci_registry_id\nD1,Tesco,GB,verified,GB:00445790\n",
                encoding="utf-8",
            )
            t1_lbl.write_text(
                "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\nD1,ambiguous,,name_only,DEV,checked\n",
                encoding="utf-8",
            )
            p1 = subprocess.run(
                base + ["enrich", str(t1_in), "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(t1_out)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p1.returncode, 2, p1.stderr)
            r1 = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(t1_lbl), "--manifest", str(d / "t1_out.manifest.json")],
                check=True,
                capture_output=True,
                text=True,
            )
            j1 = json.loads(r1.stdout)
            self.assertTrue(j1["csv_jsonl_parity"])
            self.assertTrue(j1["bundle_verdict"]["ok"])
            self.assertTrue(j1["bundle_verdict"]["joins_ok"])
            self.assertFalse(j1["bundle_verdict"]["evaluation_binding_ok"])
            self.assertFalse(j1["system"]["eligible_for_release_metrics"])
            self.assertFalse(j1["system_jsonl"]["eligible_for_release_metrics"])
            self.assertEqual(j1["system"]["counts"]["abstained"], 1)
            self.assertEqual(j1["system"]["counts"]["all_auto_accepts"], 0)
            self.assertEqual(j1["system"]["details"][0]["outcome"], "abstained_review")

            # Test 2a: case_id WITHOUT --map row_id=case_id -> BOTH CSV and JSONL report missing E01 + extra r1!
            t2_in = d / "t2.csv"
            t2_lbl = d / "t2_labels.csv"
            t2a_out = d / "t2a_out.csv"
            t2_in.write_text("case_id,registry,number\nE01,GB,00445790\n", encoding="utf-8")
            t2_lbl.write_text(
                "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\nE01,resolvable,GB:00445790,exact_id,DEV,checked\n",
                encoding="utf-8",
            )
            p2a = subprocess.run(
                base + ["enrich", str(t2_in), "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(t2a_out)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p2a.returncode, 0, p2a.stderr)
            r2a = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(t2_lbl), "--manifest", str(d / "t2a_out.manifest.json")],
                check=True,
                capture_output=True,
                text=True,
            )
            j2a = json.loads(r2a.stdout)
            self.assertTrue(j2a["csv_jsonl_parity"])
            self.assertFalse(j2a["system"]["eligible_for_release_metrics"])
            self.assertEqual(j2a["system"]["join_issues"]["missing_case_ids"], ["E01"])
            self.assertEqual(j2a["system"]["join_issues"]["extra_case_ids"], ["r1"])
            self.assertTrue(any("--map row_id=case_id" in msg for msg in j2a["system"]["diagnostics"]))

            # Test 2b: case_id WITH --map row_id=case_id -> BOTH CSV and JSONL score tp_auto and eligible!
            t2b_out = d / "t2b_out.csv"
            p2b = subprocess.run(
                base + ["enrich", str(t2_in), "--map", "row_id=case_id", "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(t2b_out)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p2b.returncode, 0, p2b.stderr)
            r2b = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(t2_lbl), "--manifest", str(d / "t2b_out.manifest.json")],
                check=True,
                capture_output=True,
                text=True,
            )
            j2b = json.loads(r2b.stdout)
            self.assertTrue(j2b["csv_jsonl_parity"])
            self.assertTrue(j2b["bundle_verdict"]["ok"])
            self.assertTrue(j2b["bundle_verdict"]["joins_ok"])
            self.assertFalse(j2b["system"]["eligible_for_release_metrics"])
            self.assertEqual(j2b["system"]["counts"]["tp_auto"], 1)
            self.assertEqual(j2b["system"]["details"][0]["outcome"], "tp_auto")

            # Also verify --predictions single-file auto-discovery gives identical results for CSV and JSONL!
            rc = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(t1_lbl), "--predictions", str(t1_out)],
                check=True,
                capture_output=True,
                text=True,
            )
            rj = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(t1_lbl), "--predictions", str(d / "t1_out.evidence.jsonl")],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(json.loads(rc.stdout)["system"]["counts"], json.loads(rj.stdout)["system"]["counts"])
            self.assertEqual(json.loads(rc.stdout)["system"]["details"], json.loads(rj.stdout)["system"]["details"])


class ValidateTests(unittest.TestCase):
    def _write_csv(self, path: Path, headers: list[str], rows: list[list[str]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(headers)
            w.writerows(rows)

    def test_validator_rejects_overlap_missing_url_missing_id_duplicates_and_tampered_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lp = d / "labels.csv"
            ep = d / "evidence.csv"
            qp = d / "queries.csv"
            mp = d / "manifest.json"
            self._write_csv(
                lp,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [
                    ["C1", "resolvable", "GB:00445790", "exact_id", "Tesco", "checked"],
                    ["C2", "resolvable", "", "name_only", "Example Co", "checked"],
                    ["C2", "ambiguous", "", "name_only", "Other Co", "checked"],
                    ["C3", "resolvable", "FR:123456789", "exact_id", "Clean Co", "checked"],
                ],
            )
            self._write_csv(
                ep,
                ["case_id", "source_url", "scoped_id"],
                [
                    ["C1", "", "GB:00445790"],
                ],
            )
            self._write_csv(
                qp,
                ["case_id", "name", "disposition"],
                [["C1", "Test", "resolvable"]],
            )
            mp.write_text(
                json.dumps({"frozen_files": {"labels.csv": {"sha256": "0" * 64}}}),
                encoding="utf-8",
            )
            rep = validate.validate_evaluation_set(lp, ep, qp, mp)
            self.assertFalse(rep["ok"])
            joined = "\n".join(rep["errors"])
            self.assertIn("excluded", joined)
            self.assertIn("missing expected_scoped_id", joined)
            self.assertIn("duplicate case_id", joined)
            self.assertIn("missing valid http(s) source_url", joined)
            self.assertIn("no supporting row in evidence.csv", joined)
            self.assertIn("leaks label column", joined)
            self.assertIn("altered", joined)

    def test_validator_accepts_clean_small_set_and_flags_below_v1_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lp = d / "labels.csv"
            ep = d / "evidence.csv"
            qp = d / "queries.csv"
            mp = d / "manifest.json"
            self._write_csv(
                lp,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [["C1", "resolvable", "FR:542065479", "exact_id", "Clean Family Alpha", "checked"]],
            )
            self._write_csv(
                ep,
                ["case_id", "source_url", "scoped_id"],
                [["C1", "https://api.gleif.org/api/v1/lei-records", "FR:542065479"]],
            )
            self._write_csv(qp, ["case_id", "name"], [["C1", "Alpha"]])
            mp.write_text(
                json.dumps(
                    {
                        "frozen_files": {
                            "labels.csv": {"sha256": hashlib.sha256(lp.read_bytes()).hexdigest()},
                            "evidence.csv": {"sha256": hashlib.sha256(ep.read_bytes()).hexdigest()},
                            "queries.csv": {"sha256": hashlib.sha256(qp.read_bytes()).hexdigest()},
                        }
                    }
                ),
                encoding="utf-8",
            )
            rep = validate.validate_evaluation_set(lp, ep, qp, mp)
            self.assertTrue(rep["ok"], rep["errors"])
            self.assertFalse(rep["meets_v1_size_target"])

    def test_validator_role_binding_subset_policy_evidence_agreement_and_constructed_participants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lp = d / "labels.csv"
            ep = d / "evidence.csv"
            qp = d / "queries.csv"
            mp = d / "manifest.json"
            self._write_csv(
                lp,
                ["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"],
                [
                    ["C1", "resolvable", "LEI:AAA111", "exact_id", "Fam Alpha", "checked"],
                    ["C2", "resolvable", "LEI:BBB222", "exact_id", "Fam Beta", "checked"],
                    ["X1", "conflict", "", "contradiction", "constructed_pair_1", "provisional"],
                ],
            )
            self._write_csv(
                ep,
                ["case_id", "source_url", "scoped_id", "corporate_family"],
                [
                    ["C1", "https://api.gleif.org/api/v1/lei-records/AAA111", "LEI:AAA111", "Fam Alpha"],
                    ["C2", "https://api.gleif.org/api/v1/lei-records/BBB222", "LEI:WRONG999", "Fam Beta"],
                    ["X1", "https://api.gleif.org/api/v1/lei-records/AAA111", "LEI:AAA111", "constructed_pair_1"],
                    ["X1", "https://api.gleif.org/api/v1/lei-records/BBB222", "LEI:BBB222", "constructed_pair_1"],
                ],
            )
            self._write_csv(qp, ["case_id", "name"], [["C1", "Alpha"], ["C2", "Beta"], ["X1", "Mix"]])
            mp.write_text(
                json.dumps(
                    {
                        "frozen_files": {
                            "labels.csv": {"sha256": hashlib.sha256(lp.read_bytes()).hexdigest()},
                            "evidence.csv": {"sha256": hashlib.sha256(ep.read_bytes()).hexdigest()},
                            "queries.csv": {"sha256": hashlib.sha256(qp.read_bytes()).hexdigest()},
                        }
                    }
                ),
                encoding="utf-8",
            )
            # C2 evidence scoped_id disagrees -> fails!
            rep = validate.validate_evaluation_set(lp, ep, qp, mp, extra_inspected_cases={"X1"})
            self.assertFalse(rep["ok"])
            self.assertTrue(any("do not agree" in e for e in rep["errors"]))
            # Constructed pair participants & exposed families tracked transitively!
            self.assertEqual(rep["constructed_pair_participants"]["X1"], ["fam alpha", "fam beta"])
            self.assertEqual(rep["exposed_development_families"], ["fam alpha", "fam beta"])
            self.assertEqual(rep["counts"]["blind_eligible_checked_resolvable"], 0)

            # Tampered relocated copy of labels fails even when original labels.csv beside manifest is untouched!
            alt_lbl = d / "alt" / "labels.csv"
            alt_lbl.parent.mkdir()
            alt_lbl.write_text(lp.read_text(encoding="utf-8") + "C9,ambiguous,,name_only,Fam Z,checked\n", encoding="utf-8")
            rep_tamper = validate.validate_evaluation_set(alt_lbl, ep, qp, mp)
            self.assertFalse(rep_tamper["ok"])
            self.assertTrue(any("role 'labels'" in e and "altered" in e for e in rep_tamper["errors"]))

            # Truncated queries fails unfrozen unless subset_policy is explicitly recorded.
            short_q = d / "short_queries.csv"
            self._write_csv(short_q, ["case_id", "name"], [["C1", "Alpha"]])
            rep_unfrozen = validate.validate_evaluation_set(lp, ep, short_q, None)
            self.assertFalse(rep_unfrozen["ok"])
            self.assertTrue(any("missing 2 case_id" in e for e in rep_unfrozen["errors"]))
            rep_subset = validate.validate_evaluation_set(lp, ep, short_q, None, subset_policy="dev_smoke")
            self.assertTrue(any("subset_policy" in w for w in rep_subset["warnings"]))

    def test_authoritative_bundle_verdict_negative_controls(self) -> None:
        intel_bin = _find_intel_bin()
        if intel_bin is None:
            self.skipTest("intel binary not built yet")
        ref_csv = ROOT / "AI_UK_PILOT" / "reference.csv"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            state = d / "state"
            base = [str(intel_bin), "--offline", "--data-dir", str(state), "--format", "json"]
            env = {**os.environ, "INTEL_DATA_DIR": str(state)}
            subprocess.run(
                base + ["datasets", "update", "companies-house-basic", "--from", str(ref_csv)],
                check=True,
                capture_output=True,
                env=env,
            )
            inp = d / "two.csv"
            lbl = d / "labels.csv"
            inp.write_text("case_id,registry,number\nE01,GB,00445790\nE02,GB,00048839\n", encoding="utf-8")
            lbl.write_text(
                "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\n"
                "E01,resolvable,GB:00445790,exact_id,DEV1,checked\n"
                "E02,resolvable,GB:00048839,exact_id,DEV2,checked\n",
                encoding="utf-8",
            )
            out_csv = d / "pred.csv"
            subprocess.run(
                base + ["enrich", str(inp), "--map", "row_id=case_id", "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(out_csv)],
                check=True,
                capture_output=True,
                env=env,
            )
            man_path = d / "pred.manifest.json"
            ev_path = d / "pred.evidence.jsonl"
            scorer = [sys.executable, "-B", str(Path(__file__).parent / "score.py"), "--labels", str(lbl)]

            # Clean control passes bundle integrity, but release_ready is False (2-row dev!).
            rc_ok = subprocess.run(scorer + ["--manifest", str(man_path)], capture_output=True, text=True)
            self.assertEqual(rc_ok.returncode, 0, rc_ok.stderr)
            j_ok = json.loads(rc_ok.stdout)
            self.assertTrue(j_ok["bundle_verdict"]["ok"])
            self.assertFalse(j_ok["bundle_verdict"]["release_ready"])

            def copy_bundle(name: str) -> tuple[Path, Path, Path]:
                sub = d / name
                sub.mkdir()
                for fn in ("pred.csv", "pred.evidence.jsonl", "pred.manifest.json"):
                    (sub / fn).write_bytes((d / fn).read_bytes())
                return sub / "pred.csv", sub / "pred.evidence.jsonl", sub / "pred.manifest.json"

            # 1. Altered JSONL only (trailing newline) -> exit 3, BOTH companions ineligible!
            _, ej, em = copy_bundle("tamper_jsonl")
            ej.write_bytes(ej.read_bytes() + b"\n")
            r = subprocess.run(scorer + ["--manifest", str(em)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            j = json.loads(r.stdout)
            self.assertFalse(j["bundle_verdict"]["ok"])
            self.assertFalse(j["system"]["eligible_for_release_metrics"])
            self.assertFalse(j["system_jsonl"]["eligible_for_release_metrics"])

            # 2. Altered CSV only -> exit 3, BOTH ineligible!
            cc, _, cm = copy_bundle("tamper_csv")
            cc.write_bytes(cc.read_bytes() + b"\n")
            r = subprocess.run(scorer + ["--manifest", str(cm)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            j = json.loads(r.stdout)
            self.assertFalse(j["bundle_verdict"]["ok"])
            self.assertFalse(j["system"]["eligible_for_release_metrics"])
            self.assertFalse(j["system_jsonl"]["eligible_for_release_metrics"])

            # 3. Malformed JSONL line -> exit 3
            _, mj, mm = copy_bundle("malformed_jsonl")
            mj.write_bytes(mj.read_bytes() + b"{broken json\n")
            r = subprocess.run(scorer + ["--manifest", str(mm)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertFalse(json.loads(r.stdout)["bundle_verdict"]["ok"])

            # 4. Missing companion -> exit 3
            _, xj, xm = copy_bundle("missing_companion")
            xj.unlink()
            r = subprocess.run(scorer + ["--manifest", str(xm)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertFalse(json.loads(r.stdout)["bundle_verdict"]["ok"])

            # 5. Swapped row order in JSONL (even with recomputed SHA-256!) -> exit 3, parity_ok=False
            _, oj, om = copy_bundle("swapped_order")
            lines = oj.read_text(encoding="utf-8").splitlines()
            oj.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
            mobj = json.loads(om.read_text(encoding="utf-8"))
            mobj["files"]["evidence_jsonl"]["sha256"] = hashlib.sha256(oj.read_bytes()).hexdigest()
            om.write_text(json.dumps(mobj), encoding="utf-8")
            r = subprocess.run(scorer + ["--manifest", str(om)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertFalse(json.loads(r.stdout)["bundle_verdict"]["parity_ok"])

            # 6. Same outcome count (both wrong/verified) with different selected scoped IDs -> exit 3
            _, dj, dm = copy_bundle("diff_ids")
            raw_lines = [json.loads(line) for line in dj.read_text(encoding="utf-8").splitlines()]
            raw_lines[0]["record"]["fields"]["registry_id"]["value"] = "GB:99999999"
            dj.write_text("\n".join(json.dumps(x) for x in raw_lines) + "\n", encoding="utf-8")
            mobj = json.loads(dm.read_text(encoding="utf-8"))
            mobj["files"]["evidence_jsonl"]["sha256"] = hashlib.sha256(dj.read_bytes()).hexdigest()
            dm.write_text(json.dumps(mobj), encoding="utf-8")
            r = subprocess.run(scorer + ["--manifest", str(dm)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertFalse(json.loads(r.stdout)["bundle_verdict"]["parity_ok"])

            # 7. Unsupported schema_version -> exit 3
            _, _, sm = copy_bundle("bad_schema")
            mobj = json.loads(sm.read_text(encoding="utf-8"))
            mobj["schema_version"] = "99.0.0"
            sm.write_text(json.dumps(mobj), encoding="utf-8")
            r = subprocess.run(scorer + ["--manifest", str(sm)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertFalse(json.loads(r.stdout)["bundle_verdict"]["schema_ok"])

    def test_rank_report_separates_retrieval_ranking_ties_and_withheld_leaders(self) -> None:
        labels = [
            {"case_id": "R1", "disposition": "resolvable", "expected_scoped_id": "GB:00000001", "input_class": "name_only", "corporate_family": "f1", "status": "checked"},
            {"case_id": "R2", "disposition": "resolvable", "expected_scoped_id": "GB:00000002", "input_class": "name_only", "corporate_family": "f2", "status": "checked"},
            {"case_id": "R3", "disposition": "resolvable", "expected_scoped_id": "GB:00000003", "input_class": "name_only", "corporate_family": "f3", "status": "checked"},
            {"case_id": "R4", "disposition": "resolvable", "expected_scoped_id": "GB:00000004", "input_class": "name_only", "corporate_family": "f4", "status": "checked"},
            {"case_id": "R5", "disposition": "resolvable", "expected_scoped_id": "GB:00000005", "input_class": "exact_id", "corporate_family": "f5", "status": "checked"},
        ]
        records = {
            # Unique rank #1 withheld for lack of proof
            "R1": {"identity_state": "review", "acceptance_rule": "insufficient_corroboration_single_candidate", "candidates": [{"candidate_id": "c1", "registry": "GB", "registry_number": "00000001", "score": 68}]},
            # Tied leader (MUST NOT count as unique rank #1!)
            "R2": {"identity_state": "review", "acceptance_rule": "ambiguous_candidates_need_review", "candidates": [{"candidate_id": "c2a", "registry": "GB", "registry_number": "00000002", "score": 68}, {"candidate_id": "c2b", "registry": "GB", "registry_number": "00009999", "score": 68}]},
            # Ranking error (expected is #2)
            "R3": {"identity_state": "review", "acceptance_rule": "ambiguous_candidates_need_review", "candidates": [{"candidate_id": "c3w", "registry": "GB", "registry_number": "00008888", "score": 70}, {"candidate_id": "c3", "registry": "GB", "registry_number": "00000003", "score": 50}]},
            # Retrieval failure (absent)
            "R4": {"identity_state": "unresolved", "acceptance_rule": "no_candidates", "candidates": []},
            # Verified via equivalence (LEI -> GB)
            "R5": {"identity_state": "verified", "acceptance_rule": "exact_authoritative_id", "fields": {"lei": {"value": "549300EQTEST00000005"}}, "candidates": [{"candidate_id": "c5", "lei": "549300EQTEST00000005", "score": 100}]},
        }
        equiv = {"GB:00000005": {"GB:00000005", "LEI:549300EQTEST00000005"}, "LEI:549300EQTEST00000005": {"GB:00000005", "LEI:549300EQTEST00000005"}}
        rep = rank_report.analyze_rankings(labels, records, equiv)
        c = rep["counts"]
        self.assertEqual(c["retrieved"], 4)
        self.assertEqual(c["retrieval_failures"], 1)
        self.assertEqual(c["unique_rank1"], 2)  # R1 and R5 only (R2 is tied!)
        self.assertEqual(c["tied_with_expected_at_top"], 1)
        self.assertEqual(c["correct_rank1_withheld"], 1)
        self.assertEqual(c["ranking_errors"], 1)
        self.assertEqual(c["auto_correct"], 1)
        self.assertEqual(c["auto_incorrect"], 0)

    def test_single_file_tamper_synthetic_refusal_and_release_positive_control(self) -> None:
        # 1. Positive control for _evaluate_release_readiness (ensures predicate is NOT permanently false!).
        # Migrated from legacy metrics-only counters to full exact integer counters per exact-count release policy.
        size_ok, ready, reasons = score._evaluate_release_readiness(
            bundle_ok=True,
            joins_ok=True,
            provenance_ok=True,
            held_out_eligible=True,
            res={
                "counts": {
                    "total_labels": 200,
                    "checked_labels_scored": 200,
                    "gold_resolvable": 150,
                    "distinct_resolvable_entities": 150,
                    "gold_ambiguous": 25,
                    "gold_conflict": 25,
                    "gold_out_of_scope": 0,
                    "conflict_cases_exercised": 25,
                    "conflict_abstained": 25,
                    "conflict_auto_merges": 0,
                    "tp_auto": 149,
                    "fp_auto_wrong_entity": 1,
                    "fp_auto_non_resolvable": 0,
                    "all_auto_accepts": 150,
                    "abstained": 50,
                    "manual_selected_excluded_from_auto": 0,
                    "pending_rows": 0,
                    "deferred_rows": 0,
                    "incomplete_rows": 0,
                    "missing_predictions": 0,
                    "unknown_identity_states": 0,
                    "duplicate_predictions": 0,
                    "extra_predictions": 0,
                    "malformed_predictions": 0,
                },
                "metrics": {
                    "auto_precision": round(149 / 150, 6),
                    "resolvable_auto_coverage": round(149 / 150, 6),
                },
            },
            eval_binding_ok=True,
        )
        self.assertTrue(size_ok)
        self.assertTrue(ready, reasons)
        self.assertEqual(reasons, [])

        # 2. Repeated single-entity padding (150 rows, 1 distinct entity) MUST fail size gate!
        size_pad, ready_pad, _ = score._evaluate_release_readiness(
            bundle_ok=True,
            joins_ok=True,
            provenance_ok=True,
            held_out_eligible=True,
            res={
                "counts": {
                    "total_labels": 200,
                    "checked_labels_scored": 200,
                    "gold_resolvable": 150,
                    "distinct_resolvable_entities": 1,
                    "gold_ambiguous": 49,
                    "gold_conflict": 1,
                    "gold_out_of_scope": 0,
                    "conflict_cases_exercised": 1,
                    "conflict_abstained": 1,
                    "conflict_auto_merges": 0,
                    "tp_auto": 150,
                    "fp_auto_wrong_entity": 0,
                    "fp_auto_non_resolvable": 0,
                    "all_auto_accepts": 150,
                    "abstained": 50,
                    "manual_selected_excluded_from_auto": 0,
                    "pending_rows": 0,
                    "deferred_rows": 0,
                    "incomplete_rows": 0,
                    "missing_predictions": 0,
                    "unknown_identity_states": 0,
                    "duplicate_predictions": 0,
                    "extra_predictions": 0,
                    "malformed_predictions": 0,
                },
                "metrics": {"auto_precision": 1.0, "resolvable_auto_coverage": 1.0},
            },
            eval_binding_ok=True,
        )
        self.assertFalse(size_pad)
        self.assertFalse(ready_pad)

        # 3. Single-file --predictions pred.csv with tampered companion JSONL MUST exit 3 and fail BOTH!
        saved = ROOT / "evaluation" / "v2_prospective" / "runs" / "run_01"
        v2_lbl = ROOT / "evaluation" / "v2_prospective" / "labels.csv"
        if saved.exists():
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                for fn in ("pred.csv", "pred.evidence.jsonl", "pred.manifest.json"):
                    (d / fn).write_bytes((saved / fn).read_bytes())
                (d / "pred.evidence.jsonl").write_bytes((d / "pred.evidence.jsonl").read_bytes() + b"\n")
                r = subprocess.run(
                    [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                     "--labels", str(v2_lbl), "--predictions", str(d / "pred.csv"), "--held-out-verified"],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 3, r.stdout)
                j = json.loads(r.stdout)
                self.assertFalse(j["bundle_verdict"]["ok"])
                self.assertFalse(j["bundle_verdict"]["held_out_eligible"])
                self.assertFalse(j["system"]["eligible_for_release_metrics"])
                self.assertFalse(j["system_jsonl"]["eligible_for_release_metrics"])

                # Conflicting --manifest + unrelated --predictions MUST exit 3!
                other = d / "other.csv"
                other.write_text("row_id\nX\n", encoding="utf-8")
                rc = subprocess.run(
                    [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                     "--labels", str(v2_lbl), "--manifest", str(d / "pred.manifest.json"), "--predictions", str(other)],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 3)

        # 4. 200-row standalone toy CSV with --held-out-verified --strict MUST exit 3 and refuse release!
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lrows = [["case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"]]
            prows = [["case_id", "identity_state", "predicted_scoped_id"]]
            for i in range(200):
                ok = i < 150
                sid = f"GB:{99000000 + i}" if ok else ""
                lrows.append([f"SYN-{i}", "resolvable" if ok else "ambiguous", sid, "exact_id" if ok else "name_only", "syn", "checked"])
                prows.append([f"SYN-{i}", "verified" if ok else "review", sid])
            self._write_csv(d / "lbl.csv", lrows[0], lrows[1:])
            self._write_csv(d / "pred.csv", prows[0], prows[1:])
            rs = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                 "--labels", str(d / "lbl.csv"), "--predictions", str(d / "pred.csv"),
                 "--format", "standalone", "--held-out-verified", "--strict"],
                capture_output=True, text=True,
            )
            self.assertEqual(rs.returncode, 3, rs.stdout)
            js = json.loads(rs.stdout)
            self.assertFalse(js["bundle_verdict"]["held_out_eligible"])
            self.assertFalse(js["bundle_verdict"]["release_ready"])
            self.assertEqual(js["system"]["counts"]["conflict_suite_status"], "untested")

    def test_strict_eval_binding_negative_and_positive_controls(self) -> None:
        intel_bin = _find_intel_bin()
        if intel_bin is None:
            self.skipTest("intel binary not built yet")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            state = d / "state"
            base = [str(intel_bin), "--offline", "--data-dir", str(state), "--format", "json"]
            env = {**os.environ, "INTEL_DATA_DIR": str(state)}
            # Use a clean non-pilot entity (NOT excluded pilot ID GB:00445790) for the valid positive control,
            # alongside two ambiguous entries for the manual user_selected negative control below.
            clean_ch = d / "clean_ch.csv"
            clean_ch.write_text(
                "CompanyNumber,CompanyName,CompanyStatus\n"
                "09991234,CLEAN HOLDINGS ALPHA PLC,Active\n"
                "09995678,AMBIGUOUS BEACON LTD,Active\n"
                "09995679,AMBIGUOUS BEACON HOLDINGS LTD,Active\n",
                encoding="utf-8",
            )
            subprocess.run(
                base + ["datasets", "update", "companies-house-basic", "--from", str(clean_ch)],
                check=True, capture_output=True, env=env,
            )
            ev_dir = d / "eval"
            ev_dir.mkdir()
            q = ev_dir / "queries.csv"
            lbl = ev_dir / "labels.csv"
            ev = ev_dir / "evidence.csv"
            eq = ev_dir / "equivalences.csv"
            q.write_text("case_id,registry,number\nB1,GB,09991234\n", encoding="utf-8")
            lbl.write_text(
                "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\n"
                "B1,resolvable,GB:09991234,exact_id,Clean Family Alpha,checked\n",
                encoding="utf-8",
            )
            ev.write_text(
                "case_id,source_url,scoped_id\nB1,https://example.org/ref,GB:09991234\n",
                encoding="utf-8",
            )
            eq.write_text(
                "scoped_id_a,scoped_id_b,source_url\nGB:09991234,RA000585:09991234,https://example.org/eq\n",
                encoding="utf-8",
            )
            out_csv = d / "pred.csv"
            subprocess.run(
                base + ["enrich", str(q), "--map", "row_id=case_id", "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(out_csv)],
                check=True, capture_output=True, env=env,
            )
            man_path = d / "pred.manifest.json"
            full_eman = {
                "frozen_files": {
                    "queries.csv": {"sha256": hashlib.sha256(q.read_bytes()).hexdigest()},
                    "labels.csv": {"sha256": hashlib.sha256(lbl.read_bytes()).hexdigest()},
                    "evidence.csv": {"sha256": hashlib.sha256(ev.read_bytes()).hexdigest()},
                    "equivalences.csv": {"sha256": hashlib.sha256(eq.read_bytes()).hexdigest()},
                }
            }
            eman_path = ev_dir / "manifest.json"
            eman_path.write_text(json.dumps(full_eman), encoding="utf-8")
            scorer = [
                sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                "--labels", str(lbl), "--manifest", str(man_path),
                "--equivalences", str(eq), "--held-out-verified",
            ]

            # 1. Positive eligibility control: ALL matching digests + valid non-pilot ledger + clean normal bundle -> exit 0, eligible!
            rp = subprocess.run(scorer + ["--eval-manifest", str(eman_path)], capture_output=True, text=True)
            self.assertEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            jp = json.loads(rp.stdout)
            self.assertTrue(jp["bundle_verdict"]["evaluation_binding_ok"])
            self.assertTrue(jp["bundle_verdict"]["evaluation_validation_ok"])
            self.assertTrue(jp["bundle_verdict"]["held_out_eligible"])
            self.assertTrue(jp["system"]["eligible_for_release_metrics"])
            self.assertTrue(jp["system_jsonl"]["eligible_for_release_metrics"])
            # Still NOT release_ready because sample size < 150 and conflicts = 0!
            self.assertFalse(jp["bundle_verdict"]["release_ready"])

            def assert_rejected(name: str, obj: dict, extra_args: list[str] | None = None) -> None:
                p = ev_dir / f"{name}.json"
                p.write_text(json.dumps(obj), encoding="utf-8")
                cmd = [
                    sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                    "--labels", str(lbl), "--manifest", str(man_path),
                    "--equivalences", str(eq), "--eval-manifest", str(p),
                    "--held-out-verified",
                ]
                if extra_args is not None:
                    cmd = extra_args + ["--eval-manifest", str(p)]
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 3, f"{name}: {r.stdout}")
                j = json.loads(r.stdout)
                self.assertFalse(j["bundle_verdict"]["evaluation_binding_ok"], name)
                self.assertFalse(j["bundle_verdict"]["held_out_eligible"], name)
                self.assertFalse(j["bundle_verdict"]["release_ready"], name)
                self.assertFalse(j["system"]["eligible_for_release_metrics"], name)
                self.assertFalse(j["system_jsonl"]["eligible_for_release_metrics"], name)

            # 2. Missing queries.csv digest (only labels)
            m_only_lbl = {"frozen_files": {"labels.csv": full_eman["frozen_files"]["labels.csv"]}}
            assert_rejected("only_lbl", m_only_lbl)

            # 3. Altered evidence.csv digest
            m_bad_ev = json.loads(json.dumps(full_eman))
            m_bad_ev["frozen_files"]["evidence.csv"]["sha256"] = "1" * 64
            assert_rejected("bad_ev", m_bad_ev)

            # 4. Wrong equivalences.csv digest
            m_bad_eq = json.loads(json.dumps(full_eman))
            m_bad_eq["frozen_files"]["equivalences.csv"]["sha256"] = "2" * 64
            assert_rejected("bad_eq", m_bad_eq)

            # 5. Swapped input file digest (queries != input_sha256)
            m_swap = json.loads(json.dumps(full_eman))
            m_swap["frozen_files"]["queries.csv"]["sha256"] = m_swap["frozen_files"]["labels.csv"]["sha256"]
            assert_rejected("swap_q", m_swap)

            # 6. Invalid non-hex digest
            m_invalid = json.loads(json.dumps(full_eman))
            m_invalid["frozen_files"]["queries.csv"]["sha256"] = "not-a-sha256"
            assert_rejected("invalid_hex", m_invalid)

            # 7. Missing equivalences.csv when CLI passes --equivalences
            m_no_eq = json.loads(json.dumps(full_eman))
            del m_no_eq["frozen_files"]["equivalences.csv"]
            assert_rejected("no_eq_entry", m_no_eq)

            # 8. Malformed frozen_files type
            assert_rejected("bad_type", {"frozen_files": []})

            # 9. Manual user_selected intervention blocks blind eligibility even with matching manifest!
            q_rev = d / "rev_q.csv"
            q_rev.write_text("row_id,name,country\nB1,Ambiguous Beacon,GB\n", encoding="utf-8")
            rev_out = d / "rev.csv"
            p_rev = subprocess.run(
                base + ["enrich", str(q_rev), "--sources", "companies-house-basic", "--max-requests", "0", "--output", str(rev_out)],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rev.returncode, 2)
            rid = json.loads(p_rev.stdout)["run_id"]
            qf = d / "queue.csv"
            subprocess.run(base + ["review", rid, "--export", str(qf)], check=True, capture_output=True, env=env)
            with qf.open(encoding="utf-8") as qfp:
                rows = list(csv.DictReader(qfp))
            sel = d / "sel.csv"
            with sel.open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                w.writeheader()
                row0 = dict(rows[0])
                row0["action"] = "SELECT"
                w.writerow(row0)
            sel_out = d / "sel_out.csv"
            subprocess.run(base + ["review", rid, "--apply", str(sel), "--output", str(sel_out)], check=True, capture_output=True, env=env)
            m_rev = {
                "frozen_files": {
                    "queries.csv": {"sha256": hashlib.sha256(q_rev.read_bytes()).hexdigest()},
                    "labels.csv": {"sha256": hashlib.sha256(lbl.read_bytes()).hexdigest()},
                    "evidence.csv": {"sha256": hashlib.sha256(ev.read_bytes()).hexdigest()},
                }
            }
            m_rev_p = d / "m_rev.json"
            m_rev_p.write_text(json.dumps(m_rev), encoding="utf-8")
            rm = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                 "--labels", str(lbl), "--manifest", str(d / "sel_out.manifest.json"),
                 "--eval-manifest", str(m_rev_p), "--held-out-verified"],
                capture_output=True, text=True,
            )
            self.assertEqual(rm.returncode, 3, rm.stdout)
            jm = json.loads(rm.stdout)
            self.assertFalse(jm["bundle_verdict"]["provenance_ok"])
            self.assertFalse(jm["bundle_verdict"]["held_out_eligible"])
            self.assertFalse(jm["system"]["eligible_for_release_metrics"])
            self.assertFalse(jm["system_jsonl"]["eligible_for_release_metrics"])

    def test_partial_paused_envelopes_in_score_and_rank_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            labels_p = d / "labels.csv"
            labels_p.write_text(
                "case_id,disposition,expected_scoped_id,input_class,corporate_family,status\n"
                "C1,resolvable,LEI:549300DEMO0000000001,exact_id,F1,checked\n"
                "C2,resolvable,GB:00445790,exact_id,F2,checked\n"
                "C3,ambiguous,,brand_only,F3,checked\n",
                encoding="utf-8",
            )
            rk1 = "rk1:" + b"C1".hex()
            rk2 = "rk1:" + b"C2".hex()
            rk3 = "rk1:" + b"C3".hex()
            csv_p = d / "partial.csv"
            csv_p.write_text(
                "case_id,ci_row_id,ci_row_key,ci_identity_state,ci_retrieval_state,ci_legal_name,ci_lei,ci_cik,ci_registry_id,ci_jurisdiction,ci_company_status,ci_open_postings,ci_website_title,ci_candidate_set_fingerprint,ci_data_origin,ci_summary\n"
                f"C1,C1,{rk1},verified,complete,Demo One Ltd,549300DEMO0000000001,,,GB,ACTIVE,,,abcd1234abcd1234,live_or_cached,Verified\n"
                f"C2,C2,{rk2},deferred,deferred,,,,,,,,,none,Paused at request limit.\n"
                f"C3,C3,{rk3},pending,deferred,,,,,,,,,none,Pending.\n",
                encoding="utf-8",
            )
            done_rec = {
                "schema_version": "1.0.0",
                "resolver_version": "0.1.0",
                "synthetic_demo": False,
                "generated_at": "2026-12-23T00:00:00Z",
                "input": {"row_id": "C1"},
                "identity_state": "verified",
                "retrieval_state": "complete",
                "summary": "Verified",
                "acceptance_rule": "exact_authoritative_id",
                "candidate_set_fingerprint": "abcd1234abcd1234",
                "candidates": [{"candidate_id": "g:1", "lei": "549300DEMO0000000001", "score": 100, "display_name": "Demo One Ltd"}],
                "fields": {"lei": {"value": "549300DEMO0000000001"}},
                "sources": [{"source_name": "gleif", "status": "ok", "retrieval_mode": "live"}],
            }
            ev_p = d / "partial.evidence.jsonl"
            lines = [
                {"envelope_version": "2.0.0", "row_index": 1, "row_id": "C1", "row_key": rk1, "status": "done", "record": done_rec},
                {"envelope_version": "2.0.0", "row_index": 2, "row_id": "C2", "row_key": rk2, "status": "deferred", "record": None, "deferred_diagnostics": {"pause_reason": "budget_exhausted", "retrieval_state": "deferred", "sources": [{"source_name": "gleif", "status": "ok", "retrieval_mode": "offline_replay"}], "next_step": "Resume."}},
                {"envelope_version": "2.0.0", "row_index": 3, "row_id": "C3", "row_key": rk3, "status": "pending", "record": None, "next_step": "Pending."},
            ]
            ev_p.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
            man_p = d / "partial.manifest.json"
            man_p.write_text(
                json.dumps({
                    "run_id": "run_partial",
                    "output_version": 1,
                    "schema_version": "1.0.0",
                    "envelope_version": "2.0.0",
                    "run_status": "paused",
                    "completed_rows": 1,
                    "pending_rows": 1,
                    "deferred_rows": 1,
                    "row_count": 3,
                    "dataset_namespace": "normal",
                    "replay_data_present": True,
                    "sample_data_present": False,
                    "input_sha256": "0" * 64,
                    "column_prefix": "ci_",
                    "row_key_format": "rk1:hex-utf8",
                    "row_key_column": "ci_row_key",
                    "spreadsheet_safe_csv": True,
                    "files": {
                        "csv": {"path": "partial.csv", "sha256": hashlib.sha256(csv_p.read_bytes()).hexdigest()},
                        "evidence_jsonl": {"path": "partial.evidence.jsonl", "sha256": hashlib.sha256(ev_p.read_bytes()).hexdigest()},
                    },
                }),
                encoding="utf-8",
            )
            # score.py must not crash, must keep pending/deferred in denominators, and must stay ineligible!
            rs = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                 "--labels", str(labels_p), "--manifest", str(man_p), "--held-out-verified"],
                capture_output=True, text=True,
            )
            self.assertEqual(rs.returncode, 3, rs.stdout + rs.stderr)
            js = json.loads(rs.stdout)
            self.assertFalse(js["bundle_verdict"]["complete"])
            self.assertFalse(js["bundle_verdict"]["provenance_ok"])
            self.assertFalse(js["bundle_verdict"]["held_out_eligible"])
            self.assertEqual(js["system"]["counts"]["checked_labels_scored"], 3)
            self.assertEqual(js["system"]["counts"]["gold_resolvable"], 2)
            self.assertEqual(js["system"]["counts"]["deferred_rows"], 1)
            self.assertEqual(js["system"]["counts"]["pending_rows"], 1)
            self.assertEqual(js["system"]["counts"]["unknown_identity_states"], 0)
            self.assertEqual(js["provenance"]["offline_replay_rows"], 1)

            # rank_report.py must also handle pending/deferred envelopes without exceptions!
            rr = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "rank_report.py"),
                 "--labels", str(labels_p), "--manifest", str(man_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(rr.returncode, 0, rr.stdout + rr.stderr)
            jr = json.loads(rr.stdout)
            self.assertFalse(jr["complete"])
            self.assertEqual(jr["malformed_evidence_lines"], 0)
            self.assertEqual(jr["counts"]["total_checked"], 3)
            self.assertEqual(jr["counts"]["resolvable_total"], 2)
            self.assertEqual(jr["counts"]["deferred_rows"], 1)
            self.assertEqual(jr["counts"]["pending_rows"], 1)
            self.assertEqual(jr["counts"]["missing_evidence_record"], 0)
            self.assertEqual(jr["counts"]["retrieved"], 1)

            # Negative control: non-done envelope smuggling a populated `record` is rejected!
            bad_lines = json.loads(json.dumps(lines))
            bad_lines[1]["record"] = done_rec
            ev_bad = d / "bad.evidence.jsonl"
            ev_bad.write_text("\n".join(json.dumps(x) for x in bad_lines) + "\n", encoding="utf-8")
            man_bad = d / "bad.manifest.json"
            m_bad = json.loads(man_p.read_text(encoding="utf-8"))
            m_bad["files"]["evidence_jsonl"] = {"path": "bad.evidence.jsonl", "sha256": hashlib.sha256(ev_bad.read_bytes()).hexdigest()}
            man_bad.write_text(json.dumps(m_bad), encoding="utf-8")
            rb = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).parent / "score.py"),
                 "--labels", str(labels_p), "--manifest", str(man_bad)],
                capture_output=True, text=True,
            )
            self.assertEqual(rb.returncode, 3)
            jb = json.loads(rb.stdout)
            self.assertFalse(jb["bundle_verdict"]["ok"])
            self.assertFalse(jb["bundle_verdict"]["held_out_eligible"])


if __name__ == "__main__":
    unittest.main()
