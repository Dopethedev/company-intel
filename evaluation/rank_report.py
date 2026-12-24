#!/usr/bin/env python3
"""Offline candidate-ranking diagnostic for Company Intel evidence JSONL bundles.

Reads persisted `.evidence.jsonl` AFTER prediction completes (never feeds expected IDs
into candidate generation) and joins checked labels strictly in the scoring layer.

Separates:
- retrieval failures (expected entity absent from candidates)
- ranking errors (expected entity retrieved but not uniquely ranked #1)
- tied leaders (NEVER counted as a unique rank-#1 win)
- withheld correct candidates (uniquely ranked #1 but abstained for lack of proof)
- incorrect automatic accepts (false accepts)
- candidate-count distribution, runner-up margin, acceptance rules, missing evidence
- input-class breakdowns (exact_id, legal_name_country, brand_only, domain_only, conflict, etc.)
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Reuse canonical decoding and equivalence helpers from eval_common & score.py.
_EVAL_DIR = str(Path(__file__).resolve().parent)
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)
import eval_common as ec  # noqa: E402
import score as sc  # noqa: E402


def _candidate_scoped_ids(cand: dict[str, Any]) -> list[str]:
    out: list[str] = []
    lei = str(cand.get("lei") or "").strip()
    if lei:
        out.append(sc.norm_scoped_id(f"LEI:{lei}"))
    reg = str(cand.get("registry") or "").strip()
    num = str(cand.get("registry_number") or "").strip()
    if reg and num:
        out.append(sc.norm_scoped_id(f"{reg}:{num}"))
    cik = str(cand.get("cik") or "").strip()
    if cik:
        out.append(sc.norm_scoped_id(f"CIK:{cik}"))
    return out


def _canonical_entity_key(
    cand: dict[str, Any],
    equiv: dict[str, set[str]],
) -> str:
    """Consolidate aliases for the same entity ONLY through documented identifiers/equivalences."""
    ids = _candidate_scoped_ids(cand)
    if not ids:
        return str(cand.get("candidate_id") or "")
    expanded: set[str] = set()
    for cid in ids:
        expanded.add(cid)
        expanded |= equiv.get(cid, set())
    return sorted(expanded)[0]


def _load_jsonl_records(path: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    records, _statuses, malformed = _load_jsonl_records_with_status(path)
    return records, malformed


def _load_jsonl_records_with_status(
    path: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], list[str]]:
    records: dict[str, dict[str, Any]] = {}
    statuses: dict[str, str] = {}
    malformed: list[str] = []
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as e:
                malformed.append(f"line {line_no}: invalid JSON ({e})")
                continue
            if not isinstance(obj, dict):
                malformed.append(f"line {line_no}: JSON line is not an object")
                continue
            rk = obj.get("row_key")
            raw_rid = obj.get("row_id")
            if isinstance(rk, str) and rk.strip():
                try:
                    cid = sc.decode_row_key(rk)
                except ValueError as e:
                    malformed.append(f"line {line_no}: {e}")
                    continue
            elif isinstance(raw_rid, str) and raw_rid:
                cid = raw_rid
            else:
                malformed.append(f"line {line_no}: missing row_key/row_id")
                continue
            row_status = str(obj.get("status") or "done").strip().lower()
            statuses[cid] = row_status
            rec = obj.get("record")
            if row_status in sc.INCOMPLETE_STATES:
                if rec is not None:
                    malformed.append(
                        f"line {line_no}: non-done ({row_status}) envelope contains a populated 'record' object"
                    )
                continue
            if not isinstance(rec, dict):
                malformed.append(f"line {line_no}: missing record object")
                continue
            records[cid] = rec
    return records, statuses, malformed


def _rate(num: int, den: int) -> float | None:
    if den == 0:
        return None
    return round(num / den, 6)


def analyze_rankings(
    labels: list[dict[str, str]],
    records: dict[str, dict[str, Any]],
    equiv: dict[str, set[str]] | None = None,
    malformed_lines: list[str] | None = None,
    manifest_integrity_ok: bool | None = None,
    row_statuses: dict[str, str] | None = None,
    run_status: str | None = None,
) -> dict[str, Any]:
    equiv_map = equiv or {}
    statuses_map = row_statuses or {}
    checked = [r for r in labels if (r.get("status") or "").strip().lower() == "checked"]

    overall: Counter[str] = Counter(
        {
            "total_checked": 0,
            "missing_evidence_record": 0,
            "pending_rows": 0,
            "deferred_rows": 0,
            "incomplete_rows": 0,
            "resolvable_total": 0,
            "retrieved": 0,
            "retrieval_failures": 0,
            "unique_rank1": 0,
            "tied_with_expected_at_top": 0,
            "tied_leaders": 0,
            "top3": 0,
            "ranking_errors": 0,
            "correct_rank1_withheld": 0,
            "auto_accepted": 0,
            "auto_correct": 0,
            "auto_incorrect": 0,
            "abstained": 0,
            "manual_selected": 0,
        }
    )
    cand_count_dist: Counter[str] = Counter()
    acceptance_rules: Counter[str] = Counter()
    margins: list[int] = []
    by_class: dict[str, Counter[str]] = defaultdict(Counter)
    case_details: list[dict[str, Any]] = []

    for row in checked:
        cid = row["case_id"].strip()
        disp = row["disposition"].strip().lower()
        exp_id = sc.norm_scoped_id(row.get("expected_scoped_id"))
        icls = (row.get("input_class") or "unspecified").strip().lower()
        accepted_exp = equiv_map.get(exp_id, {exp_id}) if exp_id else set()

        overall["total_checked"] += 1
        by_class[icls]["total"] += 1

        row_status = statuses_map.get(cid, "done")
        rec = records.get(cid)
        if row_status in sc.INCOMPLETE_STATES:
            overall["incomplete_rows"] += 1
            if row_status == "pending":
                overall["pending_rows"] += 1
            else:
                overall["deferred_rows"] += 1
            if disp == "resolvable":
                overall["resolvable_total"] += 1
                by_class[icls]["resolvable_total"] += 1
            by_class[icls][f"incomplete_{row_status}"] += 1
            case_details.append({"case_id": cid, "disposition": disp, "input_class": icls, "status": f"incomplete_{row_status}"})
            continue
        if rec is None:
            overall["missing_evidence_record"] += 1
            by_class[icls]["missing_evidence"] += 1
            case_details.append({"case_id": cid, "disposition": disp, "input_class": icls, "status": "missing_evidence"})
            continue

        state = str(rec.get("identity_state") or "").strip().lower()
        rule = str(rec.get("acceptance_rule") or "unspecified")
        acceptance_rules[rule] += 1

        raw_cands = rec.get("candidates") or []
        # Deduplicate aliases ONLY via documented identifiers/equivalences, keeping highest score & first position.
        seen_ent: dict[str, dict[str, Any]] = {}
        dedup_cands: list[dict[str, Any]] = []
        for c in raw_cands:
            ek = _canonical_entity_key(c, equiv_map)
            c_ids = set(_candidate_scoped_ids(c))
            expanded_ids = set(c_ids)
            for x in c_ids:
                expanded_ids |= equiv_map.get(x, set())
            entry = {
                "entity_key": ek,
                "score": int(c.get("score") or 0),
                "scoped_ids": sorted(expanded_ids),
                "candidate_id": c.get("candidate_id"),
                "display_name": c.get("display_name"),
            }
            if ek not in seen_ent:
                seen_ent[ek] = entry
                dedup_cands.append(entry)
            else:
                if entry["score"] > seen_ent[ek]["score"]:
                    seen_ent[ek]["score"] = entry["score"]
                seen_ent[ek]["scoped_ids"] = sorted(
                    set(seen_ent[ek]["scoped_ids"]) | expanded_ids
                )

        dedup_cands.sort(key=lambda x: (-x["score"], x["entity_key"]))
        n_cands = len(dedup_cands)
        cand_count_dist[str(n_cands) if n_cands <= 5 else "6+"] += 1

        top_score = dedup_cands[0]["score"] if dedup_cands else None
        runner_score = dedup_cands[1]["score"] if len(dedup_cands) >= 2 else None
        margin = (top_score - runner_score) if (top_score is not None and runner_score is not None) else None
        if margin is not None:
            margins.append(margin)
        tied_leader = (
            top_score is not None and runner_score is not None and top_score == runner_score
        )
        if tied_leader:
            overall["tied_leaders"] += 1
            by_class[icls]["tied_leaders"] += 1

        if state in sc.AUTO_ACCEPT_STATES:
            overall["auto_accepted"] += 1
            by_class[icls]["auto_accepted"] += 1
            fields = rec.get("fields") or {}
            pred_ids: list[str] = []
            if (fields.get("lei") or {}).get("value"):
                pred_ids.append(sc.norm_scoped_id(f"LEI:{fields['lei']['value']}"))
            if (fields.get("registry_id") or {}).get("value"):
                pred_ids.append(sc.norm_scoped_id(str(fields["registry_id"]["value"])))
            if (fields.get("cik") or {}).get("value"):
                pred_ids.append(sc.norm_scoped_id(f"CIK:{fields['cik']['value']}"))
            if disp == "resolvable" and ec.evaluate_accepted_prediction_ids(exp_id, pred_ids, equiv_map)["accepted_correct"]:
                overall["auto_correct"] += 1
                by_class[icls]["auto_correct"] += 1
            else:
                overall["auto_incorrect"] += 1
                by_class[icls]["auto_incorrect"] += 1
        elif state in sc.ABSTAIN_STATES:
            overall["abstained"] += 1
            by_class[icls]["abstained"] += 1
        elif state in sc.MANUAL_STATES:
            overall["manual_selected"] += 1
            by_class[icls]["manual_selected"] += 1

        if disp != "resolvable":
            case_details.append(
                {
                    "case_id": cid,
                    "disposition": disp,
                    "input_class": icls,
                    "identity_state": state,
                    "acceptance_rule": rule,
                    "candidate_count": n_cands,
                    "tied_leader": tied_leader,
                    "margin": margin,
                }
            )
            continue

        overall["resolvable_total"] += 1
        by_class[icls]["resolvable_total"] += 1
        match_idx = None
        for i, entry in enumerate(dedup_cands):
            if set(entry["scoped_ids"]) & accepted_exp:
                match_idx = i
                break

        if match_idx is None:
            overall["retrieval_failures"] += 1
            by_class[icls]["retrieval_failures"] += 1
            diag = "retrieval_failure"
        else:
            overall["retrieved"] += 1
            by_class[icls]["retrieved"] += 1
            if match_idx < 3:
                overall["top3"] += 1
                by_class[icls]["top3"] += 1
            if match_idx == 0 and not tied_leader:
                overall["unique_rank1"] += 1
                by_class[icls]["unique_rank1"] += 1
                if state in sc.ABSTAIN_STATES:
                    overall["correct_rank1_withheld"] += 1
                    by_class[icls]["correct_rank1_withheld"] += 1
                    diag = "correct_rank1_withheld_for_lack_of_proof"
                elif state in sc.AUTO_ACCEPT_STATES:
                    diag = "verified_rank1"
                else:
                    diag = "rank1_manual_or_other"
            elif match_idx == 0 and tied_leader:
                # Never call a tied first place a unique win!
                overall["tied_with_expected_at_top"] += 1
                by_class[icls]["tied_with_expected_at_top"] += 1
                diag = "tied_leader_not_unique_win"
            else:
                overall["ranking_errors"] += 1
                by_class[icls]["ranking_errors"] += 1
                diag = f"ranking_error_rank_{match_idx + 1}"

        case_details.append(
            {
                "case_id": cid,
                "disposition": disp,
                "input_class": icls,
                "identity_state": state,
                "acceptance_rule": rule,
                "expected_scoped_id": exp_id,
                "candidate_count": n_cands,
                "expected_rank": (match_idx + 1) if match_idx is not None else None,
                "tied_leader": tied_leader,
                "top_score": top_score,
                "margin": margin,
                "diagnosis": diag,
            }
        )

    res_n = overall["resolvable_total"]
    class_summary: dict[str, Any] = {}
    for cls, ctr in sorted(by_class.items()):
        rn = ctr["resolvable_total"]
        class_summary[cls] = {
            **dict(ctr),
            "recall": _rate(ctr["retrieved"], rn),
            "unique_rank1_rate": _rate(ctr["unique_rank1"], rn),
            "top3_rate": _rate(ctr["top3"], rn),
            "auto_accept_rate": _rate(ctr["auto_accepted"], ctr["total"]),
        }

    complete = (
        overall["incomplete_rows"] == 0
        and overall["missing_evidence_record"] == 0
        and (run_status is None or str(run_status).lower() == "completed")
    )
    return {
        "manifest_integrity_ok": manifest_integrity_ok,
        "run_status": run_status,
        "complete": complete,
        "malformed_evidence_lines": len(malformed_lines or []),
        "counts": dict(overall),
        "metrics": {
            "retrieval_recall": _rate(overall["retrieved"], res_n),
            "unique_rank1_rate": _rate(overall["unique_rank1"], res_n),
            "top3_rate": _rate(overall["top3"], res_n),
            "auto_accept_rate": _rate(overall["auto_accepted"], overall["total_checked"]),
            "correct_auto_coverage": _rate(overall["auto_correct"], res_n),
            "incorrect_auto_accepts": overall["auto_incorrect"],
            "abstain_rate": _rate(overall["abstained"], overall["total_checked"]),
            "median_margin": (sorted(margins)[len(margins) // 2] if margins else None),
            "mean_margin": (round(sum(margins) / len(margins), 2) if margins else None),
        },
        "candidate_count_distribution": dict(sorted(cand_count_dist.items())),
        "acceptance_rules": dict(sorted(acceptance_rules.items())),
        "by_input_class": class_summary,
        "cases": case_details,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline candidate-ranking diagnostic from persisted evidence JSONL.")
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--evidence-jsonl", type=Path, default=None)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--equivalences", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    if args.evidence_jsonl is None and args.manifest is None:
        print("error: provide --evidence-jsonl and/or --manifest", file=sys.stderr)
        return 3

    try:
        labels, label_errs = sc.load_labels(args.labels)
        if label_errs:
            print(json.dumps({"error": "invalid labels", "details": label_errs}, indent=2), file=sys.stderr)
            return 3
        equiv = sc.load_equivalences(args.equivalences) if args.equivalences else {}
        ev_path = args.evidence_jsonl
        integ_ok: bool | None = None
        run_status: str | None = None
        if args.manifest is not None:
            man = sc.load_manifest(args.manifest)
            run_status = man.get("run_status")
            rel = (man.get("files") or {}).get("evidence_jsonl", {}).get("path")
            if ev_path is None:
                if not rel:
                    raise ValueError("manifest missing files.evidence_jsonl.path")
                ev_path = sc.safe_manifest_child(args.manifest, rel)
            errs = sc._verify_manifest_file_sha(args.manifest, man, "evidence_jsonl", ev_path)
            integ_ok = len(errs) == 0
        assert ev_path is not None
        records, statuses, malf = _load_jsonl_records_with_status(ev_path)
    except (ValueError, OSError) as e:
        print(json.dumps({"error": str(e)}, indent=2), file=sys.stderr)
        return 3

    rep = analyze_rankings(labels, records, equiv, malf, integ_ok, statuses, run_status)
    text = json.dumps(rep, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if integ_ok is False or malf:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
