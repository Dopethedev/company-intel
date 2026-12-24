#!/usr/bin/env python3
"""Offline, read-only v1.0.0 evaluation evidence inventory & prospective overlap checker.

Derives all historical counts, overlaps, exclusions, conflict status, jurisdiction/domain
coverage, and SHA-256 input fingerprints directly from disk using shared validation logic.
Zero SQLite access, zero network calls, zero private absolute paths or raw evidence text
in default output.

Exit codes (new report semantics for readiness.py only):
  0  Valid inventory report (default mode succeeds even when below v1.0.0 targets)
  2  Valid inputs under --strict, but evidence inventory is insufficient for v1.0.0 release
  3  Malformed inputs (missing/unreadable/corrupt files, manifest mismatch, or invalid ledger)
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

import eval_common as ec  # noqa: E402
import validate as val_mod  # noqa: E402


def _read_csv_rows(path: Path, role: str, errors: list[str]) -> tuple[list[str], list[dict[str, str]]]:
    if not path.exists():
        errors.append(f"missing {role} file: '{path.name}'")
        return [], []
    if path.is_dir():
        errors.append(f"{role} path is a directory: '{path.name}'")
        return [], []
    try:
        with path.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            headers = list(reader.fieldnames or [])
            rows = [dict(r) for r in reader]
            return headers, rows
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        errors.append(f"unreadable {role} file '{path.name}': {e}")
        return [], []


def _read_json_dict(path: Path, label: str, errors: list[str]) -> dict[str, Any] | None:
    if not path.exists():
        errors.append(f"missing {label}: '{path.name}'")
        return None
    if path.is_dir():
        errors.append(f"{label} is a directory: '{path.name}'")
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        errors.append(f"malformed {label} '{path.name}': {e}")
        return None
    if not isinstance(obj, dict):
        errors.append(f"malformed {label} '{path.name}': top-level JSON must be an object")
        return None
    return obj


def _safe_fingerprint(path: Path | None, display_label: str) -> dict[str, Any]:
    if path is None:
        return {"file": display_label, "present": False, "sha256": None, "bytes": None}
    if not path.exists() or path.is_dir():
        return {"file": display_label, "present": False, "sha256": None, "bytes": None}
    try:
        sha = ec.sha256_file(path)
        size = path.stat().st_size
        return {"file": display_label, "present": True, "sha256": sha, "bytes": size}
    except OSError:
        return {"file": display_label, "present": False, "sha256": None, "bytes": None}


def _load_cohort(
    cohort_id: str,
    display_prefix: str,
    labels_path: Path,
    queries_path: Path | None,
    evidence_path: Path | None,
    equivalences_path: Path | None,
    manifest_path: Path | None,
    history_path: Path | None = None,
    historical_run_manifest_path: Path | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    inspected_cases: set[str] = set()
    history_meta: dict[str, Any] = {
        "history_present": False,
        "development_inspected_cases": [],
        "historical_predictions_retained": None,
        "historical_run_note": None,
    }
    if history_path is not None and history_path.exists():
        hobj = _read_json_dict(history_path, f"{cohort_id} history.json", errors)
        if hobj is not None:
            history_meta["history_present"] = True
            ic = sorted({str(c).strip() for c in (hobj.get("development_inspected_cases") or []) if str(c).strip()})
            inspected_cases |= set(ic)
            history_meta["development_inspected_cases"] = ic
            runs = hobj.get("runs") or []
            if isinstance(runs, list) and runs:
                retained_vals = [
                    r.get("original_predictions_retained")
                    for r in runs
                    if isinstance(r, dict) and "original_predictions_retained" in r
                ]
                if retained_vals:
                    history_meta["historical_predictions_retained"] = all(bool(x) for x in retained_vals)
                if history_meta["historical_predictions_retained"] is False:
                    history_meta["historical_run_note"] = (
                        "Historical predictions were not retained; prior accuracy metrics are unavailable "
                        "(not measured zero) and cannot be pooled with a fresh release run."
                    )

    if historical_run_manifest_path is not None and historical_run_manifest_path.exists():
        rm = _read_json_dict(historical_run_manifest_path, f"{cohort_id} historical run manifest", errors)
        if rm is not None:
            has_input_sha = bool(ec.valid_hex64(rm.get("input_sha256")))
            has_env = bool(rm.get("envelope_version"))
            history_meta["historical_predictions_retained"] = True
            history_meta["historical_run_id"] = rm.get("run_id")
            history_meta["historical_run_has_input_sha256"] = has_input_sha
            history_meta["historical_run_has_envelope_version"] = has_env
            history_meta["historical_run_note"] = (
                "Saved historical run predates the current release candidate binary"
                + (" and lacks input_sha256 freeze binding" if not has_input_sha else "")
                + "; historical trace only, never pooled or used to certify a release."
            )

    val_rep = val_mod.validate_evaluation_set(
        labels_path=labels_path,
        evidence_path=evidence_path,
        queries_path=queries_path,
        manifest_path=manifest_path,
        equivalences_path=equivalences_path,
        extra_inspected_cases=inspected_cases,
    )
    if not val_rep["ok"]:
        errors.extend([f"{cohort_id}: {e}" for e in val_rep["errors"]])
    warnings.extend([f"{cohort_id}: {w}" for w in val_rep["warnings"]])

    _lh, label_rows = _read_csv_rows(labels_path, f"{cohort_id} labels.csv", errors)
    q_headers, query_rows = (
        _read_csv_rows(queries_path, f"{cohort_id} queries.csv", errors)
        if queries_path is not None
        else ([], [])
    )
    _eh, ev_rows = (
        _read_csv_rows(evidence_path, f"{cohort_id} evidence.csv", errors)
        if evidence_path is not None
        else ([], [])
    )

    ev_by_case: dict[str, list[dict[str, str]]] = defaultdict(list)
    for er in ev_rows:
        cid = (er.get("case_id") or "").strip()
        if cid:
            ev_by_case[cid].append(er)

    q_by_case: dict[str, dict[str, str]] = {}
    for qr in query_rows:
        cid = (qr.get("case_id") or "").strip()
        if cid:
            q_by_case[cid] = qr

    fingerprints: dict[str, Any] = {
        "labels": _safe_fingerprint(labels_path, f"{display_prefix}/labels.csv"),
        "queries": _safe_fingerprint(queries_path, f"{display_prefix}/queries.csv"),
        "evidence": _safe_fingerprint(evidence_path, f"{display_prefix}/evidence.csv"),
        "equivalences": _safe_fingerprint(equivalences_path, f"{display_prefix}/equivalences.csv"),
        "manifest": _safe_fingerprint(manifest_path, f"{display_prefix}/manifest.json"),
    }
    if history_path is not None and history_path.exists():
        fingerprints["history"] = _safe_fingerprint(history_path, f"{display_prefix}/runs/history.json")
    if historical_run_manifest_path is not None and historical_run_manifest_path.exists():
        fingerprints["historical_run_manifest"] = _safe_fingerprint(
            historical_run_manifest_path, f"{display_prefix}/runs/run_01/pred.manifest.json"
        )

    return {
        "cohort_id": cohort_id,
        "display_prefix": display_prefix,
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "validation": val_rep,
        "label_rows": label_rows,
        "query_headers": q_headers,
        "q_by_case": q_by_case,
        "ev_by_case": ev_by_case,
        "equivalences_path": equivalences_path,
        "inspected_cases": inspected_cases,
        "history": history_meta,
        "fingerprints": fingerprints,
    }


def _extract_case_jurisdictions(
    cid: str,
    q_row: dict[str, str] | None,
    ev_rows: list[dict[str, str]],
) -> set[str]:
    found: set[str] = set()
    for er in ev_rows:
        j = (er.get("jurisdiction") or "").strip().upper()
        if j:
            found.add(j)
    if not found and q_row is not None:
        c = (q_row.get("country") or "").strip().upper()
        if c:
            found.add(c)
    return found


def _case_is_domain_bearing(
    row: dict[str, str],
    q_row: dict[str, str] | None,
    queries_available: bool,
) -> bool | None:
    if not queries_available:
        return None
    icls = (row.get("input_class") or "").strip().lower()
    if icls in ec.DOMAIN_INPUT_CLASSES:
        return True
    if q_row is not None:
        for col in ("domain", "website", "url"):
            if (q_row.get(col) or "").strip():
                return True
    return False


def _summarize_cohort(
    cohort: dict[str, Any],
    combined_equiv: dict[str, set[str]],
    extra_exposed_families: set[str] | None = None,
    extra_exposed_ids: set[str] | None = None,
) -> dict[str, Any]:
    elig = ec.compute_checked_eligibility(
        label_rows=cohort["label_rows"],
        ev_by_case=cohort["ev_by_case"],
        equiv_map=combined_equiv,
        inspected_cases=cohort["inspected_cases"],
        extra_exposed_families=extra_exposed_families,
        extra_exposed_ids=extra_exposed_ids,
    )
    queries_avail = bool(cohort["query_headers"])

    entity_jurisdictions: dict[str, set[str]] = defaultdict(set)
    domain_bearing_rows: int | None = 0 if queries_avail else None
    input_classes: Counter[str] = Counter()

    for row in elig["eligible_case_rows"]:
        cid = (row.get("case_id") or "").strip()
        disp = (row.get("disposition") or "").strip().lower()
        icls = (row.get("input_class") or "unspecified").strip().lower()
        input_classes[icls] += 1
        q_row = cohort["q_by_case"].get(cid)
        ev_rows = cohort["ev_by_case"].get(cid, [])

        dom = _case_is_domain_bearing(row, q_row, queries_avail)
        if dom is True and domain_bearing_rows is not None:
            domain_bearing_rows += 1

        if disp == "resolvable":
            exp_id = ec.norm_scoped_id(row.get("expected_scoped_id"))
            if exp_id and ec.is_valid_scoped_id(exp_id):
                canon = ec.canonical_entity_id(exp_id, combined_equiv)
                entity_jurisdictions[canon] |= _extract_case_jurisdictions(cid, q_row, ev_rows)

    jur_counts: Counter[str] = Counter()
    unknown_jur_entities = 0
    for canon in elig["eligible_distinct_resolvable_entities"]:
        js = entity_jurisdictions.get(canon) or set()
        if not js:
            unknown_jur_entities += 1
        else:
            for j in sorted(js):
                jur_counts[j] += 1

    non_uk_entities: int | None
    if unknown_jur_entities == len(elig["eligible_distinct_resolvable_entities"]) and unknown_jur_entities > 0:
        non_uk_entities = None
    else:
        non_uk_entities = sum(
            1
            for canon in elig["eligible_distinct_resolvable_entities"]
            if (entity_jurisdictions.get(canon) or set()) and not (entity_jurisdictions.get(canon) <= {"GB", "UK"})
        )

    total_labels = len(cohort["label_rows"])
    provisional_or_disputed = sum(
        1 for r in cohort["label_rows"] if (r.get("status") or "").strip().lower() != "checked"
    )

    return {
        "cohort_id": cohort["cohort_id"],
        "valid": cohort["ok"],
        "counts": {
            "total_labels": total_labels,
            "provisional_or_disputed": provisional_or_disputed,
            "checked_resolvable_before_exclusions": elig["checked_resolvable_rows"],
            "checked_distinct_resolvable_entities_before_exclusions": len(
                elig["checked_distinct_resolvable_entities"]
            ),
            "checked_non_resolvable_before_exclusions": elig["checked_non_resolvable_rows"],
            "eligible_resolvable_rows": elig["eligible_resolvable_rows"],
            "distinct_eligible_resolvable_entities": len(elig["eligible_distinct_resolvable_entities"]),
            "distinct_eligible_resolvable_families": len(elig["eligible_resolvable_families"]),
            "distinct_eligible_corporate_families": len(elig["eligible_all_families"]),
            "eligible_non_resolvable_rows": elig["eligible_non_resolvable_rows"],
            "eligible_ambiguous_rows": elig["eligible_ambiguous_rows"],
            "eligible_conflict_rows": elig["eligible_conflict_rows"],
            "eligible_out_of_scope_rows": elig["eligible_out_of_scope_rows"],
            "contaminated_checked_cases": len(elig["contaminated_checked_cases"]),
            "exposed_development_families": len(elig["exposed_development_families"]),
            "domain_bearing_eligible_rows": domain_bearing_rows,
            "unknown_jurisdiction_resolvable_entities": unknown_jur_entities,
            "non_uk_distinct_resolvable_entities": non_uk_entities,
        },
        "conflict_suite_status": (
            "untested" if elig["eligible_conflict_rows"] == 0 else "present_unscored"
        ),
        "domain_validation_status": (
            "unknown"
            if domain_bearing_rows is None
            else ("measured_zero_absent" if domain_bearing_rows == 0 else "present")
        ),
        "jurisdictions_by_distinct_resolvable_entity": dict(sorted(jur_counts.items())),
        "input_classes_eligible": dict(sorted(input_classes.items())),
        "exclusions": {
            "development_inspected_cases": sorted(cohort["inspected_cases"]),
            "exposed_development_families": elig["exposed_development_families"],
            "contaminated_checked_cases": elig["contaminated_checked_cases"],
            "contamination_details": elig["contamination_details"],
        },
        "questionable_joins": elig["questionable_joins"],
        "history": cohort["history"],
        "fingerprints": cohort["fingerprints"],
        "_elig": elig,
        "_entity_jurisdictions": entity_jurisdictions,
    }


def build_inventory_report(
    eval_dir: Path | None = None,
    prospective_dir: Path | None = None,
    prospective_labels: Path | None = None,
    prospective_queries: Path | None = None,
    prospective_evidence: Path | None = None,
    prospective_equivalences: Path | None = None,
    prospective_manifest: Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Build the complete read-only inventory report.

    Returns (report_dict, status_code_if_strict_or_malformed):
      malformed -> 3
      valid -> 0 (caller maps to 2 under --strict when insufficient)
    """
    base = (eval_dir or _EVAL_DIR).resolve()
    v1_dir = base
    v2_dir = base / "v2_prospective"

    v1_cohort = _load_cohort(
        cohort_id="v1_frozen",
        display_prefix="evaluation",
        labels_path=v1_dir / "labels.csv",
        queries_path=v1_dir / "queries.csv",
        evidence_path=v1_dir / "evidence.csv",
        equivalences_path=(v1_dir / "equivalences.csv") if (v1_dir / "equivalences.csv").exists() else None,
        manifest_path=v1_dir / "manifest.json",
        history_path=(v1_dir / "runs" / "history.json") if (v1_dir / "runs" / "history.json").exists() else None,
    )
    v2_cohort = _load_cohort(
        cohort_id="v2_prospective",
        display_prefix="evaluation/v2_prospective",
        labels_path=v2_dir / "labels.csv",
        queries_path=v2_dir / "queries.csv",
        evidence_path=v2_dir / "evidence.csv",
        equivalences_path=(v2_dir / "equivalences.csv") if (v2_dir / "equivalences.csv").exists() else None,
        manifest_path=v2_dir / "manifest.json",
        historical_run_manifest_path=(
            (v2_dir / "runs" / "run_01" / "pred.manifest.json")
            if (v2_dir / "runs" / "run_01" / "pred.manifest.json").exists()
            else None
        ),
    )

    cohorts = [v1_cohort, v2_cohort]
    prospective_cohort: dict[str, Any] | None = None

    has_prospective = any(
        x is not None
        for x in (
            prospective_dir,
            prospective_labels,
            prospective_queries,
            prospective_evidence,
            prospective_equivalences,
            prospective_manifest,
        )
    )
    if has_prospective:
        p_dir = prospective_dir.resolve() if prospective_dir is not None else None
        p_lbl = prospective_labels or (p_dir / "labels.csv" if p_dir else None)
        p_q = prospective_queries or (p_dir / "queries.csv" if p_dir else None)
        p_ev = prospective_evidence or (p_dir / "evidence.csv" if p_dir else None)
        if prospective_equivalences is not None:
            p_eq = prospective_equivalences
        elif p_dir is not None and (p_dir / "equivalences.csv").exists():
            p_eq = p_dir / "equivalences.csv"
        else:
            p_eq = None
        if prospective_manifest is not None:
            p_man = prospective_manifest
        elif p_dir is not None and (p_dir / "manifest.json").exists():
            p_man = p_dir / "manifest.json"
        else:
            p_man = None

        if p_lbl is None:
            return {
                "ok": False,
                "malformed_inputs": True,
                "errors": ["prospective cohort check requires --prospective-dir or --prospective-labels"],
            }, 3

        prospective_cohort = _load_cohort(
            cohort_id="prospective_candidate",
            display_prefix="prospective",
            labels_path=p_lbl,
            queries_path=p_q,
            evidence_path=p_ev,
            equivalences_path=p_eq,
            manifest_path=p_man,
        )

    all_errors: list[str] = []
    all_warnings: list[str] = []
    for c in cohorts:
        all_errors.extend(c["errors"])
        all_warnings.extend(c["warnings"])
    if prospective_cohort is not None:
        all_errors.extend(prospective_cohort["errors"])
        all_warnings.extend(prospective_cohort["warnings"])

    # Build ONE combined cross-file transitive equivalence graph across all historical cohorts
    # (and prospective cohort when supplied) so transitive aliases across files are always caught!
    eq_paths_hist = [c["equivalences_path"] for c in cohorts if c["equivalences_path"] is not None and c["equivalences_path"].exists()]
    eq_errors: list[str] = []
    eq_warnings: list[str] = []
    hist_equiv, hist_eq_stats = ec.load_equivalences_files(eq_paths_hist, errors=eq_errors, warnings=eq_warnings)
    all_errors.extend(eq_errors)
    all_warnings.extend(eq_warnings)

    if prospective_cohort is not None and prospective_cohort["equivalences_path"] is not None and prospective_cohort["equivalences_path"].exists():
        eq_paths_all = eq_paths_hist + [prospective_cohort["equivalences_path"]]
        full_equiv, _full_eq_stats = ec.load_equivalences_files(eq_paths_all, errors=eq_errors, warnings=eq_warnings)
    else:
        full_equiv = hist_equiv

    # Summarize v1 first to collect development-inspected families/IDs, then apply to v2 as well.
    v1_sum = _summarize_cohort(v1_cohort, hist_equiv)
    prior_dev_families = set(v1_sum["exclusions"]["exposed_development_families"])
    prior_dev_ids = set(v1_sum["_elig"]["expanded_inspected_ids"])
    v2_sum = _summarize_cohort(
        v2_cohort,
        hist_equiv,
        extra_exposed_families=prior_dev_families,
        extra_exposed_ids=prior_dev_ids,
    )

    # Combine v1 + v2 with explicit cross-cohort overlap & raw case_id collision detection!
    hist_sums = [v1_sum, v2_sum]
    hist_cohorts = [v1_cohort, v2_cohort]

    seen_entities: dict[str, list[str]] = defaultdict(list)
    seen_families: dict[str, list[str]] = defaultdict(list)
    seen_case_ids: dict[str, list[str]] = defaultdict(list)
    combined_entity_jurisdictions: dict[str, set[str]] = defaultdict(set)

    combined_eligible_resolvable_rows = 0
    combined_eligible_ambiguous_rows = 0
    combined_eligible_conflict_rows = 0
    combined_eligible_out_of_scope_rows = 0
    combined_domain_rows: int | None = 0
    combined_eligible_resolvable_families: set[str] = set()
    combined_eligible_all_families: set[str] = set()

    entity_overlap_records: list[dict[str, Any]] = []
    family_overlap_records: list[dict[str, Any]] = []
    raw_case_id_collisions: list[dict[str, Any]] = []

    for c_sum, c_raw in zip(hist_sums, hist_cohorts):
        cid_name = c_sum["cohort_id"]
        elig = c_sum["_elig"]
        for row in c_raw["label_rows"]:
            rcid = (row.get("case_id") or "").strip()
            if rcid:
                seen_case_ids[rcid].append(cid_name)

        c_dom = c_sum["counts"]["domain_bearing_eligible_rows"]
        if c_dom is None:
            combined_domain_rows = None
        elif combined_domain_rows is not None:
            combined_domain_rows += c_dom

        for ent in elig["eligible_distinct_resolvable_entities"]:
            seen_entities[ent].append(cid_name)
            combined_entity_jurisdictions[ent] |= c_sum["_entity_jurisdictions"].get(ent, set())
        for fam in elig["eligible_resolvable_families"]:
            seen_families[fam].append(cid_name)
            combined_eligible_resolvable_families.add(fam)
        for fam in elig["eligible_all_families"]:
            combined_eligible_all_families.add(fam)

        combined_eligible_resolvable_rows += elig["eligible_resolvable_rows"]
        combined_eligible_ambiguous_rows += elig["eligible_ambiguous_rows"]
        combined_eligible_conflict_rows += elig["eligible_conflict_rows"]
        combined_eligible_out_of_scope_rows += elig["eligible_out_of_scope_rows"]

    for ent, cohort_list in sorted(seen_entities.items()):
        if len(cohort_list) > 1:
            entity_overlap_records.append(
                {
                    "canonical_entity_id": ent,
                    "cohorts": sorted(set(cohort_list)),
                    "reason": "same_canonical_entity_across_cohorts",
                }
            )
    for fam, cohort_list in sorted(seen_families.items()):
        if len(cohort_list) > 1:
            family_overlap_records.append(
                {
                    "corporate_family": fam,
                    "cohorts": sorted(set(cohort_list)),
                    "reason": "same_corporate_family_across_cohorts",
                }
            )
    for rcid, cohort_list in sorted(seen_case_ids.items()):
        if len(cohort_list) > 1:
            raw_case_id_collisions.append(
                {
                    "case_id": rcid,
                    "cohorts": sorted(set(cohort_list)),
                    "reason": "raw_case_id_reused_across_cohorts",
                }
            )

    combined_distinct_entities = sorted(seen_entities.keys())
    combined_non_resolvable = (
        combined_eligible_ambiguous_rows
        + combined_eligible_conflict_rows
        + combined_eligible_out_of_scope_rows
    )

    combined_jur_counts: Counter[str] = Counter()
    combined_unknown_jur = 0
    for ent in combined_distinct_entities:
        js = combined_entity_jurisdictions.get(ent) or set()
        if not js:
            combined_unknown_jur += 1
        else:
            for j in sorted(js):
                combined_jur_counts[j] += 1

    if combined_unknown_jur == len(combined_distinct_entities) and combined_unknown_jur > 0:
        combined_non_uk: int | None = None
    else:
        combined_non_uk = sum(
            1
            for ent in combined_distinct_entities
            if (combined_entity_jurisdictions.get(ent) or set())
            and not (combined_entity_jurisdictions.get(ent) <= {"GB", "UK"})
        )

    gap_resolvable = max(0, ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES - len(combined_distinct_entities))
    gap_non_resolvable = max(0, ec.V1_MIN_NON_RESOLVABLE_CASES - combined_non_resolvable)
    gap_conflicts = max(0, ec.V1_MIN_EXERCISED_CONFLICTS - combined_eligible_conflict_rows)

    international_gap = combined_non_uk is None or combined_non_uk == 0
    domain_gap = combined_domain_rows is None or combined_domain_rows == 0

    blockers: list[dict[str, Any]] = []
    if gap_resolvable > 0:
        blockers.append(
            {
                "priority": 1,
                "code": "insufficient_distinct_resolvable_entities",
                "message": (
                    f"Conditional inventory shortfall of at least {gap_resolvable} distinct eligible resolvable "
                    f"entities ({len(combined_distinct_entities)}/{ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES} across historical cohorts)."
                ),
            }
        )
    if gap_non_resolvable > 0:
        blockers.append(
            {
                "priority": 2,
                "code": "insufficient_non_resolvable_cases",
                "message": (
                    f"Conditional inventory shortfall of at least {gap_non_resolvable} checked eligible non-resolvable "
                    f"cases ({combined_non_resolvable}/{ec.V1_MIN_NON_RESOLVABLE_CASES}; currently {combined_eligible_ambiguous_rows} ambiguous, "
                    f"{combined_eligible_conflict_rows} conflict, {combined_eligible_out_of_scope_rows} out_of_scope)."
                ),
            }
        )
    if gap_conflicts > 0:
        blockers.append(
            {
                "priority": 3,
                "code": "conflict_suite_untested",
                "message": (
                    "Zero checked eligible conflict cases exist in historical inventory (conflict_suite_status='untested'). "
                    "At least 1 exercised checked conflict with 0 automatic merges is required as a technical minimum; "
                    "broad conflict coverage requires multiple organic conflict cases."
                ),
            }
        )
    if domain_gap:
        blockers.append(
            {
                "priority": 4,
                "code": "domain_validation_absent",
                "message": (
                    "Confirmed 0 domain-bearing eligible cases in historical inventory; collect real domain-bearing "
                    "cases with dated first-party legal notices."
                    if combined_domain_rows == 0
                    else "Domain-bearing validation coverage is unknown (queries unavailable)."
                ),
            }
        )
    if international_gap:
        blockers.append(
            {
                "priority": 5,
                "code": "international_coverage_gap",
                "message": (
                    f"International coverage gap: all {len(combined_distinct_entities)} distinct eligible resolvable "
                    "entities are UK (GB); 0 non-UK jurisdictions are represented in checked eligible inventory."
                ),
            }
        )
    blockers.append(
        {
            "priority": 6,
            "code": "no_fresh_candidate_release_run",
            "message": (
                "Historical inventory alone cannot certify a release. Historical v1 predictions are unavailable "
                "and v2 run_01 predates the current binary (without input_sha256 binding). A fresh prospective "
                "blind run against the release-candidate binary with full four-role --eval-manifest binding is required."
            ),
        }
    )

    # Optional pre-prediction prospective cohort check against all prior exposures!
    prospective_report: dict[str, Any] | None = None
    if prospective_cohort is not None:
        prior_all_entities = {ec.canonical_entity_id(e, full_equiv) for e in combined_distinct_entities}
        prior_all_families = set(combined_eligible_all_families) | prior_dev_families
        prior_all_ids = set(ec.expand_scoped_ids(prior_dev_ids, full_equiv))
        for c_raw in hist_cohorts:
            for row in c_raw["label_rows"]:
                eid = ec.norm_scoped_id(row.get("expected_scoped_id"))
                if eid:
                    prior_all_ids |= ec.expand_scoped_ids([eid], full_equiv)
                fam = ec.norm_family(row.get("corporate_family"))
                if fam and not ec.is_constructed_pair_family(fam):
                    prior_all_families.add(fam)
            for erows in c_raw["ev_by_case"].values():
                for er in erows:
                    sid = ec.norm_scoped_id(er.get("scoped_id"))
                    if sid:
                        prior_all_ids |= ec.expand_scoped_ids([sid], full_equiv)
                    lu = ec.extract_lei_from_url(er.get("source_url") or "")
                    if lu:
                        prior_all_ids |= ec.expand_scoped_ids([lu], full_equiv)

        p_sum = _summarize_cohort(prospective_cohort, full_equiv)
        p_elig = p_sum["_elig"]

        p_overlaps: list[dict[str, Any]] = []
        p_provisional_overlaps: list[dict[str, Any]] = []
        p_raw_cid_collisions: list[str] = []
        net_new_entities: set[str] = set()
        net_new_resolvable_rows = 0
        net_new_non_resolvable_rows = 0
        net_new_conflict_rows = 0
        net_new_ambiguous_rows = 0
        net_new_oos_rows = 0
        net_new_families: set[str] = set()

        prior_raw_case_ids = set(seen_case_ids.keys())

        for row in prospective_cohort["label_rows"]:
            if (row.get("status") or "").strip().lower() == "checked":
                continue
            cid = (row.get("case_id") or "").strip()
            fam = ec.norm_family(row.get("corporate_family"))
            exp_id = ec.norm_scoped_id(row.get("expected_scoped_id"))
            row_ids = ec.expand_scoped_ids(
                ([exp_id] if exp_id else [])
                + [ec.norm_scoped_id(er.get("scoped_id")) for er in prospective_cohort["ev_by_case"].get(cid, [])],
                full_equiv,
            )
            preasons: list[str] = []
            if fam and fam in prior_all_families:
                preasons.append(f"provisional_overlaps_prior_family:{fam}")
            if row_ids & prior_all_ids:
                preasons.append("provisional_overlaps_prior_scoped_id_or_alias")
            if preasons:
                p_provisional_overlaps.append({"case_id": cid, "corporate_family": fam, "reasons": preasons})

        for row in p_elig["eligible_case_rows"]:
            cid = (row.get("case_id") or "").strip()
            disp = (row.get("disposition") or "").strip().lower()
            fam = ec.norm_family(row.get("corporate_family"))
            exp_id = ec.norm_scoped_id(row.get("expected_scoped_id"))
            if cid in prior_raw_case_ids:
                p_raw_cid_collisions.append(cid)

            row_ids = ec.expand_scoped_ids(
                ([exp_id] if exp_id else [])
                + [ec.norm_scoped_id(er.get("scoped_id")) for er in prospective_cohort["ev_by_case"].get(cid, [])]
                + [ec.extract_lei_from_url(er.get("source_url") or "") for er in prospective_cohort["ev_by_case"].get(cid, [])],
                full_equiv,
            )
            canon = ec.canonical_entity_id(exp_id, full_equiv) if (exp_id and ec.is_valid_scoped_id(exp_id)) else ""

            reasons: list[str] = []
            if fam and fam in prior_dev_families:
                reasons.append(f"overlaps_development_inspected_family:{fam}")
            elif fam and fam in prior_all_families:
                reasons.append(f"overlaps_prior_cohort_family:{fam}")
            if row_ids & prior_dev_ids:
                reasons.append("overlaps_development_inspected_scoped_id_or_alias")
            elif (canon and canon in prior_all_entities) or (row_ids & prior_all_ids):
                reasons.append("overlaps_prior_cohort_entity_or_alias")

            if reasons:
                p_overlaps.append({"case_id": cid, "corporate_family": fam, "reasons": reasons})
                continue

            if fam:
                net_new_families.add(fam)
            if disp == "resolvable":
                net_new_resolvable_rows += 1
                if canon:
                    net_new_entities.add(canon)
            else:
                net_new_non_resolvable_rows += 1
                if disp == "conflict":
                    net_new_conflict_rows += 1
                elif disp == "ambiguous":
                    net_new_ambiguous_rows += 1
                elif disp == "out_of_scope":
                    net_new_oos_rows += 1

        prospective_report = {
            "cohort_id": "prospective_candidate",
            "valid": prospective_cohort["ok"],
            "counts": p_sum["counts"],
            "pre_prediction_overlap_check": {
                "clean_disjoint_from_prior_exposures": len(p_overlaps) == 0,
                "overlapping_case_count": len(p_overlaps),
                "overlapping_cases": p_overlaps,
                "provisional_overlapping_cases": p_provisional_overlaps,
                "raw_case_id_collisions_with_prior_cohorts": sorted(set(p_raw_cid_collisions)),
                "net_new_eligible_resolvable_rows": net_new_resolvable_rows,
                "net_new_distinct_resolvable_entities": len(net_new_entities),
                "net_new_distinct_corporate_families": len(net_new_families),
                "net_new_eligible_non_resolvable_rows": net_new_non_resolvable_rows,
                "net_new_eligible_ambiguous_rows": net_new_ambiguous_rows,
                "net_new_eligible_conflict_rows": net_new_conflict_rows,
                "net_new_eligible_out_of_scope_rows": net_new_oos_rows,
            },
            "projected_combined_with_historical_if_disjoint": {
                "distinct_eligible_resolvable_entities": len(combined_distinct_entities) + len(net_new_entities),
                "eligible_non_resolvable_rows": combined_non_resolvable + net_new_non_resolvable_rows,
                "eligible_conflict_rows": combined_eligible_conflict_rows + net_new_conflict_rows,
                "note": "Inventory projection only; never pool historical run scores with a prospective release run.",
            },
            "questionable_joins": p_sum["questionable_joins"],
            "fingerprints": p_sum["fingerprints"],
        }

    # Strip private helper keys from cohort summaries before output.
    clean_cohorts: dict[str, Any] = {}
    for c_sum in hist_sums:
        clean_cohorts[c_sum["cohort_id"]] = {
            k: v for k, v in c_sum.items() if not k.startswith("_")
        }

    malformed = len(all_errors) > 0
    inventory_meets_v1_targets = (
        not malformed
        and gap_resolvable == 0
        and gap_non_resolvable == 0
        and gap_conflicts == 0
        and not domain_gap
        and not international_gap
    )

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "ok": not malformed,
        "malformed_inputs": malformed,
        "inventory_meets_v1_targets": inventory_meets_v1_targets,
        "release_certified": False,
        "release_separation_note": (
            "This report measures offline frozen evidence inventory only. Inventory counts are strictly "
            "separate from fresh release-candidate accuracy scoring, never pool historical predictions, "
            "and cannot alone certify a v1.0.0 release."
        ),
        "digest_truth_note": ec.DIGEST_TRUTH_NOTE,
        "targets": {
            "distinct_eligible_resolvable_entities": ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES,
            "eligible_non_resolvable_cases": ec.V1_MIN_NON_RESOLVABLE_CASES,
            "checked_conflicts_minimum": ec.V1_MIN_EXERCISED_CONFLICTS,
            "auto_precision_min_exact": "100 * tp_auto >= 99 * all_auto_accepts",
            "resolvable_auto_coverage_min_exact": "5 * tp_auto >= 4 * gold_resolvable",
            "conflict_auto_merges_max": 0,
        },
        "cohorts": clean_cohorts,
        "combined_historical_inventory": {
            "disjoint_across_cohorts": len(entity_overlap_records) == 0 and len(family_overlap_records) == 0,
            "eligible_resolvable_rows": combined_eligible_resolvable_rows,
            "distinct_eligible_resolvable_entities": len(combined_distinct_entities),
            "distinct_eligible_resolvable_families": len(combined_eligible_resolvable_families),
            "distinct_eligible_corporate_families": len(combined_eligible_all_families),
            "eligible_non_resolvable_rows": combined_non_resolvable,
            "eligible_ambiguous_rows": combined_eligible_ambiguous_rows,
            "eligible_conflict_rows": combined_eligible_conflict_rows,
            "eligible_out_of_scope_rows": combined_eligible_out_of_scope_rows,
            "conflict_suite_status": (
                "untested" if combined_eligible_conflict_rows == 0 else "present_unscored"
            ),
            "domain_bearing_eligible_rows": combined_domain_rows,
            "domain_validation_status": (
                "unknown"
                if combined_domain_rows is None
                else ("measured_zero_absent" if combined_domain_rows == 0 else "present")
            ),
            "jurisdictions_by_distinct_resolvable_entity": dict(sorted(combined_jur_counts.items())),
            "unknown_jurisdiction_resolvable_entities": combined_unknown_jur,
            "non_uk_distinct_resolvable_entities": combined_non_uk,
            "international_coverage_gap": international_gap,
            "cross_cohort_overlaps": {
                "entity_overlaps": entity_overlap_records,
                "family_overlaps": family_overlap_records,
                "raw_case_id_collisions": raw_case_id_collisions,
            },
            "equivalence_graph_stats": {
                "valid_unique_links": hist_eq_stats["valid_unique_links"],
                "duplicate_links_skipped": hist_eq_stats["duplicate_links_skipped"],
                "equivalence_components": hist_eq_stats["equivalence_components"],
            },
        },
        "conditional_remaining_gap": {
            "basis": "Conditional on existing historical cohorts remaining disjoint and uncontaminated; separate from fresh candidate run requirement.",
            "min_additional_distinct_resolvable_entities": gap_resolvable,
            "min_additional_non_resolvable_cases": gap_non_resolvable,
            "min_additional_checked_conflicts_minimum": gap_conflicts,
            "domain_validation_needed": domain_gap,
            "international_jurisdictions_needed": international_gap,
        },
        "missing_evidence_priorities": blockers,
        "errors": all_errors,
        "warnings": all_warnings,
    }
    if prospective_report is not None:
        report["prospective_check"] = prospective_report

    return report, (3 if malformed else 0)


def format_human_summary(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("Company Intel | Offline Evaluation Evidence Inventory (Read-Only)")
    lines.append("=" * 66)
    if report.get("malformed_inputs"):
        lines.append("STATUS: MALFORMED INPUTS (exit 3)")
        for err in report.get("errors") or []:
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)

    comb = report["combined_historical_inventory"]
    gap = report["conditional_remaining_gap"]

    lines.append("Historical Cohorts (derived from disk; historical scores NOT pooled):")
    for cid, c in report["cohorts"].items():
        cnt = c["counts"]
        lines.append(
            f"  - {cid}: {cnt['total_labels']} labels "
            f"(checked resolvable before exclusions={cnt['checked_resolvable_before_exclusions']}, "
            f"excluded={cnt['contaminated_checked_cases']}) -> "
            f"eligible: {cnt['eligible_resolvable_rows']} resolvable rows / "
            f"{cnt['distinct_eligible_resolvable_entities']} distinct entities / "
            f"{cnt['eligible_non_resolvable_rows']} non-resolvable "
            f"(ambig={cnt['eligible_ambiguous_rows']}, conflict={cnt['eligible_conflict_rows']}, oos={cnt['eligible_out_of_scope_rows']})"
        )
        ex = c["exclusions"]
        if ex["development_inspected_cases"]:
            lines.append(
                f"      inspected={len(ex['development_inspected_cases'])} cases, "
                f"exposed_families={len(ex['exposed_development_families'])}, "
                f"excluded_checked={ex['contaminated_checked_cases']}"
            )
        if c["history"].get("historical_run_note"):
            lines.append(f"      history: {c['history']['historical_run_note']}")

    lines.append("")
    lines.append("Combined Historical Inventory (deduplicated):")
    lines.append(
        f"  Eligible resolvable : {comb['eligible_resolvable_rows']} rows | "
        f"{comb['distinct_eligible_resolvable_entities']}/150 distinct entities | "
        f"{comb['distinct_eligible_resolvable_families']} resolvable families"
    )
    lines.append(
        f"  Eligible non-res    : {comb['eligible_non_resolvable_rows']}/50 "
        f"(ambiguous={comb['eligible_ambiguous_rows']}, conflict={comb['eligible_conflict_rows']}, out_of_scope={comb['eligible_out_of_scope_rows']})"
    )
    lines.append(f"  Conflict suite      : {comb['conflict_suite_status']}")
    lines.append(
        f"  Domain-bearing rows : {comb['domain_bearing_eligible_rows']} ({comb['domain_validation_status']})"
    )
    lines.append(
        f"  Jurisdictions       : {comb['jurisdictions_by_distinct_resolvable_entity']} "
        f"(non-UK={comb['non_uk_distinct_resolvable_entities']}, international_gap={comb['international_coverage_gap']})"
    )
    lines.append(
        f"  Conditional gap     : >= {gap['min_additional_distinct_resolvable_entities']} distinct resolvable entities, "
        f">= {gap['min_additional_non_resolvable_cases']} non-resolvable cases, "
        f">= {gap['min_additional_checked_conflicts_minimum']} checked conflict (minimum)"
    )

    if "prospective_check" in report:
        pc = report["prospective_check"]
        ov = pc["pre_prediction_overlap_check"]
        proj = pc["projected_combined_with_historical_if_disjoint"]
        lines.append("")
        lines.append("Prospective Cohort Pre-Prediction Check:")
        lines.append(
            f"  Disjoint from prior : {ov['clean_disjoint_from_prior_exposures']} "
            f"(overlapping_cases={ov['overlapping_case_count']}, raw_case_id_collisions={len(ov['raw_case_id_collisions_with_prior_cohorts'])})"
        )
        lines.append(
            f"  Net new eligible    : {ov['net_new_distinct_resolvable_entities']} distinct resolvable entities "
            f"({ov['net_new_eligible_resolvable_rows']} rows), "
            f"{ov['net_new_eligible_non_resolvable_rows']} non-resolvable "
            f"(conflict={ov['net_new_eligible_conflict_rows']})"
        )
        lines.append(
            f"  Projected combined  : {proj['distinct_eligible_resolvable_entities']}/150 distinct entities, "
            f"{proj['eligible_non_resolvable_rows']}/50 non-resolvable, "
            f"{proj['eligible_conflict_rows']} conflict(s)"
        )

    lines.append("")
    lines.append("Prioritized Missing Evidence & Blockers:")
    for b in report["missing_evidence_priorities"]:
        lines.append(f"  {b['priority']}. [{b['code']}] {b['message']}")

    lines.append("")
    lines.append(f"Note: {report['release_separation_note']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only offline evidence inventory for Company Intel v1.0.0 evaluation readiness."
    )
    ap.add_argument(
        "--format",
        choices=("human", "json"),
        default="human",
        help="Output format (default: human)",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Exit 2 when inventory is valid but insufficient for v1.0.0 release evidence",
    )
    ap.add_argument(
        "--eval-dir",
        type=Path,
        default=None,
        help="Override base evaluation directory (defaults to directory containing readiness.py)",
    )
    ap.add_argument(
        "--prospective-dir",
        type=Path,
        default=None,
        help="Optional local prospective cohort directory to check against prior exposures before prediction",
    )
    ap.add_argument("--prospective-labels", type=Path, default=None)
    ap.add_argument("--prospective-queries", type=Path, default=None)
    ap.add_argument("--prospective-evidence", type=Path, default=None)
    ap.add_argument("--prospective-equivalences", type=Path, default=None)
    ap.add_argument("--prospective-manifest", type=Path, default=None)
    args = ap.parse_args(argv)

    report, status = build_inventory_report(
        eval_dir=args.eval_dir,
        prospective_dir=args.prospective_dir,
        prospective_labels=args.prospective_labels,
        prospective_queries=args.prospective_queries,
        prospective_evidence=args.prospective_evidence,
        prospective_equivalences=args.prospective_equivalences,
        prospective_manifest=args.prospective_manifest,
    )

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_human_summary(report))

    if status == 3 or report.get("malformed_inputs"):
        return 3
    if args.strict:
        if not report.get("inventory_meets_v1_targets"):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
