#!/usr/bin/env python3
"""Offline validator for independent held-out Company Intel evaluation sets.

Catches methodological leaks and integrity defects before scoring:
- Role-to-file binding: hashes the ACTUAL bytes of each CLI-supplied file against manifest.json
- Consistent case_id sets across labels.csv, queries.csv, and evidence.csv (unless subset_policy recorded)
- Duplicate headers, duplicate case_id values, and empty case_id values across all files
- Overlap with excluded pilot/demo/sample corporate families or scoped IDs (including transitive aliases)
- Cross-family exposure across constructed contradiction pairs and development-inspected cases
- Missing supporting public URLs and scoped_id disagreement (respecting transitive equivalences.csv)
- Label leakage in queries.csv
- Distinct eligible resolvable entity counting (using canonical scoped IDs + transitive equivalences)
- Explicit non-resolvable breakdown (ambiguous, conflict, out_of_scope) and questionable-join review flags
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

_EVAL_DIR = str(Path(__file__).resolve().parent)
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)

import eval_common as ec  # noqa: E402

KNOWN_DISPOSITIONS = ec.KNOWN_DISPOSITIONS
KNOWN_STATUSES = ec.KNOWN_STATUSES
KNOWN_INPUT_CLASSES = ec.KNOWN_INPUT_CLASSES
EXCLUDED_FAMILIES = ec.EXCLUDED_FAMILIES
EXCLUDED_SCOPED_IDS = ec.EXCLUDED_SCOPED_IDS
ROLE_DEFAULT_FILENAMES = ec.ROLE_DEFAULT_FILENAMES

sha256_file = ec.sha256_file
norm_id = ec.norm_scoped_id
norm_family = ec.norm_family
_is_http_url = ec.is_http_url
_check_dup_headers = ec.check_csv_headers
_infer_role_from_filename = ec.infer_role_from_filename


def _load_equivalences(path: Path, errors: list[str]) -> dict[str, set[str]]:
    comp, _stats = ec.load_equivalences_files([path], errors=errors)
    return comp


def validate_evaluation_set(
    labels_path: Path,
    evidence_path: Path | None = None,
    queries_path: Path | None = None,
    manifest_path: Path | None = None,
    equivalences_path: Path | list[Path] | None = None,
    subset_policy: str | None = None,
    extra_excluded_families: set[str] | None = None,
    extra_excluded_ids: set[str] | None = None,
    extra_inspected_cases: set[str] | None = None,
    extra_equivalences_paths: list[Path] | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    ex_fams = EXCLUDED_FAMILIES | {norm_family(x) for x in (extra_excluded_families or set()) if norm_family(x)}
    base_ex_ids = EXCLUDED_SCOPED_IDS | {norm_id(x) for x in (extra_excluded_ids or set()) if norm_id(x)}

    manifest_obj: dict[str, Any] | None = None
    if manifest_path is not None:
        if not manifest_path.exists():
            errors.append(f"manifest file not found: '{manifest_path.name}'")
        elif manifest_path.is_dir():
            errors.append(f"manifest path is a directory: '{manifest_path.name}'")
        else:
            try:
                loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    errors.append("invalid manifest.json: top-level JSON must be an object")
                else:
                    manifest_obj = loaded
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
                errors.append(f"invalid manifest.json: {e}")

    effective_subset_policy = subset_policy or (
        str(manifest_obj.get("subset_policy")) if manifest_obj and manifest_obj.get("subset_policy") else None
    )

    # Resolve primary and optional extra equivalences paths.
    equiv_paths: list[Path] = []
    primary_equiv_path: Path | None = None
    if isinstance(equivalences_path, list):
        equiv_paths.extend(equivalences_path)
        if equivalences_path:
            primary_equiv_path = equivalences_path[0]
    elif equivalences_path is not None:
        primary_equiv_path = equivalences_path
        equiv_paths.append(equivalences_path)
    elif manifest_obj is not None and manifest_path is not None:
        frozen_files = manifest_obj.get("frozen_files") or manifest_obj.get("files") or {}
        if isinstance(frozen_files, dict):
            for rel, meta in frozen_files.items():
                role = (meta.get("role") if isinstance(meta, dict) else None) or _infer_role_from_filename(rel)
                if role == "equivalences":
                    try:
                        cand = ec.safe_manifest_child(manifest_path, rel)
                    except ValueError as e:
                        errors.append(str(e))
                        break
                    if cand.exists():
                        primary_equiv_path = cand
                        equiv_paths.append(cand)
                    break

    if extra_equivalences_paths:
        for ep in extra_equivalences_paths:
            if ep not in equiv_paths:
                equiv_paths.append(ep)

    equiv_map: dict[str, set[str]] = {}
    equiv_stats: dict[str, Any] = {
        "valid_unique_links": 0,
        "duplicate_links_skipped": 0,
        "self_links_skipped": 0,
        "equivalence_components": 0,
        "same_scope_joins": [],
    }
    if equiv_paths:
        equiv_map, equiv_stats = ec.load_equivalences_files(
            equiv_paths, errors=errors, warnings=warnings
        )

    # Expand excluded pilot/demo IDs transitively through equivalences.
    ex_ids = ec.expand_scoped_ids(base_ex_ids, equiv_map)

    # Bind roles to the ACTUAL files being read and validate SHA-256 against manifest.json.
    actual_role_paths: dict[str, Path] = {"labels": labels_path}
    if evidence_path is not None:
        actual_role_paths["evidence"] = evidence_path
    if queries_path is not None:
        actual_role_paths["queries"] = queries_path
    if primary_equiv_path is not None:
        actual_role_paths["equivalences"] = primary_equiv_path

    if manifest_obj is not None and manifest_path is not None:
        frozen_files = manifest_obj.get("frozen_files") or manifest_obj.get("files") or {}
        if not isinstance(frozen_files, dict) or not frozen_files:
            errors.append("manifest.json contains no frozen_files / files digest map")
        else:
            for rel, meta in frozen_files.items():
                expected = meta.get("sha256") if isinstance(meta, dict) else meta
                expected_hex = ec.valid_hex64(expected)
                if not expected_hex:
                    errors.append(f"manifest.json missing valid 64-hex sha256 for frozen file '{rel}'")
                    continue
                role = (meta.get("role") if isinstance(meta, dict) else None) or _infer_role_from_filename(rel)
                if role and role in actual_role_paths:
                    target = actual_role_paths[role]
                    bound_desc = f"role '{role}' (file '{target.name}')"
                else:
                    try:
                        target = ec.safe_manifest_child(manifest_path, rel)
                    except ValueError as e:
                        errors.append(str(e))
                        continue
                    bound_desc = f"frozen file '{rel}'"
                if not target.exists():
                    errors.append(f"{bound_desc} listed in manifest is missing")
                    continue
                if target.is_dir():
                    errors.append(f"{bound_desc} listed in manifest is a directory")
                    continue
                try:
                    actual_sha = sha256_file(target)
                except OSError as e:
                    errors.append(f"{bound_desc} could not be read: {e}")
                    continue
                if actual_sha.lower() != expected_hex:
                    errors.append(
                        f"{bound_desc} altered (manifest={expected_hex}, actual={actual_sha})"
                    )

    # Track labels, case IDs, families, and scoped IDs.
    seen_case_ids: set[str] = set()
    label_rows: list[dict[str, str]] = []
    counts = {
        "total_labels": 0,
        "checked_resolvable": 0,
        "checked_non_resolvable": 0,
        "checked_ambiguous": 0,
        "checked_conflict": 0,
        "checked_out_of_scope": 0,
        "provisional_or_disputed": 0,
    }

    if not labels_path.exists():
        errors.append(f"labels file not found: '{labels_path.name}'")
    elif labels_path.is_dir():
        errors.append(f"labels path is a directory: '{labels_path.name}'")
    else:
        try:
            with labels_path.open(newline="", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                if _check_dup_headers(reader.fieldnames, "labels.csv", errors):
                    req = {"case_id", "disposition", "expected_scoped_id", "input_class", "corporate_family", "status"}
                    missing_cols = req - set(reader.fieldnames or [])
                    if missing_cols:
                        errors.append(f"labels.csv missing required columns: {sorted(missing_cols)}")
                    else:
                        for line_no, row in enumerate(reader, start=2):
                            if None in row:
                                errors.append(f"labels.csv line {line_no}: extra unmapped CSV column(s)")
                                continue
                            counts["total_labels"] += 1
                            cid = (row.get("case_id") or "").strip()
                            if not cid:
                                errors.append(f"labels.csv line {line_no}: empty case_id")
                                continue
                            if cid in seen_case_ids:
                                errors.append(f"labels.csv line {line_no}: duplicate case_id '{cid}'")
                                continue
                            seen_case_ids.add(cid)

                            disp = (row.get("disposition") or "").strip().lower()
                            exp_id = norm_id(row.get("expected_scoped_id"))
                            icls = (row.get("input_class") or "").strip().lower()
                            fam = norm_family(row.get("corporate_family"))
                            status = (row.get("status") or "").strip().lower()

                            if disp not in KNOWN_DISPOSITIONS:
                                errors.append(f"labels.csv line {line_no} ({cid}): invalid disposition '{disp}'")
                            if status not in KNOWN_STATUSES:
                                errors.append(f"labels.csv line {line_no} ({cid}): invalid status '{status}'")
                            if icls and icls not in KNOWN_INPUT_CLASSES:
                                warnings.append(f"labels.csv line {line_no} ({cid}): non-standard input_class '{icls}'")
                            if disp == "resolvable":
                                if not exp_id:
                                    errors.append(f"labels.csv line {line_no} ({cid}): resolvable row missing expected_scoped_id")
                                elif not ec.is_valid_scoped_id(exp_id):
                                    errors.append(
                                        f"labels.csv line {line_no} ({cid}): expected_scoped_id '{exp_id}' missing registry scope (expected SCOPE:VALUE)"
                                    )
                            elif exp_id and not ec.is_valid_scoped_id(exp_id):
                                errors.append(
                                    f"labels.csv line {line_no} ({cid}): expected_scoped_id '{exp_id}' missing registry scope (expected SCOPE:VALUE)"
                                )

                            if not fam:
                                errors.append(f"labels.csv line {line_no} ({cid}): missing corporate_family")
                            elif ec.family_matches_excluded(fam, ex_fams):
                                errors.append(
                                    f"labels.csv line {line_no} ({cid}): corporate_family '{fam}' overlaps excluded development/pilot family"
                                )
                            if exp_id and (ec.expand_scoped_ids([exp_id], equiv_map) & ex_ids):
                                errors.append(
                                    f"labels.csv line {line_no} ({cid}): expected_scoped_id '{exp_id}' overlaps excluded development/pilot entity"
                                )

                            if status == "checked":
                                if disp == "resolvable":
                                    counts["checked_resolvable"] += 1
                                elif disp == "ambiguous":
                                    counts["checked_ambiguous"] += 1
                                    counts["checked_non_resolvable"] += 1
                                elif disp == "conflict":
                                    counts["checked_conflict"] += 1
                                    counts["checked_non_resolvable"] += 1
                                elif disp == "out_of_scope":
                                    counts["checked_out_of_scope"] += 1
                                    counts["checked_non_resolvable"] += 1
                                else:
                                    counts["checked_non_resolvable"] += 1
                            else:
                                counts["provisional_or_disputed"] += 1
                            label_rows.append(row)
        except (OSError, UnicodeDecodeError, csv.Error) as e:
            errors.append(f"labels.csv could not be read: {e}")

    # Validate evidence.csv supporting URLs, scoped_id agreement, and cross-family participation.
    ev_by_case: dict[str, list[dict[str, str]]] = {}
    if evidence_path is not None:
        if not evidence_path.exists():
            errors.append(f"evidence file not found: '{evidence_path.name}'")
        elif evidence_path.is_dir():
            errors.append(f"evidence path is a directory: '{evidence_path.name}'")
        else:
            try:
                with evidence_path.open(newline="", encoding="utf-8-sig") as f:
                    reader = csv.DictReader(f)
                    if _check_dup_headers(reader.fieldnames, "evidence.csv", errors):
                        req = {"case_id", "source_url"}
                        missing_cols = req - set(reader.fieldnames or [])
                        if missing_cols:
                            errors.append(f"evidence.csv missing required columns: {sorted(missing_cols)}")
                        else:
                            for line_no, row in enumerate(reader, start=2):
                                if None in row:
                                    errors.append(f"evidence.csv line {line_no}: extra unmapped CSV column(s)")
                                    continue
                                cid = (row.get("case_id") or "").strip()
                                url = (row.get("source_url") or "").strip()
                                if not cid:
                                    errors.append(f"evidence.csv line {line_no}: empty case_id")
                                    continue
                                if not _is_http_url(url):
                                    errors.append(
                                        f"evidence.csv line {line_no} ({cid}): missing valid http(s) source_url (got {url!r})"
                                    )
                                sid = norm_id(row.get("scoped_id"))
                                if sid and not ec.is_valid_scoped_id(sid):
                                    errors.append(
                                        f"evidence.csv line {line_no} ({cid}): scoped_id '{sid}' missing registry scope (expected SCOPE:VALUE)"
                                    )
                                if sid and (ec.expand_scoped_ids([sid], equiv_map) & ex_ids):
                                    errors.append(
                                        f"evidence.csv line {line_no} ({cid}): scoped_id '{sid}' overlaps excluded development/pilot entity"
                                    )
                                if seen_case_ids and cid not in seen_case_ids:
                                    errors.append(
                                        f"evidence.csv line {line_no}: orphan evidence row references unknown case_id '{cid}'"
                                    )
                                ev_by_case.setdefault(cid, []).append(row)

                for row in label_rows:
                    cid = (row.get("case_id") or "").strip()
                    st = (row.get("status") or "").strip().lower()
                    disp = (row.get("disposition") or "").strip().lower()
                    exp_id = norm_id(row.get("expected_scoped_id"))
                    if st != "checked":
                        continue
                    ev_rows = ev_by_case.get(cid, [])
                    if not ev_rows:
                        errors.append(f"checked case '{cid}' has no supporting row in evidence.csv")
                        continue
                    if disp == "resolvable" and exp_id and ec.is_valid_scoped_id(exp_id):
                        accepted_ids = ec.expand_scoped_ids([exp_id], equiv_map)
                        supported_ids = {
                            norm_id(er.get("scoped_id"))
                            for er in ev_rows
                            if norm_id(er.get("scoped_id"))
                        }
                        if not (supported_ids & accepted_ids):
                            errors.append(
                                f"checked resolvable case '{cid}' expects '{exp_id}', but supporting evidence.csv scoped_id(s) {sorted(supported_ids)} do not agree (even via equivalences.csv)"
                            )
            except (OSError, UnicodeDecodeError, csv.Error) as e:
                errors.append(f"evidence.csv could not be read: {e}")

    # Validate queries.csv does not leak labels, has unique non-empty case_ids, and matches labels.csv.
    q_seen: set[str] = set()
    if queries_path is not None:
        if not queries_path.exists():
            errors.append(f"queries file not found: '{queries_path.name}'")
        elif queries_path.is_dir():
            errors.append(f"queries path is a directory: '{queries_path.name}'")
        else:
            forbidden_cols = {"disposition", "expected_scoped_id", "rationale", "independent_check"}
            try:
                with queries_path.open(newline="", encoding="utf-8-sig") as f:
                    reader = csv.DictReader(f)
                    if _check_dup_headers(reader.fieldnames, "queries.csv", errors):
                        fnames = reader.fieldnames or []
                        leaked = sorted(forbidden_cols & set(fnames))
                        if leaked:
                            errors.append(f"queries.csv leaks label column(s): {leaked}")
                        if "case_id" not in fnames:
                            errors.append("queries.csv missing 'case_id' column")
                        else:
                            for line_no, row in enumerate(reader, start=2):
                                if None in row:
                                    errors.append(f"queries.csv line {line_no}: extra unmapped CSV column(s)")
                                    continue
                                cid = (row.get("case_id") or "").strip()
                                if not cid:
                                    errors.append(f"queries.csv line {line_no}: empty case_id")
                                    continue
                                if cid in q_seen:
                                    errors.append(f"queries.csv line {line_no}: duplicate case_id '{cid}'")
                                    continue
                                q_seen.add(cid)

                if seen_case_ids:
                    missing_in_queries = sorted(seen_case_ids - q_seen)
                    extra_in_queries = sorted(q_seen - seen_case_ids)
                    if extra_in_queries:
                        errors.append(
                            f"queries.csv contains unexpected case_id(s) not in labels.csv: {extra_in_queries[:10]}"
                        )
                    if missing_in_queries and not effective_subset_policy:
                        errors.append(
                            f"queries.csv is missing {len(missing_in_queries)} case_id(s) present in labels.csv (e.g. {missing_in_queries[:10]}); record an explicit subset_policy if intentional"
                        )
                    elif missing_in_queries and effective_subset_policy:
                        warnings.append(
                            f"queries.csv intentionally omits {len(missing_in_queries)} case_id(s) under subset_policy='{effective_subset_policy}'"
                        )
            except (OSError, UnicodeDecodeError, csv.Error) as e:
                errors.append(f"queries.csv could not be read: {e}")

    # Compute development-inspection exposure and distinct eligible entity/family counts via shared logic.
    inspected_cases = set(
        (manifest_obj.get("development_inspected_cases") or []) if manifest_obj else []
    ) | {c.strip() for c in (extra_inspected_cases or set()) if c.strip()}

    elig = ec.compute_checked_eligibility(
        label_rows=label_rows,
        ev_by_case=ev_by_case,
        equiv_map=equiv_map,
        inspected_cases=inspected_cases,
    )

    for qj in elig["questionable_joins"]:
        warnings.append(
            f"questionable equivalence join ({qj['reason']}): {qj['component_members']}"
        )

    distinct_eligible_entities = len(elig["eligible_distinct_resolvable_entities"])
    blind_eligible_resolvable = elig["eligible_resolvable_rows"]
    blind_eligible_non_resolvable = elig["eligible_non_resolvable_rows"]

    meets_target = (
        distinct_eligible_entities >= ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES
        and blind_eligible_non_resolvable >= ec.V1_MIN_NON_RESOLVABLE_CASES
    )
    return {
        "ok": len(errors) == 0,
        "meets_v1_size_target": meets_target,
        "counts": {
            **counts,
            "distinct_checked_resolvable_entities": len(elig["checked_distinct_resolvable_entities"]),
            "distinct_checked_corporate_families": len(elig["checked_corporate_families"]),
            "blind_eligible_checked_resolvable": blind_eligible_resolvable,
            "distinct_eligible_resolvable_entities": distinct_eligible_entities,
            "distinct_eligible_resolvable_families": len(elig["eligible_resolvable_families"]),
            "distinct_eligible_corporate_families": len(elig["eligible_all_families"]),
            "blind_eligible_checked_non_resolvable": blind_eligible_non_resolvable,
            "blind_eligible_checked_ambiguous": elig["eligible_ambiguous_rows"],
            "blind_eligible_checked_conflict": elig["eligible_conflict_rows"],
            "blind_eligible_checked_out_of_scope": elig["eligible_out_of_scope_rows"],
            "conflict_suite_status": (
                "untested" if elig["eligible_conflict_rows"] == 0 else "present_unscored"
            ),
            "exposed_development_families": len(elig["exposed_development_families"]),
            "contaminated_checked_cases": len(elig["contaminated_checked_cases"]),
            "equivalence_links": equiv_stats["valid_unique_links"],
            "duplicate_equivalence_links_skipped": equiv_stats["duplicate_links_skipped"],
        },
        "constructed_pair_participants": elig["constructed_pair_participants"],
        "exposed_development_families": elig["exposed_development_families"],
        "contaminated_checked_cases": elig["contaminated_checked_cases"],
        "questionable_joins": elig["questionable_joins"],
        "targets": {
            "distinct_eligible_resolvable_entities": ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES,
            "checked_resolvable": ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES,
            "checked_non_resolvable": ec.V1_MIN_NON_RESOLVABLE_CASES,
            "checked_conflicts_minimum": ec.V1_MIN_EXERCISED_CONFLICTS,
        },
        "url_verification_note": "A syntactically valid http(s) URL alone cannot establish that an external claim is true.",
        "digest_truth_note": ec.DIGEST_TRUTH_NOTE,
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate an independent Company Intel evaluation dataset.")
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--evidence", type=Path, default=None)
    ap.add_argument("--queries", type=Path, default=None)
    ap.add_argument("--equivalences", type=Path, default=None)
    ap.add_argument(
        "--extra-equivalences",
        type=Path,
        action="append",
        default=[],
        help="Additional equivalences.csv file(s) applied transitively alongside --equivalences",
    )
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--subset-policy", type=str, default=None)
    ap.add_argument("--inspected-cases", type=str, default="", help="Comma-separated case IDs inspected during development")
    ap.add_argument("--inspected-from", type=Path, default=None, help="JSON file containing development_inspected_cases list")
    args = ap.parse_args(argv)

    inspected: set[str] = {c.strip() for c in args.inspected_cases.split(",") if c.strip()}
    if args.inspected_from is not None:
        try:
            hist = json.loads(args.inspected_from.read_text(encoding="utf-8"))
            if isinstance(hist, dict):
                inspected |= {str(c).strip() for c in (hist.get("development_inspected_cases") or []) if str(c).strip()}
        except (OSError, json.JSONDecodeError) as e:
            print(json.dumps({"ok": False, "errors": [f"invalid --inspected-from file: {e}"]}, indent=2))
            return 3

    rep = validate_evaluation_set(
        labels_path=args.labels,
        evidence_path=args.evidence,
        queries_path=args.queries,
        manifest_path=args.manifest,
        equivalences_path=args.equivalences,
        subset_policy=args.subset_policy,
        extra_inspected_cases=inspected,
        extra_equivalences_paths=args.extra_equivalences or None,
    )
    print(json.dumps(rep, indent=2))
    return 0 if rep["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
