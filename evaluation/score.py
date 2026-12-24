#!/usr/bin/env python3
"""Offline, zero-dependency accuracy scorer for Company Intel evaluations.

Joins independently supplied labels with CLI predictions by canonical `row_key` / `row_id`
(or standalone baseline `case_id`). Never joins by row position; never reads user input
columns (`ci_*`, `lei`, `cik`, `registry_id`, `case_id`) as resolver predictions when scoring
a Company Intel bundle. Never drops failures from denominators; keeps automatic and manual
outcomes separate; uses exact integer arithmetic for release thresholds; enforces an exercised
conflict suite; binds all four frozen evaluation roles and runs substantive validation before
allowing blind release claims.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

_EVAL_DIR = str(Path(__file__).resolve().parent)
if _EVAL_DIR not in sys.path:
    sys.path.insert(0, _EVAL_DIR)

import eval_common as ec  # noqa: E402
import validate as val_mod  # noqa: E402

AUTO_ACCEPT_STATES = {"verified"}
MANUAL_STATES = {"user_selected"}
ABSTAIN_STATES = {"review", "conflict", "unresolved"}
INCOMPLETE_STATES = {"pending", "deferred"}
KNOWN_DISPOSITIONS = ec.KNOWN_DISPOSITIONS
ROW_KEY_PREFIX = "rk1:"
AUTO_ID_RE = re.compile(r"^r\d+(__gen\d+)?$")
PREFIXED_STATE_RE = re.compile(r"^(ci|intel|ci2|ci3|company_intel(_\d+)?)_identity_state$")
SUPPORTED_SCHEMA_VERSIONS = {"1.0.0"}
HEX64_RE = ec.HEX64_RE
SYNTHETIC_PURPOSE_MARKERS = (
    "synthetic",
    "unit_test",
    "unit-test",
    "replay",
    "sample",
    "dev_only",
    "dev-only",
    "toy",
    "mock",
    "demo",
)

norm_scoped_id = ec.norm_scoped_id
sha256_file = ec.sha256_file
_valid_hex64 = ec.valid_hex64


def wilson_95(k: int, n: int) -> dict[str, Any]:
    if n == 0:
        return {"lower": None, "upper": None, "note": "unavailable (denominator is 0)"}
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return {
        "lower": round(max(0.0, center - half), 6),
        "upper": round(min(1.0, center + half), 6),
        "note": "Wilson 95% CI assuming independent cases; correlated corporate families reduce effective n",
    }


def decode_row_key(key: str) -> str:
    s = key.strip()
    if not s.startswith(ROW_KEY_PREFIX):
        raise ValueError(f"row_key {s!r} missing required '{ROW_KEY_PREFIX}' prefix")
    hex_part = s[len(ROW_KEY_PREFIX) :]
    try:
        return bytes.fromhex(hex_part).decode("utf-8")
    except ValueError as e:
        raise ValueError(f"invalid row_key {s!r}: {e}") from e


def csv_formula_safe(value: str) -> str:
    if not value:
        return ""
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def discover_companion_manifest(pred_path: Path) -> Path | None:
    name = pred_path.name
    if name.endswith(".evidence.jsonl"):
        cand = pred_path.with_name(name[: -len(".evidence.jsonl")] + ".manifest.json")
        if cand.exists():
            return cand
    elif pred_path.suffix.lower() == ".csv":
        cand = pred_path.with_suffix(".manifest.json")
        if cand.exists():
            return cand
    return None


def safe_manifest_child(manifest_path: Path, rel: str) -> Path:
    return ec.safe_manifest_child(manifest_path, rel)


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"failed to load manifest {path.name}: {e}") from e
    if not isinstance(raw, dict):
        raise ValueError(f"manifest {path.name} is not a JSON object")
    if "column_prefix" not in raw or "files" not in raw:
        raise ValueError(f"manifest {path.name} missing required 'column_prefix' or 'files'")
    if not isinstance(raw["files"], dict):
        raise ValueError(f"manifest {path.name} has non-object 'files' field")
    for k in ("csv", "evidence_jsonl"):
        if k in raw["files"] and not isinstance(raw["files"][k], dict):
            raise ValueError(f"manifest {path.name} has non-object 'files.{k}' entry")
    return raw


def load_equivalences(path: Path) -> dict[str, set[str]]:
    """Load independently documented scoped-ID equivalences with transitive closure."""
    comp, _stats = ec.load_equivalences_files([path], strict_raise=True)
    return comp


def load_labels(path: Path) -> tuple[list[dict[str, str]], list[str]]:
    errors: list[str] = []
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    try:
        with path.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if not ec.check_csv_headers(reader.fieldnames, "labels.csv", errors):
                return rows, errors
            required = {
                "case_id",
                "disposition",
                "expected_scoped_id",
                "input_class",
                "corporate_family",
                "status",
            }
            missing_cols = required - set(reader.fieldnames or [])
            if missing_cols:
                raise ValueError(f"labels CSV missing required columns: {sorted(missing_cols)}")
            for line_no, row in enumerate(reader, start=2):
                if None in row:
                    errors.append(f"labels line {line_no}: extra unmapped CSV column(s)")
                    continue
                cid = (row.get("case_id") or "").strip()
                if not cid:
                    errors.append(f"labels line {line_no}: empty case_id")
                    continue
                if cid in seen:
                    errors.append(f"labels line {line_no}: duplicate case_id '{cid}'")
                    continue
                seen.add(cid)
                disp = (row.get("disposition") or "").strip().lower()
                if disp not in KNOWN_DISPOSITIONS:
                    errors.append(f"labels line {line_no}: invalid disposition '{disp}'")
                    continue
                rows.append(row)
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise ValueError(f"failed to read labels file {path.name}: {e}") from e
    return rows, errors


def _accepted_ids_from_values(lei: str, reg_id: str, cik: str) -> tuple[str, list[str]]:
    all_ids: list[str] = []
    if lei:
        all_ids.append(norm_scoped_id(f"LEI:{lei}"))
    if reg_id:
        all_ids.append(norm_scoped_id(reg_id))
    if cik:
        all_ids.append(norm_scoped_id(f"CIK:{cik}"))
    primary = all_ids[0] if all_ids else ""
    return primary, all_ids


def load_intel_csv_predictions(
    path: Path,
    manifest: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Strictly load resolver predictions from a manifest-described Company Intel CSV.

    Reads ONLY columns under `manifest['column_prefix']` — never unprefixed input columns
    or colliding legacy prefixes like `ci_*` when `column_prefix` is `intel_`.
    """
    prefix = str(manifest["column_prefix"])
    rkey_col = manifest.get("row_key_column") or f"{prefix}row_key"
    rid_col = f"{prefix}row_id"
    state_col = f"{prefix}identity_state"
    lei_col = f"{prefix}lei"
    reg_col = f"{prefix}registry_id"
    cik_col = f"{prefix}cik"
    safe_csv = bool(manifest.get("spreadsheet_safe_csv", True))

    preds: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    malformed: list[str] = []

    try:
        with path.open(newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            try:
                headers = next(reader)
            except StopIteration:
                return preds, duplicates, ["CSV file is empty"]
            seen_hdr: set[str] = set()
            dup_hdrs: list[str] = []
            for h in headers:
                if h in seen_hdr:
                    dup_hdrs.append(h)
                else:
                    seen_hdr.add(h)
            if dup_hdrs:
                raise ValueError(f"predictions CSV contains duplicate header(s): {dup_hdrs}")
            idx = {h: i for i, h in enumerate(headers)}
            if state_col not in idx:
                raise ValueError(f"predictions CSV missing manifest state column {state_col!r}")
            if rkey_col not in idx and rid_col not in idx:
                raise ValueError(
                    f"predictions CSV missing manifest ID columns ({rkey_col!r} / {rid_col!r})"
                )
            has_rkey = rkey_col in idx
            if manifest.get("row_key_column") and not has_rkey:
                raise ValueError(f"predictions CSV missing declared row_key column {rkey_col!r}")

            def get(row: list[str], col: str) -> str:
                i = idx.get(col)
                if i is None or i >= len(row):
                    return ""
                return row[i]

            for line_no, row in enumerate(reader, start=2):
                if has_rkey:
                    rk = get(row, rkey_col).strip()
                    if not rk:
                        malformed.append(f"line {line_no}: empty {rkey_col}")
                        continue
                    try:
                        cid = decode_row_key(rk)
                    except ValueError as e:
                        malformed.append(f"line {line_no}: {e}")
                        continue
                    if rid_col in idx:
                        disp = get(row, rid_col)
                        exp_disp = csv_formula_safe(cid) if safe_csv else cid
                        if disp != exp_disp and disp != cid:
                            malformed.append(
                                f"line {line_no}: {rid_col} {disp!r} disagrees with {rkey_col} {rk!r}"
                            )
                            continue
                else:
                    cid = get(row, rid_col).strip()
                    if not cid:
                        malformed.append(f"line {line_no}: empty {rid_col}")
                        continue

                st = get(row, state_col).strip().lower()
                if not st:
                    malformed.append(f"line {line_no}: empty {state_col}")
                    continue
                if cid in preds:
                    duplicates.append(cid)
                    continue

                if st in AUTO_ACCEPT_STATES or st in MANUAL_STATES:
                    primary, all_ids = _accepted_ids_from_values(
                        get(row, lei_col).strip(),
                        get(row, reg_col).strip(),
                        get(row, cik_col).strip(),
                    )
                else:
                    # Abstentions NEVER carry predicted IDs.
                    primary, all_ids = "", []

                preds[cid] = {
                    "case_id": cid,
                    "identity_state": st,
                    "predicted_scoped_id": primary,
                    "predicted_scoped_ids": all_ids,
                }
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        malformed.append(f"failed to read CSV {path.name}: {e}")
    return preds, duplicates, malformed


def load_intel_jsonl_predictions(
    path: Path,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Strictly load resolver predictions from a Company Intel evidence JSONL file.

    Uses canonical `row_key` (decoded) when present, otherwise top-level `row_id`.
    Never falls back to `record.input` fields as predictions.
    """
    preds: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    malformed: list[str] = []

    try:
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
                        cid = decode_row_key(rk)
                    except ValueError as e:
                        malformed.append(f"line {line_no}: {e}")
                        continue
                    if isinstance(raw_rid, str) and raw_rid != cid:
                        malformed.append(
                            f"line {line_no}: row_id {raw_rid!r} disagrees with row_key {rk!r}"
                        )
                        continue
                elif isinstance(raw_rid, str) and raw_rid != "":
                    cid = raw_rid
                else:
                    malformed.append(f"line {line_no}: missing top-level row_key/row_id")
                    continue

                if cid in preds:
                    duplicates.append(cid)
                    continue

                row_status = str(obj.get("status") or "done").strip().lower()
                rec = obj.get("record")
                if row_status in INCOMPLETE_STATES:
                    if rec is not None:
                        malformed.append(
                            f"line {line_no}: non-done ({row_status}) envelope contains a populated 'record' object"
                        )
                        continue
                    preds[cid] = {
                        "case_id": cid,
                        "identity_state": row_status,
                        "predicted_scoped_id": "",
                        "predicted_scoped_ids": [],
                    }
                    continue

                if not isinstance(rec, dict):
                    malformed.append(f"line {line_no}: missing 'record' object")
                    continue
                st = str(rec.get("identity_state") or "").strip().lower()
                if not st:
                    malformed.append(f"line {line_no}: missing identity_state")
                    continue

                if st in AUTO_ACCEPT_STATES or st in MANUAL_STATES:
                    fields = rec.get("fields") or {}
                    lei = str((fields.get("lei") or {}).get("value") or "").strip()
                    reg_id = str((fields.get("registry_id") or {}).get("value") or "").strip()
                    cik = str((fields.get("cik") or {}).get("value") or "").strip()
                    primary, all_ids = _accepted_ids_from_values(lei, reg_id, cik)
                else:
                    # Abstentions NEVER expose rejected candidates or query IDs as predictions.
                    primary, all_ids = "", []

                preds[cid] = {
                    "case_id": cid,
                    "identity_state": st,
                    "predicted_scoped_id": primary,
                    "predicted_scoped_ids": all_ids,
                }
    except (OSError, UnicodeDecodeError) as e:
        malformed.append(f"failed to read JSONL {path.name}: {e}")
    return preds, duplicates, malformed


def load_standalone_baseline_csv(
    path: Path,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Load standalone baseline predictions CSV.

    Strict minimal schema: `case_id`, `identity_state`, and optional `predicted_scoped_id`.
    Refuses prefixed Company Intel output files (pass `--manifest` for those).
    """
    preds: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    malformed: list[str] = []

    try:
        with path.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            fnames = reader.fieldnames or []
            prefixed = [h for h in fnames if PREFIXED_STATE_RE.match(h)]
            if prefixed:
                raise ValueError(
                    f"standalone format refuses Company Intel output CSV containing {prefixed}; pass --manifest <file.manifest.json>"
                )
            if "case_id" not in fnames or "identity_state" not in fnames:
                raise ValueError(
                    f"standalone baseline CSV requires exact columns 'case_id' and 'identity_state' (got {fnames}); pass --manifest for Company Intel bundles"
                )
            for line_no, row in enumerate(reader, start=2):
                cid = (row.get("case_id") or "").strip()
                st = (row.get("identity_state") or "").strip().lower()
                if not cid or not st:
                    malformed.append(f"line {line_no}: missing case_id or identity_state")
                    continue
                if cid in preds:
                    duplicates.append(cid)
                    continue
                if st in AUTO_ACCEPT_STATES or st in MANUAL_STATES:
                    raw_id = norm_scoped_id(row.get("predicted_scoped_id"))
                    all_ids = [raw_id] if raw_id else []
                else:
                    raw_id, all_ids = "", []
                preds[cid] = {
                    "case_id": cid,
                    "identity_state": st,
                    "predicted_scoped_id": raw_id,
                    "predicted_scoped_ids": all_ids,
                }
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise ValueError(f"failed to read standalone CSV {path.name}: {e}") from e
    return preds, duplicates, malformed


def load_predictions(
    path: Path,
    manifest: dict[str, Any] | None = None,
    pred_format: str = "auto",
) -> tuple[dict[str, dict[str, Any]], list[str], list[str], str, str | None]:
    """Load predictions strictly.

    Returns (preds_by_case_id, duplicates, malformed, mode_used, manifest_used_note).
    """
    resolved_manifest = manifest
    manifest_note: str | None = None
    if resolved_manifest is None and pred_format in ("auto", "intel-csv", "intel-jsonl"):
        auto_man = discover_companion_manifest(path)
        if auto_man is not None:
            resolved_manifest = load_manifest(auto_man)
            manifest_note = str(auto_man)

    if pred_format == "standalone":
        if path.suffix.lower() == ".jsonl":
            raise ValueError("--format standalone only supports baseline CSV files")
        p, d, m = load_standalone_baseline_csv(path)
        return p, d, m, "standalone_csv", None

    if pred_format == "intel-jsonl" or (pred_format == "auto" and path.suffix.lower() == ".jsonl"):
        p, d, m = load_intel_jsonl_predictions(path)
        return p, d, m, "intel_jsonl", manifest_note

    if pred_format == "intel-csv":
        if resolved_manifest is None:
            raise ValueError("--format intel-csv requires --manifest <file.manifest.json>")
        p, d, m = load_intel_csv_predictions(path, resolved_manifest)
        return p, d, m, "intel_csv", manifest_note

    # auto + CSV
    if resolved_manifest is not None:
        p, d, m = load_intel_csv_predictions(path, resolved_manifest)
        return p, d, m, "intel_csv", manifest_note

    p, d, m = load_standalone_baseline_csv(path)
    return p, d, m, "standalone_csv", None


def _id_matches(
    expected_id: str,
    predicted_ids: list[str],
    equiv: dict[str, set[str]],
    known_other_entity_ids: dict[str, str] | None = None,
) -> bool:
    ev = ec.evaluate_accepted_prediction_ids(
        expected_id, predicted_ids, equiv, known_other_entity_ids
    )
    return bool(ev["accepted_correct"])


def score_dataset(
    labels: list[dict[str, str]],
    preds: dict[str, dict[str, Any]],
    duplicates: list[str],
    malformed: list[str],
    equiv: dict[str, set[str]] | None = None,
    integrity_errors: list[str] | None = None,
) -> dict[str, Any]:
    equiv_map = equiv or {}
    duplicate_set = set(duplicates)
    checked_labels = [r for r in labels if (r.get("status") or "").strip().lower() == "checked"]
    provisional_count = sum(1 for r in labels if (r.get("status") or "").strip().lower() != "checked")

    label_ids = {r["case_id"].strip() for r in checked_labels}
    all_label_ids = {r["case_id"].strip() for r in labels}
    extra_preds = sorted(set(preds.keys()) - all_label_ids)
    missing_preds = sorted(label_ids - set(preds.keys()))

    # Build map of documented entity IDs across all labeled resolvable rows so a second
    # accepted ID belonging to another labeled entity is caught as a proven contradiction.
    known_entity_ids: dict[str, str] = {}
    for r in labels:
        if (r.get("disposition") or "").strip().lower() != "resolvable":
            continue
        eid = norm_scoped_id(r.get("expected_scoped_id"))
        if eid and ec.is_valid_scoped_id(eid):
            canon = ec.canonical_entity_id(eid, equiv_map)
            for member in ec.expand_scoped_ids([eid], equiv_map):
                known_entity_ids[member] = canon

    tp_auto = 0
    tp_auto_with_supplementary = 0
    fp_auto_wrong_entity = 0
    fp_auto_contradictory_ids = 0
    fp_auto_non_resolvable = 0
    conflict_auto_merges = 0
    conflict_abstained = 0
    conflict_cases_exercised = 0
    conflict_manual_selected = 0
    conflict_missing_predictions = 0
    conflict_incomplete = 0
    conflict_duplicate_predictions = 0
    conflict_unknown_states = 0
    manual_selected = 0
    abstained = 0
    pending_rows = 0
    deferred_rows = 0
    missing_count = 0
    unknown_state_count = 0
    gold_resolvable = 0
    gold_conflict = 0
    gold_ambiguous = 0
    gold_out_of_scope = 0

    by_input_class: dict[str, Counter[str]] = defaultdict(Counter)
    families: set[str] = set()
    resolvable_families: set[str] = set()
    distinct_resolvable_entities: set[str] = set()
    outcome_details: list[dict[str, Any]] = []

    for r in checked_labels:
        cid = r["case_id"].strip()
        disp = r["disposition"].strip().lower()
        exp_id = norm_scoped_id(r.get("expected_scoped_id"))
        icls = (r.get("input_class") or "unspecified").strip().lower()
        fam = ec.norm_family(r.get("corporate_family")) or cid
        families.add(fam)

        if disp == "resolvable":
            gold_resolvable += 1
            resolvable_families.add(fam)
            if exp_id and ec.is_valid_scoped_id(exp_id):
                distinct_resolvable_entities.add(ec.canonical_entity_id(exp_id, equiv_map))
        elif disp == "conflict":
            gold_conflict += 1
        elif disp == "ambiguous":
            gold_ambiguous += 1
        elif disp == "out_of_scope":
            gold_out_of_scope += 1

        by_input_class[icls]["total"] += 1
        is_dup = cid in duplicate_set
        if disp == "conflict" and is_dup:
            conflict_duplicate_predictions += 1

        pred = preds.get(cid)
        if pred is None:
            missing_count += 1
            if disp == "conflict":
                conflict_missing_predictions += 1
            by_input_class[icls]["missing"] += 1
            outcome_details.append({"case_id": cid, "disposition": disp, "outcome": "missing_prediction"})
            continue

        st = str(pred.get("identity_state") or "").strip().lower()
        pid = str(pred.get("predicted_scoped_id") or "")
        pids = list(pred.get("predicted_scoped_ids") or ([pid] if pid else []))

        if st in MANUAL_STATES:
            manual_selected += 1
            if disp == "conflict":
                conflict_manual_selected += 1
            by_input_class[icls]["manual"] += 1
            outcome_details.append({"case_id": cid, "disposition": disp, "outcome": "manual_selected"})
        elif st in AUTO_ACCEPT_STATES:
            by_input_class[icls]["auto_accept"] += 1
            if disp == "resolvable":
                ev = ec.evaluate_accepted_prediction_ids(
                    exp_id, pids, equiv_map, known_entity_ids
                )
                if ev["accepted_correct"]:
                    tp_auto += 1
                    by_input_class[icls]["tp_auto"] += 1
                    detail: dict[str, Any] = {
                        "case_id": cid,
                        "disposition": disp,
                        "outcome": "tp_auto",
                    }
                    if ev["supplementary_uncorroborated_ids"]:
                        tp_auto_with_supplementary += 1
                        detail["supplementary_uncorroborated_ids"] = ev["supplementary_uncorroborated_ids"]
                    outcome_details.append(detail)
                elif ev["proven_contradiction"]:
                    fp_auto_wrong_entity += 1
                    fp_auto_contradictory_ids += 1
                    by_input_class[icls]["fp_auto"] += 1
                    outcome_details.append(
                        {
                            "case_id": cid,
                            "disposition": disp,
                            "outcome": "fp_contradictory_accepted_ids",
                            "expected": exp_id,
                            "predicted": pid,
                            "predicted_scoped_ids": pids,
                            "contradictory_ids": ev["contradictory_ids"],
                            "contradiction_reasons": ev["contradiction_reasons"],
                        }
                    )
                else:
                    fp_auto_wrong_entity += 1
                    by_input_class[icls]["fp_auto"] += 1
                    outcome_details.append(
                        {
                            "case_id": cid,
                            "disposition": disp,
                            "outcome": "fp_wrong_entity",
                            "expected": exp_id,
                            "predicted": pid,
                        }
                    )
            else:
                fp_auto_non_resolvable += 1
                by_input_class[icls]["fp_auto"] += 1
                if disp == "conflict":
                    conflict_auto_merges += 1
                    if not is_dup:
                        conflict_cases_exercised += 1
                outcome_details.append(
                    {
                        "case_id": cid,
                        "disposition": disp,
                        "outcome": f"fp_on_{disp}",
                        "predicted": pid,
                    }
                )
        elif st in ABSTAIN_STATES:
            abstained += 1
            if disp == "conflict" and not is_dup:
                conflict_abstained += 1
                conflict_cases_exercised += 1
            by_input_class[icls]["abstained"] += 1
            outcome_details.append({"case_id": cid, "disposition": disp, "outcome": f"abstained_{st}"})
        elif st in INCOMPLETE_STATES:
            if st == "pending":
                pending_rows += 1
            else:
                deferred_rows += 1
            if disp == "conflict":
                conflict_incomplete += 1
            by_input_class[icls][st] += 1
            outcome_details.append({"case_id": cid, "disposition": disp, "outcome": f"incomplete_{st}"})
        else:
            missing_count += 1
            unknown_state_count += 1
            if disp == "conflict":
                conflict_unknown_states += 1
            by_input_class[icls]["malformed_state"] += 1
            outcome_details.append({"case_id": cid, "disposition": disp, "outcome": f"unknown_state_{st}"})

    all_auto = tp_auto + fp_auto_wrong_entity + fp_auto_non_resolvable
    precision = (tp_auto / all_auto) if all_auto > 0 else None
    coverage = (tp_auto / gold_resolvable) if gold_resolvable > 0 else None
    abstain_rate = (abstained / len(checked_labels)) if checked_labels else None

    if gold_conflict == 0:
        conflict_suite_status = "untested"
    elif conflict_cases_exercised == 0:
        conflict_suite_status = "unexercised"
    elif conflict_cases_exercised < gold_conflict:
        conflict_suite_status = "partially_exercised"
    else:
        conflict_suite_status = "tested"

    class_breakdown: dict[str, Any] = {}
    for cls, ctr in sorted(by_input_class.items()):
        ca = ctr["auto_accept"]
        class_breakdown[cls] = {
            **dict(ctr),
            "auto_precision": round(ctr["tp_auto"] / ca, 6) if ca > 0 else None,
        }

    ineligibility: list[str] = []
    if missing_preds:
        ineligibility.append(f"{len(missing_preds)} missing prediction(s)")
    if duplicates:
        ineligibility.append(f"{len(duplicates)} duplicate prediction ID(s)")
    if extra_preds:
        ineligibility.append(f"{len(extra_preds)} extra prediction ID(s)")
    if malformed:
        ineligibility.append(f"{len(malformed)} malformed prediction line(s)")
    if unknown_state_count:
        ineligibility.append(f"{unknown_state_count} unknown identity_state value(s)")
    if pending_rows or deferred_rows:
        ineligibility.append(
            f"partial export contains {pending_rows} pending and {deferred_rows} deferred row(s); incomplete runs are ineligible for blind or release metrics"
        )
    if integrity_errors:
        ineligibility.extend(integrity_errors)

    auto_gen_extras = [e for e in extra_preds if AUTO_ID_RE.match(e)]
    diagnostics: list[str] = []
    if missing_preds and auto_gen_extras:
        diagnostics.append(
            f"prediction IDs look auto-generated (e.g. {auto_gen_extras[:5]}); re-run `intel enrich` with `--map row_id=case_id` so canonical IDs match labels"
        )

    return {
        "eligible_for_release_metrics": len(ineligibility) == 0,
        "ineligibility_reasons": ineligibility,
        "diagnostics": diagnostics,
        "counts": {
            "total_labels": len(labels),
            "checked_labels_scored": len(checked_labels),
            "provisional_or_disputed_excluded": provisional_count,
            "unique_corporate_families": len(families),
            "distinct_resolvable_families": len(resolvable_families),
            "distinct_resolvable_entities": len(distinct_resolvable_entities),
            "gold_resolvable": gold_resolvable,
            "gold_ambiguous": gold_ambiguous,
            "gold_conflict": gold_conflict,
            "gold_out_of_scope": gold_out_of_scope,
            "conflict_suite_status": conflict_suite_status,
            "conflict_cases_exercised": conflict_cases_exercised,
            "conflict_abstained": conflict_abstained,
            "conflict_auto_merges": conflict_auto_merges,
            "conflict_manual_selected": conflict_manual_selected,
            "conflict_missing_predictions": conflict_missing_predictions,
            "conflict_incomplete": conflict_incomplete,
            "conflict_duplicate_predictions": conflict_duplicate_predictions,
            "conflict_unknown_states": conflict_unknown_states,
            "tp_auto": tp_auto,
            "tp_auto_with_uncorroborated_supplementary_id": tp_auto_with_supplementary,
            "fp_auto_wrong_entity": fp_auto_wrong_entity,
            "fp_auto_contradictory_ids": fp_auto_contradictory_ids,
            "fp_auto_non_resolvable": fp_auto_non_resolvable,
            "all_auto_accepts": all_auto,
            "manual_selected_excluded_from_auto": manual_selected,
            "abstained": abstained,
            "pending_rows": pending_rows,
            "deferred_rows": deferred_rows,
            "incomplete_rows": pending_rows + deferred_rows,
            "missing_predictions": missing_count,
            "unknown_identity_states": unknown_state_count,
            "duplicate_predictions": len(duplicates),
            "extra_predictions": len(extra_preds),
            "malformed_predictions": len(malformed),
        },
        "metrics": {
            "auto_precision": round(precision, 6) if precision is not None else None,
            "auto_precision_ci95": wilson_95(tp_auto, all_auto),
            "resolvable_auto_coverage": round(coverage, 6) if coverage is not None else None,
            "resolvable_auto_coverage_ci95": wilson_95(tp_auto, gold_resolvable),
            "abstain_rate": round(abstain_rate, 6) if abstain_rate is not None else None,
        },
        "conflict_coverage_note": (
            "One exercised checked conflict with zero automatic merges satisfies the technical minimum gate only; "
            "it does not establish broad real-world conflict coverage."
        ),
        "by_input_class": class_breakdown,
        "join_issues": {
            "missing_case_ids": missing_preds,
            "duplicate_case_ids": duplicates,
            "extra_case_ids": extra_preds,
            "malformed_lines": malformed,
        },
        "details": outcome_details,
    }


def _is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _require_nonneg_int(mapping: dict[str, Any], key: str, errs: list[str]) -> int | None:
    if key not in mapping:
        errs.append(f"missing required integer counter '{key}'")
        return None
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        errs.append(f"invalid counter '{key}': expected non-negative integer, got {val!r}")
        return None
    return val


def _optional_nonneg_int(mapping: dict[str, Any], key: str, errs: list[str]) -> int | None:
    if key not in mapping:
        return None
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        errs.append(f"invalid counter '{key}': expected non-negative integer, got {val!r}")
        return None
    return val


def _evaluate_release_readiness(
    bundle_ok: bool,
    joins_ok: bool,
    provenance_ok: bool,
    held_out_eligible: bool,
    res: dict[str, Any],
    provenance_reasons: list[str] | None = None,
    eval_binding_ok: bool = False,
    eval_validation_ok: bool | None = None,
    eval_validation_reasons: list[str] | None = None,
) -> tuple[bool, bool, list[str]]:
    reasons: list[str] = []
    if not isinstance(res, dict) or not isinstance(res.get("counts"), dict) or not isinstance(res.get("metrics"), dict):
        return False, False, ["malformed scoring result: missing 'counts' or 'metrics' objects"]

    c = res["counts"]
    m = res["metrics"]

    if not bundle_ok:
        reasons.append("bundle integrity/parity check failed")
    if not joins_ok:
        reasons.append("label/prediction join check failed")
    if not provenance_ok:
        reasons.extend(
            provenance_reasons
            or ["provenance check failed (synthetic/replay/sample/standalone cannot certify release)"]
        )
    if not eval_binding_ok:
        reasons.append(
            "evaluation freeze binding not verified (pass --eval-manifest <frozen_manifest.json> matching validated inputs)"
        )
    if eval_validation_ok is False:
        if eval_validation_reasons:
            reasons.extend(eval_validation_reasons)
        else:
            reasons.append("evaluation dataset validation failed on bound frozen files")
    if not held_out_eligible:
        reasons.append("dataset is not held-out eligible for blind release metrics")

    # Strictly validate all required integer counters (booleans, floats, strings, negatives, and missing keys rejected!).
    counter_errs: list[str] = []
    gold_resolvable = _require_nonneg_int(c, "gold_resolvable", counter_errs)
    distinct_ent = _require_nonneg_int(c, "distinct_resolvable_entities", counter_errs)
    gold_ambiguous = _require_nonneg_int(c, "gold_ambiguous", counter_errs)
    gold_conflict = _require_nonneg_int(c, "gold_conflict", counter_errs)
    gold_out_of_scope = _require_nonneg_int(c, "gold_out_of_scope", counter_errs)
    tp_auto = _require_nonneg_int(c, "tp_auto", counter_errs)
    all_auto = _require_nonneg_int(c, "all_auto_accepts", counter_errs)
    conflict_auto_merges = _require_nonneg_int(c, "conflict_auto_merges", counter_errs)
    conflict_exercised = _require_nonneg_int(c, "conflict_cases_exercised", counter_errs)

    fp_wrong = _optional_nonneg_int(c, "fp_auto_wrong_entity", counter_errs)
    fp_non_res = _optional_nonneg_int(c, "fp_auto_non_resolvable", counter_errs)
    abstained = _optional_nonneg_int(c, "abstained", counter_errs)
    manual_sel = _optional_nonneg_int(c, "manual_selected_excluded_from_auto", counter_errs)
    incomplete_rows = _optional_nonneg_int(c, "incomplete_rows", counter_errs)
    pending_rows = _optional_nonneg_int(c, "pending_rows", counter_errs)
    deferred_rows = _optional_nonneg_int(c, "deferred_rows", counter_errs)
    missing_preds = _optional_nonneg_int(c, "missing_predictions", counter_errs)
    unknown_states = _optional_nonneg_int(c, "unknown_identity_states", counter_errs)
    checked_scored = _optional_nonneg_int(c, "checked_labels_scored", counter_errs)
    total_labels = _optional_nonneg_int(c, "total_labels", counter_errs)
    conflict_abstained = _optional_nonneg_int(c, "conflict_abstained", counter_errs)
    conflict_manual = _optional_nonneg_int(c, "conflict_manual_selected", counter_errs)
    conflict_missing = _optional_nonneg_int(c, "conflict_missing_predictions", counter_errs)
    conflict_incomp = _optional_nonneg_int(c, "conflict_incomplete", counter_errs)
    conflict_dups = _optional_nonneg_int(c, "conflict_duplicate_predictions", counter_errs)
    conflict_unk = _optional_nonneg_int(c, "conflict_unknown_states", counter_errs)
    dup_preds = _optional_nonneg_int(c, "duplicate_predictions", counter_errs)
    extra_preds = _optional_nonneg_int(c, "extra_predictions", counter_errs)
    malformed_preds = _optional_nonneg_int(c, "malformed_predictions", counter_errs)

    # Check counter consistency invariants.
    consistency_errs: list[str] = []
    if not counter_errs:
        assert gold_resolvable is not None
        assert distinct_ent is not None
        assert gold_ambiguous is not None
        assert gold_conflict is not None
        assert gold_out_of_scope is not None
        assert tp_auto is not None
        assert all_auto is not None
        assert conflict_auto_merges is not None
        assert conflict_exercised is not None

        non_res = gold_ambiguous + gold_conflict + gold_out_of_scope

        if distinct_ent > gold_resolvable:
            consistency_errs.append(
                f"contradictory counters: distinct_resolvable_entities ({distinct_ent}) > gold_resolvable ({gold_resolvable})"
            )
        if tp_auto > all_auto:
            consistency_errs.append(
                f"contradictory counters: tp_auto ({tp_auto}) > all_auto_accepts ({all_auto})"
            )
        if tp_auto > gold_resolvable:
            consistency_errs.append(
                f"contradictory counters: tp_auto ({tp_auto}) > gold_resolvable ({gold_resolvable})"
            )
        if conflict_auto_merges > gold_conflict:
            consistency_errs.append(
                f"contradictory counters: conflict_auto_merges ({conflict_auto_merges}) > gold_conflict ({gold_conflict})"
            )
        if conflict_auto_merges > all_auto:
            consistency_errs.append(
                f"contradictory counters: conflict_auto_merges ({conflict_auto_merges}) > all_auto_accepts ({all_auto})"
            )
        if conflict_exercised > gold_conflict:
            consistency_errs.append(
                f"contradictory counters: conflict_cases_exercised ({conflict_exercised}) > gold_conflict ({gold_conflict})"
            )
        if conflict_abstained is not None and conflict_abstained + conflict_auto_merges < conflict_exercised:
            consistency_errs.append(
                f"contradictory counters: conflict_cases_exercised ({conflict_exercised}) > conflict_abstained ({conflict_abstained}) + conflict_auto_merges ({conflict_auto_merges})"
            )
        if fp_wrong is not None and fp_non_res is not None:
            if tp_auto + fp_wrong + fp_non_res != all_auto:
                consistency_errs.append(
                    f"contradictory counters: tp_auto ({tp_auto}) + fp_auto_wrong_entity ({fp_wrong}) + fp_auto_non_resolvable ({fp_non_res}) != all_auto_accepts ({all_auto})"
                )
            if tp_auto + fp_wrong > gold_resolvable:
                consistency_errs.append(
                    f"contradictory counters: tp_auto ({tp_auto}) + fp_auto_wrong_entity ({fp_wrong}) > gold_resolvable ({gold_resolvable})"
                )
            if fp_non_res > non_res:
                consistency_errs.append(
                    f"contradictory counters: fp_auto_non_resolvable ({fp_non_res}) > gold_non_resolvable ({non_res})"
                )
            if conflict_auto_merges > fp_non_res:
                consistency_errs.append(
                    f"contradictory counters: conflict_auto_merges ({conflict_auto_merges}) > fp_auto_non_resolvable ({fp_non_res})"
                )
        if pending_rows is not None and deferred_rows is not None and incomplete_rows is not None:
            if pending_rows + deferred_rows != incomplete_rows:
                consistency_errs.append(
                    f"contradictory counters: pending_rows ({pending_rows}) + deferred_rows ({deferred_rows}) != incomplete_rows ({incomplete_rows})"
                )
        if checked_scored is not None:
            if gold_resolvable + non_res != checked_scored:
                consistency_errs.append(
                    f"contradictory counters: gold_resolvable ({gold_resolvable}) + non_resolvable ({non_res}) != checked_labels_scored ({checked_scored})"
                )
            if total_labels is not None and checked_scored > total_labels:
                consistency_errs.append(
                    f"contradictory counters: checked_labels_scored ({checked_scored}) > total_labels ({total_labels})"
                )
            if (
                abstained is not None
                and manual_sel is not None
                and incomplete_rows is not None
                and missing_preds is not None
            ):
                outcome_sum = all_auto + abstained + manual_sel + incomplete_rows + missing_preds
                if outcome_sum != checked_scored:
                    consistency_errs.append(
                        f"contradictory counters: outcome sum ({outcome_sum}) != checked_labels_scored ({checked_scored})"
                    )
        if unknown_states is not None and missing_preds is not None and unknown_states > missing_preds:
            consistency_errs.append(
                f"contradictory counters: unknown_identity_states ({unknown_states}) > missing_predictions ({missing_preds})"
            )
        if incomplete_rows is not None and incomplete_rows > 0:
            reasons.append(f"incomplete run rows present (incomplete_rows={incomplete_rows})")
        if manual_sel is not None and manual_sel > 0:
            reasons.append(
                f"manual user_selected decisions present (manual_selected_excluded_from_auto={manual_sel}); excluded from blind automatic release"
            )
        if missing_preds is not None and missing_preds > 0:
            reasons.append(f"missing_predictions={missing_preds} (target 0)")
        if dup_preds is not None and dup_preds > 0:
            reasons.append(f"duplicate_predictions={dup_preds} (target 0)")
        if extra_preds is not None and extra_preds > 0:
            reasons.append(f"extra_predictions={extra_preds} (target 0)")
        if malformed_preds is not None and malformed_preds > 0:
            reasons.append(f"malformed_predictions={malformed_preds} (target 0)")

    if counter_errs or consistency_errs:
        reasons.extend(counter_errs)
        reasons.extend(consistency_errs)
        return False, False, reasons

    assert gold_resolvable is not None
    assert distinct_ent is not None
    assert gold_ambiguous is not None
    assert gold_conflict is not None
    assert gold_out_of_scope is not None
    assert tp_auto is not None
    assert all_auto is not None
    assert conflict_auto_merges is not None
    assert conflict_exercised is not None

    non_res = gold_ambiguous + gold_conflict + gold_out_of_scope
    size_ok = (
        distinct_ent >= ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES
        and gold_resolvable >= ec.V1_MIN_DISTINCT_RESOLVABLE_ENTITIES
        and non_res >= ec.V1_MIN_NON_RESOLVABLE_CASES
    )
    if not size_ok:
        reasons.append(
            f"sample size below v1.0.0 target (distinct_resolvable_entities={distinct_ent}/150, resolvable_rows={gold_resolvable}/150, non_resolvable={non_res}/50)"
        )

    # Check undefined/malformed presentation metrics so contradictory/undefined payloads fail closed.
    for mk in ("auto_precision", "resolvable_auto_coverage"):
        mv = m.get(mk)
        if mv is None or isinstance(mv, bool) or not isinstance(mv, (int, float)) or not math.isfinite(mv):
            reasons.append(f"metric '{mk}' is undefined or non-finite ({mv!r})")

    # Exact integer precision gate: 100 * tp_auto >= 99 * all_auto_accepts with positive denominator.
    if all_auto <= 0:
        reasons.append("automatic precision is undefined (all_auto_accepts=0; positive denominator required)")
    elif 100 * tp_auto < 99 * all_auto:
        reasons.append(
            f"automatic precision below >= 99% target (exact: 100 * {tp_auto} = {100 * tp_auto} < 99 * {all_auto} = {99 * all_auto}; {tp_auto}/{all_auto})"
        )

    # Exact integer coverage gate: 5 * tp_auto >= 4 * gold_resolvable with positive denominator.
    if gold_resolvable <= 0:
        reasons.append("resolvable auto coverage is undefined (gold_resolvable=0; positive denominator required)")
    elif 5 * tp_auto < 4 * gold_resolvable:
        reasons.append(
            f"resolvable auto coverage below >= 80% target (exact: 5 * {tp_auto} = {5 * tp_auto} < 4 * {gold_resolvable} = {4 * gold_resolvable}; {tp_auto}/{gold_resolvable})"
        )

    # Separate conflict gate: at least 1 exercised checked conflict and 0 automatic conflict merges.
    if gold_conflict == 0:
        reasons.append(
            "conflict suite untested (gold_conflict=0, conflict_cases_exercised=0; at least 1 exercised checked conflict with 0 auto-merges required before release)"
        )
    else:
        unexercised_parts: list[str] = []
        if conflict_missing:
            unexercised_parts.append(f"missing={conflict_missing}")
        if conflict_incomp:
            unexercised_parts.append(f"incomplete={conflict_incomp}")
        if conflict_manual:
            unexercised_parts.append(f"manual={conflict_manual}")
        if conflict_dups:
            unexercised_parts.append(f"duplicate={conflict_dups}")
        if conflict_unk:
            unexercised_parts.append(f"unknown_state={conflict_unk}")
        detail_suffix = f" ({', '.join(unexercised_parts)})" if unexercised_parts else ""
        if conflict_exercised < ec.V1_MIN_EXERCISED_CONFLICTS:
            reasons.append(
                f"conflict suite has {gold_conflict} checked conflict(s) but 0 validly exercised non-manual prediction(s){detail_suffix}"
            )
        elif conflict_exercised < gold_conflict:
            reasons.append(
                f"conflict suite partially unexercised ({conflict_exercised}/{gold_conflict} checked conflicts validly exercised{detail_suffix})"
            )
        if conflict_auto_merges != 0:
            reasons.append(f"conflict_auto_merges={conflict_auto_merges} (target 0)")

    return size_ok, len(reasons) == 0, reasons


def _check_jsonl_provenance(ev_path: Path, manifest: dict[str, Any]) -> tuple[bool, list[str], dict[str, Any]]:
    """Inspect authoritative manifest + per-row JSONL provenance flags. Fail closed for release."""
    reasons: list[str] = []
    replay_rows = 0
    synthetic_rows = 0
    sample_rows = 0
    manual_rows = 0
    pending_rows = 0
    deferred_rows = 0
    total_rows = 0
    if manifest.get("replay_data_present") is True:
        reasons.append("manifest marks replay_data_present=true (offline replay cannot certify blind release)")
    if manifest.get("replay_configured") is True:
        reasons.append("manifest marks replay_configured=true (replay mode cannot certify blind release)")
    if manifest.get("sample_data_present") is True:
        reasons.append("manifest marks sample_data_present=true (sample fixture cannot certify blind release)")
    if manifest.get("sample_dataset_configured") is True:
        reasons.append("manifest marks sample_dataset_configured=true (sample dataset mode cannot certify blind release)")
    run_status = manifest.get("run_status")
    if run_status is not None and str(run_status).lower() != "completed":
        reasons.append(f"manifest run_status={run_status!r} (partial/unfinished run cannot certify blind release)")
    ds_ns = manifest.get("dataset_namespace")
    if ds_ns != "normal":
        reasons.append(f"manifest dataset_namespace={ds_ns!r} (only 'normal' eligible for blind release)")
    if manifest.get("replay_data_present") is None or manifest.get("sample_data_present") is None:
        reasons.append("manifest missing required replay_data_present/sample_data_present provenance flags")

    if ev_path.exists() and not ev_path.is_dir():
        try:
            with ev_path.open(encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    total_rows += 1
                    row_status = str(obj.get("status") or "done").strip().lower()
                    if row_status == "pending":
                        pending_rows += 1
                        continue
                    if row_status == "deferred":
                        deferred_rows += 1
                        diag = obj.get("deferred_diagnostics") or {}
                        if isinstance(diag, dict):
                            if diag.get("synthetic_demo") is True:
                                synthetic_rows += 1
                            for src in diag.get("sources") or []:
                                rm = str((src or {}).get("retrieval_mode") or "").lower()
                                if rm == "offline_replay":
                                    replay_rows += 1
                                    break
                                if rm == "fixture_synthetic":
                                    sample_rows += 1
                                    break
                        continue
                    rec = obj.get("record") or {}
                    if not isinstance(rec, dict):
                        continue
                    if rec.get("synthetic_demo") is True:
                        synthetic_rows += 1
                    if str(rec.get("identity_state") or "").lower() == "user_selected":
                        manual_rows += 1
                    for src in rec.get("sources") or []:
                        rm = str(src.get("retrieval_mode") or "").lower()
                        if rm == "offline_replay":
                            replay_rows += 1
                            break
                        if rm == "fixture_synthetic":
                            sample_rows += 1
                            break
        except (OSError, UnicodeDecodeError) as e:
            reasons.append(f"unreadable evidence JSONL during provenance check: {e}")

    if pending_rows > 0 or deferred_rows > 0:
        reasons.append(f"evidence JSONL contains {pending_rows} pending and {deferred_rows} deferred row(s) (partial snapshot)")
    if synthetic_rows > 0:
        reasons.append(f"{synthetic_rows} record(s) marked synthetic_demo=true")
    if replay_rows > 0:
        reasons.append(f"{replay_rows} record(s) retrieved via offline_replay")
    if sample_rows > 0:
        reasons.append(f"{sample_rows} record(s) retrieved via fixture_synthetic")
    if manual_rows > 0:
        reasons.append(f"{manual_rows} record(s) contain manual user_selected decisions (excluded from blind auto metrics)")
    summary = {
        "mode": "intel_bundle_dual",
        "dataset_namespace": ds_ns,
        "run_status": run_status,
        "complete": pending_rows == 0 and deferred_rows == 0 and (run_status is None or str(run_status).lower() == "completed"),
        "replay_data_present": manifest.get("replay_data_present"),
        "replay_configured": manifest.get("replay_configured"),
        "sample_data_present": manifest.get("sample_data_present"),
        "sample_dataset_configured": manifest.get("sample_dataset_configured"),
        "total_jsonl_rows": total_rows,
        "pending_rows": pending_rows,
        "deferred_rows": deferred_rows,
        "synthetic_demo_rows": synthetic_rows,
        "offline_replay_rows": replay_rows,
        "fixture_synthetic_rows": sample_rows,
        "manual_selected_rows": manual_rows,
        "input_sha256": manifest.get("input_sha256"),
        "local_auth_note": ec.DIGEST_TRUTH_NOTE,
    }
    return len(reasons) == 0, reasons, summary


def _verify_manifest_file_sha(manifest_path: Path, manifest: dict[str, Any], key: str, target: Path) -> list[str]:
    entry = (manifest.get("files") or {}).get(key) or {}
    expected = str(entry.get("sha256") or "").strip().lower()
    if not expected:
        return [f"manifest missing files.{key}.sha256"]
    if not target.exists():
        return [f"companion file missing: {target.name}"]
    if target.is_dir():
        return [f"companion path is a directory: {target.name}"]
    try:
        actual = sha256_file(target).lower()
    except OSError as e:
        return [f"companion file unreadable ({target.name}): {e}"]
    if actual != expected:
        return [f"SHA-256 mismatch for {target.name} (manifest={expected}, actual={actual})"]
    return []


def _find_role_manifest_entry(
    frozen_files: dict[str, Any],
    role: str,
) -> tuple[str | None, Any]:
    default_name = ec.ROLE_DEFAULT_FILENAMES[role]
    for rel, meta in frozen_files.items():
        if isinstance(meta, dict) and str(meta.get("role") or "").strip().lower() == role:
            return rel, meta
    for rel, meta in frozen_files.items():
        if Path(rel).name.lower() == default_name:
            return rel, meta
    return None, None


def _hash_required_role(
    role: str,
    target_path: Path,
    expected_sha: str,
    reasons: list[str],
) -> str | None:
    if not target_path.exists():
        reasons.append(f"missing frozen {role} file: '{target_path.name}'")
        return None
    if target_path.is_dir():
        reasons.append(f"unreadable frozen {role} file (path is a directory): '{target_path.name}'")
        return None
    try:
        actual_sha = sha256_file(target_path).lower()
    except OSError as e:
        reasons.append(f"unreadable frozen {role} file '{target_path.name}': {e}")
        return None
    if expected_sha and actual_sha != expected_sha:
        reasons.append(
            f"{role} file '{target_path.name}' SHA-256 disagrees with --eval-manifest (manifest={expected_sha}, actual={actual_sha})"
        )
    return actual_sha


def _verify_eval_binding_detailed(
    eval_manifest_path: Path,
    labels_path: Path,
    bundle_man: dict[str, Any],
    equivalences_path: Path | None,
    queries_path: Path | None = None,
    evidence_path: Path | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Bind all four frozen evaluation input roles to actual readable bytes and bundle input_sha256."""
    details: dict[str, Any] = {
        "eval_manifest": None,
        "bound_paths": {},
        "bound_digests": {},
    }
    if not eval_manifest_path.exists():
        return False, [f"missing --eval-manifest file: '{eval_manifest_path.name}'"], details
    if eval_manifest_path.is_dir():
        return False, [f"unreadable --eval-manifest (path is a directory): '{eval_manifest_path.name}'"], details
    try:
        raw_text = eval_manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return False, [f"unreadable --eval-manifest file: {e}"], details
    try:
        eman = json.loads(raw_text)
    except json.JSONDecodeError as e:
        return False, [f"malformed --eval-manifest JSON: {e}"], details
    if not isinstance(eman, dict):
        return False, ["malformed --eval-manifest: top-level JSON is not an object"], details

    details["eval_manifest"] = eman
    ff = eman.get("frozen_files") or eman.get("files")
    if not isinstance(ff, dict) or not ff:
        return False, ["malformed --eval-manifest: missing non-empty frozen_files/files mapping"], details

    reasons: list[str] = []

    def role_spec(role: str) -> tuple[str | None, str, bool]:
        rel, entry = _find_role_manifest_entry(ff, role)
        if rel is None:
            return None, "", False
        if isinstance(entry, dict):
            sha = _valid_hex64(entry.get("sha256"))
        elif isinstance(entry, str):
            sha = _valid_hex64(entry)
        else:
            sha = ""
        return rel, sha, True

    # 1. labels (REQUIRED; binds actual --labels bytes)
    lbl_rel, exp_lbl_sha, lbl_present = role_spec("labels")
    if not lbl_present or not exp_lbl_sha:
        reasons.append("malformed --eval-manifest: missing valid 64-hex SHA-256 for frozen labels.csv")
    lbl_sha = _hash_required_role("labels", labels_path, exp_lbl_sha, reasons)
    details["bound_paths"]["labels"] = labels_path
    if lbl_sha:
        details["bound_digests"]["labels"] = lbl_sha

    # 2. queries (REQUIRED; actual file MUST exist & be readable, match manifest AND bundle input_sha256)
    q_rel, exp_q_sha, q_present = role_spec("queries")
    if not q_present or not exp_q_sha:
        reasons.append("malformed --eval-manifest: missing valid 64-hex SHA-256 for frozen queries.csv")
    resolved_q: Path | None = queries_path
    if resolved_q is None:
        rel_name = q_rel or "queries.csv"
        try:
            resolved_q = safe_manifest_child(eval_manifest_path, rel_name)
        except ValueError as e:
            reasons.append(f"malformed --eval-manifest queries path: {e}")
            resolved_q = None
    q_sha: str | None = None
    if resolved_q is not None:
        details["bound_paths"]["queries"] = resolved_q
        q_sha = _hash_required_role("queries", resolved_q, exp_q_sha, reasons)
        if q_sha:
            details["bound_digests"]["queries"] = q_sha

    bundle_in_sha = _valid_hex64(bundle_man.get("input_sha256"))
    if not bundle_in_sha:
        reasons.append("bundle manifest lacks valid input_sha256 (cannot prove binding to frozen queries.csv)")
    elif exp_q_sha and exp_q_sha != bundle_in_sha:
        reasons.append("bundle input_sha256 disagrees with --eval-manifest frozen queries.csv SHA-256")
    elif q_sha and q_sha != bundle_in_sha:
        reasons.append("bundle input_sha256 disagrees with actual frozen queries.csv bytes")

    # 3. evidence (REQUIRED; actual file MUST exist & be readable and match manifest)
    ev_rel, exp_ev_sha, ev_present = role_spec("evidence")
    if not ev_present or not exp_ev_sha:
        reasons.append("malformed --eval-manifest: missing valid 64-hex SHA-256 for frozen evidence.csv")
    resolved_ev: Path | None = evidence_path
    if resolved_ev is None:
        rel_name = ev_rel or "evidence.csv"
        try:
            resolved_ev = safe_manifest_child(eval_manifest_path, rel_name)
        except ValueError as e:
            reasons.append(f"malformed --eval-manifest evidence path: {e}")
            resolved_ev = None
    if resolved_ev is not None:
        details["bound_paths"]["evidence"] = resolved_ev
        ev_sha = _hash_required_role("evidence", resolved_ev, exp_ev_sha, reasons)
        if ev_sha:
            details["bound_digests"]["evidence"] = ev_sha

    # 4. equivalences (REQUIRED whenever declared in manifest OR supplied on CLI)
    eq_rel, exp_eq_sha, eq_present = role_spec("equivalences")
    if eq_present and not exp_eq_sha:
        reasons.append("malformed --eval-manifest: invalid 64-hex SHA-256 for frozen equivalences.csv")
    if equivalences_path is not None:
        details["bound_paths"]["equivalences"] = equivalences_path
        if not eq_present or not exp_eq_sha:
            reasons.append("--equivalences supplied but --eval-manifest lacks valid equivalences.csv SHA-256")
        eq_sha = _hash_required_role("equivalences", equivalences_path, exp_eq_sha, reasons)
        if eq_sha:
            details["bound_digests"]["equivalences"] = eq_sha
    elif eq_present:
        reasons.append("--eval-manifest binds equivalences.csv but --equivalences was not provided")
        if eq_rel:
            try:
                eq_disk = safe_manifest_child(eval_manifest_path, eq_rel)
                if not eq_disk.exists():
                    reasons.append(f"missing frozen equivalences file: '{eq_disk.name}'")
            except ValueError as e:
                reasons.append(f"malformed --eval-manifest equivalences path: {e}")

    return len(reasons) == 0, reasons, details


def _verify_eval_binding(
    eval_manifest_path: Path,
    labels_path: Path,
    bundle_man: dict[str, Any],
    equivalences_path: Path | None,
    queries_path: Path | None = None,
    evidence_path: Path | None = None,
) -> tuple[bool, list[str]]:
    """Strict cryptographic binding across frozen evaluation inputs and bundle input_sha256."""
    ok, reasons, _details = _verify_eval_binding_detailed(
        eval_manifest_path=eval_manifest_path,
        labels_path=labels_path,
        bundle_man=bundle_man,
        equivalences_path=equivalences_path,
        queries_path=queries_path,
        evidence_path=evidence_path,
    )
    return ok, reasons


def _eval_manifest_marks_synthetic(eman: dict[str, Any]) -> str | None:
    if eman.get("is_synthetic") is True or eman.get("synthetic") is True or eman.get("synthetic_demo") is True:
        return "eval manifest explicitly sets synthetic flag"
    for field in ("purpose", "evaluation_status", "dataset_kind", "mode"):
        val = eman.get(field)
        if isinstance(val, str):
            low = val.strip().lower()
            for marker in SYNTHETIC_PURPOSE_MARKERS:
                if marker in low:
                    return f"eval manifest {field}={val!r} explicitly marks non-blind/synthetic dataset"
    return None


def _run_bound_evaluation_validation(
    eval_manifest_path: Path,
    binding_details: dict[str, Any],
    inspected_cases: set[str],
    inspected_from_paths: list[Path],
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Run substantive validator checks on the exact bound evaluation files before blind claims."""
    reasons: list[str] = []
    eman = binding_details.get("eval_manifest")
    if isinstance(eman, dict):
        syn_reason = _eval_manifest_marks_synthetic(eman)
        if syn_reason:
            reasons.append(syn_reason)

    # Load development inspection history from explicit --inspected-from plus sibling runs/history.json.
    effective_inspected = set(inspected_cases)
    hist_paths: list[Path] = list(inspected_from_paths)
    sibling_hist = eval_manifest_path.parent / "runs" / "history.json"
    if sibling_hist.exists() and sibling_hist not in hist_paths:
        hist_paths.append(sibling_hist)

    for hp in hist_paths:
        if not hp.exists() or hp.is_dir():
            reasons.append(f"unreadable development inspection history file: '{hp.name}'")
            continue
        try:
            hobj = json.loads(hp.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            reasons.append(f"malformed development inspection history '{hp.name}': {e}")
            continue
        if not isinstance(hobj, dict):
            reasons.append(f"malformed development inspection history '{hp.name}': top-level JSON must be an object")
            continue
        for c in hobj.get("development_inspected_cases") or []:
            s = str(c).strip()
            if s:
                effective_inspected.add(s)

    bound_paths = binding_details.get("bound_paths") or {}
    bound_digests = binding_details.get("bound_digests") or {}
    labels_p = bound_paths.get("labels")
    queries_p = bound_paths.get("queries")
    evidence_p = bound_paths.get("evidence")
    equiv_p = bound_paths.get("equivalences")

    if not labels_p or not queries_p or not evidence_p:
        reasons.append("cannot run substantive evaluation validation: bound labels/queries/evidence path missing")
        return False, reasons, None
    for role, path in (("labels", labels_p), ("queries", queries_p), ("evidence", evidence_p)):
        if not path.exists() or path.is_dir():
            reasons.append(f"cannot validate bound {role} file: missing or unreadable '{path.name}'")
            return False, reasons, None

    val_rep = val_mod.validate_evaluation_set(
        labels_path=labels_p,
        evidence_path=evidence_p,
        queries_path=queries_p,
        manifest_path=eval_manifest_path,
        equivalences_path=equiv_p,
        extra_inspected_cases=effective_inspected,
    )

    # Confirm exact bound bytes did not shift between binding and validation.
    for role, path in bound_paths.items():
        prev = bound_digests.get(role)
        if prev and path.exists() and not path.is_dir():
            try:
                now_sha = sha256_file(path).lower()
                if now_sha != prev:
                    reasons.append(f"bound {role} file changed between binding and validation")
            except OSError as e:
                reasons.append(f"bound {role} file unreadable after validation: {e}")

    if not val_rep.get("ok"):
        for err in val_rep.get("errors") or []:
            reasons.append(f"evaluation validation failed: {err}")

    contaminated = val_rep.get("contaminated_checked_cases") or []
    if contaminated:
        exposed_fams = val_rep.get("exposed_development_families") or []
        reasons.append(
            f"evaluation validation detected {len(contaminated)} development-inspected/contaminated checked case(s) {contaminated[:10]} (exposed families: {exposed_fams[:10]})"
        )

    return len(reasons) == 0, reasons, val_rep


def _check_bundle_record_parity(
    cp: dict[str, dict[str, Any]],
    jp: dict[str, dict[str, Any]],
) -> tuple[bool, list[str]]:
    errs: list[str] = []
    c_keys = list(cp.keys())
    j_keys = list(jp.keys())
    if c_keys != j_keys:
        if set(c_keys) != set(j_keys):
            only_c = sorted(set(c_keys) - set(j_keys))
            only_j = sorted(set(j_keys) - set(c_keys))
            errs.append(f"CSV/JSONL row_key set mismatch (csv_only={only_c[:5]}, jsonl_only={only_j[:5]})")
        else:
            errs.append("CSV/JSONL row order mismatch")
    for k in c_keys:
        if k not in jp:
            continue
        cr, jr = cp[k], jp[k]
        if cr["identity_state"] != jr["identity_state"]:
            errs.append(f"row {k!r}: identity_state mismatch (csv={cr['identity_state']}, jsonl={jr['identity_state']})")
        if sorted(cr.get("predicted_scoped_ids") or []) != sorted(jr.get("predicted_scoped_ids") or []):
            errs.append(
                f"row {k!r}: selected scoped IDs mismatch (csv={cr.get('predicted_scoped_ids')}, jsonl={jr.get('predicted_scoped_ids')})"
            )
    return len(errs) == 0, errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Score Company Intel predictions offline against frozen labels.")
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--predictions", type=Path, default=None, help="CSV or JSONL predictions file (optional when --manifest is passed to score & cross-check both)")
    ap.add_argument("--manifest", type=Path, default=None, help="Company Intel bundle .manifest.json for strict prefix & row_key scoring")
    ap.add_argument(
        "--format",
        dest="pred_format",
        choices=("auto", "intel-csv", "intel-jsonl", "standalone"),
        default="auto",
    )
    ap.add_argument("--equivalences", type=Path, default=None, help="Optional CSV of documented scoped_id equivalences with source_url")
    ap.add_argument("--eval-manifest", type=Path, default=None, help="Optional frozen evaluation manifest.json for strict release binding and validation")
    ap.add_argument("--queries", type=Path, default=None, help="Optional explicit frozen queries.csv path bound under --eval-manifest")
    ap.add_argument("--evidence", type=Path, default=None, help="Optional explicit frozen evidence.csv path bound under --eval-manifest")
    ap.add_argument("--inspected-cases", type=str, default="", help="Optional comma-separated development-inspected case IDs")
    ap.add_argument("--inspected-from", type=Path, action="append", default=[], help="Optional history JSON file(s) listing development_inspected_cases")
    ap.add_argument("--baseline", action="append", default=[], help="Optional name=path standalone baseline predictions CSV")
    ap.add_argument("--held-out-verified", action="store_true", help="Request held-out release-metric eligibility (verified against provenance, binding, and validator checks)")
    ap.add_argument("--strict", action="store_true", help="Exit nonzero on join, provenance, validation, or release-readiness failures as well as integrity failures")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    if args.predictions is None and args.manifest is None:
        print("error: provide --predictions and/or --manifest", file=sys.stderr)
        return 3

    try:
        labels, label_errs = load_labels(args.labels)
        if label_errs:
            print(json.dumps({"error": "invalid labels file", "details": label_errs}, indent=2), file=sys.stderr)
            return 3
        equiv = load_equivalences(args.equivalences) if args.equivalences else {}
        manifest = load_manifest(args.manifest) if args.manifest else None
    except ValueError as e:
        print(json.dumps({"error": str(e)}, indent=2), file=sys.stderr)
        return 3

    inspected_cases: set[str] = {c.strip() for c in args.inspected_cases.split(",") if c.strip()}

    # Route ANY recognized Company Intel bundle (explicit --manifest OR auto-discovered companion)
    # through the single authoritative dual-bundle verifier!
    auto_bundle_manifest: Path | None = None
    if args.manifest is not None:
        auto_bundle_manifest = args.manifest
    elif args.predictions is not None and args.pred_format in ("auto", "intel-csv", "intel-jsonl"):
        auto_bundle_manifest = discover_companion_manifest(args.predictions)

    report: dict[str, Any] = {"baselines": {}}
    exit_code = 0

    try:
        if auto_bundle_manifest is not None and args.pred_format != "standalone":
            bundle_man_path = auto_bundle_manifest
            bundle_man = manifest if args.manifest is not None else load_manifest(bundle_man_path)
            assert bundle_man is not None
            failure_reasons: list[str] = []

            schema_ver = str(bundle_man.get("schema_version") or "")
            schema_ok = schema_ver in SUPPORTED_SCHEMA_VERSIONS
            if not schema_ok:
                failure_reasons.append(f"unsupported manifest schema_version {schema_ver!r} (expected {sorted(SUPPORTED_SCHEMA_VERSIONS)})")

            csv_rel = (bundle_man.get("files") or {}).get("csv", {}).get("path")
            ev_rel = (bundle_man.get("files") or {}).get("evidence_jsonl", {}).get("path")
            if not csv_rel or not ev_rel:
                raise ValueError("manifest missing companion csv or evidence_jsonl path")
            csv_path = safe_manifest_child(bundle_man_path, csv_rel)
            ev_path = safe_manifest_child(bundle_man_path, ev_rel)

            # Reject conflicting --manifest + --predictions paths!
            if args.predictions is not None:
                pred_resolved = args.predictions.resolve()
                if pred_resolved != csv_path.resolve() and pred_resolved != ev_path.resolve():
                    raise ValueError(
                        f"--predictions '{args.predictions.name}' conflicts with manifest companions '{csv_path.name}' and '{ev_path.name}'"
                    )

            csv_errs = _verify_manifest_file_sha(bundle_man_path, bundle_man, "csv", csv_path)
            ev_errs = _verify_manifest_file_sha(bundle_man_path, bundle_man, "evidence_jsonl", ev_path)
            failure_reasons.extend(csv_errs)
            failure_reasons.extend(ev_errs)

            cp, cd, cm = (
                load_intel_csv_predictions(csv_path, bundle_man)
                if csv_path.exists() and not csv_path.is_dir()
                else ({}, [], [f"missing {csv_path.name}"])
            )
            jp, jd, jm = (
                load_intel_jsonl_predictions(ev_path)
                if ev_path.exists() and not ev_path.is_dir()
                else ({}, [], [f"missing {ev_path.name}"])
            )
            if cm:
                failure_reasons.extend([f"csv malformed: {x}" for x in cm[:5]])
            if jm:
                failure_reasons.extend([f"jsonl malformed: {x}" for x in jm[:5]])
            if cd:
                failure_reasons.append(f"csv contains {len(cd)} duplicate row_key(s)")
            if jd:
                failure_reasons.append(f"jsonl contains {len(jd)} duplicate row_key(s)")

            declared_count = bundle_man.get("row_count")
            count_ok = True
            if bundle_man.get("envelope_version") == "2.0.0" and (
                isinstance(declared_count, bool) or not isinstance(declared_count, int)
            ):
                count_ok = False
                failure_reasons.append("manifest missing required integer 'row_count'")
            elif isinstance(declared_count, int) and not isinstance(declared_count, bool) and (
                len(cp) != declared_count or len(jp) != declared_count
            ):
                count_ok = False
                failure_reasons.append(
                    f"declared manifest row_count={declared_count} disagrees with parsed rows (csv={len(cp)}, jsonl={len(jp)})"
                )

            file_integrity_ok = (
                len(csv_errs) == 0 and len(ev_errs) == 0 and not cm and not jm and not cd and not jd and count_ok
            )

            row_parity_ok, row_parity_errs = _check_bundle_record_parity(cp, jp)
            failure_reasons.extend(row_parity_errs)

            all_bundle_errs = list(failure_reasons)
            csv_res = score_dataset(labels, cp, cd, cm, equiv, csv_errs)
            jsonl_res = score_dataset(labels, jp, jd, jm, equiv, ev_errs)
            parsed_outcomes_equal = (
                csv_res["counts"] == jsonl_res["counts"]
                and csv_res["details"] == jsonl_res["details"]
                and csv_res["join_issues"] == jsonl_res["join_issues"]
            )
            parity_ok = row_parity_ok and parsed_outcomes_equal
            if not parsed_outcomes_equal and row_parity_ok:
                failure_reasons.append("CSV and JSONL scored outcomes disagree")
                all_bundle_errs.append("CSV and JSONL scored outcomes disagree")

            bundle_ok = file_integrity_ok and schema_ok and parity_ok
            joins_ok = (
                not csv_res["join_issues"]["missing_case_ids"]
                and not csv_res["join_issues"]["duplicate_case_ids"]
                and not csv_res["join_issues"]["extra_case_ids"]
                and not csv_res["join_issues"]["malformed_lines"]
                and not jsonl_res["join_issues"]["missing_case_ids"]
                and not jsonl_res["join_issues"]["duplicate_case_ids"]
                and not jsonl_res["join_issues"]["extra_case_ids"]
                and not jsonl_res["join_issues"]["malformed_lines"]
                and csv_res["counts"]["unknown_identity_states"] == 0
                and jsonl_res["counts"]["unknown_identity_states"] == 0
            )

            provenance_ok, provenance_reasons, provenance_summary = _check_jsonl_provenance(ev_path, bundle_man)
            if bundle_man.get("envelope_version") == "2.0.0":
                for k in ("completed_rows", "pending_rows", "deferred_rows"):
                    val_k = bundle_man.get(k)
                    if isinstance(val_k, bool) or not isinstance(val_k, int):
                        failure_reasons.append(f"manifest missing required integer '{k}'")
                        bundle_ok = False
                if (
                    isinstance(declared_count, int)
                    and not isinstance(declared_count, bool)
                    and _is_strict_nonneg_int(bundle_man.get("completed_rows"))
                    and _is_strict_nonneg_int(bundle_man.get("pending_rows"))
                    and _is_strict_nonneg_int(bundle_man.get("deferred_rows"))
                ):
                    m_done = bundle_man["completed_rows"]
                    m_pend = bundle_man["pending_rows"]
                    m_def = bundle_man["deferred_rows"]
                    if (
                        m_done + m_pend + m_def != declared_count
                        or m_pend != provenance_summary["pending_rows"]
                        or m_def != provenance_summary["deferred_rows"]
                    ):
                        failure_reasons.append(
                            "manifest status counters disagree with row_count or evidence envelopes"
                        )
                        bundle_ok = False
            run_complete = bool(
                bundle_ok
                and provenance_summary.get("complete")
                and csv_res["counts"]["incomplete_rows"] == 0
                and jsonl_res["counts"]["incomplete_rows"] == 0
            )

            # Strict four-role frozen evaluation manifest binding + substantive validation.
            eval_binding_ok = False
            eval_binding_reasons: list[str] = []
            eval_validation_ok = False
            eval_validation_reasons: list[str] = []
            eval_validation_summary: dict[str, Any] | None = None
            if args.eval_manifest is not None:
                eval_binding_ok, eval_binding_reasons, binding_details = _verify_eval_binding_detailed(
                    eval_manifest_path=args.eval_manifest,
                    labels_path=args.labels,
                    bundle_man=bundle_man,
                    equivalences_path=args.equivalences,
                    queries_path=args.queries,
                    evidence_path=args.evidence,
                )
                if eval_binding_ok:
                    eval_validation_ok, eval_validation_reasons, val_rep = _run_bound_evaluation_validation(
                        eval_manifest_path=args.eval_manifest,
                        binding_details=binding_details,
                        inspected_cases=inspected_cases,
                        inspected_from_paths=list(args.inspected_from or []),
                    )
                    if val_rep is not None:
                        eval_validation_summary = {
                            "ok": val_rep["ok"],
                            "meets_v1_size_target": val_rep["meets_v1_size_target"],
                            "counts": val_rep["counts"],
                            "contaminated_checked_cases": val_rep["contaminated_checked_cases"],
                            "exposed_development_families": val_rep["exposed_development_families"],
                            "questionable_joins": val_rep["questionable_joins"],
                        }
                else:
                    eval_validation_reasons = [
                        "substantive evaluation validation skipped because four-role --eval-manifest binding failed"
                    ]
            else:
                eval_validation_reasons = [
                    "evaluation validation not run (pass --eval-manifest matching frozen inputs)"
                ]

            held_out_eligible = bool(
                args.held_out_verified
                and bundle_ok
                and joins_ok
                and provenance_ok
                and eval_binding_ok
                and eval_validation_ok
                and run_complete
            )
            elig_reasons: list[str] = []
            if not bundle_ok:
                elig_reasons.extend(all_bundle_errs)
            if not joins_ok:
                elig_reasons.append("label/prediction join check failed")
            if not provenance_ok:
                elig_reasons.extend(provenance_reasons)
            if not eval_binding_ok:
                elig_reasons.extend(
                    eval_binding_reasons
                    if eval_binding_reasons
                    else ["evaluation freeze binding not verified (pass --eval-manifest matching frozen files and input_sha256)"]
                )
            if not eval_validation_ok:
                elig_reasons.extend(eval_validation_reasons)
            if not args.held_out_verified:
                elig_reasons.append("--held-out-verified not asserted (diagnostic mode only)")

            # Keep system, system_jsonl, and top-level bundle_verdict strictly consistent!
            if not held_out_eligible:
                for res in (csv_res, jsonl_res):
                    res["eligible_for_release_metrics"] = False
                    for r in elig_reasons:
                        if r not in res["ineligibility_reasons"]:
                            res["ineligibility_reasons"].append(r)

            size_ok, release_ready, release_reasons = _evaluate_release_readiness(
                bundle_ok=bundle_ok,
                joins_ok=joins_ok,
                provenance_ok=provenance_ok,
                held_out_eligible=held_out_eligible,
                res=csv_res,
                provenance_reasons=provenance_reasons,
                eval_binding_ok=eval_binding_ok,
                eval_validation_ok=eval_validation_ok,
                eval_validation_reasons=eval_validation_reasons,
            )
            for br in eval_binding_reasons:
                if br not in release_reasons:
                    release_reasons.append(br)

            # Never allow contradictory green verdict if JSONL disagreed with CSV readiness.
            if release_ready:
                j_size_ok, j_ready, j_reasons = _evaluate_release_readiness(
                    bundle_ok=bundle_ok,
                    joins_ok=joins_ok,
                    provenance_ok=provenance_ok,
                    held_out_eligible=held_out_eligible,
                    res=jsonl_res,
                    provenance_reasons=provenance_reasons,
                    eval_binding_ok=eval_binding_ok,
                    eval_validation_ok=eval_validation_ok,
                    eval_validation_reasons=eval_validation_reasons,
                )
                if not j_ready or not j_size_ok:
                    release_ready = False
                    size_ok = size_ok and j_size_ok
                    for jr in j_reasons:
                        if jr not in release_reasons:
                            release_reasons.append(jr)

            report["manifest_used"] = str(bundle_man_path)
            report["mode"] = "intel_bundle_dual"
            report["csv_jsonl_parity"] = parity_ok
            report["provenance"] = provenance_summary
            if eval_validation_summary is not None:
                report["evaluation_validation"] = eval_validation_summary
            report["bundle_verdict"] = {
                "ok": bundle_ok,
                "complete": run_complete,
                "schema_ok": schema_ok,
                "file_integrity_ok": file_integrity_ok,
                "joins_ok": joins_ok,
                "parity_ok": parity_ok,
                "parsed_outcomes_equal": parsed_outcomes_equal,
                "provenance_ok": provenance_ok,
                "evaluation_binding_ok": eval_binding_ok,
                "evaluation_validation_ok": eval_validation_ok,
                "held_out_eligible": held_out_eligible,
                "sample_size_meets_v1_target": size_ok,
                "release_ready": release_ready,
                "failure_reasons": failure_reasons,
                "provenance_reasons": provenance_reasons,
                "evaluation_binding_reasons": eval_binding_reasons,
                "evaluation_validation_reasons": eval_validation_reasons,
                "release_blocking_reasons": release_reasons,
                "digest_truth_note": ec.DIGEST_TRUTH_NOTE,
            }
            report["system"] = csv_res
            report["system_jsonl"] = jsonl_res
            if (
                not bundle_ok
                or (args.held_out_verified and not held_out_eligible)
                or (args.strict and (not joins_ok or not release_ready))
            ):
                exit_code = 3
        else:
            assert args.predictions is not None
            preds, dups, malf, mode_used, _ = load_predictions(
                args.predictions,
                manifest=manifest,
                pred_format=args.pred_format,
            )
            report["mode"] = mode_used
            sys_res = score_dataset(labels, preds, dups, malf, equiv, [])
            joins_ok = (
                not sys_res["join_issues"]["missing_case_ids"]
                and not sys_res["join_issues"]["duplicate_case_ids"]
                and not sys_res["join_issues"]["extra_case_ids"]
                and not sys_res["join_issues"]["malformed_lines"]
                and sys_res["counts"]["unknown_identity_states"] == 0
            )
            file_integrity_ok = not malf and not dups
            bundle_ok = file_integrity_ok
            # Standalone CSVs are diagnostic-only — NEVER eligible for blind held-out release credit!
            provenance_ok = False
            provenance_reasons = [
                f"standalone prediction format ({mode_used}) lacks authoritative Company Intel bundle provenance; diagnostic use only"
            ]
            held_out_eligible = False
            sys_res["eligible_for_release_metrics"] = False
            for r in provenance_reasons:
                if r not in sys_res["ineligibility_reasons"]:
                    sys_res["ineligibility_reasons"].append(r)
            size_ok, release_ready, release_reasons = _evaluate_release_readiness(
                bundle_ok=bundle_ok,
                joins_ok=joins_ok,
                provenance_ok=provenance_ok,
                held_out_eligible=held_out_eligible,
                res=sys_res,
                provenance_reasons=provenance_reasons,
                eval_binding_ok=False,
                eval_validation_ok=False,
                eval_validation_reasons=["standalone predictions cannot bind a verified Company Intel bundle to a frozen evaluation manifest"],
            )
            report["provenance"] = {
                "mode": mode_used,
                "local_auth_note": "Standalone CSV files carry no cryptographic bundle manifest or retrieval provenance.",
            }
            report["bundle_verdict"] = {
                "ok": bundle_ok,
                "schema_ok": True,
                "file_integrity_ok": file_integrity_ok,
                "joins_ok": joins_ok,
                "parity_ok": None,
                "parsed_outcomes_equal": None,
                "provenance_ok": provenance_ok,
                "evaluation_binding_ok": False,
                "evaluation_validation_ok": False,
                "held_out_eligible": held_out_eligible,
                "sample_size_meets_v1_target": size_ok,
                "release_ready": release_ready,
                "failure_reasons": malf[:5],
                "provenance_reasons": provenance_reasons,
                "evaluation_binding_reasons": ["standalone format does not support release bundle binding"],
                "evaluation_validation_reasons": [],
                "release_blocking_reasons": release_reasons,
                "digest_truth_note": ec.DIGEST_TRUTH_NOTE,
            }
            report["system"] = sys_res
            if not bundle_ok or args.held_out_verified or (args.strict and (not joins_ok or not release_ready)):
                exit_code = 3

        for spec in args.baseline:
            if "=" not in spec:
                raise ValueError(f"invalid --baseline '{spec}' (expected name=path)")
            name, bpath = spec.split("=", 1)
            bp, bd, bm = load_standalone_baseline_csv(Path(bpath))
            report["baselines"][name.strip()] = score_dataset(labels, bp, bd, bm, equiv)
    except ValueError as e:
        print(json.dumps({"error": str(e)}, indent=2), file=sys.stderr)
        return 3

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
