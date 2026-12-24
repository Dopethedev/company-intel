#!/usr/bin/env python3
"""Shared canonical identity, transitive equivalence, and eligibility helpers.

Single source of truth imported by evaluation/validate.py, evaluation/score.py,
evaluation/rank_report.py, and evaluation/readiness.py.

Design invariants:
- Standard library only; read-only, deterministic, zero network/SQLite access.
- Registry scopes remain distinct unless documented evidence-backed links in
  equivalences.csv connect them.
- Multiple names, domains, case IDs, or documented aliases for one target
  represent one canonical entity.
- Separate subsidiaries with distinct legal identities may share a corporate
  family; corporate families separate evaluation splits while scoped IDs count
  distinct entities.
- Never link entities by company name or shared corporate family alone.
"""

from __future__ import annotations

import csv
import hashlib
import re
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

KNOWN_DISPOSITIONS = {"resolvable", "ambiguous", "conflict", "out_of_scope"}
KNOWN_STATUSES = {"checked", "provisional", "disputed"}
KNOWN_INPUT_CLASSES = {
    "exact_id",
    "name_only",
    "brand_only",
    "domain_only",
    "name_domain",
    "contradiction",
    "out_of_scope",
}
DOMAIN_INPUT_CLASSES = {"domain_only", "name_domain"}

V1_MIN_DISTINCT_RESOLVABLE_ENTITIES = 150
V1_MIN_NON_RESOLVABLE_CASES = 50
V1_MIN_EXERCISED_CONFLICTS = 1

EXCLUDED_FAMILIES = {
    "tesco",
    "barclays",
    "natwest",
    "tsb",
    "microsoft",
    "microsoft uk",
    "national grid",
    "lloyds",
    "bank of scotland",
    "bp",
    "apple",
    "meridian",
    "meridian cloud",
    "meridian cloud systems",
    "northstar",
    "northstar labs",
    "synthetic acme",
    "synthetic acme holdings",
    "synthetic orbital",
    "synthetic orbital labs",
}

EXCLUDED_SCOPED_IDS = {
    "GB:00445790",
    "GB:00519500",
    "GB:00048839",
    "GB:01026167",
    "GB:SC045551",
    "GB:SC090312",
    "GB:SC095237",
    "GB:01624297",
    "GB:04031152",
    "GB:00002065",
    "GB:SC327000",
    "GB:00102498",
}

ROLE_DEFAULT_FILENAMES = {
    "labels": "labels.csv",
    "queries": "queries.csv",
    "evidence": "evidence.csv",
    "equivalences": "equivalences.csv",
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_TRUTH_NOTE = (
    "A matching SHA-256 digest proves only that local files match the frozen bytes; "
    "it cannot independently prove that external public evidence is truthful, accurately "
    "transcribed, or collected blindly before observing resolver outputs."
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def valid_hex64(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip().lower()
    return s if HEX64_RE.match(s) else ""


def is_http_url(url: str) -> bool:
    u = (url or "").strip()
    if not (u.startswith("https://") or u.startswith("http://")):
        return False
    parsed = urlparse(u)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def norm_scoped_id(raw: str | None) -> str:
    if not raw:
        return ""
    s = unicodedata.normalize("NFKC", str(raw)).strip().upper()
    return "".join(s.split())


def split_scoped_id(raw: str | None) -> tuple[str, str]:
    sid = norm_scoped_id(raw)
    if ":" not in sid:
        return "", sid
    scope, ident = sid.split(":", 1)
    return scope, ident


def is_valid_scoped_id(raw: str | None) -> bool:
    scope, ident = split_scoped_id(raw)
    return bool(scope) and bool(ident)


def norm_family(raw: str | None) -> str:
    s = unicodedata.normalize("NFKC", str(raw or "")).strip().lower()
    s = s.replace("_", " ").replace("-", " ")
    return " ".join(s.split())


def is_constructed_pair_family(norm_fam: str) -> bool:
    return norm_fam.startswith("constructed pair")


def family_matches_excluded(norm_fam: str, excluded_families: set[str]) -> bool:
    if not norm_fam:
        return False
    return norm_fam in excluded_families or any(
        norm_fam.startswith(ef + " ") for ef in excluded_families
    )


def check_csv_headers(
    headers: list[str] | None,
    role_label: str,
    errors: list[str],
) -> bool:
    if not headers:
        errors.append(f"{role_label}: missing CSV header row")
        return False
    seen: set[str] = set()
    dups: list[str] = []
    empty_positions: list[int] = []
    for idx, h in enumerate(headers, start=1):
        if not h.strip():
            empty_positions.append(idx)
        elif h in seen:
            dups.append(h)
        else:
            seen.add(h)
    if empty_positions:
        errors.append(f"{role_label}: empty CSV header column(s) at 1-based position(s) {empty_positions}")
    if dups:
        errors.append(f"{role_label}: duplicate CSV header(s): {sorted(set(dups))}")
    return not empty_positions and not dups


def safe_manifest_child(manifest_path: Path, rel: str) -> Path:
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"unsafe relative path in manifest: {rel!r}")
    return manifest_path.parent / p


def infer_role_from_filename(filename: str) -> str | None:
    low = Path(filename).name.lower()
    for role, default_name in ROLE_DEFAULT_FILENAMES.items():
        if low == default_name:
            return role
    return None


def build_equivalence_components(
    pairs: Iterable[tuple[str, str]],
) -> dict[str, set[str]]:
    """Compute deterministic undirected transitive closure over scoped-ID pairs."""
    adj: dict[str, set[str]] = defaultdict(set)
    for raw_a, raw_b in pairs:
        a = norm_scoped_id(raw_a)
        b = norm_scoped_id(raw_b)
        if not a or not b:
            continue
        adj[a].add(a)
        adj[b].add(b)
        adj[a].add(b)
        adj[b].add(a)

    comp: dict[str, set[str]] = {}
    for node in sorted(adj.keys()):
        if node in comp:
            continue
        seen: set[str] = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(adj.get(cur, ()))
        frozen = set(seen)
        for cur in frozen:
            comp[cur] = frozen
    return comp


def load_equivalences_files(
    paths: Iterable[Path],
    errors: list[str] | None = None,
    warnings: list[str] | None = None,
    strict_raise: bool = False,
) -> tuple[dict[str, set[str]], dict[str, Any]]:
    """Load one or more equivalences.csv files and compute cross-file transitive closure.

    Each link requires valid scoped IDs (SCOPE:VALUE) and a valid http(s) source_url.
    Duplicate edges across or within files are deduplicated cleanly.
    """
    local_errors: list[str] = []
    local_warnings: list[str] = []
    edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    duplicate_links = 0
    self_links = 0
    valid_links = 0

    for path in paths:
        label = f"equivalences ({path.name})"
        if not path.exists():
            local_errors.append(f"equivalences file not found: '{path.name}'")
            continue
        if path.is_dir():
            local_errors.append(f"equivalences path is a directory: '{path.name}'")
            continue
        try:
            with path.open(newline="", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                if not check_csv_headers(reader.fieldnames, label, local_errors):
                    continue
                req = {"scoped_id_a", "scoped_id_b", "source_url"}
                missing = req - set(reader.fieldnames or [])
                if missing:
                    local_errors.append(
                        f"{label}: missing required columns: {sorted(missing)}"
                    )
                    continue
                for line_no, row in enumerate(reader, start=2):
                    if None in row:
                        local_errors.append(
                            f"{label} line {line_no}: extra unmapped CSV column(s)"
                        )
                        continue
                    a = norm_scoped_id(row.get("scoped_id_a"))
                    b = norm_scoped_id(row.get("scoped_id_b"))
                    url = (row.get("source_url") or "").strip()
                    if not a or not b:
                        local_errors.append(
                            f"{label} line {line_no}: empty scoped_id_a or scoped_id_b"
                        )
                        continue
                    if not is_valid_scoped_id(a) or not is_valid_scoped_id(b):
                        local_errors.append(
                            f"{label} line {line_no}: unscoped identifier in equivalence ({a!r}, {b!r}); expected SCOPE:VALUE"
                        )
                        continue
                    if not is_http_url(url):
                        local_errors.append(
                            f"{label} line {line_no}: missing valid http(s) source_url for {a} == {b}"
                        )
                        continue
                    if a == b:
                        self_links += 1
                        local_warnings.append(
                            f"{label} line {line_no}: self-referential equivalence link {a} == {b}"
                        )
                        continue
                    edge_key = (a, b) if a <= b else (b, a)
                    if edge_key in seen_edges:
                        duplicate_links += 1
                        continue
                    seen_edges.add(edge_key)
                    edges.append(edge_key)
                    valid_links += 1
        except (OSError, UnicodeDecodeError, csv.Error) as e:
            local_errors.append(f"{label}: failed to read CSV ({e})")

    if strict_raise and local_errors:
        raise ValueError("; ".join(local_errors))
    if errors is not None:
        errors.extend(local_errors)
    if warnings is not None:
        warnings.extend(local_warnings)

    comp = build_equivalence_components(edges)
    same_scope_joins = detect_same_scope_equivalence_joins(comp)
    stats = {
        "valid_unique_links": valid_links,
        "duplicate_links_skipped": duplicate_links,
        "self_links_skipped": self_links,
        "equivalence_components": len({canonical_entity_id(k, comp) for k in comp}),
        "same_scope_joins": same_scope_joins,
    }
    return comp, stats


def canonical_entity_id(
    scoped_id: str | None,
    equiv: dict[str, set[str]] | None = None,
) -> str:
    """Return deterministic canonical entity key for a scoped ID via transitive equivalences."""
    sid = norm_scoped_id(scoped_id)
    if not sid:
        return ""
    members = (equiv or {}).get(sid)
    if not members:
        return sid
    return min(members)


def expand_scoped_ids(
    scoped_ids: Iterable[str],
    equiv: dict[str, set[str]] | None = None,
) -> set[str]:
    out: set[str] = set()
    eq = equiv or {}
    for raw in scoped_ids:
        sid = norm_scoped_id(raw)
        if not sid:
            continue
        out.add(sid)
        out |= eq.get(sid, set())
    return out


def detect_same_scope_equivalence_joins(
    equiv: dict[str, set[str]],
) -> list[dict[str, Any]]:
    """Flag equivalence components linking two distinct IDs within the exact same scope.

    Cross-registry aliases (e.g. LEI:X == GB:Y == RA000585:Y) have distinct scopes.
    Two different IDs in the same scope (e.g. two different LEIs or two different
    GB company numbers) linked into one component are exposed for human review.
    """
    visited_canon: set[str] = set()
    flagged: list[dict[str, Any]] = []
    for sid in sorted(equiv.keys()):
        members = equiv[sid]
        canon = min(members)
        if canon in visited_canon:
            continue
        visited_canon.add(canon)
        by_scope: dict[str, list[str]] = defaultdict(list)
        for m in sorted(members):
            scope, _ident = split_scoped_id(m)
            if scope:
                by_scope[scope].append(m)
        conflicting_scopes = {
            scope: vals for scope, vals in sorted(by_scope.items()) if len(vals) > 1
        }
        if conflicting_scopes:
            flagged.append(
                {
                    "reason": "same_scope_distinct_ids_linked",
                    "canonical_entity_id": canon,
                    "conflicting_scopes": conflicting_scopes,
                    "component_members": sorted(members),
                }
            )
    return flagged


def detect_cross_family_equivalence_joins(
    equiv: dict[str, set[str]],
    id_to_families: dict[str, set[str]],
) -> list[dict[str, Any]]:
    """Flag equivalence components whose member IDs span multiple distinct corporate families."""
    visited_canon: set[str] = set()
    flagged: list[dict[str, Any]] = []
    for sid in sorted(equiv.keys()):
        members = equiv[sid]
        canon = min(members)
        if canon in visited_canon:
            continue
        visited_canon.add(canon)
        fams: set[str] = set()
        for m in members:
            for fam in id_to_families.get(m, set()):
                if fam and not is_constructed_pair_family(fam):
                    fams.add(fam)
        if len(fams) > 1:
            flagged.append(
                {
                    "reason": "equivalence_spans_multiple_corporate_families",
                    "canonical_entity_id": canon,
                    "corporate_families": sorted(fams),
                    "component_members": sorted(members),
                }
            )
    return flagged


def evaluate_accepted_prediction_ids(
    expected_id: str,
    predicted_ids: Iterable[str],
    equiv: dict[str, set[str]] | None = None,
    known_other_entity_ids: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate accepted predicted scoped IDs for a resolvable case.

    Policy:
    - Legitimate authorized aliases (members of `expected_id`'s equivalence class)
      satisfy exact identity matching.
    - A proven contradiction among accepted IDs blocks automatic correctness:
        1. Two distinct accepted predicted IDs in the same scope that are not
           documented equivalent.
        2. An accepted predicted ID in a scope already present in `expected_id`'s
           equivalence class, but with a different value (not in that class).
        3. An accepted predicted ID not in `expected_id`'s equivalence class that
           is documented in `equiv` or `known_other_entity_ids` as belonging to a
           different canonical entity.
    - Uncorroborated supplementary accepted IDs (an extra scope not present in
      `expected_id`'s equivalence class and not proven to belong to another entity)
      are tracked transparently without falsely marking a proven contradiction.
    """
    eq = equiv or {}
    exp = norm_scoped_id(expected_id)
    norm_preds: list[str] = []
    seen_p: set[str] = set()
    for raw in predicted_ids:
        p = norm_scoped_id(raw)
        if p and p not in seen_p:
            seen_p.add(p)
            norm_preds.append(p)

    if not exp or not norm_preds:
        return {
            "matched_expected": False,
            "accepted_correct": False,
            "proven_contradiction": False,
            "contradictory_ids": [],
            "contradiction_reasons": [],
            "supplementary_uncorroborated_ids": [],
        }

    accepted_equiv = eq.get(exp, {exp})
    expected_canon = min(accepted_equiv)
    matched_expected = any(p in accepted_equiv for p in norm_preds)

    # Map scope -> set of authorized IDs for expected entity.
    exp_scopes: dict[str, set[str]] = defaultdict(set)
    for eid in accepted_equiv:
        sc, _ = split_scoped_id(eid)
        if sc:
            exp_scopes[sc].add(eid)

    contradictory_ids: list[str] = []
    contradiction_reasons: list[str] = []
    supplementary_ids: list[str] = []

    # 1. Check intra-prediction same-scope conflicts (two distinct unlinked IDs in same scope).
    pred_by_scope: dict[str, list[str]] = defaultdict(list)
    for p in norm_preds:
        sc, _ = split_scoped_id(p)
        if sc:
            pred_by_scope[sc].append(p)
    for sc, vals in sorted(pred_by_scope.items()):
        if len(vals) > 1:
            canons = {canonical_entity_id(v, eq) for v in vals}
            if len(canons) > 1:
                for v in vals:
                    if v not in accepted_equiv and v not in contradictory_ids:
                        contradictory_ids.append(v)
                contradiction_reasons.append(
                    f"multiple conflicting accepted IDs in scope {sc}: {sorted(vals)}"
                )

    # 2 & 3. Check each accepted ID outside expected's authorized equivalence class.
    other_map = known_other_entity_ids or {}
    for p in norm_preds:
        if p in accepted_equiv:
            continue
        sc, _ = split_scoped_id(p)
        p_canon = canonical_entity_id(p, eq)
        proven = False
        if sc and sc in exp_scopes:
            proven = True
            contradiction_reasons.append(
                f"accepted ID {p} contradicts expected scope {sc} ({sorted(exp_scopes[sc])})"
            )
        if p in eq and p_canon != expected_canon:
            proven = True
            contradiction_reasons.append(
                f"accepted ID {p} is documented as distinct entity {p_canon} (expected {expected_canon})"
            )
        elif p in other_map and other_map[p] != expected_canon:
            proven = True
            contradiction_reasons.append(
                f"accepted ID {p} belongs to another labeled entity {other_map[p]} (expected {expected_canon})"
            )
        if proven:
            if p not in contradictory_ids:
                contradictory_ids.append(p)
        else:
            supplementary_ids.append(p)

    proven_contradiction = len(contradiction_reasons) > 0
    return {
        "matched_expected": matched_expected,
        "accepted_correct": bool(matched_expected and not proven_contradiction),
        "proven_contradiction": proven_contradiction,
        "contradictory_ids": sorted(contradictory_ids),
        "contradiction_reasons": contradiction_reasons,
        "supplementary_uncorroborated_ids": sorted(supplementary_ids),
    }


def extract_lei_from_url(url: str) -> str:
    u = (url or "").strip()
    if "/lei-records/" not in u:
        return ""
    tail = u.rsplit("/lei-records/", 1)[-1].split("?", 1)[0].split("#", 1)[0].strip().upper()
    if len(tail) == 20 and tail.isalnum():
        return f"LEI:{tail}"
    return ""


def compute_checked_eligibility(
    label_rows: list[dict[str, str]],
    ev_by_case: dict[str, list[dict[str, str]]],
    equiv_map: dict[str, set[str]],
    inspected_cases: set[str],
    extra_exposed_families: set[str] | None = None,
    extra_exposed_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Compute development-inspection exposure and checked blind eligibility.

    Shared by validate.py and readiness.py so family exposure, transitive alias
    expansion, distinct entity counting, and non-resolvable breakdowns are identical.
    """
    family_by_case: dict[str, str] = {}
    id_to_families: dict[str, set[str]] = defaultdict(set)

    for row in label_rows:
        cid = (row.get("case_id") or "").strip()
        fam = norm_family(row.get("corporate_family"))
        exp_id = norm_scoped_id(row.get("expected_scoped_id"))
        if cid and fam:
            family_by_case[cid] = fam
        if exp_id and fam:
            id_to_families[exp_id].add(fam)

    for cid, erows in ev_by_case.items():
        case_fam = family_by_case.get(cid, "")
        for er in erows:
            sid = norm_scoped_id(er.get("scoped_id"))
            ev_fam = norm_family(er.get("corporate_family"))
            if sid and ev_fam:
                id_to_families[sid].add(ev_fam)
            if sid and case_fam:
                id_to_families[sid].add(case_fam)
            lei_from_url = extract_lei_from_url(er.get("source_url") or "")
            if lei_from_url and ev_fam:
                id_to_families[lei_from_url].add(ev_fam)
            if lei_from_url and case_fam:
                id_to_families[lei_from_url].add(case_fam)

    # Expand id_to_families across transitive equivalence classes so alias references
    # inside constructed pairs / inspected cases always propagate to every member ID!
    expanded_id_to_families: dict[str, set[str]] = defaultdict(set)
    for sid, fams in id_to_families.items():
        for member in expand_scoped_ids([sid], equiv_map):
            expanded_id_to_families[member] |= fams

    case_participants: dict[str, list[str]] = {}
    for row in label_rows:
        cid = (row.get("case_id") or "").strip()
        fam = norm_family(row.get("corporate_family"))
        if not is_constructed_pair_family(fam):
            continue
        participants: set[str] = set()
        for er in ev_by_case.get(cid, []):
            for candidate_sid in (
                norm_scoped_id(er.get("scoped_id")),
                extract_lei_from_url(er.get("source_url") or ""),
            ):
                if not candidate_sid:
                    continue
                for member in expand_scoped_ids([candidate_sid], equiv_map):
                    for p_fam in expanded_id_to_families.get(member, set()):
                        if p_fam and not is_constructed_pair_family(p_fam):
                            participants.add(p_fam)
        if participants:
            case_participants[cid] = sorted(participants)

    # Gather all scoped IDs and direct families touched by inspected cases.
    inspected_ids: set[str] = set(expand_scoped_ids(extra_exposed_ids or set(), equiv_map))
    exposed_families: set[str] = {
        norm_family(f) for f in (extra_exposed_families or set()) if norm_family(f)
    }
    label_by_case = {(r.get("case_id") or "").strip(): r for r in label_rows}
    for cid in inspected_cases:
        row = label_by_case.get(cid)
        if row is not None:
            exp_id = norm_scoped_id(row.get("expected_scoped_id"))
            if exp_id:
                inspected_ids.add(exp_id)
            fam = norm_family(row.get("corporate_family"))
            if fam and not is_constructed_pair_family(fam):
                exposed_families.add(fam)
        for er in ev_by_case.get(cid, []):
            sid = norm_scoped_id(er.get("scoped_id"))
            if sid:
                inspected_ids.add(sid)
            lei_url = extract_lei_from_url(er.get("source_url") or "")
            if lei_url:
                inspected_ids.add(lei_url)
        exposed_families |= set(case_participants.get(cid, []))

    expanded_inspected_ids = expand_scoped_ids(inspected_ids, equiv_map)
    for sid in expanded_inspected_ids:
        exposed_families |= {
            f
            for f in expanded_id_to_families.get(sid, set())
            if f and not is_constructed_pair_family(f)
        }

    # Count checked cases before and after inspection exclusions.
    checked_resolvable_rows = 0
    checked_ambiguous_rows = 0
    checked_conflict_rows = 0
    checked_out_of_scope_rows = 0
    checked_distinct_entities: set[str] = set()
    checked_families: set[str] = set()

    eligible_resolvable_rows = 0
    eligible_ambiguous_rows = 0
    eligible_conflict_rows = 0
    eligible_out_of_scope_rows = 0
    eligible_distinct_entities: set[str] = set()
    eligible_resolvable_families: set[str] = set()
    eligible_all_families: set[str] = set()

    contaminated_checked_cases: list[str] = []
    contamination_details: dict[str, list[str]] = {}
    eligible_case_rows: list[dict[str, str]] = []

    for row in label_rows:
        if (row.get("status") or "").strip().lower() != "checked":
            continue
        cid = (row.get("case_id") or "").strip()
        fam = norm_family(row.get("corporate_family"))
        exp_id = norm_scoped_id(row.get("expected_scoped_id"))
        disp = (row.get("disposition") or "").strip().lower()

        if fam:
            checked_families.add(fam)
        if disp == "resolvable":
            checked_resolvable_rows += 1
            if exp_id and is_valid_scoped_id(exp_id):
                checked_distinct_entities.add(canonical_entity_id(exp_id, equiv_map))
        elif disp == "ambiguous":
            checked_ambiguous_rows += 1
        elif disp == "conflict":
            checked_conflict_rows += 1
        elif disp == "out_of_scope":
            checked_out_of_scope_rows += 1

        row_ids = expand_scoped_ids(
            ([exp_id] if exp_id else [])
            + [norm_scoped_id(er.get("scoped_id")) for er in ev_by_case.get(cid, [])]
            + [extract_lei_from_url(er.get("source_url") or "") for er in ev_by_case.get(cid, [])],
            equiv_map,
        )
        reasons: list[str] = []
        if cid in inspected_cases:
            reasons.append("inspected_case_id")
        if fam and fam in exposed_families:
            reasons.append(f"exposed_corporate_family:{fam}")
        overlap_ids = sorted(row_ids & expanded_inspected_ids)
        if overlap_ids:
            reasons.append(f"exposed_scoped_id_or_alias:{overlap_ids[0]}")

        if reasons:
            contaminated_checked_cases.append(cid)
            contamination_details[cid] = reasons
            continue

        eligible_case_rows.append(row)
        if fam:
            eligible_all_families.add(fam)
        if disp == "resolvable":
            eligible_resolvable_rows += 1
            if exp_id and is_valid_scoped_id(exp_id):
                eligible_distinct_entities.add(canonical_entity_id(exp_id, equiv_map))
            if fam:
                eligible_resolvable_families.add(fam)
        elif disp == "ambiguous":
            eligible_ambiguous_rows += 1
        elif disp == "conflict":
            eligible_conflict_rows += 1
        elif disp == "out_of_scope":
            eligible_out_of_scope_rows += 1

    questionable_joins = (
        detect_same_scope_equivalence_joins(equiv_map)
        + detect_cross_family_equivalence_joins(equiv_map, id_to_families)
    )

    return {
        "id_to_families": id_to_families,
        "constructed_pair_participants": case_participants,
        "exposed_development_families": sorted(exposed_families),
        "expanded_inspected_ids": sorted(expanded_inspected_ids),
        "contaminated_checked_cases": sorted(contaminated_checked_cases),
        "contamination_details": contamination_details,
        "eligible_case_rows": eligible_case_rows,
        "checked_resolvable_rows": checked_resolvable_rows,
        "checked_ambiguous_rows": checked_ambiguous_rows,
        "checked_conflict_rows": checked_conflict_rows,
        "checked_out_of_scope_rows": checked_out_of_scope_rows,
        "checked_non_resolvable_rows": (
            checked_ambiguous_rows + checked_conflict_rows + checked_out_of_scope_rows
        ),
        "checked_distinct_resolvable_entities": sorted(checked_distinct_entities),
        "checked_corporate_families": sorted(checked_families),
        "eligible_resolvable_rows": eligible_resolvable_rows,
        "eligible_ambiguous_rows": eligible_ambiguous_rows,
        "eligible_conflict_rows": eligible_conflict_rows,
        "eligible_out_of_scope_rows": eligible_out_of_scope_rows,
        "eligible_non_resolvable_rows": (
            eligible_ambiguous_rows + eligible_conflict_rows + eligible_out_of_scope_rows
        ),
        "eligible_distinct_resolvable_entities": sorted(eligible_distinct_entities),
        "eligible_resolvable_families": sorted(eligible_resolvable_families),
        "eligible_all_families": sorted(eligible_all_families),
        "questionable_joins": questionable_joins,
    }
