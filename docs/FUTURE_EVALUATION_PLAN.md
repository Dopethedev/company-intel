# Future Blind Evaluation Plan (Post-v0.1.0 Domain & Global Coverage)

This document defines the protocol for future, separately authorized live evaluations. **No live data was collected during the offline website-trust sprint.**

## 1. Current Verified Holdout Separation (Do Not Mix)
- **`AI_UK_PILOT/`**: 21 development regression cases (excluded forever from blind metrics).
- **`evaluation/` (v1 frozen ledger)**: 58 rows; 26 `checked` resolvable UK rows (historical pre-fix run, predictions deleted); `HE-X02..X04` and all 6 participating families (`unilever`, `siemens`, `asml`, `nestle`, `toyota`, `ryanair`) reclassified as development-inspected in `evaluation/runs/history.json`. Remaining blind-eligible in v1: `24` resolvable (`12` UK families) + `0` non-resolvable.
- **`evaluation/v2_prospective/` (v2 frozen ledger)**: 85 `checked` rows (`25` UK families: `21` E&W `RA000585`, `4` Scotland `RA000587` × 3 query shapes = `75` resolvable; plus `10` organic ambiguous GB queries). Persisted trace at `evaluation/v2_prospective/runs/run_01/`. Contains **no domain inputs** and **no checked conflicts/out-of-scope cases**.
- **Synthetic domain-trust development suite** (`tests/website_trust_regressions.rs`, `AI_WEBSITE_TRUST/probe.py`): Development-only synthetic replay fixtures. Never claim these scores represent real-world blind accuracy.

## 2. Priority Gaps for Next Separately Authorized Live Collection
To satisfy v1.0.0 release gates (`>=150` **distinct eligible resolvable entities** + `>=50` checked eligible non-resolvable cases, exact `100 * tp_auto >= 99 * all_auto_accepts` precision, exact `5 * tp_auto >= 4 * gold_resolvable` coverage, `>=1` validly exercised checked conflict with `0` automatic conflict merges):
- Run `python3 -B evaluation/readiness.py` (or `--format json --strict`, which currently exits `2` on insufficient evidence) to derive live on-disk inventory totals without pooling historical metrics:
  - Combined blind-eligible historical inventory across v1 (`24` rows / `12` distinct UK entities) + v2 (`75` rows / `25` distinct UK entities + `10` ambiguous) is **`99` query rows representing `37` distinct UK entities** plus **`10` organic ambiguous GB rows** (`0` checked conflicts → `"conflict_suite_status": "untested"`, `0` domain-bearing rows → `"measured_zero_absent"`, `0` non-UK entities).
  - Conditional inventory shortfall: at least **`113` additional distinct resolvable entities**, **`40` additional non-resolvable cases**, and at least **`1` checked conflict** (technical minimum only — collect multiple organic conflicts for meaningful coverage).
- Note the strict separation between **historical inventory** (existing frozen ledgers + historical runs, where v1 predictions were not retained and v2 `run_01` predates the current binary) and a **fresh prospective release evaluation** run once against the final candidate binary with full four-role `--eval-manifest` binding (`labels.csv`, `queries.csv` matching `input_sha256`, `evidence.csv`, and `equivalences.csv`) and passing substantive `validate.py` checks.
1. **Non-UK jurisdictions** (DE, NL, FR, CH, IE, JP, US, SE, DK): corroborate GLEIF records directly against each country's official primary commercial register.
2. **Domain-bearing rows with first-party legal notices**: record dated URLs, visible block excerpts, and independent verification proving the domain-to-operator relationship before running predictions. Include parent/subsidiary shared sites, privacy-policy vendor mentions, and shared group careers boards.
3. **Checked conflicts & out-of-scope cases**: adjudicate organic conflicting pairs, wrong-jurisdiction register scopes, non-company domains (news/docs/directories), and unsupported registers before freezing.
4. **Target-entity ambiguity for brand-only queries**: a registry proves an entity *exists*, not which subsidiary a brand query intends. Reviewers must pre-label multi-entity brand queries as `ambiguous` unless an explicit legal target is unambiguous.

## 3. Freeze & Binding Protocol
1. Keep queries, labels, evidence, and equivalences in a new versioned directory (e.g., `evaluation/v3_blind/`).
2. Run pre-prediction overlap check against all prior exposures (pilot/demo, v1 + inspection history, v2, and cross-file transitive aliases):
   `python3 -B evaluation/readiness.py --format json --prospective-dir evaluation/v3_blind`
3. Validate with `evaluation/validate.py --manifest ...` against exclusions, scoped IDs, evidence agreement, and query leakage.
4. Freeze SHA-256 digests for all four roles (`labels.csv`, `queries.csv`, `evidence.csv`, `equivalences.csv`) before running `intel enrich`. Remember that a matching SHA-256 digest proves local file integrity only — never external evidence truth.
5. Score with `evaluation/score.py --labels ... --manifest <run.manifest.json> --eval-manifest evaluation/v3_blind/manifest.json --equivalences ... --held-out-verified --strict`.
   - New exports record `input_sha256` in `.manifest.json`, cryptographically binding the run to the frozen `queries.csv`, while `score.py` binds all four readable frozen files and runs `validate.py` substantively before granting `held_out_eligible` or `release_ready`.
   - Keep all prediction artifacts, `binary.sha256`, `score_report.json`, and `rank_report.json` permanently retained.
