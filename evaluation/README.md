# Company Intel · Independent Accuracy Evaluation

**Inventory & release-gate status (distinct-entity basis):**
- Frozen v1 ledger (`evaluation/`): `58` collected rows (`26` `checked` resolvable across `13` UK families, `32` `provisional`, `0` `checked` non-resolvable). After excluding `HE-X02..X04` and all 6 participating corporate families (`Unilever`, `Siemens`, `ASML`, `Nestle`, `Toyota`, `Ryanair`) reclassified as development-inspected in [`runs/history.json`](runs/history.json), **`24` `checked` resolvable query rows representing `12` unique UK entities** and **`0` `checked` non-resolvable** remain blind-eligible.
- Frozen v2 prospective ledger (`evaluation/v2_prospective/`): **`75` `checked` resolvable query rows representing `25` unique UK entities** (`21` E&W `RA000585`, `4` Scotland `RA000587` × 3 query shapes) + **`10` organic ambiguous GB queries** (`0` checked conflicts, `0` out-of-scope, `0` domain-bearing inputs). Persisted run at `evaluation/v2_prospective/runs/run_01/` is historical (predates later resolver changes; **not** a current-binary benchmark).
- **Combined blind-eligible inventory (zero overlap):** `99` resolvable query rows representing **`37` distinct resolvable UK entities** (`12` v1 + `25` v2) and **`10` non-resolvable** (`10` ambiguous, `0` conflict — conflict suite status `"untested"`).
- **Remaining gap to v1.0.0 release target (`>= 150` distinct resolvable entities + `>= 50` non-resolvable):** at least **`113` additional distinct resolvable entities** (prioritizing non-UK jurisdictions and real domain-bearing rows with dated first-party legal notices) and at least **`40` additional non-resolvable cases** (including checked conflicts and out-of-scope cases). Do not pool historical scores with a future prospective evaluation or double-count multiple query shapes of the same entity.

> **Historical note:** The four frozen CSV files (`queries.csv`, `evidence.csv`, `labels.csv`, `equivalences.csv`) and `manifest.json` are preserved byte-for-byte as historical evidence. The prior 26-query GLEIF run predated the `resolver.rs` cross-jurisdiction fix and `normalize.rs` register-scope centralization; its temporary output directory was deleted after scoring, so exact artifact digests and candidate-ranking traces are unavailable and are NOT reconstructed from current code. See [`runs/history.json`](runs/history.json). Future evaluations should live in separate versioned directories under `evaluation/`.

This directory provides a runnable, tested offline scoring harness (`score.py`) so independently sourced, frozen evaluation sets can be scored honestly against `intel` CLI outputs without leaking labels into the resolver or silently dropping failures from denominators.

## Release Gate Targets (not yet established on real data)

| Metric | Target | Notes |
| --- | --- | --- |
| Automatic precision | `100 * tp_auto >= 99 * all_auto_accepts` (`>= 99%` exact) | Exact integer arithmetic with positive denominator (`all_auto_accepts > 0`); rounded presentation and Wilson 95% CIs are never used for decisions; wrong selections on ambiguous/conflict cases and proven contradictions among accepted IDs count as false accepts |
| Correct automatic coverage | `5 * tp_auto >= 4 * gold_resolvable` (`>= 80%` exact) | Exact integer arithmetic with positive denominator (`gold_resolvable > 0`) |
| Exercised conflict suite & automatic merges | `>= 1` validly exercised checked conflict and `0` automatic conflict merges | Requires at least one checked, non-inspected conflict with a completed non-manual, non-duplicate prediction (`review`, `conflict`, or `unresolved` abstention avoids a merge; provisional/disputed/missing/incomplete/manual/duplicate conflicts never count as exercised). One exercised conflict satisfies the technical minimum gate only — it does not prove broad conflict coverage |
| Minimum held-out size | `>= 150` distinct eligible resolvable entities + `>= 50` checked eligible non-resolvable cases | Distinct entities counted via canonical scoped IDs and transitive evidence-backed `equivalences.csv` (keeping separate subsidiaries in one corporate family distinct while separating evaluation splits by corporate family); size gate and conflict gate are evaluated separately |
| Four-role freeze binding & validation | Readable frozen `labels.csv`, `queries.csv` (matching bundle `input_sha256`), `evidence.csv`, and declared `equivalences.csv` + passing `validate.py` checks | Explicitly synthetic, replay, sample, manual, paused, or standalone runs are always ineligible. A matching SHA-256 digest proves only local byte integrity, never that external public evidence is truthful or collected blindly |

### Multi-ID Accepted Prediction Policy
When an automatic `verified` prediction emits multiple accepted identifiers (e.g., `lei`, `registry_id`, `cik`):
- **Authorized aliases** documented in `expected_scoped_id`'s transitive `equivalences.csv` class receive full credit (`tp_auto`).
- **Proven contradictions** block automatic correctness (`fp_contradictory_accepted_ids` counted in `fp_auto_wrong_entity` and `fp_auto_contradictory_ids`): two distinct unlinked accepted IDs in the same scope, an accepted ID in a scope already present in the expected entity's equivalence class with a different value, or an accepted ID documented as belonging to another entity.
- **Uncorroborated supplementary identifiers** (an extra accepted ID in a scope absent from the expected equivalence class and not documented for another entity) and **unrelated non-winning candidates** in `record.candidates` do not falsely trigger a contradiction; uncorroborated supplementary IDs are surfaced transparently in `details` and `counts.tp_auto_with_uncorroborated_supplementary_id`.

## Excluded Corporate Families (used in demo / pilot / debugging)

Never include these corporate families in the blind held-out set:
- Tesco (`GB:00445790`, `GB:00519500`)
- Barclays (`GB:00048839`, `GB:01026167`)
- NatWest (`GB:SC045551`, `GB:SC090312`)
- TSB (`GB:SC095237`)
- Microsoft UK (`GB:01624297`)
- National Grid (`GB:04031152`)
- Lloyds (`GB:00002065`)
- Bank of Scotland (`GB:SC327000`)
- BP (`GB:00102498`)
- Synthetic demo/sample entities (Apple demo fixture, Meridian Cloud Systems, Northstar Labs, Synthetic Acme Holdings, Synthetic Orbital Labs)

## File Roles

- `queries.csv` — Only the inputs available to a user (`case_id`, query fields). Never contains expected labels.
- `evidence.csv` — Independent public source URLs, retrieval dates, supported fields, jurisdictions, scoped IDs, corporate family, provenance.
- `labels.csv` — Expected disposition (`resolvable`, `ambiguous`, `conflict`, `out_of_scope`), `expected_scoped_id`, `input_class` (`exact_id`, `name_only`, `domain_only`, `name_domain`, `contradiction`), `corporate_family`, `status` (`checked`, `provisional`, `disputed`), `rationale`, `independent_check`.
- `manifest.json` — Revision, file digests, exclusions, scoring policy, and honest counts.
- `eval_common.py` — Shared standard-library canonical identifier, corporate-family normalization, cross-file transitive equivalence closure, questionable-join detection, multi-ID contradiction policy, and checked-eligibility implementation used across `validate.py`, `score.py`, `rank_report.py`, and `readiness.py`.
- `score.py` — Zero-dependency Python 3 offline scorer with authoritative top-level `bundle_verdict` separating file integrity, schema, joins, parity, provenance, four-role evaluation-freeze binding (`--eval-manifest`, optional `--queries`/`--evidence`), substantive evaluation validation (`validate.py` + development inspection history), held-out eligibility, sample size (`distinct_resolvable_entities`), exact integer precision/coverage checks, exercised conflict gate, and `release_ready`. Single-file `--predictions` automatically routes through the full dual-bundle verifier when a companion `.manifest.json` exists. Standalone CSVs, replay bundles (`replay_data_present=true`), sample fixtures (`sample_data_present=true`), `synthetic_demo=true` records, and explicitly synthetic evaluation manifests can never earn blind release credit (fail closed exit `3` under `--held-out-verified` / `--strict`).
- `rank_report.py` — Offline candidate-ranking diagnostic consuming persisted `.evidence.jsonl` AFTER prediction (retrieval recall, unique rank-#1 vs tied leaders, top-3, runner-up margin, acceptance rules, withheld correct leaders vs retrieval/ranking errors, aligned with the multi-ID contradiction policy).
- `validate.py` — Role-bound evaluation validator hashing the ACTUAL bytes of each supplied file against `manifest.json`, enforcing consistent `case_id` sets, checking `evidence.csv` scoped-ID agreement via transitive `equivalences.csv` (supporting `--extra-equivalences`), reporting `distinct_eligible_resolvable_entities`, non-resolvable breakdowns (`ambiguous`/`conflict`/`out_of_scope`), corporate-family totals, questionable equivalence joins, and tracking cross-family exposure across constructed pairs and inspected aliases.
- `readiness.py` — Read-only offline evidence inventory (zero SQLite, zero network, relative paths only, deterministic across working directories) deriving historical v1 + v2 inventory counts, cross-cohort overlaps, conflict status, jurisdiction/domain gaps, input SHA-256 fingerprints, prioritized blockers, and opt-in pre-prediction prospective cohort overlap checking (`--prospective-dir`). New report exit semantics only: `0` valid inventory (default mode even below v1 target), `2` valid inputs under `--strict` with insufficient v1 evidence, `3` malformed inputs.
- `runs/history.json` — Versioned record of historical runs and development-inspected cases/families.
- `test_score.py` & `test_evaluation_policy.py` — Unit and end-to-end CLI integration tests discovered automatically by CI (`python3 -B -m unittest discover -s evaluation -p 'test_*.py' -v`; uses cross-platform executable lookup for Linux/macOS/Windows).

## Commands

Run all evaluation unit tests (exact command used in CI):

```bash
python3 -B -m unittest discover -s evaluation -p 'test_*.py' -v
```

Inspect offline historical evidence inventory and prioritized v1.0.0 gaps (read-only, deterministic from any working directory; exit `0` default valid, `2` `--strict` insufficient, `3` malformed):

```bash
python3 -B evaluation/readiness.py
python3 -B evaluation/readiness.py --format json
python3 -B evaluation/readiness.py --format json --strict
# Check a local prospective cohort against all prior exposures before freezing/predicting:
python3 -B evaluation/readiness.py --format json --prospective-dir path/to/prospective_cohort
```

Score a Company Intel bundle (reads exact `column_prefix` and canonical `row_key` from `.manifest.json`, verifies SHA-256, and enforces CSV/JSONL parity — never reads user input columns like `ci_*`, `lei`, `cik`, or `case_id` as resolver predictions):

```bash
# Enrich using explicit ID mapping when inputs use case_id:
./target/release/intel enrich evaluation/queries.csv --map row_id=case_id --output out.csv

# Score both CSV and companion evidence JSONL against frozen labels and check exact parity:
python3 evaluation/score.py \
  --labels evaluation/labels.csv \
  --manifest out.manifest.json \
  --equivalences evaluation/equivalences.csv \
  --out score_report.json

# Or score a single file (auto-detects companion .manifest.json):
python3 evaluation/score.py \
  --labels evaluation/labels.csv \
  --predictions out.csv \
  --out score_report.json
```

Validate an evaluation ledger before scoring (rejects excluded pilot/demo families, missing supporting URLs, missing `expected_scoped_id` on resolvable rows, duplicate `case_id`s, label leakage in `queries.csv`, and altered frozen SHA-256 digests):

```bash
python3 evaluation/validate.py \
  --labels evaluation/labels.csv \
  --evidence evaluation/evidence.csv \
  --queries evaluation/queries.csv \
  --manifest evaluation/manifest.json
```

Compare against standalone baseline CSVs (`case_id,identity_state,predicted_scoped_id` only; refuses prefixed Company Intel outputs):

```bash
python3 evaluation/score.py \
  --labels path/to/labels.csv \
  --manifest out.manifest.json \
  --baseline exact_id=path/to/exact_id.csv \
  --baseline norm_name=path/to/norm_name.csv
```

## Privacy & Methodological Notes

- Use lawful, public company records only. Avoid director/personal data.
- Keep raw large snapshots and private spreadsheets outside the repository.
- Track upstream duplication (two copies of the same registry record are one source).
- Never count a network outage, rate limit, or absent local dataset as ground truth that no company exists.
- Wilson 95% intervals assume independent Bernoulli trials; correlated entities within the same corporate family narrow effective sample size, so cluster-level counts are reported alongside row counts.
- If a run's labels influenced code or parameter tuning, reclassify those families as development data and collect fresh families before claiming blind validation.
