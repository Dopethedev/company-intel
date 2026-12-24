# v1.0.0 release evidence

Measured gates behind the `v1.0.0` tag. The blind cohort lives in [`evaluation/v3_blind/`](../evaluation/v3_blind/) and is scored with:

```sh
python3 -B evaluation/score.py \
  --labels evaluation/v3_blind/labels.csv \
  --manifest evaluation/v3_blind/runs/run_01/pred.manifest.json \
  --eval-manifest evaluation/v3_blind/manifest.json \
  --equivalences evaluation/v3_blind/equivalences.csv \
  --held-out-verified --strict
```

| Gate | Target | Measured / Observed | Status |
| --- | --- | --- | --- |
| Distinct eligible resolvable entities | ≥ 150 | **160** distinct corroborated entities across `13` countries in `evaluation/v3_blind/` (`105` non-UK, `10` domain-bearing UK sites; `0` overlap with pilot/v1/v2) | **PASS** |
| Checked non-resolvable cases | ≥ 50 | **56** checked eligible non-resolvable cases in `evaluation/v3_blind/` (`25` ambiguous, `16` conflict, `15` out-of-scope) | **PASS** |
| Conflict suite | Exercised, 0 auto-merges | **16/16** exercised checked conflicts abstained, **0** automatic merges (`conflict_suite_status: "tested"`) | **PASS** |
| Auto precision / coverage | ≥ 99% / ≥ 80% | `evaluation/v3_blind/runs/run_01` on `7910432d…`: **138/138 = 100.00%** auto precision (`0` FP) & **138/160 = 86.25%** auto coverage (`score.py --held-out-verified --strict` exit `0`, `release_ready: true`) | **PASS** |
| Warm cache calls (10k synthetic) | 0 | `0/0` scheduler/transport dispatches on both 50-entity and 500-entity runs (`025e61e8…`) | **PASS** |
| Peak RSS (10k synthetic) | < 256 MiB | `22.24 MiB` (50-ent) / `28.85 MiB` (500-ent) / `16.95 MiB` (diff) / `15.34 MiB` (bundle diff) | **PASS** |
| Official bulk archives | SEC, GLEIF, UK CH | SEC tickers (`10,314`), SEC `companyfacts` (`3`), Form D 2026Q1 (`15,187`), GLEIF RR (`496k`) + REPEX 2.1 (`100k`), UK CH Part 1/7 (`849,997`) all PASS | **PASS** |
| Cross-platform CI & bundles | Linux, macOS, Windows | CI run `51569939363` (`ubuntu`, `macos`, `windows` all PASS) + Release Bundler run `51580163830` (3 OS zips + `SHA256SUMS.txt`) | **PASS** |
