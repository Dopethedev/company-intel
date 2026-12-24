# Benchmark Report (`company-intel` v0.1.0)

> **Status:** Pre-1.0 (`v0.1.0`). Updated `2026-12-23` using `./target/release/intel` (schema v6).
> **Supersedes previous report:** Earlier `44,029 ms` / `420.49 MiB` RSS / `343 MiB` "db" numbers are **superseded**.

## Environment

- **Toolchain:** `rustc 1.100.1` · `cargo 1.100.1` · `clippy 0.1.100` · `rustfmt 1.11.0`
- **Platform:** Linux (Arch, 12 cores, 15 GiB RAM). **macOS and Windows: UNTESTED.**
- **CI status:** `.github/workflows/ci.yml` configured with `[ubuntu-latest, macos-latest, windows-latest]` (`fail-fast: false`); **only Linux executed locally so far.**

---

## 1. Resume & isolation verification

- **5-row synthetic demo (`fixtures/demo_companies.csv` + `fixtures/demo_replay.json`):**
  - Paused with `--max-requests 1`: exit `5`, `completed_rows: 0/5`, `requests_used: 1`, `requests_this_invocation: 1`.
  - Clean vs resumed CSV: **`CSV_BYTE_IDENTICAL=True`** (original header order preserved, includes `ci_data_origin`).
  - Ordinary `--offline` lookup after replay in the same `--data-dir`: `state=unresolved`, `synthetic_demo=False`.
  - `intel verify` on resumed manifest with zero DB: exit `0`, `ok=True`, `replay_data_present=True`.
- **UK pilot (`AI_UK_PILOT/queries.csv` + `AI_UK_PILOT/reference.csv`):**
  - Offline dry-run with `--sources companies-house-basic`: `21` rows, **`0-0` estimated external requests**, `destination_services=[]`, `fields_transmitted=[]`.
  - Offline `--max-requests 0`: exit `2`, `completed_rows: 21/21`, `verified=12`, `review=3`, `conflict=6`, `requests_used=0`.
  - `AI_UK_PILOT/expectations.csv` check: **21/21 exact match** (`12` verified, `3` review, `6` conflict, `0` leaked withheld fields).

---

## 2. Scale benchmarks (fresh OS processes, verified readback + SHA-256)

Synthetic local replay workload (never extrapolate fixture throughput to live providers). Every phase ran in its own fresh process sharing only `--bench-dir`. `warm-online` uses `FailOnCallTransport`; `warm-offline` enforces hard `--offline`.

### Workload A: 10,000 synthetic rows · 50 unique entities (post `row_key` + two-pass validation)

| Phase | Elapsed | Throughput | Sched reqs | Transport dispatches | Peak RSS (`VmHWM`) | Integrity | Dup / Miss / Reorder | Hash match (CSV, JSONL) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| `cold` | `2,175 ms` | `4,598 rows/s` | `50` | `50` | **`19.11 MiB`** | PASS | `0 / 0 / 0` | `true, true` |
| `warm-online` | `2,187 ms` | `4,572 rows/s` | `0` | `0` | **`19.15 MiB`** | PASS | `0 / 0 / 0` | `true, true` |
| `warm-offline` | `2,151 ms` | `4,649 rows/s` | `0` | `0` | **`19.06 MiB`** | PASS | `0 / 0 / 0` | `true, true` |

Cold single-run sizes: `intel.db` = `122,986,496 B`, Export CSV = `3,169,808 B`, Export JSONL = `103,045,344 B`.

### Workload B (diverse): 10,000 synthetic rows · 500 unique entities

| Phase | Elapsed | Throughput | Sched reqs | Transport dispatches | Peak RSS (`VmHWM`) | Integrity | Dup / Miss / Reorder | Hash match (CSV, JSONL) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| `cold` | `2,168 ms` | `4,613 rows/s` | `500` | `500` | **`26.29 MiB`** | PASS | `0 / 0 / 0` | `true, true` |
| `warm-online` | `2,143 ms` | `4,666 rows/s` | `0` | `0` | **`22.69 MiB`** | PASS | `0 / 0 / 0` | `true, true` |
| `warm-offline` | `2,117 ms` | `4,724 rows/s` | `0` | `0` | **`22.43 MiB`** | PASS | `0 / 0 / 0` | `true, true` |

Cold single-run sizes: `intel.db` = `124,248,064 B`, `intel.db-wal` = `4,993,472 B`, Export CSV = `3,199,208 B`, Export JSONL = `103,133,544 B`, Manifest = `728 B`.

### Measured storage byte breakdown (1,000 rows, 50 unique entities, cold)

| Component | Bytes | Share of `intel.db` |
| --- | ---: | ---: |
| `intel.db` total | `12,521,472` | `100%` |
| `run_rows.record_json` | `10,213,980` | `81.6%` |
| `run_rows.input_json` | `314,380` | `2.5%` |
| `http_cache.body` (50 entries) | `22,390` | `0.18%` |

Inside each `~10.2 KB` `record_json` row: `candidates` = `5,115 B` (`50.1%`, where the winning candidate's `fields` list alone is `3,974 B` = `38.9%` duplicating `record.fields`), `fields` = `4,086 B` (`40.0%`), and remaining metadata ≈ `1,000 B` (`9.8%`). Content-addressed deduplication across the `1,000` rows reduces `record_json` to **`50` unique payloads (`470,090 B` = `4.6%`, 21.7× smaller)**, and `zlib` level-6 compression shrinks `evidence.jsonl` from `10,298,543 B` to **`362,551 B` (`3.5%`, 28.4× smaller)**. Default portable JSONL export remains unchanged.

**v1.0.0 RSS gate (`< 256 MiB`):** **PASS** (`18.68–26.02 MiB` across all 6 phases — ~10× below target).

---

## 3. Identity benchmark (synthetic resolver-only — NOT end-to-end validation)

Fixture: `fixtures/identity_benchmark_synthetic.json` (`n = 6` **synthetic** cases). Does **not** establish real-world accuracy.

| Resolver | n | TP | FP | Abstained | Conflict auto-merges | Precision | Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `company_intel_resolver` | 6 | 3 | `0` | 3 | `0` | `100.0%` | `100.0%` |

Independent evaluation harness: `evaluation/score.py` + `evaluation/validate.py` + `evaluation/test_score.py` (**8/8 passing**, including end-to-end CLI CSV/JSONL parity). **Real non-pilot ledger started:** `58` sourced (`26` `checked` resolvable across `13` UK families corroborated by GLEIF + Companies House public pages, `32` `provisional`; still below `150 + 50` target). Initial un-tuned GLEIF-only check on the `26` `checked` cases: `13/13` `exact_id` TP (`100.0%` precision), `0/13` `name_only` auto-accepted (`13/13` abstained in `review`), `0` false merges.

---

## 4. Engineering checks

- `cargo fmt --all -- --check` — PASS
- `cargo clippy --all-targets --locked -- -D warnings` — PASS
- `cargo test --locked` — **55/55 PASS** (11 unit + 22 integration + 10 master regressions + 9 row integrity regressions + 3 UK pilot regressions)
- `python3 -B -m unittest evaluation/test_score.py -v` — **8/8 PASS**
- `cargo build --release --locked` — PASS

---

## 5. Outstanding v1.0.0 release gates (NOT yet met)

1. **Independent real-world gold dataset:** `0` independently verified real-world labeled cases collected (target: `≥150` resolvable + `≥50` ambiguous/conflicting/out-of-scope, split by corporate family, excluding all demo/pilot families).
2. **Compact evidence storage:** `intel.db` stores `~123 MB` per 10k-row run due to duplicated `candidates` + `fields` evidence JSON (exact breakdown measured above).
3. **Cross-platform CI execution:** macOS and Windows runners are listed in `.github/workflows/ci.yml` but have **not** executed yet.
4. **Remote bulk dataset downloader:** Local import (`--from <file>`) is implemented and atomic; opt-in remote streaming download is not yet implemented.
