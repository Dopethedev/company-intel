# Company Intel (`intel`)

> **Your vendor list never leaves your computer.** Local-first, offline-capable company identity checks with a dated, evidence-backed audit folder.

**[Landing page and sample audit folder](https://dopethedev.github.io/company-intel-site/)** · **[Download v1.0.1 (Windows, macOS, Linux)](https://github.com/Dopethedev/company-intel/releases/latest)** · [Measured release evidence](docs/RELEASE_V1.md)

- **Version:** `1.0.1`
- **License:** `MIT OR Apache-2.0` (original code only; provider data rights remain separate)
- **Cost:** **$0** mandatory service fees. No API key, account, Docker, browser runtime, or large download required to start.

A single-binary Rust CLI with a local loopback web screen. It turns messy spreadsheets of company names, domains, LEIs, CIKs, and registry numbers into **verified, evidence-backed legal entity records**, with offline SQLite caching, polite rate limiting, conservative abstention on ambiguity, human review queues, 1-page sign-off PDFs, and a 4-tab Excel workbook.

**No terminal needed:** download the bundle for your OS, unzip, and double-click `Start-Company-Intel` (see [launchers/README.md](launchers/README.md)).

---

## Five-minute quick start (zero keys, zero network demo)

```sh
# 1. Build the release binary (already built at ./target/release/intel on this machine)
cargo build --release --locked

# 2. Run a verified exact-ID lookup using the bundled SYNTHETIC offline demo fixture
./target/release/intel \
  --data-dir /tmp/intel-demo \
  --replay fixtures/demo_replay.json \
  lookup --lei 549300DEMO0000000001 --explain

# 3. See conservative abstention on two ambiguous UK companies
./target/release/intel \
  --data-dir /tmp/intel-demo \
  --replay fixtures/demo_replay.json \
  lookup "Northstar Labs" --country GB --explain

# 4. Warm offline replay of the demo fixture (explicit --replay keeps synthetic isolated from live!)
./target/release/intel --data-dir /tmp/intel-demo --offline --replay fixtures/demo_replay.json lookup --lei 549300DEMO0000000001

# 5. Preview a CSV enrichment without sending a single packet
./target/release/intel --data-dir /tmp/intel-demo enrich fixtures/demo_companies.csv --dry-run

# 6. Enrich CSV -> flat results.csv + results.evidence.jsonl + results.manifest.json
./target/release/intel \
  --data-dir /tmp/intel-demo \
  --replay fixtures/demo_replay.json \
  enrich fixtures/demo_companies.csv --output /tmp/intel-demo/results.csv --overwrite

# 7. Check sources and cache stats
./target/release/intel --data-dir /tmp/intel-demo sources status
./target/release/intel --data-dir /tmp/intel-demo cache stats
```

> All demo fixtures in `fixtures/` are clearly marked `SYNTHETIC` and live in an isolated `replay:<sha256>` cache namespace. Ordinary lookups (with or without `--offline`) can **never** consume demo responses, and two different fixture files cannot contaminate each other.

### Upgrading from an earlier pre-v4/v5/v6 data directory
- Schema migration **v4** automatically quarantines legacy unscoped `http_cache` entries (`quarantined = 1`) so ordinary lookups cannot consume ambiguous old replay rows.
- Schema migration **v5** separates `normal` vs `sample` datasets by content SHA-256 and canonical parsed content (surviving LF/CRLF, BOM, quoting, ZIP, and JSON reformatting; known bundled sample fixtures require `--sample-dataset` and never overwrite a normal snapshot), marks legacy imported datasets `origin_kind = 'legacy_unverified'` and `quarantined = 1`, and cites local dataset references (`dataset:...`) rather than unvisited official URLs.
- Schema migration **v6** pins each run's `dataset_namespace` and active dataset versions/digests (`runs.dataset_namespace`, `runs.dataset_pins_json`), disambiguates imports sharing the same `--effective-date` with different content, and reconciles any pre-v6 misclassified `sec-tickers` `sample:%` rows into the isolated `sample` namespace (`quarantined = 1`). Legacy pre-v6 runs keep history/`explain` readable and fail closed on unsafe resume.
- Historical `runs`, `run_rows`, and `review_decisions` are preserved untouched. To start completely fresh with only live data, use a new `--data-dir`.

---

## Safe review, recovery, diff, and bundle verification

```sh
# 1. Export open review/conflict rows (no-clobber default; pass --overwrite explicitly)
./target/release/intel --offline --data-dir "$d" review "$run_id" --export "$d/queue.csv"

# 1b. Include already-decided rows so you can safely REVERT with a current active_decision_id
./target/release/intel --offline --data-dir "$d" review "$run_id" --export "$d/undo.csv" --include-decided

# 2. Preview what a decisions CSV would change (zero DB writes, zero exports)
./target/release/intel --offline --data-dir "$d" --format json review "$run_id" --apply "$d/decisions.csv" --preview

# 3. Apply atomically (all-or-nothing transaction; bumps output_version once) and re-export
./target/release/intel --offline --data-dir "$d" review "$run_id" --apply "$d/decisions.csv" --output "$d/reviewed.csv"

# 4. Explain a cell unambiguously (use --row-id, --row-index, or --row-key; ambiguous --row fails closed)
./target/release/intel --offline --data-dir "$d" explain "$run_id" --row-id "1" --field legal_name
./target/release/intel --offline --data-dir "$d" explain "$run_id" --row-index 1 --field legal_name

# 5. Inspect runs, re-export, diff safely, audit ticker pins read-only, or export every change to JSONL
./target/release/intel --offline --data-dir "$d" runs list
./target/release/intel --offline --data-dir "$d" runs show "$run_id"
./target/release/intel --offline --data-dir "$d" runs audit-tickers "$run_id"
./target/release/intel --offline --data-dir "$d" runs export "$run_id" --output "$d/reexport.csv"
./target/release/intel --offline --data-dir "$d" runs diff "$old_run_id" "$new_run_id" --changes-out "$d/changes.jsonl"

# 6. Independently verify, pack, diff, report, inspect, explain, and unpack portable ZIPs (zero DB, zero network)
./target/release/intel verify "$d/reviewed.manifest.json"
./target/release/intel --offline bundle pack "$d/reviewed.manifest.json" --output "$d/reviewed.zip"
./target/release/intel --offline verify "$d/reviewed.zip"
./target/release/intel --offline bundle inspect "$d/reviewed.zip"
./target/release/intel --offline bundle explain "$d/reviewed.zip" --row-id "1" --field legal_name
./target/release/intel --offline bundle diff "$d/old.zip" "$d/new.zip" --changes-out "$d/changes.jsonl"
./target/release/intel --offline report "$d/reviewed.zip" --row-index 1 --output "$d/company.html"
./target/release/intel --offline --format json report "$d/reviewed.zip" --row-id sec --output "$d/acme.html" --companyfacts acme_companyfacts.json
./target/release/intel --offline --format json report "$d/reviewed.manifest.json" --row-id lei --output "$d/group.html" --relationships current_rr.csv --exceptions exceptions.csv --compare-relationships previous_rr.csv
./target/release/intel --offline bundle unpack "$d/reviewed.zip" --output-dir "$d/restored"

# 7. Search saved rows (Unicode-normalized), watch confirmed baselines, compare job history, or open the loopback-only dashboard
./target/release/intel --offline --data-dir "$d" search --state verified --country GB
./target/release/intel --offline --data-dir "$d" watch create core
./target/release/intel --offline --data-dir "$d" watch add core --run-id "$run_id" --row-id 1
./target/release/intel --offline --data-dir "$d" watch check core --run-id "$new_run_id"
./target/release/intel --offline --data-dir "$d" history jobs --old-run "$old_run_id" --new-run "$new_run_id" --row-id 1
./target/release/intel --offline --data-dir "$d" history timeline --run-id "$run_id" --row-id 1
./target/release/intel --offline --data-dir "$d" dashboard

# 8. Optional local financial, fundraising, international registry, corporate-group, sanctions, EU VAT & UK PSC adapters (zero network by default)
./target/release/intel --offline financials --cik 0000999001 --from companyfacts.json
./target/release/intel --offline form-d --from form_d.csv
./target/release/intel --offline form-d --from-quarter path/to/form_d_quarter_dir
./target/release/intel --offline datasets preview-multipart --manifest parts.json
./target/release/intel --offline datasets stage-multipart --manifest parts.json --staging-dir "$d/stage"
./target/release/intel --offline --data-dir "$d" datasets activate-multipart companies-house-basic --manifest parts.json --staging-dir "$d/stage" --dry-run
./target/release/intel --offline --data-dir "$d" datasets activate-multipart companies-house-basic --manifest parts.json --staging-dir "$d/stage"
./target/release/intel --offline --data-dir "$d" discover companies-house-basic --town Leeds --status Active --sic 62012 --export "$d/shortlist.csv"
./target/release/intel --offline sirene --from StockUniteLegale.csv --query étoile --limit 100
./target/release/intel --offline groups --from gleif_rr.csv --exceptions gleif_exceptions.csv
./target/release/intel --offline --format json groups --from after.csv --compare-from before.csv --lei 549300TEST0000000001
./target/release/intel --offline --sample-dataset --data-dir "$d" datasets update sanctions-ofac --from fixtures/sanctions_ofac_sample.csv --effective-date 2026-12-25
./target/release/intel --offline --sample-dataset --data-dir "$d" sanctions check "Synthetic Blocked Trading"
./target/release/intel --offline --data-dir "$d" sanctions screen vendors.csv --output screened.csv
./target/release/intel --offline --replay fixtures/vies_sample_replay.json vat NL123456789B01
./target/release/intel --offline --sample-dataset --data-dir "$d" datasets update companies-house-psc --from fixtures/ch_psc_sample.jsonl --effective-date 2026-12-25
./target/release/intel --offline --sample-dataset --data-dir "$d" psc 00445790 --include-ceased --check-sanctions
```

> **Combined offline HTML reports (`intel report`):** Produces one self-contained, print-ready HTML file (zero database, zero network, zero scripts/remote fonts) from a verified `.manifest.json` or portable `.zip` bundle. Shows a prominent **Paused** notice (with verified run counts) even when the selected row is complete inside a paused run (preserving exit `2`), keeps unfinished rows redacted, and displays an accepted SEC `filer_name` with a visible `"SEC filer name"` label when no registry legal name is present. Optional CLI-only attachments (`--companyfacts`, `--relationships`, `--exceptions`, `--compare-relationships`, `--compare-exceptions`) bind strictly to the selected, completed, accepted row's supported scoped `CIK` / `LEI` (rejecting wrong issuers, missing/contradictory IDs, unaccepted/unfinished rows, and orphan flags with exit `3` before writing any file), record consumed-byte SHA-256 digests and basenames under `supplements` in JSON output, label attachments as separately supplied files outside original bundle verification, and withhold disputed financial amounts from the company summary while preserving references. Regenerate previously generated HTML reports or `intel financials` outputs from their original inputs into fresh paths; do not overwrite archived files.
>
> **Financial statement reconciliation (`intel financials`):** Enforces exact decimal arithmetic, splits point-in-time balance-sheet assets (`snapshot_changes`) from annual flow YoY comparisons (`growth`), requires contiguous non-overlapping annual periods and compatible XBRL concepts (supporting leap years and 52/53-week fiscal calendars), withholds equal-rank numeric disagreements regardless of accession lexical order or input order, preserves alternative start dates deterministically when amounts tie, and omits direct SEC filing links for nonstandard/malformed accession references while exposing them as diagnostics.
>
> **Corporate group evidence & snapshot comparisons (`intel groups`):** Parses GLEIF Level 2 RR-CDF CSVs (typed `Relationship.Period.N.*` slots, compact `start_date`/`end_date`, or single legacy untyped slot) and Reporting Exceptions (`Exception.Category`/`Exception.Reason` and compact aliases) completely offline and DB-free. Requires affirmative `ACTIVE` status and usable registration evidence where present (`LAPSED` is retained with a stale freshness caveat, never treated as termination; `NULL`/`ANNULLED`/`DUPLICATE`/pending/missing/invented statuses never confirm a parent). Runs iterative cross-type cycle detection, competing-parent checks, and contradictory-exception checks before filtering. Pass `--compare-from OLD_RR.csv` (with optional `--compare-exceptions OLD_EXC.csv`) and `--lei <LEI>` to compare caller-ordered `before -> after` snapshots with consumed-byte SHA-256 fingerprints (basenames only; never prints private absolute paths). Regenerate previously produced `intel groups` outputs from their original inputs; do not overwrite archived files.
>
> **Historical ticker audits & reproducible ticker demo:** `intel verify` checks internal bundle consistency (file hashes, envelope alignment, CSV-to-evidence parity) only — it cannot verify historical dataset mappings against an archived table. On the originating SQLite state, run `intel --offline --format json runs audit-tickers <RUN_ID>` to audit ticker-only rows read-only against the exact pinned `sec-tickers` snapshot (never mutating historical runs or exports; exits `0` clean, `2` mismatch/inconclusive).
>
> ```sh
> # Isolated synthetic ticker workflow (zero network, zero API key)
> ./target/release/intel --offline --sample-dataset --data-dir "$d" datasets update sec-tickers --from fixtures/sec_tickers_sample.json --effective-date 2026-01-01
> ./target/release/intel --replay fixtures/demo_replay.json --sample-dataset --data-dir "$d" lookup --ticker SACME --explain
> ./target/release/intel --offline --sample-dataset --data-dir "$d" enrich rows.csv --map ticker=StockCode --dry-run
> ./target/release/intel --offline --format json --data-dir "$d" runs audit-tickers "$run_id"
> ```
>
> **Optional live financial fetch:** `intel financials --cik <CIK> --fetch` shares the `sec-edgar` rate budget, SQLite cache, hard `--offline` boundary, and `INTEL_SEC_USER_AGENT` contact requirement.
>
> **Immutable watch baselines:** `intel watch add` refuses to silently overwrite an existing row baseline with a different company/run; pass `--rebaseline --expect-baseline-run <OLD_RUN_ID> --reason "<why>"` explicitly to record an audited replacement. Cross-process file locking protects concurrent CLI writes.
>
> **Form D input contracts (mutually exclusive):** `intel form-d --from <file.csv>` parses a flat local CSV (`CIK`, `SUBMISSIONTYPE`/`FORM_TYPE`/`FORM`, `FILING_DATE`/`RECEIPTDATE`, `ACCESSIONNUMBER`/`ACCESSION`, and `TOTALOFFERINGAMOUNT`/`TOTALAMOUNTSOLD`). `intel form-d --from-quarter <dir>` parses a local directory containing UTF-8 tab-delimited `FORMDSUBMISSION.tsv`, `ISSUERS.tsv`, and `OFFERING.tsv` (primary issuer only, exact repeats deduplicated, `DD-MON-YY` century pivot `00..=69 -> 2000+YY` and `70..=99 -> 1900+YY`, unrelated tables ignored; ZIP ingestion and live SEC quarterly downloads remain separate optional work).
>
> **Reliable UK Companies House snapshot imports, multipart activation & offline discovery:**
> - **Single-file import & local dry-run (`datasets update companies-house-basic --from <file.csv|zip> [--dry-run]`):** Streams plain CSV or single-CSV ZIP archives without buffering whole files in memory, inspecting every ZIP member before selecting one regular CSV (rejecting multi-CSV ZIPs, non-CSV members, symlinks, zip-slip paths, CRC errors, ambiguous/competing headers, missing required fields, and inconsistent row widths with exit `3`; disk-budget exhaustion exits `5`). Replaces last-writer-wins with disk-backed deduplication: identical normalized records across the 10 retained business fields collapse and are reported transparently via `input_rows`, `duplicate_rows`, and unique `row_count` (`row_count + duplicate_rows = input_rows`), while any retained-field disagreement on the same canonical UK company number invalidates the entire release and preserves the previous active snapshot. Unindexed CSV columns outside the 10 retained fields are validated syntactically and ignored for deduplication. Truly blank lines (empty lines or whitespace-only single-token lines outside quotes) are ignored; delimited empty rows are rejected. Local `--from ... --dry-run` runs the full validator read-only without creating a missing `--data-dir`.
> - **Guarded multipart staging & offline activation (`datasets preview-multipart`, `stage-multipart`, `activate-multipart`):** Shares bounded manifest validation (4 MiB / 256 parts, exact ISO calendar date, consecutive `1..=N` indices, unambiguous bare filenames with case-collision rejection, allowed HTTPS hosts, 64-hex SHA-256, positive byte counts, checked sum overflow). `stage-multipart` hashes existing files with bounded reads and leaves mismatching preexisting files untouched until a verified replacement is persisted atomically *(online `Scheduler::fetch` still buffers individual HTTP response bodies; offline activation is independent of it)*. `datasets activate-multipart companies-house-basic` verifies every local part by raw length and SHA-256 on stable open handles before and after streaming, rejects incompatible part schemas by parsed column meaning, computes a deterministic versioned aggregate digest (`company-intel:multipart-release:v1`) independent of manifest order/paths/timestamps, detects bundled sample content across combined normalized parts, and publishes once inside a serialized SQLite transaction (same-date identical content is a true no-op; same-date updates allocate distinct collision-safe versions so pinned runs keep earlier rows). Manifest digests confirm agreement with supplied metadata only; publisher authenticity remains unverified.
> - **Offline read-only company discovery (`intel discover companies-house-basic`):** Searches the active non-quarantined UK snapshot for the selected namespace (`normal` or `--sample-dataset`, never falling back across namespaces) inside a single read-only SQLite snapshot (zero runs, migrations, cache writes, or network calls). Combines `--q` (literal Unicode NFC case-insensitive substring on name or number; `%`/`_` literal), exact whitespace/case-normalized `--town` and `--status` (`Active` excludes `Inactive`), and 5-digit primary `--sic` (`SICCode.SicText_1` only; secondary SICs are not indexed) with AND, ordered deterministically by canonical company number (`--page >= 1`, `--limit 1..=100`). `--export FILE.csv` streams all matches regardless of page atomically with no-clobber and spreadsheet formula protection (`'=...`) for direct `enrich --sources companies-house-basic` use; import the `number` column as text in spreadsheets to preserve leading zeroes. Output is a list of registry entries only (cannot establish site ownership, headcount, trading activity, or customer suitability); `enrich` pins whichever snapshot is active when the run starts, so compare `dataset_pins` in the output manifest against shortlist metadata.

> **Privacy note:** Portable `.zip` bundles contain exactly the three exported files (`.manifest.json`, `.csv`, `.evidence.jsonl`) in ordinary readable form — including original input columns. Review before sharing.
>
> **Paused exports:** Enriching with a request or disk limit exits `5`, writes aligned JSONL envelopes (`envelope_version: "2.0.0"`) for every row (`done`, `deferred`, or `pending`), keeps `record: null` on unfinished rows so provisional claims are never promoted, and marks `run_status: "paused"` (`verify` exits `0` with `ok=true` and `complete=false`). Only the sender's originating SQLite state can resume (`intel enrich --resume <run_id>`).
>
> All exports include spreadsheet-safe `{prefix}row_id`, lossless ASCII canonical `{prefix}row_key` (`rk1:<hex>`), and `{prefix}data_origin` in flat CSV, matching `row_key` / `row_id` in `.evidence.jsonl` and `row_key_format` / `row_key_column` / `column_prefix` in `.manifest.json`. `review --apply` validates `run_id`, canonical `row_key`, `row_index`, `row_id`, `candidate_set_fingerprint`, and `active_decision_id` (required for every `REVERT`, never bypassed by omitting the column). Duplicate or empty CSV input headers are rejected with exit `3` and 1-based column positions before any run is created; generated duplicate IDs never collide with existing literal IDs (such as `X__dup3` or `r1`); output prefixes expand past `company_intel_` (`company_intel_2_`, ...) if every built-in prefix already exists.

---

## Live keyless lookups

```sh
# Exact LEI (live GLEIF API v1, keyless, CC0 data)
./target/release/intel lookup --lei HWUPKR0MPOU8FGXBT394 --explain

# Name search with country hint (returns ranked candidates; abstains if ambiguous)
./target/release/intel lookup "Apple" --country US --format json

# SEC EDGAR (requires YOUR real contact — the tool never invents one)
INTEL_SEC_USER_AGENT="YourApp you@your-real-domain.com" \
  ./target/release/intel lookup --cik 0000320193 --fields legal_name,tickers,latest_filing

# Optional local UK Companies House snapshot import (100% offline thereafter)
./target/release/intel datasets update companies-house-basic --from BasicCompanyData.zip --effective-date 2026-12-01
./target/release/intel lookup --registry gb --number 00445790 --offline
```

---

## Source coverage & prerequisites

| Source | Auth | Prerequisites | Default TTL | Reuse / License Note |
| --- | --- | --- | --- | --- |
| **GLEIF API v1** | None | Internet (for live) | 7 days | CC0 1.0 Public Domain |
| **SEC EDGAR Submissions** | None | `INTEL_SEC_USER_AGENT="App real@domain.com"` for live | 7 days | Public domain US filings; max 8 req/s local cap (10 req/s user-wide across all machines) |
| **UK Companies House Basic** | None (local snapshot) | Optional local ZIP/CSV import | Snapshot | Open Government Licence v3.0; Accounts & PSC are separate bulk downloads |
| **UK Companies House PSC (Owners)** | None (local snapshot) | Optional local JSONL/ZIP import (`companies-house-psc`) | Snapshot | Open Government Licence v3.0; public `YYYY-MM` DOB only; `intel psc <number>` |
| **EU VIES VAT Validation** | None | EU/XI VAT number (27 EU states + `XI`, `GR -> EL`) | 7 days | Official EC service; national outages report `unavailable`, never invalid |
| **Offline Sanctions Lists** | None (local snapshot) | Optional official imports (`sanctions-ofac`, `sanctions-eu`, `sanctions-uk`, `sanctions-un`) | Snapshot | Review hints only — never claims clearance when lists are missing |
| **First-party Website** | None | Public domain (max 3 pages, no JS execution) | 24 hours | Structured hints kept distinct from legal identity |
| **Greenhouse / Lever (global & EU) / Ashby** | None | Explicit board URL from input or site careers page (never guessed) | 6 hours | Observed public listings only; never converted to headcount or company-wide totals |

---

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (all requested items accepted cleanly) |
| `2` | Completed with unresolved, review, or conflicting rows |
| `3` | Invalid CLI invocation, configuration, or decision validation failure |
| `4` | Fatal runtime error |
| `5` | Safely paused (request budget exhausted, disk budget hit, or provider cooldown) |

---

## Local storage, audit, reversible working copies, backup, and deletion

By default state lives in the OS local data directory (`~/.local/share/company-intel` on Linux). Override with `--data-dir <PATH>` or `INTEL_DATA_DIR=<PATH>`. Active ordinary startup remains **SQLite schema `v6`**.

- **Inspect cache & sources:** `intel cache stats` and `intel sources status`
- **Read-only integrity & row-consistency audit (never creates or modifies files):**
  ```sh
  intel --offline --data-dir /path/to/state --format json storage audit
  ```
  Verifies both SQLite structural health (`PRAGMA integrity_check`) and row-level logical consistency (canonical `row_id`, authoritative `input_json` vs stored `record.input`, `identity_state` and `retrieval_state`, single payload per `done` row, orphan rows, review references, and run counters). Exits `0` when clean, `3` (with `ok=false` JSON on stdout) when inconsistencies are found, and `4` if the source is missing or unreadable. Never auto-repairs.
- **Create a smaller v7 compact working copy (original untouched):**
  ```sh
  intel --offline --data-dir /path/to/state --format json storage compact-copy --output-dir /path/to/compact_copy
  ```
  Snapshots SQLite read-only (observing committed WAL frames), copies validated `watchlists/*.json` (excluding transient locks and unrelated files), compresses `done` payloads into `run_rows_compacted_v7` with domain-separated SHA-256 row bindings (`format_version=2`, `schema_migrations` version `7`), audits the staged result, and publishes atomically without clobbering. Checksums detect accidental inconsistency and cross-row transposition; they cannot authenticate an entire database rewritten consistently.
- **Restore a compact copy back to an ordinary v6 working copy (original untouched):**
  ```sh
  intel --offline --data-dir /path/to/compact_copy --format json storage restore-copy --output-dir /path/to/restored_v6
  ```
  Restores exact original inline `record_json` bytes, drops `run_rows_compacted_v7`, returns `schema_migrations` to version `6`, and preserves all logical tables and watchlists.
- **Personal working copies vs shareable exports:** Compact/restored copies are **personal local working directories** containing your HTTP cache, runs, and watchlists (and resuming paused runs still requires the original input CSV / replay fixture at its recorded path). To share evidence with another recipient without a database, use `intel runs export` and `intel bundle pack`.
- **Prune replaceable cache only:** `intel cache prune --target-free 256MiB` (never deletes durable evidence or unfinished runs)
- **Full removal:** Delete the data directory (`rm -rf ~/.local/share/company-intel`)

---

## Safety & privacy defaults

- **Hard `--offline` boundary:** zero outbound requests, including DNS.
- **Zero-network `--dry-run`:** preview mappings, duplicate rows, destination hosts, missing prerequisites, and request range before touching the network.
- **SSRF protection:** validates schemes (`http`/`https`), ports (`80`/`443`), redirects, and resolved IPv4/IPv6 addresses against loopback, private, link-local, documentation, and metadata ranges.
- **CSV formula injection protection:** prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'` by default (disable with `--raw-csv`).
- **Safe exports:** writes via temp files + manifest last; never overwrites existing output unless `--overwrite` is supplied.
- **Honest negative caching:** only confirmed `404`/`410` misses on narrow endpoints are cached; **never** timeouts, `429`, or `5xx`.

---

## More documentation

- [Architecture & design](docs/ARCHITECTURE.md)
- [Provider policies & verified docs](docs/PROVIDERS.md)
- [Database migrations](docs/MIGRATIONS.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Measured benchmark report](docs/BENCHMARK_REPORT.md)
- [Offline accuracy evaluation harness](evaluation/README.md) (manifest-aware CSV/JSONL scorer + validator; blind `evaluation/v3_blind/` cohort passed `--held-out-verified --strict` with 138/138 precision and 86.25% coverage)
- [Canonical JSON Schema v1.0.0](schemas/record.v1.schema.json)
- [JSONL Row Envelope Schema v2.0.0](schemas/envelope.v2.schema.json)
- [Portable evidence walkthrough (paused & complete)](docs/WALKTHROUGH_PORTABLE_EVIDENCE.md)
- [Safe change tracking walkthrough](docs/WALKTHROUGH_CHANGE_TRACKING.md)
- [Watchlists, hiring history, timeline & compaction walkthrough](docs/WALKTHROUGH_HISTORY_AND_WATCH.md)
- [Entity links walkthrough](docs/WALKTHROUGH_ENTITY_LINKS.md)
- [Combined offline company report walkthrough (synthetic demo)](docs/WALKTHROUGH_COMBINED_REPORT.md) · [Standalone synthetic example HTML](docs/DEMO_COMBINED_SYNTHETIC_REPORT.html)
- [Read-only storage audit & reversible compact/restored working copies walkthrough](docs/WALKTHROUGH_STORAGE_COPIES.md)
- [UK snapshot import, multipart activation & offline discovery walkthrough](docs/WALKTHROUGH_REGISTRY_AND_DISCOVERY.md)
- [v1.0.0 release evidence](docs/RELEASE_V1.md)
- [Python stdlib CLI client example](examples/intel_client.py)
