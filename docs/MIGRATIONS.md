# Database Migrations

Company Intel uses bundled SQLite (`rusqlite` with `bundled` feature) in WAL mode with forward-only transactional migrations tracked in `schema_migrations`.

## Versions

- **v1:** `http_cache`, `provider_state`, `runs`, `run_rows`, `review_decisions`
- **v2:** `datasets`, `ch_companies` (local UK Companies House basic index), `sec_tickers` (local SEC ticker crosswalk)
- **v3:** Materialized O(1) run summary counters on `runs` (`verified_rows`, `review_rows`, `conflict_rows`, `unresolved_rows`)
- **v4:** Namespace isolation for `http_cache` and `runs` (`cache_namespace`, `is_synthetic`, `quarantined`); legacy unscoped cache rows are quarantined without deleting historical runs
- **v5:** Namespace isolation and provenance tracking for `datasets` (`dataset_namespace`, `origin_kind`, `quarantined`); legacy unverified imports are quarantined without deleting rows
- **v6:** Run dataset pinning (`runs.dataset_namespace`, `runs.dataset_pins_json`; `NULL` marks legacy pre-v6 runs which fail closed on unsafe resume while history and `explain` remain readable) and safe reconciliation of any pre-v6 misclassified `sec-tickers` `sample:%` rows (`dataset_namespace = 'sample'`, `origin_kind = 'legacy_sample_reconciled'`, `quarantined = 1`)

## Export format compatibility note (`rk1:` canonical row key)

- SQLite already stores canonical `row_id` losslessly, so **no schema migration** beyond v6 is required.
- Newly exported CSVs add `{prefix}row_key` (`rk1:<hex>` UTF-8 encoding of canonical `row_id`), `.evidence.jsonl` adds `"row_key"`, and `.manifest.json` adds `"row_key_format": "rk1:hex-utf8"` and `"row_key_column"`.
- Review queues include `row_key` and `row_index`. Legacy decision CSVs without `row_key` are still accepted when unambiguous, refused with re-export guidance if display escaping collides between rows, and `REVERT` always requires a current non-empty `active_decision_id` (export decided rows with `intel review <RUN_ID> --export <file> --include-decided`).

## Safety notes

- Every migration runs inside a transaction and is idempotent on subsequent opens.
- `runs` stores `schema_version`, `resolver_version`, `cache_namespace`, `dataset_namespace`, and `dataset_pins_json`; resuming refuses silent continuation if any mismatch occurs or if a pinned dataset version is missing or altered.
- Before upgrading an existing data directory, back up `intel.db` with `sqlite3 intel.db ".backup intel.db.bak"`.
