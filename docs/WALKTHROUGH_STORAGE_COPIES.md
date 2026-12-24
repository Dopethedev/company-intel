# Walkthrough: Read-Only Storage Audit & Reversible Compact / Restored Working Copies

All commands below use **disposable synthetic local data only** (`$0`, `--offline` / `--replay fixtures/demo_replay.json`, zero live network calls, never touching your default state directory `~/.local/share/company-intel`).

> **Personal working copies vs shareable exports**
> - `storage compact-copy` and `storage restore-copy` create **personal local working directories** containing your full SQLite state (`runs`, `run_rows`, `review_decisions`, `http_cache`, `provider_state`, `datasets`, local indexes) plus `watchlists/*.json`. Transient `.lock` files, `staging/`, `locks/`, and arbitrary neighboring files are excluded.
> - Do **not** treat a working copy as a shareable external artifact. To share verified row evidence with another person (zero DB on recipient), export a portable bundle instead:
>   `intel runs export <RUN_ID> --output results.csv` followed by `intel bundle pack results.manifest.json --output results.zip`.
> - If a working copy contains a **paused** run, resuming (`intel enrich --resume <RUN_ID>`) still requires the original input CSV (and replay fixture, if used) to remain at its recorded path with matching SHA-256.

## 1. Create a temporary synthetic demo state

```sh
d="$(mktemp -d)"
BIN="./target/release/intel"

cat >"$d/input.csv" <<'EOF'
row_id,LEI,CIK,Company,Country
cloud,549300DEMO0000000001,,,GB
acme,,0000999001,,US
amb,,,Northstar Labs,GB
EOF

run_id=$("$BIN" --data-dir "$d/source" --replay fixtures/demo_replay.json --format json \
  enrich "$d/input.csv" --output "$d/base.csv" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['run_id'])")

"$BIN" --data-dir "$d/source" --offline watch create demo
"$BIN" --data-dir "$d/source" --offline watch add demo --run-id "$run_id" --row-id cloud

# Record source checksums before any storage command runs
sha256sum "$d/source/intel.db" "$d/source/watchlists/demo.json" > "$d/source.sha256"
```

## 2. Run a strictly read-only storage audit

`storage audit` requires an explicit `--data-dir`, opens SQLite strictly read-only (observing committed WAL frames without checkpointing or migrating), and checks both SQLite structural integrity (`PRAGMA integrity_check`) and row-level logical consistency:

```sh
"$BIN" --data-dir "$d/source" --offline --format json storage audit
# Human summary:
"$BIN" --data-dir "$d/source" --offline storage audit
```

Expected: exit `0`, `"ok": true`, `"sqlite_integrity_ok": true`, `"logical_consistency_ok": true`, `"schema_version": 6`, `"storage_format": "v6_inline"`, `"rows_checked": 3`. Notice zero raw company names, LEIs, CIKs, or private paths appear in audit output.

## 3. Create a compact v7 working copy (original untouched)

```sh
"$BIN" --data-dir "$d/source" --offline --format json \
  storage compact-copy --output-dir "$d/compact_v7"
```

- Snapshots `source/intel.db` read-only via SQLite `VACUUM INTO` into a private staging directory beside `$d/compact_v7`.
- Audits the snapshot before transforming it, compacts all `done` payloads into `run_rows_compacted_v7` with domain-separated SHA-256 row bindings (`format_version=2`, `schema_migrations` version `7`), re-audits the staged result, and publishes atomically without clobbering.
- Respects `--max-disk` across staging, compaction, and `VACUUM`.

## 4. Verify and use the compact copy

```sh
# Audit the compact copy
"$BIN" --data-dir "$d/compact_v7" --offline --format json storage audit

# Ordinary read & export commands work transparently on v7 compact copies
"$BIN" --data-dir "$d/compact_v7" --offline --format json explain "$run_id" --row-id cloud --field legal_name
"$BIN" --data-dir "$d/compact_v7" --offline --format json search --run-id "$run_id"
"$BIN" --data-dir "$d/compact_v7" --offline runs export "$run_id" --output "$d/from_compact.csv"

# Confirm byte-identical CSV & evidence JSONL vs baseline
cmp "$d/base.csv" "$d/from_compact.csv"
cmp "$d/base.evidence.jsonl" "$d/from_compact.evidence.jsonl"
```

## 5. Restore to a fresh ordinary v6 working copy

```sh
"$BIN" --data-dir "$d/compact_v7" --offline --format json \
  storage restore-copy --output-dir "$d/restored_v6"

# Audit the restored v6 copy (schema_version=6, storage_format=v6_inline)
"$BIN" --data-dir "$d/restored_v6" --offline --format json storage audit

# Re-export and verify independently (zero DB on recipient)
"$BIN" --data-dir "$d/restored_v6" --offline runs export "$run_id" --output "$d/from_restored.csv"
cmp "$d/base.csv" "$d/from_restored.csv"
cmp "$d/base.evidence.jsonl" "$d/from_restored.evidence.jsonl"
"$BIN" --data-dir "$d/recipient_empty" --offline --format json verify "$d/from_restored.manifest.json"
```

## 6. Confirm the original source directory was never modified

```sh
sha256sum -c "$d/source.sha256"
rm -rf "$d"
```

## Integrity note & checksum limitations

- Bound v7 row checksums (`raw_sha256` + `row_binding_sha256`) and stored-row validation detect accidental corruption, truncation, stale duplicate representations, state drift, and cross-row transposition.
- They are integrity checksums, **not** cryptographic authentication against an attacker who rewrites the entire SQLite database consistently.
- If `storage audit` ever exits `3` (`ok=false`), preserve the original directory untouched, do **not** run destructive cleanup or auto-repair, and compare against an independent earlier backup or verified export bundle.
