# Walkthrough: Safe Watchlists, Hiring History, Timeline & Exact Financial Adapters

All examples below use **disposable synthetic/local data only** (`$0`, `--offline`, zero live provider calls).

## 1. Watchlists agreeing with `runs diff` and `bundle diff`

```sh
d="$(mktemp -d)"
BIN="./target/release/intel"

# Create isolated sample registry (never mixes with normal data)
"$BIN" --data-dir "$d" --offline --sample-dataset \
  datasets update companies-house-basic --from fixtures/companies_house_sample.csv

cat >"$d/base.csv" <<'EOF'
row_id,country,registry,number,LEI
acct,GB,GB,00445790,
EOF
cat >"$d/corrob.csv" <<'EOF'
row_id,country,registry,number,LEI
acct,GB,GB,00445790,549300DEMO0000000001
EOF
cat >"$d/other.csv" <<'EOF'
row_id,country,registry,number,LEI
acct,GB,GB,00123456,
EOF

base=$("$BIN" --data-dir "$d" --replay fixtures/demo_replay.json --sample-dataset --format json enrich "$d/base.csv" --output "$d/base.out.csv" | python3 -c "import json,sys; print(json.load(sys.stdin)['run_id'])")
corrob=$("$BIN" --data-dir "$d" --replay fixtures/demo_replay.json --sample-dataset --format json enrich "$d/corrob.csv" --output "$d/corrob.out.csv" | python3 -c "import json,sys; print(json.load(sys.stdin)['run_id'])")
other=$("$BIN" --data-dir "$d" --replay fixtures/demo_replay.json --sample-dataset --format json enrich "$d/other.csv" --output "$d/other.out.csv" | python3 -c "import json,sys; print(json.load(sys.stdin)['run_id'])")

# Confirm baseline immutability & agreement across runs diff + watch check
"$BIN" --data-dir "$d" --offline watch create core
"$BIN" --data-dir "$d" --offline watch add core --run-id "$base" --row-id acct
"$BIN" --data-dir "$d" --offline --format json watch check core --run-id "$corrob"   # zero critical_identity alerts
"$BIN" --data-dir "$d" --offline --format json watch check core --run-id "$other"    # emits identity_reassigned ep1

# Explicit audited replacement (silent overwrite is rejected with exit 3)
"$BIN" --data-dir "$d" --offline watch add core --run-id "$other" --row-id acct \
  --rebaseline --expect-baseline-run "$base" --reason "confirmed account switch"
```

## 2. Hiring history & attributed local event timeline

```sh
# Compare aligned, completed owned job boards (withholds removals on outages, unowned boards, or identity switches)
"$BIN" --data-dir "$d" --offline --format json history jobs --old-run "$base" --new-run "$corrob" --row-id acct
"$BIN" --data-dir "$d" --offline --format jsonl history jobs --old-run "$base" --new-run "$other" --row-id acct

# View strictly local attributed events (never fabricates history where only latest_filing exists)
"$BIN" --data-dir "$d" --offline --format json history timeline --run-id "$corrob" --row-id acct
```

## 3. Reversible SQLite compaction rehearsal (disposable copy only)

```sh
cargo run --release --offline --locked --example rehearse_compaction -- \
  "$d" "$d/compact_rehearsal" "$corrob" 1
```

Creates `$d/compact_rehearsal/rehearsal/intel.db` via SQLite `VACUUM INTO`, compacts `run_rows.record_json` with deflate compression in two batches (simulating interruption + resume), measures DB/WAL savings, restores every row back to raw JSON, and checks per-row SHA-256 + byte-identical CSV export + `PRAGMA integrity_check`. Never modifies the source database.
