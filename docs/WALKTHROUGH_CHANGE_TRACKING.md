# Walkthrough · Safe Change Tracking & Offline Portable Comparisons

All examples below use **synthetic local fixtures** (`fixtures/demo_companies.csv`, `fixtures/demo_replay.json`, `fixtures/companies_house_sample.csv`) and a disposable temporary directory so your persistent database is untouched.

```bash
set -eu
work="$(mktemp -d)"
bin="$PWD/target/release/intel"

# 1. Create a clean completed run and a paused run (budget=1).
printf 'row_id,LEI,Website,CIK\na,549300DEMO0000000001,meridian-cloud.example,\nb,,,0000999001\n' > "$work/input.csv"
"$bin" --data-dir "$work/state" --replay fixtures/demo_replay.json --max-requests 1 \
  enrich "$work/input.csv" --output "$work/paused.csv" || [ $? -eq 5 ]
"$bin" --data-dir "$work/state" --replay fixtures/demo_replay.json \
  enrich "$work/input.csv" --output "$work/clean.csv" || [ $? -eq 2 ]

# 2. Pack both snapshots into deterministic portable ZIPs (zero DB in recipient dir).
"$bin" --data-dir "$work/recipient" --offline bundle pack "$work/paused.manifest.json" --output "$work/paused.zip"
"$bin" --data-dir "$work/recipient" --offline bundle pack "$work/clean.manifest.json" --output "$work/clean.zip"

# 3. Compare clean vs paused portably (zero recipient DB; provisional LEIs suppressed!).
"$bin" --data-dir "$work/recipient" --offline --format json \
  bundle diff "$work/clean.zip" "$work/paused.zip" --changes-out "$work/changes.jsonl"

# 4. Generate a standalone, print-ready offline HTML company report.
"$bin" --data-dir "$work/recipient" --offline \
  report "$work/clean.zip" --row-index 1 --output "$work/company.html"
```

Note: `changes.jsonl` omits raw CSV inputs and full record dumps, but can still contain business identifiers and accepted field values — review before sharing. Internal verification and comparisons do not independently authenticate external registry truth.
