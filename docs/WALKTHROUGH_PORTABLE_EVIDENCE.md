# Local Sample Walkthrough: Paused & Complete Portable Evidence Bundles

This repeatable, 100% offline walkthrough uses **only** synthetic sample fixtures (`fixtures/demo_companies.csv` and `fixtures/demo_replay.json`) in isolated temporary directories so nothing touches your normal cache or live APIs.

> **Privacy notice:** Portable ZIP archives store the manifest, CSV (including original user input columns), and `.evidence.jsonl` in ordinary readable form. Review contents before sharing.
>
> **Pre-1.0 notice:** All records produced below involve offline replay fixtures (`replay_data_present: true` / `replay_configured: true`) and are strictly excluded from blind release metrics.

```bash
cd './'
tmp="$(mktemp -d)"
bin="$PWD/target/release/intel"

# 1. Start a replay enrichment with a 1-request budget so row 1 pauses mid-row.
#    Exit code 5 = safely paused (resumable from $tmp/state).
"$bin" --data-dir "$tmp/state" --replay fixtures/demo_replay.json \
  enrich fixtures/demo_companies.csv --max-requests 1 --output "$tmp/paused.csv"
echo "paused exit=$?"

# 2. Pack the paused snapshot into a single portable ZIP (DB-free, no-clobber).
"$bin" --offline bundle pack "$tmp/paused.manifest.json" --output "$tmp/paused.zip"

# 3. Inspect, verify, and explain from a separate recipient directory with NO database.
mkdir -p "$tmp/recipient"
(
  cd "$tmp/recipient"
  "$bin" --offline --data-dir "$tmp/unused-db" verify "$tmp/paused.zip"
  "$bin" --offline --data-dir "$tmp/unused-db" bundle inspect "$tmp/paused.zip"
  "$bin" --offline --data-dir "$tmp/unused-db" bundle explain "$tmp/paused.zip" --row-id 1 --field legal_name
  "$bin" --offline --data-dir "$tmp/unused-db" bundle unpack "$tmp/paused.zip" --output-dir "$tmp/paused-restored"
)
# Confirm zero SQLite database was created in the recipient workspace.
test ! -e "$tmp/unused-db/intel.db" && echo "no recipient DB created"

# 4. Resume the originating SQLite run to completion (earlier paused snapshot stays untouched!).
run_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["run_id"])' "$tmp/paused.manifest.json")"
"$bin" --data-dir "$tmp/state" --replay fixtures/demo_replay.json \
  enrich --resume "$run_id" --output "$tmp/complete.csv"

# 5. Pack, verify, inspect, explain, and restore the completed bundle.
"$bin" --offline bundle pack "$tmp/complete.manifest.json" --output "$tmp/complete.zip"
"$bin" --offline --data-dir "$tmp/unused-db" verify "$tmp/complete.zip"
"$bin" --offline --data-dir "$tmp/unused-db" bundle inspect "$tmp/complete.zip"
"$bin" --offline --data-dir "$tmp/unused-db" bundle explain "$tmp/complete.zip" --row-id 1 --field legal_name
"$bin" --offline --data-dir "$tmp/unused-db" bundle explain "$tmp/complete.zip" --row-index 1 --field open_postings
"$bin" --offline --data-dir "$tmp/unused-db" bundle unpack "$tmp/complete.zip" --output-dir "$tmp/complete-restored"
for sfx in csv evidence.jsonl manifest.json; do
  cmp "$tmp/complete.$sfx" "$tmp/complete-restored/complete.$sfx"
done
echo "all 3 restored files are byte-identical"

# Clean up temporary state
rm -rf "$tmp"
```
