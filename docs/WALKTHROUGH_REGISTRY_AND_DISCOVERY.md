# Walkthrough: Reliable UK Snapshot Imports, Offline Multipart Activation & Company Discovery

This walkthrough uses **only bundled synthetic fixtures and generated temporary files** — zero network calls, zero API keys, and zero touches to your personal `~/.local/share/company-intel` state directory.

> **Important scope & spreadsheet notes**
> - `discover` returns **registry entries only**. It cannot establish site ownership, headcount, trading activity, or suitability as a customer.
> - `--sic` matches the exact leading 5-digit code of **`SICCode.SicText_1` only** (secondary SIC codes are not indexed).
> - Exported shortlist CSVs preserve company numbers as strings (`00006100`, `00123456`, `SC123456`) and apply spreadsheet formula protection (`'=...`) to all text columns. When opening in Excel or LibreOffice Calc, **import the `number` column as Text** so spreadsheet software does not strip leading zeroes.
> - `enrich` pins the **currently active** snapshot at the moment a run starts. The `snapshot_version` / `snapshot_sha256` columns in an exported shortlist describe the snapshot that produced the shortlist — they do **not** force `enrich` to pin an older snapshot. Always compare `dataset_pins` in `results.manifest.json` against your shortlist's `snapshot_version` and `snapshot_sha256`.

---

## Example 1: Preview, Import, Discover Active Leeds Software/Consultancy Companies, Enrich & Verify

```bash
cd './'
DEMO="$(mktemp -d -t intel-uk-walkthrough-XXXXXX)"

# 1. Local dry-run preview (zero network, NEVER creates a missing --data-dir!)
./target/release/intel --offline --sample-dataset --format json \
  --data-dir "$DEMO/state" \
  datasets update companies-house-basic \
  --from fixtures/companies_house_sample.csv \
  --effective-date 2026-03-01 \
  --dry-run

# Verify the state directory was NOT created during dry-run:
test ! -e "$DEMO/state" && echo "state directory still absent"

# 2. Import into the isolated sample namespace
./target/release/intel --offline --sample-dataset --format json \
  --data-dir "$DEMO/state" \
  datasets update companies-house-basic \
  --from fixtures/companies_house_sample.csv \
  --effective-date 2026-03-01

# 3. Discover active companies in Leeds with primary SIC 62020 (read-only, zero runs created)
./target/release/intel --offline --sample-dataset \
  --data-dir "$DEMO/state" \
  discover companies-house-basic \
  --town Leeds --status Active --sic 62020

# 4. Export all matching rows atomically to a fresh shortlist CSV (no-clobber)
./target/release/intel --offline --sample-dataset --format json \
  --data-dir "$DEMO/state" \
  discover companies-house-basic \
  --town Leeds --status Active --sic 62020 \
  --export "$DEMO/leeds_62020.csv"

# 5. Enrich the shortlist directly using local Companies House only, then verify & pack
./target/release/intel --offline --sample-dataset --format json \
  --data-dir "$DEMO/state" \
  enrich "$DEMO/leeds_62020.csv" \
  --sources companies-house-basic \
  --output "$DEMO/results.csv"

./target/release/intel --offline --format json verify "$DEMO/results.manifest.json"
./target/release/intel --offline --format json bundle pack \
  "$DEMO/results.manifest.json" --output "$DEMO/results.zip"
./target/release/intel --offline --format json verify "$DEMO/results.zip"

# 6. Inspect which snapshot version and SHA-256 were pinned by the run
./target/release/intel --offline --data-dir "$DEMO/state" datasets list
python3 -B -c "import json; m=json.load(open('$DEMO/results.manifest.json')); print(json.dumps(m['dataset_pins'], indent=2))"
```

---

## Example 2: Two-Part Mixed CSV/ZIP Release, Interrupted Staging Retry & Atomic Rejection of a Bad Update

This example generates two synthetic parts (`part1.csv` and `part2.zip`), demonstrates safe offline mismatch handling in `stage-multipart`, validates and activates both parts together via `activate-multipart`, and then attempts a conflicting update that fails cleanly with exit `3` while keeping the good snapshot usable.

```bash
cd './'
DEMO2="$(mktemp -d -t intel-uk-multipart-XXXXXX)"
mkdir -p "$DEMO2/stage"

# 1. Generate two synthetic parts (CSV + ZIP) and a manifest (intentionally unordered)
python3 -B - "$DEMO2" <<'PY'
import hashlib, io, json, sys, zipfile
from pathlib import Path

root = Path(sys.argv[1])
stage = root / "stage"
head = "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n"
p1 = (head + "Iris Cloud Ltd,00006100,Active,Leeds,62012 - Software\n").encode()
p2_csv = (
    head
    + "Caledonia Data Ltd,SC123458,Active,Edinburgh,62012 - Software\n"
    + "Iris Cloud Ltd,6100,Active,Leeds,62012 - Software\n"  # exact cross-part repeat
).encode()

zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("part2.csv", p2_csv)
p2_zip = zbuf.getvalue()

(stage / "part1.csv").write_bytes(p1)
(stage / "part2.zip").write_bytes(p2_zip)

def entry(idx, name, data):
    return {
        "part": {"part_index": idx, "total_parts": 2, "snapshot_date": "2026-03-01", "filename": name},
        "url": f"https://download.companieshouse.gov.uk/{name}",
        "expected_sha256": hashlib.sha256(data).hexdigest(),
        "expected_bytes": len(data),
    }

(root / "manifest.json").write_text(json.dumps([entry(2, "part2.zip", p2_zip), entry(1, "part1.csv", p1)], indent=2))
(root / "part2_good.zip").write_bytes(p2_zip)
PY

# 2. Preview the multipart plan offline (zero network, zero state dir created)
./target/release/intel --offline --format json \
  datasets preview-multipart --manifest "$DEMO2/manifest.json"

# 3. Simulate an interrupted/stale staged file: offline stage-multipart fails WITHOUT deleting existing bytes
printf 'stale-incomplete-bytes' > "$DEMO2/stage/part2.zip"
./target/release/intel --offline --data-dir "$DEMO2/state" --format json \
  datasets stage-multipart --manifest "$DEMO2/manifest.json" --staging-dir "$DEMO2/stage" || true
cat "$DEMO2/stage/part2.zip"; echo "  <-- existing bytes preserved"

# 4. Restore the verified part, confirm offline stage-multipart resumes both parts, then dry-run & activate
cp "$DEMO2/part2_good.zip" "$DEMO2/stage/part2.zip"
./target/release/intel --offline --data-dir "$DEMO2/state" --format json \
  datasets stage-multipart --manifest "$DEMO2/manifest.json" --staging-dir "$DEMO2/stage"

./target/release/intel --offline --data-dir "$DEMO2/state" --sample-dataset --format json \
  datasets activate-multipart companies-house-basic \
  --manifest "$DEMO2/manifest.json" --staging-dir "$DEMO2/stage" --dry-run

./target/release/intel --offline --data-dir "$DEMO2/state" --sample-dataset --format json \
  datasets activate-multipart companies-house-basic \
  --manifest "$DEMO2/manifest.json" --staging-dir "$DEMO2/stage"

# 5. Attempt a bad update with a cross-part conflict on 00006100 (exits 3; good snapshot remains usable!)
python3 -B - "$DEMO2" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
bad = root / "bad_stage"
bad.mkdir(exist_ok=True)
head = "CompanyName,CompanyNumber,CompanyStatus,RegAddress.PostTown,SICCode.SicText_1\n"
p1 = (head + "Iris Cloud Ltd,00006100,Active,Leeds,62012 - Software\n").encode()
p2 = (head + "Conflicting Name Ltd,6100,Active,Leeds,62012 - Software\n").encode()
(bad / "part1.csv").write_bytes(p1)
(bad / "part2.csv").write_bytes(p2)
entries = [
    {"part": {"part_index": 1, "total_parts": 2, "snapshot_date": "2026-04-01", "filename": "part1.csv"},
     "url": "https://download.companieshouse.gov.uk/part1.csv",
     "expected_sha256": hashlib.sha256(p1).hexdigest(), "expected_bytes": len(p1)},
    {"part": {"part_index": 2, "total_parts": 2, "snapshot_date": "2026-04-01", "filename": "part2.csv"},
     "url": "https://download.companieshouse.gov.uk/part2.csv",
     "expected_sha256": hashlib.sha256(p2).hexdigest(), "expected_bytes": len(p2)},
]
(root / "bad_manifest.json").write_text(json.dumps(entries, indent=2))
PY

./target/release/intel --offline --data-dir "$DEMO2/state" --sample-dataset --format json \
  datasets activate-multipart companies-house-basic \
  --manifest "$DEMO2/bad_manifest.json" --staging-dir "$DEMO2/bad_stage" || echo "Rejected bad update (exit=$?)"

# 6. Confirm the original good snapshot is untouched and still serves discovery cleanly
./target/release/intel --offline --data-dir "$DEMO2/state" --sample-dataset --format json \
  discover companies-house-basic --status Active --sic 62012

# Clean up temporary demo directories
rm -rf "$DEMO" "$DEMO2"
```
