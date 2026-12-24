# Local Sample Walkthrough: Merged Identity, Partner Board & Conflict

This repeatable, 100% offline walkthrough uses **only** synthetic sample fixtures (`fixtures/companies_house_sample.csv` and `fixtures/demo_replay.json`) in an isolated temporary directory so nothing touches your normal cache or live APIs.

> **Pre-1.0 notice:** All records produced below are marked `synthetic_demo: true` and are strictly excluded from blind release metrics.

```bash
cd './'
tmp="$(mktemp -d)"

# 1. Import the synthetic UK sample snapshot strictly inside the sample namespace.
./target/release/intel --offline --sample-dataset --data-dir "$tmp/state" \
  datasets update companies-house-basic --from fixtures/companies_house_sample.csv

# 2. Merged identity across GLEIF + UK sample snapshot + first-party site + owned board.
./target/release/intel --sample-dataset --data-dir "$tmp/state" \
  --replay fixtures/demo_replay.json \
  lookup --domain https://meridian-cloud.example/ --explain

# 3. Unresolved identifier conflict (matching LEI + different UK number).
./target/release/intel --sample-dataset --data-dir "$tmp/state" \
  --replay fixtures/demo_replay.json \
  lookup --lei 549300DEMO0000000001 --registry GB --number 00987654 --explain

# 4. Partner board withheld (official legal record verified; partner vacancies excluded).
python3 - <<'PY' "$tmp/partner_replay.json"
import json, sys
fx = json.loads(open("fixtures/demo_replay.json", encoding="utf-8").read())
r = fx["responses"]
r["https://meridian-cloud.example/careers"]["body_text"] = (
    '<p>Jobs at our partner Birch Bakery Ltd. '
    '<a href="https://boards.greenhouse.io/birchbakery">Their jobs</a></p>'
)
gh = next(k for k in r if "boards-api.greenhouse.io" in k)
data = r.pop(gh)
r[gh.replace("meridiancloud", "birchbakery")] = json.loads(
    json.dumps(data).replace("meridiancloud", "birchbakery")
)
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(fx))
PY

./target/release/intel --sample-dataset --data-dir "$tmp/partner_state" \
  --replay "$tmp/partner_replay.json" \
  lookup --domain https://meridian-cloud.example/ --explain

# Clean up temporary state
rm -rf "$tmp"
```
