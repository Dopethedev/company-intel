# Walkthrough — Combined Offline Company Report (Synthetic Demo)

> **SYNTHETIC / REPLAY / SAMPLE DATA NOTICE:** All company identifiers (`CIK 0000999001`, `LEI 549300DEMO0000000001`, `549300TEST0000000002`, `549300TEST0000000003`), financial figures, and corporate parent relationships in this walkthrough are **100% synthetic local fixtures**. No network calls, API keys, accounts, or recipient SQLite databases are used.

This reproducible walkthrough generates a single print-ready, offline HTML company report combining:
1. Verified identity evidence from a portable three-file `.zip` bundle (with explicitly linked `CIK` and `LEI`),
2. Reconciled SEC EDGAR annual financial evidence (`--companyfacts`), including exact decimal YoY growth (`20.00%`), separated point-in-time balance-sheet assets (`10.00%`), negative-prior withholding, and a disputed 2025 period whose competing values are withheld from the company summary while preserving references, and
3. GLEIF Level 2 accounting parent evidence (`--relationships`, `--exceptions`, `--compare-relationships`), showing a direct parent change side by side alongside an ultimate-parent `NON_PUBLIC` reporting exception and lapsed-registration freshness caveat.

A pre-generated standalone synthetic example produced by these exact steps is saved at:
- [docs/DEMO_COMBINED_SYNTHETIC_REPORT.html](DEMO_COMBINED_SYNTHETIC_REPORT.html)

---

## Reproducible Offline Steps (Zero Network)

Run from the project root (`./`):

```bash
D="$(mktemp -d)"

# 1. Create synthetic local fixtures (explicitly linked CIK + LEI replay, companyfacts JSON, and two GLEIF L2 snapshots)
python3 -B - "$D" <<'PY_FIXTURES'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
replay = json.loads(Path("fixtures/demo_replay.json").read_text(encoding="utf-8"))
replay["responses"]["https://data.sec.gov/submissions/CIK0000999001.json"]["body"]["name"] = "Meridian Cloud Systems Ltd"
ent = replay["responses"]["https://api.gleif.org/api/v1/lei-records/549300DEMO0000000001"]["body"]["data"]["attributes"]["entity"]
ent["registeredAt"] = {"id": "US-SEC"}
ent["registeredAs"] = "0000999001"
ent["jurisdiction"] = "US-DE"
ent["legalAddress"]["country"] = "US"
ent["headquartersAddress"]["country"] = "US"
(root / "dual_replay.json").write_text(json.dumps(replay, indent=2), encoding="utf-8")

(root / "companies.csv").write_text(
    "row_id,CIK,LEI,Company,Country\n"
    "meridian,0000999001,549300DEMO0000000001,Meridian Cloud Systems Ltd,US\n",
    encoding="utf-8",
)

(root / "meridian_companyfacts.json").write_text(json.dumps({
    "cik": 999001,
    "entityName": "Meridian Cloud Systems Ltd",
    "facts": {
        "us-gaap": {
            "Revenues": {"units": {"USD": [
                {"start": "2023-01-01", "end": "2023-12-31", "val": 100000000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                {"start": "2024-01-01", "end": "2024-12-31", "val": 120000000, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-15", "accn": "0000999001-25-000001"},
                {"start": "2025-01-01", "end": "2025-12-31", "val": 150000000, "form": "10-K", "fp": "FY", "fy": 2025, "filed": "2026-02-15", "accn": "0000999001-26-000001"},
                {"start": "2025-01-01", "end": "2025-12-31", "val": 185000000, "form": "10-K", "fp": "FY", "fy": 2025, "filed": "2026-02-15", "accn": "0000999001-26-000002"}
            ]}},
            "NetIncomeLoss": {"units": {"USD": [
                {"start": "2023-01-01", "end": "2023-12-31", "val": -5000000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                {"start": "2024-01-01", "end": "2024-12-31", "val": 12500000, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-15", "accn": "0000999001-25-000001"}
            ]}},
            "Assets": {"units": {"USD": [
                {"end": "2023-12-31", "val": 250000000, "form": "10-K", "fp": "FY", "fy": 2023, "filed": "2024-02-15", "accn": "0000999001-24-000001"},
                {"end": "2024-12-31", "val": 275000000, "form": "10-K", "fp": "FY", "fy": 2024, "filed": "2025-02-15", "accn": "0000999001-25-000001"}
            ]}}
        }
    }
}, indent=2), encoding="utf-8")

(root / "gleif_l2_current.csv").write_text(
    "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Registration.RegistrationStatus,Relationship.Period.1.periodType,Relationship.Period.1.startDate,Relationship.Period.1.endDate\n"
    "549300DEMO0000000001,549300TEST0000000002,IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,PUBLISHED,RELATIONSHIP_PERIOD,2024-07-01T00:00:00Z,\n",
    encoding="utf-8",
)
(root / "gleif_l2_previous.csv").write_text(
    "Relationship.StartNode.NodeID,Relationship.EndNode.NodeID,Relationship.RelationshipType,Relationship.RelationshipStatus,Registration.RegistrationStatus,Relationship.Period.1.periodType,Relationship.Period.1.startDate,Relationship.Period.1.endDate\n"
    "549300DEMO0000000001,549300TEST0000000003,IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE,LAPSED,RELATIONSHIP_PERIOD,2021-01-01T00:00:00Z,\n",
    encoding="utf-8",
)
(root / "gleif_exceptions_current.csv").write_text(
    "LEI,Exception.Category,Exception.Reason\n"
    "549300DEMO0000000001,ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT,NON_PUBLIC\n",
    encoding="utf-8",
)
PY_FIXTURES

# 2. Sender side: enrich via local ReplayTransport and pack the three-file portable ZIP
./target/release/intel --data-dir "$D/sender" --replay "$D/dual_replay.json" --format json \
  enrich "$D/companies.csv" --output "$D/results.csv"

./target/release/intel --data-dir "$D/recipient" --offline --format json \
  bundle pack "$D/results.manifest.json" --output "$D/results.zip"

# 3. Recipient side (ZERO DB, ZERO network): generate one print-ready HTML report
./target/release/intel --data-dir "$D/recipient" --offline --format json \
  report "$D/results.zip" \
  --row-id meridian \
  --output "$D/meridian_report.html" \
  --companyfacts "$D/meridian_companyfacts.json" \
  --relationships "$D/gleif_l2_current.csv" \
  --exceptions "$D/gleif_exceptions_current.csv" \
  --compare-relationships "$D/gleif_l2_previous.csv"

# 4. Confirm zero SQLite database was created at the recipient
test ! -e "$D/recipient/intel.db" && echo "Recipient DB absent: OK"
```

---

## What to Check in the Generated HTML

1. **Above the fold:** Visible `SYNTHETIC / REPLAY / SAMPLE DATA` banner, `VERIFIED` badge, legal name `Meridian Cloud Systems Ltd`, run ID, and row ID.
2. **Annual Financial Evidence:** Labeled `SEPARATELY SUPPLIED LOCAL FILE` with consumed-byte SHA-256 and safe basename (`meridian_companyfacts.json`, no absolute path).
   - **Disputed 2025 period:** Marked `DISPUTED — WITHHELD` with competing accessions `0000999001-26-000001, 0000999001-26-000002`, while **withholding** `150000000` and `185000000` from the summary, tables, and YoY growth.
   - **Annual Flow Results:** `2023-01-01 → 2023-12-31` (`100000000 USD`), `2024-01-01 → 2024-12-31` (`120000000 USD`, `20.00% vs 2023-12-31`), and `Net income` (`-5000000` → `12500000`, YoY explicitly withheld due to negative prior base).
   - **Point-in-Time Balance Sheet:** `Total assets` (`250000000` → `275000000`, `10.00% vs 2023-12-31`) kept separate from annual flow statements.
3. **Accounting Parent & Group Evidence:** Labeled `SEPARATELY SUPPLIED LOCAL FILE` with consumed-byte SHA-256s for `gleif_l2_current.csv`, `gleif_exceptions_current.csv`, and `gleif_l2_previous.csv`.
   - **Parent Snapshot Comparison:** Direct accounting parent `CHANGED` (`549300TEST0000000003` → `549300TEST0000000002`, with `before:lapsed_registration` caveat); Ultimate accounting parent `EXCEPTION` (`NON_PUBLIC`), keeping absence/exceptions distinct from independence or beneficial ownership.
4. **Offline & Print Safety:** Zero `<script>`, zero `<link>`, zero remote fonts or analytics, strict CSP (`default-src 'none'; style-src 'unsafe-inline';`), and verified zero horizontal page overflow at 390px mobile, 1280px desktop, and print media.
