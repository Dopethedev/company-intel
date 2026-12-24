# Architecture Overview

Company Intel is organized as a single library crate (`company_intel`) plus a thin CLI binary (`intel`).

## Core pipeline

```text
Input (CLI / CSV)
  -> normalize (NFKC, PSL domain/IDN, zero-padded CIK/UK number, legal suffixes retained for exact match)
  -> pipeline (plans cheapest sufficient sources matching --fields)
  -> scheduler (hard --offline, cache-first, budget reservation, single-flight coalescing,
                AIMD + Retry-After + cross-process lockfile pacing, persisted cooldowns)
  -> transport (ReqwestTransport with rustls + SSRF-safe DNS/redirects, or ReplayTransport)
  -> resolver (deterministic versioned 0..=100 evidence-strength scoring, fact dedup,
               conflict detection, conservative abstention)
  -> store (bundled SQLite WAL: http_cache, provider_state, runs, run_rows,
            review_decisions audit trail, versioned datasets)
  -> render / export (human plain text, JSON, JSONL, spreadsheet-safe CSV + evidence.jsonl + manifest.json)
```

## Key design invariants

1. **Identity state ≠ retrieval state.** Unanswered providers never imply non-existence.
2. **Evidence-strength score ≠ probability.** Scores are deterministic rule sums with a visible breakdown and runner-up margin.
3. **Never conflate subjects.** Input rows, websites, brands, legal entities, SEC filers, and job boards stay distinct (`SubjectKind`).
4. **Never negative-cache transient failures.** Only definitive `404`/`410` on narrow endpoints may be negatively cached.
5. **Cross-process pacing coordination.** Uses advisory file locks under `data_dir/locks/<provider>.lock` so multiple local `intel` processes sharing one state directory share limits. Note: separate machines require divided budgets or external coordination.
6. **Crash-safe runs.** Every row result is persisted transactionally in SQLite before marking `done`. Resuming skips completed rows and rejects changed input hashes or incompatible schema/resolver versions.
7. **Review once, reproduce later.** Review decisions validate `run_id`, `row_id`, `candidate_set_fingerprint`, and candidate membership. Every decision is append-only and reversible.
