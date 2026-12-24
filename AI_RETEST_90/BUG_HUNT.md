# Independent retest matrix

Use this checklist throughout the 90-minute session. Start with the highest-impact workflows. For each row, identify the exact existing test or write a new one. Run it. A source inspection alone is not a passing test. Mark any unexecuted combination clearly. Keep all simulated inputs, local state, archive copies and benchmark data in disposable test locations.

## Severity and evidence

| Priority | Examples | Handling |
| --- | --- | --- |
| P0 | Wrong legal entity verified, rows or decisions lost, an offline operation contacting a provider, synthetic data presented as live | Stop dependent feature work, preserve a minimal reproduction, fix and retest first |
| P1 | Incomplete claims exposed, missed identity alert, wrong financial period, resume mismatch, unreadable machine output, inconsistent export | Fix before enabling the dependent dashboard, integration or alert |
| P2 | Poor explanations, misleading progress, slow output, incorrect warnings or inaccessible controls | Resolve after correctness, measure before and after |
| P3 | Cosmetic inconsistencies, small documentation issues | Address without destabilizing higher-priority changes |

Each finding needs an ID, affected workflow, first observed binary, minimal input or seed, exact command, actual result, expected result, impact, root cause or pending hypothesis, changed test, fix, after-result and remaining risk. Count one shared cause once even if sixteen commands expose it. New feature requests stay in a separate list.

## A. One complete user journey

1. Create a disposable directory, use the actual release binary and bundled synthetic inputs. Record checksums. Preview the five-row CSV and verify no lookup, paid call, cache insert or persistent run was triggered.
2. Complete the same work normally with replay. Repeat with a request budget of one. Verify the paused manifest, inspect the ZIP, try to explain the unfinished row, then resume at least twice. Inspect the old snapshot after finishing the new one.
3. Confirm row keys, ordering, final values, source references and decisions match clean enrichment. Compare generated CSV bytes when deterministic. Compare JSON semantically while excluding only identified volatile metadata.
4. Export a review queue, preview a selection, apply exactly once, reject a different candidate where supported and revert via a current decision ID. Re-export and explain each affected row. Keep the original pre-review export intact.
5. Pack the chosen snapshots. Verify, inspect, explain and restore from a second temporary directory. Confirm no recipient application database was created. Compare snapshots locally and portably if supported. Report differences and the evidence for the most important one.
6. Repeat from a working directory outside the project with absolute paths. Ensure the examples need no private environment configuration beyond the selected temporary state.

## B. Test interactions that ordinary happy paths miss

| Area | Inputs and variations | Expected observation |
| --- | --- | --- |
| Discovery and lookup | Exact LEI, CIK, GB registration, Scottish and Northern Irish scopes, country-only, missing ID, ambiguous brand | An accepted name belongs to the selected subject. Weak or absent evidence remains withheld |
| Contradictions | Unrelated legal name plus exact ID, two unrelated authoritative IDs in either order, conflicting third candidate, real common register bridge | Conflict cannot be hidden by ranking or input order. Proven links remain accepted |
| Website attribution | Visible operator, hidden or script-only claims, third-party supplier text, separate legal blocks, multi-operator page, redirects | Only supported legal assertions count. Keep third-party observations separate |
| Board attribution | Only user-supplied URL, verified site link, both together, partner link, Lever EU versus global, empty jobs, unavailable jobs | Fetch once per real board, preserve origins, zero only for confirmed owned empty board |
| Source scheduling | Simulated 429 with retry hint, timeout, 5xx, confirmed miss, warm hit, concurrent identical request, two providers | No error cached as a miss. No duplicate transport. Independent provider pacing and persisted cooldown |
| Offline isolation | Uncached ordinary offline, replay then normal, sample then normal, pinned snapshot changed between invocations | Offline is network-free. No namespace contamination. Resume cannot silently change source version |
| CSV integrity | Byte-order mark, CRLF, embedded quotes/newlines, accents, long names, fine-grained case differences, repeated or blank headers, columns colliding with output prefixes | Stable ordering and lossless input handling. Ambiguous headers rejected before a new run |
| Row IDs | Numeric 1 and 001, literal r1, repeated ID with literal duplicate suffix, blank ID, spreadsheet-safe display collisions | All canonical row keys remain unique. An ambiguous numeric selector never silently picks the wrong row |
| Pagination | 0, 1, 127, 128, 129, 255, 256, 257 and 10,000 rows | Row counts, indices, manifest, CSV, evidence and checksums agree at each boundary |
| Request budget | Each budget 0 through 9, repeated one-request resumes, pause immediately before a secondary source | Exit 5 when paused. Progress is durable. No bogus negative cache entries or provisional legal values |
| Disk budget | Tiny synthetic local allowance, interrupted export, full-disk error simulated by a test writer, later retry | Explicit failure or typed pause. No large real disk-fill experiment. Committed decisions recoverable |
| Review | Preview, stale fingerprint, wrong key/index, repeated submission, obsolete decision ID, mixed valid and invalid actions | Atomic validation, no unintended mutation, stable neighboring rows and understandable recovery |
| History | Reopen database, export a completed old run, compare after review, compare two snapshots with one run ID | Old exports immutable. Report run and output versions. No invented historical state |
| Output formats | Human, JSON, JSONL, CSV where supported. Empty collection, non-ASCII, multiline field, paused and ambiguous states | Structured stdout parses in the requested mode. Values agree. Exit status preserved |
| Output locations | Path with spaces and accents, existing destination, existing companion only, unavailable destination, repeat same export path | No accidental clobber. Failure explains what committed and what must be re-exported |
| ZIP lifecycle | Valid completed, paused, legacy, truncated copy, missing member, digest mismatch, mismatched generated field | Verification recognizes completion separately from integrity. Invalid bundle gives no trusted answer |
| Change tracking | Same company with additional official ID, true switch, newly conflicting, reviewer switch, changed candidate membership, stale recovery | Correct priority, relation and counts. No invented legal reassignment or lost serious alert |
| Benchmarks | Same rows at different entity cardinalities and process boundaries | Total counts reconcile. Independent read-back verifies output. Memory, requests and throughput measured |
| Scoring | Frozen historical data, synthetic/replay, paused, manually selected and incomplete fixtures | No synthetic or incomplete release credit. Report missing conflict coverage honestly |
| Dashboard and reports | Small screen, keyboard-only path, no result, ambiguous name, long multilingual names, unavailable provider, large run | Clear status, non-blocking progress, no fabricated data, bounded rendering, working download |
| New providers | Unsupported jurisdiction, missing currency, alternate unit, zero, duplicate, changed date, wrong legal subject | Correctly attributed typed evidence, source and period preserved, absence distinct from zero |

## C. Independent consistency tests

Build deterministic tests from these ideas where coverage is thin. Use the project's existing Rust test infrastructure or Python standard library. Record random seeds and the smallest failure. Do not introduce a large new test dependency.

- **Shuffle invariant.** Shuffle a CSV with explicit unique IDs using seeds 7, 29 and 101. Compare result maps by canonical key. Row ordering should follow each input. A row shuffle alone must not cause identity changes. With generated IDs, require uncertainty instead of guessed matches.
- **Equivalent identity invariant.** Add a corroborating official source for an existing registration. The evidence can improve. The legal company must stay the same. Replace it with a known different identifier and require an alert.
- **Evidence order invariant.** Reverse the candidate response order and reorder equivalent sources. Keep decisions stable. Change one material candidate fact and ensure the review comparison can see it.
- **Pause invariant.** Run clean and paused copies of one fixture across every request boundary. Compare row keys, completed field values, accepted identity and legal attribution after resume. Preserve older pause files. Request counts must never exceed the current invocation budget.
- **Projection invariant.** The value in an accepted CSV cell agrees with the matching row record, local explanation, verified bundle explanation and HTML report, allowing only documented formatting. A withheld field must remain withheld across each interface.
- **Review isolation invariant.** For a single-row SELECT, the unrelated rows keep the same meaning. A valid REVERT restores the previous disposition without deleting audit evidence. A stale action cannot target a new candidate.
- **Recovery invariant.** Use a controlled test hook or terminate only a child CLI launched inside the disposable experiment at a known checkpoint. Reopen state, reconcile counters and compare recovery with a clean run. If the system lacks a deterministic way to inject an interruption, add a test-only hook or writer. Never deliberately corrupt the real database.
- **Alert invariant.** With two equal complete snapshots, no change. With a real decline to zero, one relevant change. With an outage, a retrieval warning. On duplicate processing, no duplicate event. On recovery and a later recurrence, a new event is permitted.
- **Migration invariant.** Compare old and migrated copies using semantic exports, explanations, browser view if available, reviews, rollback and restart. Log DB, WAL, temporary archive and final export bytes separately.
- **Resource invariant.** Repeated entities should use less transport than unique lookups. Compare 50 and 500 entities over 10k rows in fresh CLI processes without real provider calls. Determine whether regression comes from input, resolution, storage, verification or output.

## D. Inspect gaps that only appear after new features are connected

For a newly introduced fact, trace it from source parsing through cache, candidate assignment, review selection, SQLite persistence, a paused export, resume, CSV or JSON projection, verification, report, diff and optional alert. Re-select a different legal company midway. The first company's revenue, posts and activity must not attach to the second company. A website observation can remain labeled as that website's observation.

For every new command test help, missing required arguments, a valid example, invalid input, an unwritable test destination, machine output and meaningful exit status. Hand a sample to the next command that consumes it. Never rely solely on fresh unit-level objects.

## E. Report format

| Finding | Priority | Reproduction | Before | After | Regression test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| CLI JSONL line decoding | P1 | `python3 -B AI_RETEST_90/retest.py --check` | Recorded 16 unmet command paths | Measure | Add focused Rust tests | Open at handoff |

Use a second table for feature status. Mark partial work and list the specific missing assertion. Include the exact command to resume, elapsed time and the test report location. Skip nothing silently.
