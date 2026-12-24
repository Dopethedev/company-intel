# Troubleshooting

- **`prerequisite_missing` for `sec-edgar`:** Live SEC EDGAR requests require your real contact information. Set `INTEL_SEC_USER_AGENT="YourApp you@real-domain.com"` (placeholder domains like `example.com` are rejected). Local `--replay` / `--offline` fixtures work without it.
- **Provider is cooling down:** A server sent `429`/`503` or repeated errors. Check `intel sources status` for `cooldown_until`. Other providers continue normally. Wait until the cooldown expires or work from cache with `--offline`.
- **`ambiguous CSV headers`:** Pass `--map "name=Company,domain=Website,country=Country"` explicitly.
- **Output file already exists:** `intel` never overwrites silently. Choose a new `--output` path or pass `--overwrite`.
- **Disk budget exhausted:** Run `intel cache prune --target-free 256MiB` to evict replaceable HTTP cache entries (durable evidence and unfinished runs are never deleted), or pass a higher `--max-disk`.
- **Review decision rejected (`stale candidate_set_fingerprint`):** Re-export the review queue with `intel review RUN_ID --export review.csv` and edit the fresh file.
