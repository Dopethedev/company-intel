# Security Policy

Company Intel is designed for local-first vendor verification where sensitive supplier lists stay on your own computer.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes (current release) |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately through GitHub's Security Advisories tab on this repository:

- `https://github.com/Dopethedev/company-intel/security/advisories/new`

If private reporting is unavailable in your GitHub view, open a brief issue asking for a private contact channel **without** posting exploit details, sample secrets, or sensitive data.

Please include:
- The version (`intel --version`), operating system, and command or dashboard flow used.
- Steps to reproduce or a minimal synthetic example (never send real private vendor lists).
- Impact assessment (for example, SSRF, path traversal, CSV/XLSX formula bypass, CSRF, or unintended outbound network access).

## Security Model & Built-in Safeguards

- **Local-only data handling:** Supplier lists, SQLite cache/history, watchlists, and audit exports remain on local disk. There is no account, telemetry, or SaaS upload.
- **Hard `--offline` mode:** Blocks all outbound HTTP requests and DNS resolution when enabled.
- **Loopback-only browser screen:** The no-terminal dashboard binds to `127.0.0.1` only, enforces a per-session token (with `Origin`/token CSRF checks on `POST` routes and `Referrer-Policy: no-referrer`), applies a restrictive Content Security Policy, enforces request timeouts and connection limits, and shuts down cleanly when you click **Quit**.
- **SSRF & network hardening:** Validates schemes (`http`/`https`), ports (`80`/`443`), redirect chains (blocking `https` to `http` downgrades), disables ambient HTTP proxy bypass (`.no_proxy()`), and blocks loopback, private, link-local, documentation, NAT64/mapped/compatible, and metadata IPv4/IPv6 ranges.
- **Spreadsheet & archive hardening:** Escapes leading formula-trigger characters (`=`, `+`, `-`, `@`, whitespace/BOM variants) in CSV/XLSX exports by default (`safe_csv`), bounds XLSX/ZIP expansion and entry counts, strips XML-illegal characters, rejects zip-slip paths and backslash/null archive paths, and checks symlinks during manifest/bundle verification.
- **No-clobber atomic exports:** Output files are written atomically via temp files (manifest last) and refuse to overwrite existing files unless explicitly requested.

## Verifying Release Downloads

Every release on [GitHub Releases](https://github.com/Dopethedev/company-intel/releases/latest) includes a `SHA256SUMS.txt` file generated during the CI build. Verify downloaded archives before running:

```sh
# Linux / macOS
sha256sum -c SHA256SUMS.txt   # or: shasum -a 256 -c SHA256SUMS.txt

# Windows (PowerShell)
Get-FileHash .\company-intel-windows-x86_64.zip -Algorithm SHA256
```

## Known Current Limitations

- **Code signing:** Release binaries are not yet code-signed, so Windows SmartScreen and macOS Gatekeeper show an unknown-developer prompt on first launch. Always verify `SHA256SUMS.txt` and download only from the official repository releases.
- **Plaintext portable bundles:** Exported `.zip` audit bundles, `.csv`, `.xlsx`, `.pdf`, and `.evidence.jsonl` files contain readable input columns and evidence records. Review bundles before sharing externally.
- **Local database encryption:** The local SQLite database (`intel.db`) is not encrypted at rest; rely on OS full-disk encryption (BitLocker, FileVault, or LUKS).
- **Publisher authenticity:** Local manifest SHA-256 digests confirm internal file consistency and agreement with supplied metadata, not cryptographic signatures from upstream government registries.
