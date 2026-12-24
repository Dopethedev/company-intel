# Provider Policies & Corrections (Verified 2026-12-22)

This document keeps official links and records corrections relative to the initial rate-limit research notes.

| Provider | Official Docs | Key Policy / Correction |
| --- | --- | --- |
| **GLEIF API v1** | https://www.gleif.org/en/lei-data/gleif-api | Keyless read-only JSON:API. Exact lookup via `/api/v1/lei-records/{LEI}`. Entity `status` and registration `status` are distinct fields. Data is CC0 1.0. |
| **SEC EDGAR** | https://www.sec.gov/search-filings/edgar-application-programming-interfaces · https://www.sec.gov/search-filings/edgar-search-assistance/accessing-edgar-data | Requires real contact `User-Agent` (no placeholders). 10 req/s ceiling is **user-wide across all machines**; this tool enforces a local ceiling `<= 8 req/s` (default `2 req/s`) and never claims to coordinate other machines. |
| **UK Companies House** | https://www.gov.uk/guidance/companies-house-data-products · https://download.companieshouse.gov.uk/en_output.html | Basic company data ZIP/CSV is free (OGL v3.0). **Accounts** and **PSC (beneficial ownership)** are separate downloads excluded from the basic import. Live CH REST API requires an API key and is excluded from the keyless path. |
| **Greenhouse** | https://developers.greenhouse.io/job-board.html | Public read-only board API (`/v1/boards/{token}/jobs`). Never probe guessed tokens. |
| **Lever (global & EU)** | https://github.com/lever/postings-api/blob/master/README.md | Public read-only postings endpoints (`api.lever.co` and `api.eu.lever.co`). |
| **Ashby** | https://developers.ashbyhq.com/docs/public-job-posting-api | Public read-only board endpoint (`api.ashbyhq.com/posting-api/job-board/{token}`). Respects `isListed: false`. |

## Notes on deferred providers (updated from review)

- **OpenAlex:** Legacy `mailto` polite pool is retired; current access uses daily credit budgets (`$0.10/day` keyless, `10×` with free API key) — https://developers.openalex.org/guides/authentication
- **Common Crawl CDX:** Heavily rate-limited; requires sequential HTTPS requests with polite delays and exponential backoff — https://www.commoncrawl.org/faq
- **RDAP.org:** 10 req / 10 s on redirect service; use IANA bootstrap files (RFC 9224) for larger workloads — https://about.rdap.org/
- **GitHub REST API:** 5,000 req/hr with PAT plus search and secondary rate limits (concurrency, points/min, CPU) — https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
