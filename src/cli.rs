use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
    Jsonl,
    Csv,
}

#[derive(Debug, Parser)]
#[command(
    name = "intel",
    version,
    about = "Free, local-first, evidence-backed company identity resolution and enrichment CLI",
    long_about = "Resolve messy company names, domains, LEIs, CIKs, and registry numbers into verified, evidence-backed legal entities with offline caching, polite scheduling, and human review."
)]
pub struct Cli {
    /// Override local SQLite state and datasets directory (env: INTEL_DATA_DIR).
    #[arg(long, global = true, env = "INTEL_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Hard offline boundary: zero outbound network calls (including DNS).
    #[arg(long, global = true)]
    pub offline: bool,

    /// Single-worker sequential mode for minimal bandwidth / strictest politeness.
    #[arg(long, global = true)]
    pub sequential: bool,

    /// Maximum outbound requests allowed (including retries).
    #[arg(long, global = true)]
    pub max_requests: Option<u64>,

    /// Maximum local disk budget for state directory (e.g. 4GiB, 512MiB).
    #[arg(long, global = true)]
    pub max_disk: Option<String>,

    /// Maximum wait time in seconds before pausing on server cooldown.
    #[arg(long, global = true)]
    pub max_wait_secs: Option<u64>,

    /// Optional deterministic replay fixture JSON file (for offline demos and tests).
    #[arg(long, global = true)]
    pub replay: Option<PathBuf>,

    /// Explicit isolated namespace for bundled sample/demo datasets (never mixes with normal data).
    #[arg(long, global = true)]
    pub sample_dataset: bool,

    /// Output format (human, json, jsonl, csv).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Look up a single company by name, domain, LEI, CIK, ticker, or registry+number.
    Lookup(LookupArgs),
    /// Enrich a CSV file of companies (supports --dry-run and --resume RUN_ID).
    Enrich(EnrichArgs),
    /// Export a review queue or apply human decisions for a run.
    Review(ReviewArgs),
    /// List, inspect, or re-export durable runs without sending network requests.
    Runs(RunsArgs),
    /// Independently verify an exported bundle (`.manifest.json` or portable `.zip`; zero DB, zero network).
    Verify(VerifyArgs),
    /// Pack, verify, inspect, unpack, or explain portable single-file evidence bundles (zero DB, zero network).
    Bundle(BundleArgs),
    /// Explain a single cell from a run completely offline.
    Explain(ExplainArgs),
    /// Generate a standalone offline HTML or 1-page sign-off PDF company report from a verified bundle (zero DB, zero network).
    #[command(
        long_about = "Generate a standalone offline HTML or 1-page sign-off PDF company report from a verified `.manifest.json` or portable `.zip` bundle (zero database, zero network).\n\nExamples:\n  Full offline HTML report:\n    intel --offline --format json report results.zip --row-id sec --output company.html\n\n  Compact 1-page print-optimized HTML brief:\n    intel --offline --format json report results.zip --row-id sec --output company-brief.html --brief\n\n  Standalone 1-page sign-off PDF (auto-detected by .pdf extension):\n    intel --offline --format json report results.zip --row-id sec --output company.pdf\n\n  With local SEC Company Facts (requires supported accepted CIK on the selected row):\n    intel --offline --format json report results.zip --row-id sec --output acme.pdf --companyfacts acme.json\n\n  With local GLEIF Level 2 parent evidence and comparison (requires supported accepted LEI):\n    intel --offline --format json report results.manifest.json --row-id lei --output group.html --relationships current.csv --exceptions exceptions.csv --compare-relationships previous.csv\n\nNote: Optional local attachments are separately supplied files outside original bundle verification. Their SHA-256 digests identify consumed local bytes and do not independently authenticate external truth."
    )]
    Report(ReportArgs),
    /// Search and filter saved local company rows with bounded pagination (zero network).
    Search(SearchArgs),
    /// Discover companies directly from an active local UK Companies House snapshot (read-only, zero network).
    #[command(
        long_about = "Search and filter the active local UK Companies House snapshot completely offline and read-only, with optional formula-safe CSV shortlist export for direct `enrich` use.\n\nExamples:\n  Find active software companies in Leeds:\n    intel --offline --data-dir STATE --sample-dataset --format json discover companies-house-basic --town Leeds --status Active --sic 62012\n\n  Export a shortlist CSV and pass directly to enrich:\n    intel --offline --data-dir STATE --sample-dataset discover companies-house-basic --town Leeds --status Active --sic 62020 --export shortlist.csv\n    intel --offline --data-dir STATE --sample-dataset enrich shortlist.csv --sources companies-house-basic --output results.csv\n\nNote: `--sic` matches primary SICCode.SicText_1 only. Output is a list of registry entries; it cannot establish site ownership, headcount, trading activity, or suitability as a customer. Spreadsheet programs may coerce numeric-looking IDs unless imported as text."
    )]
    Discover(DiscoverArgs),
    /// Launch the loopback-only local interactive UI (alias: `ui`; bundled assets, zero cloud upload).
    #[command(visible_alias = "ui")]
    Dashboard(DashboardArgs),
    /// Manage local watchlists and idempotent alert checks over saved runs.
    Watch(WatchArgs),
    /// Compare owned job-board snapshots across saved runs and view attributed local event timelines.
    History(HistoryArgs),
    /// Parse and summarize annual financials from a local SEC EDGAR companyfacts JSON file (zero network).
    Financials(FinancialsArgs),
    /// Parse and group local SEC Form D / D/A fundraising disclosures without summing amendments (zero network).
    FormD(FormDArgs),
    /// Parse and filter local France INSEE Sirene StockUniteLegale CSV records (zero network).
    Sirene(SireneArgs),
    /// Parse local GLEIF Level 2 parent-child relationships and reporting exceptions (zero network).
    #[command(
        long_about = "Parse local GLEIF Level 2 accounting-consolidation relationships and reporting exceptions (zero database, zero network).\n\nExamples:\n  Single snapshot:\n    intel --offline --format json groups --from rr.csv --exceptions exceptions.csv --lei 549300TEST0000000001\n\n  Compare two caller-ordered snapshots (before -> after):\n    intel --offline --format json groups --from after.csv --compare-from before.csv --lei 549300TEST0000000001\n    intel --offline --format json groups --from after.csv --exceptions after_exc.csv --compare-from before.csv --compare-exceptions before_exc.csv --lei 549300TEST0000000001\n\nNote: 'before' and 'after' reflect caller-supplied file ordering; no publication dates are inferred. Confirmed means supported by the supplied local records under conservative review rules, not beneficial ownership. Newly observed links do not prove acquisitions; missing links do not prove sales or independence."
    )]
    Groups(GroupsArgs),
    /// Screen company/owner names offline against imported official sanctions lists (OFAC / EU / UK / UN).
    Sanctions(SanctionsArgs),
    /// Validate EU/XI VAT numbers via official EU VIES REST API (supports --offline and --replay).
    Vat(VatArgs),
    /// Look up UK Persons with Significant Control (beneficial ownership) from an imported local snapshot.
    Psc(PscArgs),
    /// Inspect configured sources, prerequisites, rate limits, and health stats.
    Sources(SourcesArgs),
    /// Inspect or prune the local SQLite HTTP cache.
    Cache(CacheArgs),
    /// Audit local SQLite storage read-only or create reversible compact/restored working copies.
    #[command(
        long_about = "Inspect local SQLite storage integrity read-only or create reversible personal working copies without touching the original data directory.\n\nExamples:\n  Read-only structural + logical audit:\n    intel --offline --data-dir SOURCE --format json storage audit\n\n  Create a smaller v7 compact working copy (original untouched):\n    intel --offline --data-dir SOURCE --format json storage compact-copy --output-dir FRESH_COPY\n\n  Restore a compact copy back to an ordinary v6 copy (original untouched):\n    intel --offline --data-dir FRESH_COPY --format json storage restore-copy --output-dir FRESH_RESTORED\n\nNote: Working copies are personal local directories containing your SQLite cache, runs, and watchlists — NOT shareable exports (use `intel runs export` and `intel bundle pack` for sharing). Resuming paused runs still requires the original input CSV / replay fixture at its recorded path."
    )]
    Storage(StorageArgs),
    /// List, preview, or import optional local bulk datasets.
    Datasets(DatasetsArgs),
    /// Run reproducible identity resolution and 10k-row scale benchmarks.
    Benchmark(BenchmarkArgs),
}

#[derive(Debug, Args)]
pub struct LookupArgs {
    /// Company name or domain (e.g., stripe.com or "Apple").
    pub query: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long)]
    pub country: Option<String>,
    #[arg(long)]
    pub registry: Option<String>,
    #[arg(long)]
    pub number: Option<String>,
    #[arg(long)]
    pub lei: Option<String>,
    #[arg(long)]
    pub cik: Option<String>,
    /// SEC ticker symbol (local crosswalk hint; requires imported sec-tickers snapshot).
    #[arg(long)]
    pub ticker: Option<String>,
    /// Explicit public ATS board URL (Greenhouse, Lever global/EU, Ashby). Never guessed.
    #[arg(long = "board-url")]
    pub board_urls: Vec<String>,
    /// Comma-separated requested fields (e.g. legal_name,tickers,latest_filing).
    #[arg(long)]
    pub fields: Option<String>,
    /// Comma-separated source allowlist (e.g. gleif,sec-edgar,companies-house-basic).
    #[arg(long)]
    pub sources: Option<String>,
    /// Show detailed scoring breakdown, decision rule, and source diagnostics.
    #[arg(long)]
    pub explain: bool,
    /// Disable CSV formula-injection neutralization (machine-readable raw CSV).
    #[arg(long)]
    pub raw_csv: bool,
}

#[derive(Debug, Args)]
pub struct EnrichArgs {
    /// Input CSV path (required unless --resume is supplied).
    pub input: Option<PathBuf>,
    /// Resume an existing run by ID.
    #[arg(long)]
    pub resume: Option<String>,
    /// Explicit column mapping: "name=Company,domain=Website,country=Country,ticker=StockCode".
    #[arg(long)]
    pub map: Option<String>,
    /// Comma-separated enrichment fields.
    #[arg(long)]
    pub fields: Option<String>,
    /// Comma-separated source allowlist.
    #[arg(long)]
    pub sources: Option<String>,
    /// Output CSV file path (writes companion .evidence.jsonl and .manifest.json).
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    /// Preview mapping, privacy footprint, prerequisites, and request range with ZERO network calls.
    #[arg(long)]
    pub dry_run: bool,
    /// Disable spreadsheet-safe CSV formula neutralization.
    #[arg(long)]
    pub raw_csv: bool,
    /// Allow overwriting existing output files explicitly.
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Run ID to review.
    pub run_id: String,
    /// Export review queue CSV for ambiguous/conflicting rows.
    #[arg(long)]
    pub export: Option<PathBuf>,
    /// Include rows that already have an active review decision (enables safe REVERT export).
    #[arg(long)]
    pub include_decided: bool,
    /// Apply validated human decisions from a CSV file.
    #[arg(long)]
    pub apply: Option<PathBuf>,
    /// Preview proposed decision changes without mutating the database or exporting files.
    #[arg(long)]
    pub preview: bool,
    /// Optionally re-export updated CSV/JSONL/manifest after applying decisions.
    #[arg(long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub overwrite: bool,
    #[arg(long)]
    pub raw_csv: bool,
}

#[derive(Debug, Args)]
pub struct RunsArgs {
    #[command(subcommand)]
    pub action: RunsAction,
}

#[derive(Debug, Subcommand)]
pub enum RunsAction {
    /// List recent runs with status, counts, dataset namespace, and safe next action.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show durable metadata and pinned datasets for a single run.
    Show { run_id: String },
    /// Re-export a run's CSV, companion evidence JSONL, and manifest with ZERO network calls.
    Export {
        run_id: String,
        #[arg(long, short)]
        output: PathBuf,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        raw_csv: bool,
    },
    /// Compare two runs by stable row_id, distinguishing identity changes from field updates.
    Diff {
        old_run_id: String,
        new_run_id: String,
        /// Optional path to stream all changed or non-comparable rows as compact JSONL (atomic no-clobber).
        #[arg(long)]
        changes_out: Option<PathBuf>,
    },
    /// Read-only audit of persisted ticker-driven rows against the run's pinned sec-tickers snapshot.
    AuditTickers { run_id: String },
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Path to an exported `.manifest.json` or portable `.zip` archive.
    pub manifest: PathBuf,
}

#[derive(Debug, Args)]
#[command(
    long_about = "Manage portable single-file evidence bundles (manifest + CSV + evidence JSONL) with zero database and zero network access.\n\nPrivacy note: portable ZIP archives store input spreadsheet columns and evidence records in ordinary readable form. Review contents before sharing."
)]
pub struct BundleArgs {
    #[command(subcommand)]
    pub action: BundleAction,
}

#[derive(Debug, Subcommand)]
pub enum BundleAction {
    /// Verify a loose bundle and pack exactly its manifest, CSV, and evidence JSONL into one portable ZIP.
    Pack {
        /// Path to an exported `.manifest.json` file.
        manifest: PathBuf,
        /// Destination `.zip` file path (refuses to overwrite existing files).
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Verify a portable `.zip` archive and restore its three exact files into a fresh directory.
    Unpack {
        /// Path to a portable `.zip` bundle.
        archive: PathBuf,
        /// Fresh destination directory (must not already exist).
        #[arg(long = "output-dir", short = 'o')]
        output_dir: PathBuf,
    },
    /// Verify a portable `.zip` archive or loose `.manifest.json` bundle (alias for `intel verify`).
    Verify {
        /// Path to a `.zip` archive or `.manifest.json` file.
        path: PathBuf,
    },
    /// Explain a single cell from a portable `.zip` or `.manifest.json` completely DB-free and offline.
    Explain {
        /// Path to a `.zip` archive or `.manifest.json` file.
        path: PathBuf,
        /// Exact canonical string row ID (never interpreted as a row position).
        #[arg(long)]
        row_id: Option<String>,
        /// Strict 1-based positional row index (never interpreted as a row ID).
        #[arg(long)]
        row_index: Option<u64>,
        /// Canonical versioned row key (`rk1:<hex>`) exported in CSV/JSONL.
        #[arg(long)]
        row_key: Option<String>,
        /// Field name to explain (e.g., legal_name, lei, open_postings, website_title).
        #[arg(long)]
        field: String,
    },
    /// Summarize verified totals (completion, identity, origin, fields) without printing raw input rows.
    Inspect {
        /// Path to a `.zip` archive or `.manifest.json` file.
        path: PathBuf,
    },
    /// Compare two verified portable bundles (`.zip` or `.manifest.json`) completely DB-free and offline.
    Diff {
        /// Path to the older `.zip` archive or `.manifest.json` file.
        old: PathBuf,
        /// Path to the newer `.zip` archive or `.manifest.json` file.
        new: PathBuf,
        /// Optional path to stream all changed or non-comparable rows as compact JSONL (atomic no-clobber).
        #[arg(long)]
        changes_out: Option<PathBuf>,
    },
    /// Export a 4-tab compliance sign-off Excel workbook (`.xlsx`) with every fact's source and date (zero DB, zero network).
    Xlsx {
        /// Path to a verified `.zip` archive or `.manifest.json` file.
        path: PathBuf,
        /// Destination `.xlsx` file path (refuses to overwrite existing files).
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Generate a ready-to-forward compliance packet folder (`summary.xlsx` + 1-page PDF per company + SHA-256 manifest; zero DB, zero network).
    Packet {
        /// Path to a verified `.zip` archive or `.manifest.json` file.
        path: PathBuf,
        /// Fresh destination directory (must not already exist).
        #[arg(long = "output-dir", short = 'o')]
        output_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Run ID containing the row.
    pub run_id: String,
    /// Logical row number (1-based) or stable row ID (fails if ambiguous).
    #[arg(long)]
    pub row: Option<String>,
    /// Exact canonical string row ID (never interpreted as a row position).
    #[arg(long)]
    pub row_id: Option<String>,
    /// Strict 1-based positional row index (never interpreted as a row ID).
    #[arg(long)]
    pub row_index: Option<u64>,
    /// Canonical versioned row key (`rk1:<hex>`) exported in CSV/JSONL/review queues.
    #[arg(long)]
    pub row_key: Option<String>,
    /// Field name to explain (e.g., legal_name, lei, open_postings).
    #[arg(long)]
    pub field: String,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Path to a verified `.manifest.json` or portable `.zip` bundle.
    pub input: PathBuf,
    /// Exact canonical string row ID (never interpreted as a row position).
    #[arg(long)]
    pub row_id: Option<String>,
    /// Strict 1-based positional row index (never interpreted as a row ID).
    #[arg(long)]
    pub row_index: Option<u64>,
    /// Canonical versioned row key (`rk1:<hex>`).
    #[arg(long)]
    pub row_key: Option<String>,
    /// Destination `.html` or `.pdf` file path (refuses to overwrite existing files; `.pdf` writes a 1-page sign-off brief).
    #[arg(long, short)]
    pub output: PathBuf,
    /// Render a compact 1-page print-optimized HTML sign-off brief (ignored when output is `.pdf`).
    #[arg(long)]
    pub brief: bool,
    /// Optional local SEC EDGAR companyfacts JSON file (requires supported accepted CIK on the selected row).
    #[arg(long)]
    pub companyfacts: Option<PathBuf>,
    /// Optional local GLEIF Level 2 RR-CDF relationships CSV file (requires supported accepted LEI on the selected row).
    #[arg(long)]
    pub relationships: Option<PathBuf>,
    /// Optional local GLEIF Reporting Exceptions CSV file for --relationships (requires --relationships).
    #[arg(long)]
    pub exceptions: Option<PathBuf>,
    /// Optional older local GLEIF Level 2 RR-CDF relationships CSV file to compare against --relationships (requires --relationships).
    #[arg(long = "compare-relationships")]
    pub compare_relationships: Option<PathBuf>,
    /// Optional older local GLEIF Reporting Exceptions CSV file for --compare-relationships (requires --relationships and --compare-relationships).
    #[arg(long = "compare-exceptions")]
    pub compare_exceptions: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Filter to a specific run ID (omit to search across all saved runs).
    #[arg(long)]
    pub run_id: Option<String>,
    /// Substring query matched against row_id, query, legal_name, or country.
    #[arg(long)]
    pub q: Option<String>,
    /// Filter by identity/row state (verified, user_selected, review, conflict, unresolved, deferred, pending).
    #[arg(long)]
    pub state: Option<String>,
    /// Filter by country/jurisdiction prefix (e.g. GB, US), or UNKNOWN for missing country.
    #[arg(long)]
    pub country: Option<String>,
    /// Filter by company status substring (e.g. active, dissolved), or unknown.
    #[arg(long)]
    pub company_status: Option<String>,
    /// Filter to rows missing a specific field (legal_name, lei, cik, open_postings, country, company_status).
    #[arg(long)]
    pub missing: Option<String>,
    /// Filter to rows with a specific signal present (website, jobs, lei, cik).
    #[arg(long)]
    pub signal: Option<String>,
    /// 1-based page number.
    #[arg(long, default_value_t = 1)]
    pub page: usize,
    /// Results per page (max 100).
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Local dataset id to search (currently supported: companies-house-basic).
    pub dataset: String,
    /// Literal Unicode-normalized case-insensitive substring match against company name or registry number.
    #[arg(long)]
    pub q: Option<String>,
    /// Exact Registered Office PostTown match (whitespace and Unicode case normalized).
    #[arg(long)]
    pub town: Option<String>,
    /// Exact CompanyStatus match (whitespace and Unicode case normalized; Active excludes Inactive).
    #[arg(long)]
    pub status: Option<String>,
    /// Exact 5-digit primary SIC code match against leading token of SICCode.SicText_1 only.
    #[arg(long)]
    pub sic: Option<String>,
    /// 1-based page number.
    #[arg(long, default_value_t = 1)]
    pub page: u64,
    /// Results per page (1..=100).
    #[arg(long, default_value_t = 25)]
    pub limit: u64,
    /// Atomically export ALL matching rows (in canonical number order, regardless of page) to a fresh CSV file.
    #[arg(long)]
    pub export: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DashboardArgs {
    /// Loopback TCP port (defaults to 0 = OS-assigned free port). Always binds 127.0.0.1 only.
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Automatically open the authenticated local URL in your default browser.
    #[arg(long)]
    pub open: bool,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    #[command(subcommand)]
    pub action: WatchAction,
}

#[derive(Debug, Subcommand)]
pub enum WatchAction {
    /// Create a new named local watchlist.
    Create { name: String },
    /// Add a confirmed company row as an immutable watch baseline.
    Add {
        name: String,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        row_id: String,
        /// Explicitly replace an existing baseline (requires --expect-baseline-run).
        #[arg(long)]
        rebaseline: bool,
        /// Required with --rebaseline: must match the currently stored baseline_run_id.
        #[arg(long)]
        expect_baseline_run: Option<String>,
        /// Optional with --rebaseline: must match the currently stored baseline_output_version.
        #[arg(long)]
        expect_output_version: Option<u64>,
        /// Optional audit reason recorded in rebaseline_history.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Check a watchlist against a run idempotently (outages preserve baselines).
    Check {
        name: String,
        #[arg(long)]
        run_id: String,
    },
    /// Show watchlist entries and alerts inbox.
    Show { name: String },
    /// Acknowledge a watch alert by its event_key.
    Ack {
        name: String,
        #[arg(long)]
        event_key: String,
    },
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    #[command(subcommand)]
    pub action: HistoryAction,
}

#[derive(Debug, Subcommand)]
pub enum HistoryAction {
    /// Compare verified owned job-board snapshots between two saved runs for one aligned row.
    Jobs {
        #[arg(long)]
        old_run: String,
        #[arg(long)]
        new_run: String,
        #[arg(long)]
        row_id: String,
    },
    /// Show a dated, attributed timeline from evidence already stored in one saved run row.
    Timeline {
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        row_id: String,
    },
}

#[derive(Debug, Args)]
pub struct FinancialsArgs {
    /// Expected 10-digit (or numeric) SEC CIK of the issuer.
    #[arg(long)]
    pub cik: String,
    /// Local SEC `companyfacts/CIK##########.json` file (zero network).
    #[arg(long = "from")]
    pub from_path: Option<PathBuf>,
    /// Opt-in fetch via the shared SEC rate budget & SQLite cache (requires INTEL_SEC_USER_AGENT when live, or --replay/--offline).
    #[arg(long)]
    pub fetch: bool,
}

#[derive(Debug, Args)]
pub struct FormDArgs {
    /// Local flat SEC Form D / D/A CSV disclosure file.
    #[arg(long = "from", conflicts_with = "from_quarter")]
    pub from_path: Option<PathBuf>,
    /// Local directory containing UTF-8 tab-delimited FORMDSUBMISSION.tsv, ISSUERS.tsv, and OFFERING.tsv.
    #[arg(long = "from-quarter", conflicts_with = "from_path")]
    pub from_quarter: Option<PathBuf>,
}

/// Parse and filter local France INSEE Sirene `StockUniteLegale` CSV records (zero network).
#[derive(Debug, Args)]
pub struct SireneArgs {
    /// Local France INSEE Sirene `StockUniteLegale` CSV snapshot.
    #[arg(long = "from")]
    pub from_path: PathBuf,
    /// Optional Unicode-normalized substring filter on legal name, or digits-only SIREN prefix.
    #[arg(long)]
    pub query: Option<String>,
    /// Maximum matched records returned in memory/output (streams the entire file safely).
    #[arg(long, default_value_t = 1000)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct GroupsArgs {
    /// Local GLEIF Level 2 RR-CDF relationships CSV file (newer snapshot when comparing).
    #[arg(long = "from")]
    pub from_path: PathBuf,
    /// Optional GLEIF Reporting Exceptions CSV file for --from.
    #[arg(long)]
    pub exceptions: Option<PathBuf>,
    /// Optional older GLEIF Level 2 RR-CDF relationships CSV file to compare against (requires --lei).
    #[arg(long = "compare-from")]
    pub compare_from: Option<PathBuf>,
    /// Optional GLEIF Reporting Exceptions CSV file for --compare-from (requires --compare-from).
    #[arg(long = "compare-exceptions")]
    pub compare_exceptions: Option<PathBuf>,
    /// Optional LEI filter to display parents, children, and exceptions for one entity.
    #[arg(long)]
    pub lei: Option<String>,
}

#[derive(Debug, Args)]
pub struct SanctionsArgs {
    #[command(subcommand)]
    pub action: SanctionsAction,
}

#[derive(Debug, Subcommand)]
pub enum SanctionsAction {
    /// Check a single company or person name offline against imported official sanctions lists.
    Check {
        /// Company or person name to screen.
        name: String,
        /// Optional ISO country hint (reported alongside matches, never suppresses matches).
        #[arg(long)]
        country: Option<String>,
        /// Comma-separated list filter: all, ofac, eu, uk, un.
        #[arg(long, default_value = "all")]
        lists: String,
    },
    /// Screen a vendor CSV or XLSX file offline against imported official sanctions lists.
    Screen {
        /// Input CSV or XLSX vendor list.
        input: PathBuf,
        /// Column name containing the company/vendor name (auto-detected if omitted).
        #[arg(long)]
        name_col: Option<String>,
        /// Optional column name containing the country hint.
        #[arg(long)]
        country_col: Option<String>,
        /// Comma-separated list filter: all, ofac, eu, uk, un.
        #[arg(long, default_value = "all")]
        lists: String,
        /// Optional CSV output path (formula-safe by default; refuses overwrite without --overwrite).
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Allow overwriting --output explicitly.
        #[arg(long)]
        overwrite: bool,
        /// Disable CSV formula-injection neutralization.
        #[arg(long)]
        raw_csv: bool,
    },
    /// Parse and search a single local official sanctions file directly (zero DB, zero network).
    Parse {
        /// List format: ofac, eu, uk, or un.
        #[arg(long)]
        list: String,
        /// Local XML, CSV, or ZIP official sanctions file.
        #[arg(long = "from")]
        from_path: PathBuf,
        /// Optional companion OFAC ALT.CSV file for aliases.
        #[arg(long)]
        alt: Option<PathBuf>,
        /// Optional name query to score against parsed entries.
        #[arg(long)]
        query: Option<String>,
        /// Maximum entries printed when --query is omitted.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

#[derive(Debug, Args)]
pub struct VatArgs {
    /// EU/XI VAT number (e.g. NL123456789B01 or DE123456789).
    pub vat: Option<String>,
    /// Optional 2-letter EU country hint (normalizes GR -> EL).
    #[arg(long)]
    pub country: Option<String>,
    /// Optional CSV file with a `vat` / `VAT` column to check in batch.
    #[arg(long = "from")]
    pub from_path: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct PscArgs {
    /// UK Companies House company number (e.g. 00445790 or 445790).
    pub company_number: String,
    /// Include ceased/historical PSC records alongside active entries.
    #[arg(long)]
    pub include_ceased: bool,
    /// Also screen active PSC/owner names offline against any imported sanctions lists.
    #[arg(long)]
    pub check_sanctions: bool,
}

#[derive(Debug, Args)]
pub struct SourcesArgs {
    #[command(subcommand)]
    pub action: SourcesAction,
}

#[derive(Debug, Subcommand)]
pub enum SourcesAction {
    /// Show all supported sources, prerequisites, rate limits, cooldowns, and counters.
    Status,
}

#[derive(Debug, Args)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub action: CacheAction,
}

#[derive(Debug, Subcommand)]
pub enum CacheAction {
    /// Show cache entry counts, disk usage, and per-provider breakdown.
    Stats,
    /// Evict expired cache entries (or shrink cache to target bytes).
    Prune {
        #[arg(long, default_value = "0")]
        target_free: String,
    },
}

#[derive(Debug, Args)]
pub struct DatasetsArgs {
    #[command(subcommand)]
    pub action: DatasetsAction,
}

#[derive(Debug, Subcommand)]
pub enum DatasetsAction {
    /// Update already-enabled datasets (or a named dataset). Opt-in only; use --from for local snapshot import.
    Update {
        /// Optional dataset id (companies-house-basic, companies-house-psc, sec-tickers, sanctions-ofac, sanctions-eu, sanctions-uk, sanctions-un, gleif-golden-copy).
        dataset: Option<String>,
        /// Import from a local CSV/ZIP/JSON/XML/JSONL snapshot file into SQLite atomically.
        #[arg(long = "from")]
        from_path: Option<PathBuf>,
        /// Optional companion alias file (OFAC ALT.CSV for `sanctions-ofac`).
        #[arg(long)]
        alt: Option<PathBuf>,
        /// Optional publication/effective date label (e.g. 2026-12-01).
        #[arg(long)]
        effective_date: Option<String>,
        /// Estimate/plan only without touching the network.
        #[arg(long)]
        dry_run: bool,
    },
    /// List available optional datasets and currently active local versions.
    List,
    /// Preview and validate a multipart bulk dataset manifest (zero network calls).
    PreviewMultipart {
        /// Path to JSON manifest listing MultipartDownloadPart entries.
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Stage and SHA-256-verify a multipart bulk dataset release into a local directory (resumable, guarded).
    StageMultipart {
        /// Path to JSON manifest listing MultipartDownloadPart entries.
        #[arg(long)]
        manifest: PathBuf,
        /// Local staging directory (created if absent; preserves verified files across retries).
        #[arg(long)]
        staging_dir: PathBuf,
    },
    /// Verify staged multipart files offline and atomically activate a UK Companies House Basic snapshot.
    ActivateMultipart {
        /// Target dataset id (currently supported: companies-house-basic).
        dataset: String,
        /// Path to JSON manifest listing MultipartDownloadPart entries.
        #[arg(long)]
        manifest: PathBuf,
        /// Local staging directory containing the verified part files (never modified or followed across symlinks).
        #[arg(long)]
        staging_dir: PathBuf,
        /// Validate all staged parts, cross-part consistency, sample isolation, digest, and disk budget with zero DB writes.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
pub struct StorageArgs {
    #[command(subcommand)]
    pub action: StorageAction,
}

#[derive(Debug, Subcommand)]
pub enum StorageAction {
    /// Strictly read-only SQLite structural and row-level logical consistency audit (requires explicit --data-dir).
    Audit,
    /// Create a fresh v7 compact local working copy with bound compressed payloads (leaves source untouched).
    CompactCopy {
        /// Fresh destination directory (must not already exist or overlap source).
        #[arg(long = "output-dir", short = 'o')]
        output_dir: PathBuf,
    },
    /// Restore a compact or v6 directory into a fresh ordinary v6 inline working copy (leaves source untouched).
    RestoreCopy {
        /// Fresh destination directory (must not already exist or overlap source).
        #[arg(long = "output-dir", short = 'o')]
        output_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct BenchmarkArgs {
    /// Path to identity benchmark JSON file.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Run a synthetic enrichment scale benchmark against local replay (e.g. 10000).
    #[arg(long)]
    pub scale_rows: Option<u64>,
    /// Number of unique synthetic entities in the scale benchmark.
    #[arg(long, default_value_t = 50)]
    pub unique_entities: u64,
    /// Benchmark phase to execute: combined, cold, warm-online, or warm-offline.
    #[arg(long, default_value = "combined")]
    pub phase: String,
    /// Persistent benchmark directory (lets separate processes share the same SQLite cache).
    #[arg(long)]
    pub bench_dir: Option<PathBuf>,
}
