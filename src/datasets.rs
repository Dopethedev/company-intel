use crate::error::{IntelError, Result};
use crate::normalize::{normalize_name_for_retrieval, normalize_search_text};
use crate::security::validate_outbound_url;
use crate::sources::ch_psc::{self, canonical_psc_entries_digest, stream_psc_file};
use crate::sources::companies_house::{
    ChSchemaSignature, ch_row_differing_fields, classify_ch_snapshot_extension,
    stream_ch_snapshot_file, stream_ch_snapshot_open_file,
};
use crate::sources::sanctions::{
    self, SanctionsListKind, canonical_sanctions_digest, load_sanctions_snapshot,
};
use crate::sources::{companies_house, sec};
use crate::store::datasets::{
    ChCompanyRow, ChStagePublishRequest, SecTickerRow, active_dataset_versions_readonly,
    preview_ch_version_readonly,
};
use crate::store::{Store, dir_size};
use chrono::{NaiveDate, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};
use std::sync::OnceLock;
use tempfile::TempDir;

pub const MAX_MULTIPART_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_MULTIPART_PARTS: u32 = 256;

#[derive(Debug, Clone, Serialize)]
pub struct DatasetCatalogEntry {
    pub id: &'static str,
    pub display_name: &'static str,
    pub official_url: &'static str,
    pub license: &'static str,
    pub estimated_size: &'static str,
    pub notes: &'static str,
}

pub fn catalog() -> Vec<DatasetCatalogEntry> {
    vec![
        DatasetCatalogEntry {
            id: companies_house::SOURCE_ID,
            display_name: "UK Companies House Free Company Data Product",
            official_url: companies_house::DOWNLOAD_INDEX_URL,
            license: "Open Government Licence v3.0",
            estimated_size: "unknown until remote download page checked (~450 MB-2 GB uncompressed CSV typically)",
            notes: "Basic live company records only. Accounts and PSC (beneficial ownership) are separate downloads.",
        },
        DatasetCatalogEntry {
            id: ch_psc::SOURCE_ID,
            display_name: "UK Companies House PSC Beneficial Ownership Snapshot",
            official_url: ch_psc::DOWNLOAD_INDEX_URL,
            license: "Open Government Licence v3.0",
            estimated_size: "unknown until downloaded (~1.5-3 GB ZIP JSON-lines typically)",
            notes: "Persons with Significant Control & Relevant Legal Entities (local offline index; `intel psc <number>`).",
        },
        DatasetCatalogEntry {
            id: sanctions::DATASET_OFAC,
            display_name: "US OFAC SDN Sanctions List",
            official_url: "https://www.treasury.gov/ofac/downloads/sdn.csv",
            license: "Public Domain (US Department of the Treasury)",
            estimated_size: "~3-15 MB CSV/XML",
            notes: "Pass optional `--alt ALT.CSV` when importing SDN.CSV for full alias coverage.",
        },
        DatasetCatalogEntry {
            id: sanctions::DATASET_EU,
            display_name: "EU Financial Sanctions Files (FSF)",
            official_url: "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions",
            license: "European Commission Reuse Policy",
            estimated_size: "~5-20 MB XML/CSV",
            notes: "Official EU consolidated financial sanctions snapshot (`intel sanctions check/screen`).",
        },
        DatasetCatalogEntry {
            id: sanctions::DATASET_UK,
            display_name: "UK FCDO Sanctions List",
            official_url: "https://www.gov.uk/government/publications/the-uk-sanctions-list",
            license: "Open Government Licence v3.0",
            estimated_size: "~5-25 MB XML/CSV",
            notes: "Unified UK Sanctions List (includes legacy OFSI Group IDs).",
        },
        DatasetCatalogEntry {
            id: sanctions::DATASET_UN,
            display_name: "UN Security Council Consolidated Sanctions List",
            official_url: "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
            license: "United Nations Official Public Record",
            estimated_size: "~1-5 MB XML",
            notes: "UN SC consolidated XML file of designated individuals and entities.",
        },
        DatasetCatalogEntry {
            id: "sec-tickers",
            display_name: "SEC EDGAR Company Tickers & Exchanges JSON",
            official_url: sec::TICKERS_URL,
            license: "Public Domain (US Government)",
            estimated_size: "unknown until checked (~1-2 MB JSON typically)",
            notes: "Lookup aid mapping tickers/names to padded 10-digit CIKs.",
        },
        DatasetCatalogEntry {
            id: "gleif-golden-copy",
            display_name: "GLEIF Golden Copy Level 1 (optional future bulk import)",
            official_url: "https://www.gleif.org/en/lei-data/gleif-golden-copy/download-the-golden-copy",
            license: "CC0 1.0 Public Domain",
            estimated_size: "unknown until checked (multi-GB XML/CSV)",
            notes: "Not required to start; live exact/candidate API works with zero bulk files.",
        },
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct DatasetUpdateReport {
    pub dry_run: bool,
    pub dataset_id: String,
    pub version: Option<String>,
    pub row_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_rows: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_rows: Option<u64>,
    pub byte_size: Option<u64>,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_date: Option<String>,
    pub action: String,
    pub notes: Vec<String>,
}

/// Dry-run never performs network requests (including DNS) and marks unknown sizes explicitly.
pub fn dry_run_update(
    store: &Store,
    target: Option<&str>,
    max_disk_bytes: u64,
) -> Result<Vec<DatasetUpdateReport>> {
    let active = store.active_dataset_versions()?;
    build_catalog_dry_run_reports(&active, target, max_disk_bytes)
}

/// Strictly read-only catalog dry-run (never creates a missing state directory or opens SQLite R/W).
pub fn dry_run_update_readonly(
    data_dir: &Path,
    target: Option<&str>,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<Vec<DatasetUpdateReport>> {
    let ns = if sample_mode { "sample" } else { "normal" };
    let active = active_dataset_versions_readonly(data_dir, ns)?;
    build_catalog_dry_run_reports(&active, target, max_disk_bytes)
}

fn build_catalog_dry_run_reports(
    active: &std::collections::BTreeMap<String, String>,
    target: Option<&str>,
    max_disk_bytes: u64,
) -> Result<Vec<DatasetUpdateReport>> {
    let entries: Vec<DatasetCatalogEntry> = match target {
        Some(id) => catalog().into_iter().filter(|e| e.id == id).collect(),
        None => catalog()
            .into_iter()
            .filter(|e| active.contains_key(e.id))
            .collect(),
    };

    if target.is_some() && entries.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "unknown dataset id '{}'. Known: companies-house-basic, companies-house-psc, sec-tickers, sanctions-ofac, sanctions-eu, sanctions-uk, sanctions-un, gleif-golden-copy",
            target.unwrap_or("")
        )));
    }

    if entries.is_empty() {
        return Ok(vec![DatasetUpdateReport {
            dry_run: true,
            dataset_id: "(none enabled)".to_string(),
            version: None,
            row_count: None,
            input_rows: None,
            duplicate_rows: None,
            byte_size: None,
            sha256: None,
            dataset_namespace: None,
            origin_kind: None,
            effective_date: None,
            action: "no-op: bare `datasets update` only updates already enabled datasets"
                .to_string(),
            notes: vec![
                "Dry run made ZERO network requests.".to_string(),
                "To import locally: `intel datasets update companies-house-basic --from <snapshot.csv|zip>`."
                    .to_string(),
            ],
        }]);
    }

    Ok(entries
        .into_iter()
        .map(|e| DatasetUpdateReport {
            dry_run: true,
            dataset_id: e.id.to_string(),
            version: active.get(e.id).cloned(),
            row_count: None,
            input_rows: None,
            duplicate_rows: None,
            byte_size: None,
            sha256: None,
            dataset_namespace: None,
            origin_kind: None,
            effective_date: None,
            action: format!(
                "would check {} (max disk budget: {} bytes; estimated size: {})",
                e.official_url, max_disk_bytes, e.estimated_size
            ),
            notes: vec![
                "Dry run made ZERO network requests (including DNS).".to_string(),
                e.notes.to_string(),
            ],
        })
        .collect())
}

/// Content SHA-256 digests of known bundled sample fixtures (never detected by filename alone!).
const KNOWN_SAMPLE_SHA256S: &[&str] = &[
    "959df9be5f9229485563bd88ff77086057da33d824a2aa1a50a53c2ed62c2161", // fixtures/companies_house_sample.csv
    "c44d2ef7516600a29f2bec07599f40c51ffa3dd41bed64f34dcf5841eb2d6324", // fixtures/sec_tickers_sample.json
];

const BUNDLED_CH_SAMPLE: &[u8] = include_bytes!("../fixtures/companies_house_sample.csv");
const BUNDLED_SEC_SAMPLE: &[u8] = include_bytes!("../fixtures/sec_tickers_sample.json");
const BUNDLED_PSC_SAMPLE: &[u8] = include_bytes!("../fixtures/ch_psc_sample.jsonl");
const BUNDLED_OFAC_SAMPLE: &[u8] = include_bytes!("../fixtures/sanctions_ofac_sample.csv");

static BUNDLED_CH_CANONICAL_META: OnceLock<(u64, String)> = OnceLock::new();
static BUNDLED_SEC_CANONICAL_SHA: OnceLock<String> = OnceLock::new();
static BUNDLED_PSC_CANONICAL_SHA: OnceLock<String> = OnceLock::new();
static BUNDLED_OFAC_CANONICAL_SHA: OnceLock<String> = OnceLock::new();

fn is_known_psc_sample_digest(canonical_sha: &str) -> bool {
    let expected = BUNDLED_PSC_CANONICAL_SHA.get_or_init(|| {
        let mut entries = Vec::new();
        ch_psc::stream_psc_jsonl_reader(BUNDLED_PSC_SAMPLE, 1024 * 1024, |e| {
            entries.push(e);
            Ok(true)
        })
        .expect("bundled PSC sample fixture must parse");
        canonical_psc_entries_digest(&entries)
    });
    canonical_sha == expected
}

fn is_known_sanctions_sample_digest(canonical_sha: &str) -> bool {
    let expected = BUNDLED_OFAC_CANONICAL_SHA.get_or_init(|| {
        let entries = sanctions::parse_ofac_csv(BUNDLED_OFAC_SAMPLE, None)
            .expect("bundled OFAC sample fixture must parse");
        canonical_sanctions_digest(&entries)
    });
    canonical_sha == expected
}

pub fn is_known_sample_digest(sha256: &str) -> bool {
    KNOWN_SAMPLE_SHA256S
        .iter()
        .any(|d| d.eq_ignore_ascii_case(sha256))
}

fn format_ch_canonical_key(r: &ChCompanyRow) -> String {
    format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        r.company_number.trim().to_ascii_uppercase(),
        r.company_name.trim(),
        r.company_status.as_deref().unwrap_or("").trim(),
        r.company_category.as_deref().unwrap_or("").trim(),
        r.country_of_origin.as_deref().unwrap_or("").trim(),
        r.reg_address_post_town.as_deref().unwrap_or("").trim(),
        r.reg_address_country.as_deref().unwrap_or("").trim(),
        r.reg_address_postcode.as_deref().unwrap_or("").trim(),
        r.incorporation_date.as_deref().unwrap_or("").trim(),
        r.sic_code_1.as_deref().unwrap_or("").trim(),
    )
}

/// Canonical SHA-256 of parsed Companies House rows — invariant to LF/CRLF, BOM,
/// CSV quoting style, column order, row order, exact duplicates, and ZIP/multipart packaging.
pub fn canonical_ch_rows_digest(rows: &[ChCompanyRow]) -> String {
    let mut keys: Vec<String> = rows.iter().map(format_ch_canonical_key).collect();
    keys.sort_unstable();
    keys.dedup();
    let mut hasher = Sha256::new();
    for k in keys {
        hasher.update(k.as_bytes());
        hasher.update(b"\x1e");
    }
    hex::encode(hasher.finalize())
}

/// Canonical SHA-256 of parsed SEC ticker rows — invariant to whitespace, key order, and row order.
pub fn canonical_sec_rows_digest(rows: &[SecTickerRow]) -> String {
    let mut keys: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}\0{}\0{}\0{}",
                r.cik.trim(),
                r.ticker.trim().to_ascii_uppercase(),
                r.name.trim(),
                r.exchange.as_deref().unwrap_or("").trim(),
            )
        })
        .collect();
    keys.sort_unstable();
    let mut hasher = Sha256::new();
    for k in keys {
        hasher.update(k.as_bytes());
        hasher.update(b"\x1e");
    }
    hex::encode(hasher.finalize())
}

fn bundled_ch_sample_meta() -> &'static (u64, String) {
    BUNDLED_CH_CANONICAL_META.get_or_init(|| {
        let parsed = companies_house::parse_ch_csv(BUNDLED_CH_SAMPLE, "sample")
            .expect("bundled CH sample fixture must parse");
        (parsed.len() as u64, canonical_ch_rows_digest(&parsed))
    })
}

pub fn is_known_ch_sample_rows(rows: &[ChCompanyRow]) -> bool {
    let (_, expected) = bundled_ch_sample_meta();
    canonical_ch_rows_digest(rows) == *expected
}

pub fn is_known_sec_sample_rows(rows: &[SecTickerRow]) -> bool {
    let expected = BUNDLED_SEC_CANONICAL_SHA.get_or_init(|| {
        let parsed = sec::parse_company_tickers_exchange(BUNDLED_SEC_SAMPLE, "sample")
            .expect("bundled SEC sample fixture must parse");
        canonical_sec_rows_digest(&parsed)
    });
    canonical_sec_rows_digest(rows) == *expected
}

/// Disk-backed bounded staging table for Companies House single-file and multipart imports.
/// Uses a temporary SQLite `WITHOUT ROWID` table keyed by canonical `company_number` so
/// deduplication and conflict detection stay bounded in RAM even at 250k+ rows.
struct ChDiskStager {
    conn: Connection,
    scratch_path: std::path::PathBuf,
    scratch_inside_data_dir: bool,
    input_rows: u64,
    unique_rows: u64,
    duplicate_rows: u64,
    in_tx: bool,
    tx_rows: u64,
    scratch_peak_bytes: u64,
    // Must stay last: Rust drops fields in declaration order, so `conn` closes
    // its `stage.sqlite` handle before `TempDir` removes the staging folder (required on Windows).
    _temp_dir: TempDir,
}

impl ChDiskStager {
    fn open(parent_dir: Option<&Path>, scratch_inside_data_dir: bool) -> Result<Self> {
        let temp_dir = match parent_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)?;
                tempfile::Builder::new()
                    .prefix("intel-ch-stage-")
                    .tempdir_in(dir)?
            }
            None => tempfile::Builder::new()
                .prefix("intel-ch-dryrun-")
                .tempdir()?,
        };
        let scratch_path = temp_dir.path().to_path_buf();
        let db_file = scratch_path.join("stage.sqlite");
        let conn = Connection::open(&db_file)?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = FILE;
             PRAGMA cache_size = -4000;
             CREATE TABLE ch_stage (
                 company_number TEXT PRIMARY KEY,
                 company_name TEXT NOT NULL,
                 name_retrieval TEXT NOT NULL,
                 company_status TEXT,
                 company_category TEXT,
                 country_of_origin TEXT,
                 reg_address_post_town TEXT,
                 reg_address_country TEXT,
                 reg_address_postcode TEXT,
                 incorporation_date TEXT,
                 sic_code_1 TEXT,
                 first_part INTEGER NOT NULL,
                 first_row INTEGER NOT NULL
             ) WITHOUT ROWID;",
        )?;
        Ok(Self {
            _temp_dir: temp_dir,
            scratch_path,
            scratch_inside_data_dir,
            conn,
            input_rows: 0,
            unique_rows: 0,
            duplicate_rows: 0,
            in_tx: false,
            tx_rows: 0,
            scratch_peak_bytes: 0,
        })
    }

    fn begin_batch(&mut self) -> Result<()> {
        if !self.in_tx {
            self.conn.execute_batch("BEGIN")?;
            self.in_tx = true;
            self.tx_rows = 0;
        }
        Ok(())
    }

    fn flush_batch(&mut self) -> Result<()> {
        if self.in_tx {
            self.conn.execute_batch("COMMIT")?;
            self.in_tx = false;
            self.tx_rows = 0;
        }
        Ok(())
    }

    fn scratch_bytes(&mut self) -> u64 {
        let b = dir_size(&self.scratch_path);
        if b > self.scratch_peak_bytes {
            self.scratch_peak_bytes = b;
        }
        b
    }

    fn check_budget(&mut self, data_dir: &Path, max_disk_bytes: u64) -> Result<()> {
        let scratch = self.scratch_bytes();
        let used = if self.scratch_inside_data_dir {
            dir_size(data_dir)
        } else {
            let existing = if data_dir.exists() {
                dir_size(data_dir)
            } else {
                0
            };
            existing.saturating_add(scratch)
        };
        if used > max_disk_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: used,
                limit_bytes: max_disk_bytes,
                reason: "Companies House staging exceeded --max-disk budget".to_string(),
            });
        }
        Ok(())
    }

    fn external_scratch_bytes(&mut self) -> u64 {
        if self.scratch_inside_data_dir {
            0
        } else {
            self.scratch_bytes()
        }
    }

    /// Insert one validated row, returning `Ok(true)` if newly added or `Ok(false)` if collapsed as an exact duplicate.
    fn ingest_row(
        &mut self,
        part_index: u32,
        logical_row: u64,
        row: &ChCompanyRow,
        data_dir: &Path,
        max_disk_bytes: u64,
    ) -> Result<bool> {
        self.begin_batch()?;
        self.input_rows += 1;
        let nr = normalize_name_for_retrieval(&row.company_name);
        let inserted = {
            let mut stmt = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO ch_stage (
                    company_number, company_name, name_retrieval,
                    company_status, company_category, country_of_origin,
                    reg_address_post_town, reg_address_country, reg_address_postcode,
                    incorporation_date, sic_code_1, first_part, first_row
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            )?;
            stmt.execute(params![
                row.company_number,
                row.company_name,
                nr,
                row.company_status,
                row.company_category,
                row.country_of_origin,
                row.reg_address_post_town,
                row.reg_address_country,
                row.reg_address_postcode,
                row.incorporation_date,
                row.sic_code_1,
                part_index as i64,
                logical_row as i64,
            ])?
        };
        let is_new = if inserted == 1 {
            self.unique_rows += 1;
            true
        } else {
            let (existing, first_part, first_row): (ChCompanyRow, i64, i64) = {
                let mut q = self.conn.prepare_cached(
                    "SELECT company_number, company_name, company_status, company_category,
                            country_of_origin, reg_address_post_town, reg_address_country,
                            reg_address_postcode, incorporation_date, sic_code_1,
                            first_part, first_row
                     FROM ch_stage
                     WHERE company_number = ?1",
                )?;
                q.query_row(params![row.company_number], |r| {
                    Ok((
                        ChCompanyRow {
                            dataset_version: String::new(),
                            company_number: r.get(0)?,
                            company_name: r.get(1)?,
                            company_status: r.get(2)?,
                            company_category: r.get(3)?,
                            country_of_origin: r.get(4)?,
                            reg_address_post_town: r.get(5)?,
                            reg_address_country: r.get(6)?,
                            reg_address_postcode: r.get(7)?,
                            incorporation_date: r.get(8)?,
                            sic_code_1: r.get(9)?,
                        },
                        r.get(10)?,
                        r.get(11)?,
                    ))
                })?
            };
            let diffs = ch_row_differing_fields(&existing, row);
            if !diffs.is_empty() {
                return Err(IntelError::InvalidInput(format!(
                    "conflicting Companies House records at part {part_index} row {logical_row} (first seen at part {first_part} row {first_row}): differing field(s): {}",
                    diffs.join(", ")
                )));
            }
            self.duplicate_rows += 1;
            false
        };

        self.tx_rows += 1;
        if self.tx_rows >= 2_000 {
            self.flush_batch()?;
            self.check_budget(data_dir, max_disk_bytes)?;
        }
        Ok(is_new)
    }

    fn finish_staging(&mut self, data_dir: &Path, max_disk_bytes: u64) -> Result<()> {
        self.flush_batch()?;
        if self.unique_rows.saturating_add(self.duplicate_rows) != self.input_rows {
            return Err(IntelError::Fatal(format!(
                "internal staging count mismatch: unique({}) + duplicate({}) != input({})",
                self.unique_rows, self.duplicate_rows, self.input_rows
            )));
        }
        if self.unique_rows == 0 {
            return Err(IntelError::InvalidInput(
                "Companies House snapshot contained 0 valid rows".to_string(),
            ));
        }
        self.check_budget(data_dir, max_disk_bytes)?;
        Ok(())
    }

    /// Detect whether the combined, normalized, deduplicated staged content matches the bundled
    /// Companies House sample fixture (regardless of splitting, ZIP packaging, order, or duplicates).
    fn matches_bundled_ch_sample(&self) -> Result<bool> {
        let (expected_count, expected_digest) = bundled_ch_sample_meta();
        if self.unique_rows != *expected_count {
            return Ok(false);
        }
        let mut stmt = self.conn.prepare(
            "SELECT company_number, company_name, company_status, company_category,
                    country_of_origin, reg_address_post_town, reg_address_country,
                    reg_address_postcode, incorporation_date, sic_code_1
             FROM ch_stage
             ORDER BY company_number ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut keys = Vec::with_capacity(self.unique_rows as usize);
        while let Some(r) = rows.next()? {
            let row = ChCompanyRow {
                dataset_version: String::new(),
                company_number: r.get(0)?,
                company_name: r.get(1)?,
                company_status: r.get(2)?,
                company_category: r.get(3)?,
                country_of_origin: r.get(4)?,
                reg_address_post_town: r.get(5)?,
                reg_address_country: r.get(6)?,
                reg_address_postcode: r.get(7)?,
                incorporation_date: r.get(8)?,
                sic_code_1: r.get(9)?,
            };
            keys.push(format_ch_canonical_key(&row));
        }
        keys.sort_unstable();
        keys.dedup();
        let mut hasher = Sha256::new();
        for k in keys {
            hasher.update(k.as_bytes());
            hasher.update(b"\x1e");
        }
        Ok(hex::encode(hasher.finalize()) == *expected_digest)
    }

    fn conn(&self) -> &Connection {
        &self.conn
    }
}

/// Never let a second import with the same `effective_date` and different content
/// overwrite rows belonging to an existing pinned version.
fn disambiguate_version(
    store: &Store,
    dataset_id: &str,
    base_ver: &str,
    content_sha256: &str,
) -> Result<String> {
    match store.get_dataset(dataset_id, base_ver)? {
        None => Ok(base_ver.to_string()),
        Some(existing) if existing.sha256.as_deref() == Some(content_sha256) => {
            Ok(base_ver.to_string())
        }
        Some(_) => {
            let short_sha: String = content_sha256.chars().take(12).collect();
            Ok(format!("{base_ver}+{short_sha}"))
        }
    }
}

fn validate_optional_effective_date(effective_date: Option<&str>) -> Result<Option<String>> {
    match effective_date {
        None => Ok(None),
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() {
                return Err(IntelError::InvalidInput(
                    "--effective-date cannot be blank".to_string(),
                ));
            }
            Ok(Some(t.to_string()))
        }
    }
}

/// Validate a local dataset file without creating a missing `--data-dir` or mutating any SQLite state.
/// Runs the exact same format, ZIP, header, UK number, duplicate/conflict, sample-isolation,
/// digest, and `--max-disk` budget checks as a real import.
pub fn dry_run_local_dataset_ns(
    data_dir: &Path,
    dataset_id: &str,
    from_path: &Path,
    effective_date: Option<&str>,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<DatasetUpdateReport> {
    let eff_date = validate_optional_effective_date(effective_date)?;
    let meta = match std::fs::metadata(from_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "local dataset input file not found".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "local dataset input path must be a regular file".to_string(),
        ));
    }

    let now = Utc::now();
    let base_label = eff_date
        .clone()
        .unwrap_or_else(|| now.format("%Y%m%dT%H%M%SZ").to_string());
    let base_ver = if sample_mode {
        format!("sample:{base_label}")
    } else {
        base_label
    };
    let namespace = if sample_mode { "sample" } else { "normal" };
    let existing_bytes = if data_dir.exists() {
        dir_size(data_dir)
    } else {
        0
    };

    match dataset_id {
        "companies-house-basic" => {
            let remaining = max_disk_bytes.saturating_sub(existing_bytes);
            if remaining == 0 {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: existing_bytes,
                    limit_bytes: max_disk_bytes,
                    reason: "no disk budget remaining before snapshot dry-run".to_string(),
                });
            }
            let mut stager = ChDiskStager::open(None, false)?;
            let summary =
                stream_ch_snapshot_file(from_path, &base_ver, 1, remaining, |row_num, row| {
                    stager.ingest_row(1, row_num, &row, data_dir, max_disk_bytes)?;
                    Ok(())
                })?;
            stager.finish_staging(data_dir, max_disk_bytes)?;
            let is_sample_content = is_known_sample_digest(&summary.csv_sha256)
                || stager.matches_bundled_ch_sample()?;
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(format!(
                    "refusing to activate known bundled sample fixture (raw_sha256={}) as a normal registry dataset — recognized by content even after CRLF/BOM/quoting/ZIP conversion. Pass --sample-dataset to import it into the isolated sample namespace.",
                    summary.csv_sha256
                )));
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            let preview = preview_ch_version_readonly(
                data_dir,
                namespace,
                &base_ver,
                eff_date.as_deref(),
                &summary.csv_sha256,
                stager.unique_rows,
            )?;
            let action = if preview.already_active {
                format!(
                    "dry-run validated local snapshot (no-op: identical content already active as {}; namespace={namespace}, origin={origin_kind})",
                    preview.version
                )
            } else if preview.reused_existing {
                format!(
                    "dry-run validated local snapshot (would reactivate existing version {}; namespace={namespace}, origin={origin_kind})",
                    preview.version
                )
            } else {
                format!(
                    "dry-run validated local snapshot (would activate version {}; namespace={namespace}, origin={origin_kind})",
                    preview.version
                )
            };
            Ok(DatasetUpdateReport {
                dry_run: true,
                dataset_id: dataset_id.to_string(),
                version: Some(preview.version),
                row_count: Some(stager.unique_rows),
                input_rows: Some(stager.input_rows),
                duplicate_rows: Some(stager.duplicate_rows),
                byte_size: Some(summary.csv_bytes),
                sha256: Some(summary.csv_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action,
                notes: vec![
                    "Dry run made ZERO network requests and ZERO persistent state changes."
                        .to_string(),
                    "Local file import does not independently verify publisher authenticity."
                        .to_string(),
                    "Unindexed CSV columns outside the 10 retained business fields are validated syntactically and ignored for deduplication."
                        .to_string(),
                ],
            })
        }
        "sec-tickers" => {
            if meta.len() > max_disk_bytes.saturating_sub(existing_bytes) {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: existing_bytes.saturating_add(meta.len()),
                    limit_bytes: max_disk_bytes,
                    reason: "SEC tickers JSON exceeds --max-disk budget".to_string(),
                });
            }
            let raw = std::fs::read(from_path)?;
            let sha = hex::encode(Sha256::digest(&raw));
            let (rows, stats) = sec::parse_company_tickers_exchange_detailed(&raw, &base_ver)?;
            let is_sample_content = is_known_sample_digest(&sha) || is_known_sec_sample_rows(&rows);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(format!(
                    "refusing to activate known bundled sample fixture (raw_sha256={sha}) as a normal SEC dataset — pass --sample-dataset to isolate it."
                )));
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            Ok(DatasetUpdateReport {
                dry_run: true,
                dataset_id: dataset_id.to_string(),
                version: Some(base_ver),
                row_count: Some(rows.len() as u64),
                input_rows: Some(
                    stats
                        .accepted_rows
                        .saturating_add(stats.exact_duplicate_rows) as u64,
                ),
                duplicate_rows: Some(stats.exact_duplicate_rows as u64),
                byte_size: Some(raw.len() as u64),
                sha256: Some(sha),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!(
                    "dry-run validated local SEC tickers snapshot (namespace={namespace}, origin={origin_kind})"
                ),
                notes: vec![
                    "Dry run made ZERO network requests and ZERO persistent state changes."
                        .to_string(),
                    "Local file import does not independently verify publisher authenticity."
                        .to_string(),
                ],
            })
        }
        ch_psc::SOURCE_ID => {
            let remaining = max_disk_bytes.saturating_sub(existing_bytes);
            if remaining == 0 {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: existing_bytes,
                    limit_bytes: max_disk_bytes,
                    reason: "no disk budget remaining before UK PSC dry-run".into(),
                });
            }
            let mut seen_keys = BTreeSet::new();
            let mut canonical_keys = BTreeSet::new();
            let summary = stream_psc_file(from_path, remaining, |e| {
                let is_new = seen_keys.insert(e.record_key.clone());
                if is_new {
                    canonical_keys.insert(e.record_key);
                }
                Ok(is_new)
            })?;
            let mut ch = Sha256::new();
            for k in canonical_keys {
                ch.update(k.as_bytes());
                ch.update(b"\x1e");
            }
            let canon_sha = hex::encode(ch.finalize());
            let is_sample_content = is_known_psc_sample_digest(&canon_sha);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(
                    "refusing to activate known bundled UK PSC sample fixture as a normal dataset — pass --sample-dataset to isolate it.".into(),
                ));
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            Ok(DatasetUpdateReport {
                dry_run: true,
                dataset_id: dataset_id.to_string(),
                version: Some(base_ver),
                row_count: Some(summary.unique_rows),
                input_rows: Some(summary.input_rows),
                duplicate_rows: Some(summary.duplicate_rows),
                byte_size: Some(summary.raw_bytes),
                sha256: Some(summary.raw_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!(
                    "dry-run validated UK PSC snapshot (namespace={namespace}, origin={origin_kind})"
                ),
                notes: vec![
                    "Dry run made ZERO network requests and ZERO persistent state changes.".into(),
                    "Local file import does not independently verify publisher authenticity."
                        .into(),
                ],
            })
        }
        sanctions::DATASET_OFAC
        | sanctions::DATASET_EU
        | sanctions::DATASET_UK
        | sanctions::DATASET_UN => {
            let list_kind = SanctionsListKind::parse(dataset_id)?;
            let remaining = max_disk_bytes.saturating_sub(existing_bytes);
            let snap = load_sanctions_snapshot(list_kind, from_path, None, remaining)?;
            let canon_sha = canonical_sanctions_digest(&snap.entries);
            let is_sample_content = list_kind == SanctionsListKind::Ofac
                && is_known_sanctions_sample_digest(&canon_sha);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(
                    "refusing to activate known bundled sanctions sample fixture as a normal dataset — pass --sample-dataset to isolate it.".into(),
                ));
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            Ok(DatasetUpdateReport {
                dry_run: true,
                dataset_id: dataset_id.to_string(),
                version: Some(base_ver),
                row_count: Some(snap.entries.len() as u64),
                input_rows: Some(snap.entries.len() as u64),
                duplicate_rows: Some(0),
                byte_size: Some(snap.raw_bytes),
                sha256: Some(snap.raw_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!(
                    "dry-run validated {} snapshot (namespace={namespace}, origin={origin_kind})",
                    list_kind.label()
                ),
                notes: vec![
                    "Dry run made ZERO network requests and ZERO persistent state changes.".into(),
                    "Local file import does not independently verify publisher authenticity."
                        .into(),
                ],
            })
        }
        other => Err(IntelError::InvalidInput(format!(
            "local import not supported for dataset '{other}' (use companies-house-basic, companies-house-psc, sec-tickers, sanctions-ofac, sanctions-eu, sanctions-uk, or sanctions-un)"
        ))),
    }
}

/// Safely import a local dataset file into staging, validate, check disk budget, and atomically activate.
/// Previous active version stays untouched if anything fails.
pub fn import_local_dataset(
    store: &Store,
    dataset_id: &str,
    from_path: &Path,
    effective_date: Option<&str>,
    max_disk_bytes: u64,
) -> Result<DatasetUpdateReport> {
    import_local_dataset_ns(
        store,
        dataset_id,
        from_path,
        effective_date,
        max_disk_bytes,
        false,
    )
}

pub fn import_local_dataset_ns(
    store: &Store,
    dataset_id: &str,
    from_path: &Path,
    effective_date: Option<&str>,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<DatasetUpdateReport> {
    import_local_dataset_ns_with_alt(
        store,
        dataset_id,
        from_path,
        None,
        effective_date,
        max_disk_bytes,
        sample_mode,
    )
}

pub fn import_local_dataset_ns_with_alt(
    store: &Store,
    dataset_id: &str,
    from_path: &Path,
    alt_path: Option<&Path>,
    effective_date: Option<&str>,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<DatasetUpdateReport> {
    let eff_date = validate_optional_effective_date(effective_date)?;
    let meta = match std::fs::metadata(from_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "dataset file not found".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "dataset path must be a regular file".to_string(),
        ));
    }

    let now = Utc::now();
    let base_label = eff_date
        .clone()
        .unwrap_or_else(|| now.format("%Y%m%dT%H%M%SZ").to_string());
    let base_ver = if sample_mode {
        format!("sample:{base_label}")
    } else {
        base_label
    };
    let src_url = format!("file://{}", from_path.display());
    let namespace = if sample_mode { "sample" } else { "normal" };

    match dataset_id {
        "companies-house-basic" => {
            let is_memory = store.db_path == Path::new(":memory:");
            let usage = if is_memory {
                0
            } else {
                store.disk_usage_bytes().total_bytes
            };
            let remaining = max_disk_bytes.saturating_sub(usage);
            if remaining == 0 {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: usage,
                    limit_bytes: max_disk_bytes,
                    reason: "no disk budget remaining before snapshot import".to_string(),
                });
            }

            let stage_parent = if is_memory {
                None
            } else {
                Some(store.data_dir.join("staging"))
            };
            let mut stager = ChDiskStager::open(stage_parent.as_deref(), !is_memory)?;
            let summary =
                stream_ch_snapshot_file(from_path, &base_ver, 1, remaining, |row_num, row| {
                    stager.ingest_row(1, row_num, &row, &store.data_dir, max_disk_bytes)?;
                    Ok(())
                })?;
            stager.finish_staging(&store.data_dir, max_disk_bytes)?;

            let is_sample_content = is_known_sample_digest(&summary.csv_sha256)
                || stager.matches_bundled_ch_sample()?;
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(format!(
                    "refusing to activate known bundled sample fixture (raw_sha256={}) as a normal registry dataset — recognized by content even after CRLF/BOM/quoting/ZIP conversion. Pass --sample-dataset to import it into the isolated sample namespace.",
                    summary.csv_sha256
                )));
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            let ext_scratch = stager.external_scratch_bytes();
            let req = ChStagePublishRequest {
                base_version: &base_ver,
                namespace,
                origin_kind,
                source_url: &src_url,
                retrieved_at: &now.to_rfc3339(),
                effective_date: eff_date.as_deref(),
                sha256: &summary.csv_sha256,
                byte_size: summary.csv_bytes,
                unique_row_count: stager.unique_rows,
                max_disk_bytes,
                external_scratch_bytes: ext_scratch,
            };
            let outcome = store.activate_ch_snapshot_from_stage(stager.conn(), &req)?;
            let unique_rows = stager.unique_rows;
            let input_rows = stager.input_rows;
            let duplicate_rows = stager.duplicate_rows;
            drop(stager);

            let action = if outcome.already_active {
                format!(
                    "idempotent no-op: identical content already active (namespace={namespace}, origin={origin_kind})"
                )
            } else if outcome.reused_existing {
                format!(
                    "reactivated existing identical snapshot without rewriting rows (namespace={namespace}, origin={origin_kind})"
                )
            } else {
                format!(
                    "validated and atomically activated (namespace={namespace}, origin={origin_kind})"
                )
            };
            Ok(DatasetUpdateReport {
                dry_run: false,
                dataset_id: dataset_id.to_string(),
                version: Some(outcome.version),
                row_count: Some(unique_rows),
                input_rows: Some(input_rows),
                duplicate_rows: Some(duplicate_rows),
                byte_size: Some(summary.csv_bytes),
                sha256: Some(summary.csv_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action,
                notes: vec![
                    "Previous active version preserved until commit.".to_string(),
                    "Local file import does not independently verify publisher authenticity."
                        .to_string(),
                    "Accounts and PSC datasets remain separate.".to_string(),
                ],
            })
        }
        "sec-tickers" => {
            use std::io::Read as _;
            let existing_used = store.disk_usage_bytes().total_bytes;
            let allowed = max_disk_bytes.saturating_sub(existing_used);
            let f = std::fs::File::open(from_path)?;
            let mut raw = Vec::new();
            f.take(allowed.saturating_add(1)).read_to_end(&mut raw)?;
            if raw.len() as u64 > allowed {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: existing_used.saturating_add(raw.len() as u64),
                    limit_bytes: max_disk_bytes,
                    reason: "SEC tickers JSON exceeds --max-disk budget".to_string(),
                });
            }
            let sha = hex::encode(Sha256::digest(&raw));
            let (mut rows, stats) = sec::parse_company_tickers_exchange_detailed(&raw, &base_ver)?;
            let is_sample_content = is_known_sample_digest(&sha) || is_known_sec_sample_rows(&rows);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(format!(
                    "refusing to activate known bundled sample fixture (raw_sha256={sha}) as a normal SEC dataset — recognized by content even after whitespace/key-order changes. Pass --sample-dataset to isolate it."
                )));
            }
            let ver = disambiguate_version(store, dataset_id, &base_ver, &sha)?;
            for r in &mut rows {
                r.dataset_version = ver.clone();
            }
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            let count = rows.len() as u64;
            store.activate_sec_tickers_ns(
                &ver,
                namespace,
                origin_kind,
                &src_url,
                &now.to_rfc3339(),
                eff_date.as_deref(),
                Some(&sha),
                raw.len() as u64,
                &rows,
            )?;
            let mut notes = vec![
                "CIK values padded to 10-digit strings.".to_string(),
                format!(
                    "Validation summary: accepted={} skipped_invalid={} exact_duplicates={} shared_symbols={} distinct_ciks={}.",
                    stats.accepted_rows,
                    stats.skipped_invalid_rows,
                    stats.exact_duplicate_rows,
                    stats.disputed_symbol_groups,
                    stats.distinct_ciks
                ),
                "Local file import does not independently verify publisher authenticity."
                    .to_string(),
            ];
            notes.extend(stats.warnings);
            Ok(DatasetUpdateReport {
                dry_run: false,
                dataset_id: dataset_id.to_string(),
                version: Some(ver),
                row_count: Some(count),
                input_rows: Some(
                    stats
                        .accepted_rows
                        .saturating_add(stats.exact_duplicate_rows) as u64,
                ),
                duplicate_rows: Some(stats.exact_duplicate_rows as u64),
                byte_size: Some(raw.len() as u64),
                sha256: Some(sha),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!(
                    "validated and atomically activated (namespace={namespace}, origin={origin_kind})"
                ),
                notes,
            })
        }
        ch_psc::SOURCE_ID => {
            if alt_path.is_some() {
                return Err(IntelError::InvalidInput(
                    "--alt is only supported for sanctions-ofac CSV imports".into(),
                ));
            }
            let existing_used = store.disk_usage_bytes().total_bytes;
            let remaining = max_disk_bytes.saturating_sub(existing_used);
            if remaining == 0 {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: existing_used,
                    limit_bytes: max_disk_bytes,
                    reason: "no disk budget remaining before UK PSC import".into(),
                });
            }
            let stage_dir = tempfile::Builder::new()
                .prefix("intel-psc-stage-")
                .tempdir_in(store.data_dir.join("staging").as_path())
                .or_else(|_| {
                    tempfile::Builder::new()
                        .prefix("intel-psc-stage-")
                        .tempdir()
                })?;
            let stage_conn = Connection::open(stage_dir.path().join("psc_stage.sqlite"))?;
            stage_conn.execute_batch(
                "PRAGMA journal_mode = OFF;
                 PRAGMA synchronous = OFF;
                 CREATE TABLE psc_stage (
                     record_key TEXT PRIMARY KEY,
                     company_number TEXT NOT NULL,
                     kind TEXT NOT NULL,
                     name TEXT NOT NULL,
                     name_retrieval TEXT NOT NULL,
                     natures_of_control_json TEXT NOT NULL,
                     notified_on TEXT,
                     ceased_on TEXT,
                     is_active INTEGER NOT NULL,
                     nationality TEXT,
                     country_of_residence TEXT,
                     dob_year_month TEXT,
                     rle_country_registered TEXT,
                     rle_place_registered TEXT,
                     rle_legal_form TEXT,
                     rle_reg_number TEXT,
                     statement TEXT,
                     source_etag TEXT
                 ) WITHOUT ROWID;
                 BEGIN;",
            )?;
            let summary = {
                let mut ins = stage_conn.prepare(
                    "INSERT OR IGNORE INTO psc_stage (
                        record_key, company_number, kind, name, name_retrieval,
                        natures_of_control_json, notified_on, ceased_on, is_active,
                        nationality, country_of_residence, dob_year_month,
                        rle_country_registered, rle_place_registered, rle_legal_form,
                        rle_reg_number, statement, source_etag
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
                )?;
                let res = stream_psc_file(from_path, remaining, |e| {
                    let noc_json = serde_json::to_string(&e.natures_of_control)?;
                    let changed = ins.execute(params![
                        e.record_key,
                        e.company_number,
                        e.kind,
                        e.name,
                        e.name_retrieval,
                        noc_json,
                        e.notified_on,
                        e.ceased_on,
                        if e.is_active { 1i64 } else { 0i64 },
                        e.nationality,
                        e.country_of_residence,
                        e.dob_year_month,
                        e.rle_country_registered,
                        e.rle_place_registered,
                        e.rle_legal_form,
                        e.rle_reg_number,
                        e.statement,
                        e.source_etag,
                    ])?;
                    Ok(changed > 0)
                })?;
                drop(ins);
                stage_conn.execute_batch("COMMIT;")?;
                res
            };

            let canon_sha = {
                let mut s = stage_conn
                    .prepare("SELECT record_key FROM psc_stage ORDER BY record_key ASC")?;
                let mut h = Sha256::new();
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let k: String = r.get(0)?;
                    h.update(k.as_bytes());
                    h.update(b"\x1e");
                }
                hex::encode(h.finalize())
            };
            let is_sample_content = is_known_psc_sample_digest(&canon_sha);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(
                    "refusing to activate known bundled UK PSC sample fixture as a normal dataset — pass --sample-dataset to isolate it.".into(),
                ));
            }
            let ver = disambiguate_version(store, dataset_id, &base_ver, &summary.raw_sha256)?;
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            store.activate_ch_psc_snapshot_ns(
                &ver,
                namespace,
                origin_kind,
                &src_url,
                &now.to_rfc3339(),
                eff_date.as_deref(),
                &summary.raw_sha256,
                summary.raw_bytes,
                &stage_conn,
                summary.unique_rows,
                max_disk_bytes,
            )?;
            drop(stage_conn);
            drop(stage_dir);
            Ok(DatasetUpdateReport {
                dry_run: false,
                dataset_id: dataset_id.to_string(),
                version: Some(ver),
                row_count: Some(summary.unique_rows),
                input_rows: Some(summary.input_rows),
                duplicate_rows: Some(summary.duplicate_rows),
                byte_size: Some(summary.raw_bytes),
                sha256: Some(summary.raw_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!(
                    "validated and atomically activated UK PSC snapshot (namespace={namespace}, origin={origin_kind})"
                ),
                notes: vec![
                    "Previous active PSC snapshot preserved until commit.".into(),
                    "Public DOB granularity retained as YYYY-MM only.".into(),
                    "Local file import does not independently verify publisher authenticity."
                        .into(),
                ],
            })
        }
        sanctions::DATASET_OFAC
        | sanctions::DATASET_EU
        | sanctions::DATASET_UK
        | sanctions::DATASET_UN => {
            let list_kind = SanctionsListKind::parse(dataset_id)?;
            let existing_used = store.disk_usage_bytes().total_bytes;
            let remaining = max_disk_bytes.saturating_sub(existing_used);
            let snap = load_sanctions_snapshot(list_kind, from_path, alt_path, remaining)?;
            let canon_sha = canonical_sanctions_digest(&snap.entries);
            let is_sample_content = list_kind == SanctionsListKind::Ofac
                && is_known_sanctions_sample_digest(&canon_sha);
            if is_sample_content && !sample_mode {
                return Err(IntelError::InvalidInput(
                    "refusing to activate known bundled sanctions sample fixture as a normal dataset — pass --sample-dataset to isolate it.".into(),
                ));
            }
            let ver = disambiguate_version(store, dataset_id, &base_ver, &snap.raw_sha256)?;
            let origin_kind = if is_sample_content {
                "known_sample_fixture"
            } else if sample_mode {
                "sample_isolated_local"
            } else {
                "user_supplied_local"
            };
            let count = snap.entries.len() as u64;
            store.activate_sanctions_snapshot_ns(
                dataset_id,
                &ver,
                namespace,
                origin_kind,
                &src_url,
                &now.to_rfc3339(),
                eff_date.as_deref(),
                &snap.raw_sha256,
                snap.raw_bytes,
                &snap.entries,
            )?;
            Ok(DatasetUpdateReport {
                dry_run: false,
                dataset_id: dataset_id.to_string(),
                version: Some(ver),
                row_count: Some(count),
                input_rows: Some(count),
                duplicate_rows: Some(0),
                byte_size: Some(snap.raw_bytes),
                sha256: Some(snap.raw_sha256),
                dataset_namespace: Some(namespace.to_string()),
                origin_kind: Some(origin_kind.to_string()),
                effective_date: eff_date,
                action: format!("validated and atomically activated {} (namespace={namespace}, origin={origin_kind})", list_kind.label()),
                notes: vec![
                    "Previous active version preserved until commit.".into(),
                    "Local file import does not independently verify publisher authenticity.".into(),
                    "Absence of a match only reflects this imported snapshot — never global sanctions clearance.".into(),
                ],
            })
        }
        other => Err(IntelError::InvalidInput(format!(
            "local import not supported for dataset '{other}' (use companies-house-basic, companies-house-psc, sec-tickers, sanctions-ofac, sanctions-eu, sanctions-uk, or sanctions-un)"
        ))),
    }
}

/// Part entry for verifying multipart official dataset releases (e.g. Companies House split snapshots).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    pub part_index: u32,
    pub total_parts: u32,
    pub snapshot_date: String,
    pub filename: String,
}

fn validate_iso_calendar_date(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 10 {
        return Err(IntelError::InvalidInput(format!(
            "multipart snapshot_date '{trimmed}' must be an exact ISO YYYY-MM-DD calendar date"
        )));
    }
    let parsed = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        IntelError::InvalidInput(format!(
            "multipart snapshot_date '{trimmed}' is not a valid ISO calendar date"
        ))
    })?;
    if parsed.format("%Y-%m-%d").to_string() != trimmed {
        return Err(IntelError::InvalidInput(format!(
            "multipart snapshot_date '{trimmed}' is not a canonical ISO YYYY-MM-DD date"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_bare_multipart_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename.trim().is_empty()
        || filename != filename.trim()
        || filename.len() > 255
    {
        return Err(IntelError::InvalidInput(
            "multipart filename must be a non-empty bare filename without surrounding whitespace"
                .to_string(),
        ));
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.chars().any(|c| c.is_control())
        || filename == "."
        || filename == ".."
    {
        return Err(IntelError::UnsafeArchive(format!(
            "unsafe multipart filename '{filename}'"
        )));
    }
    let comps: Vec<Component<'_>> = Path::new(filename).components().collect();
    if comps.len() != 1 || !matches!(comps[0], Component::Normal(_)) {
        return Err(IntelError::UnsafeArchive(format!(
            "multipart filename must be a bare filename: '{filename}'"
        )));
    }
    Ok(())
}

/// Validate a multipart release set before preview, staging, or activation:
/// rejects empty sets, excessive part counts, impossible calendar dates, missing/duplicate indices,
/// inconsistent `total_parts`, mixed `snapshot_date` values, and blank/unsafe/duplicate/case-colliding filenames.
pub fn validate_multipart_release(parts: &[MultipartPart]) -> Result<()> {
    if parts.is_empty() {
        return Err(IntelError::InvalidInput(
            "multipart release is empty".to_string(),
        ));
    }
    let expected_total = parts[0].total_parts;
    if expected_total == 0 {
        return Err(IntelError::InvalidInput(
            "multipart release declares total_parts=0".to_string(),
        ));
    }
    if expected_total > MAX_MULTIPART_PARTS {
        return Err(IntelError::InvalidInput(format!(
            "multipart release declares {expected_total} parts (maximum allowed is {MAX_MULTIPART_PARTS})"
        )));
    }
    if parts.len() > MAX_MULTIPART_PARTS as usize {
        return Err(IntelError::InvalidInput(format!(
            "multipart manifest contains {} entries (maximum allowed is {MAX_MULTIPART_PARTS})",
            parts.len()
        )));
    }
    let expected_date = validate_iso_calendar_date(&parts[0].snapshot_date)?;

    let mut seen_indices = BTreeSet::new();
    let mut seen_exact_names = BTreeSet::new();
    let mut seen_ascii_lower = BTreeSet::new();
    let mut seen_unicode_norm = BTreeSet::new();

    for p in parts {
        validate_bare_multipart_filename(&p.filename)?;
        if p.total_parts != expected_total {
            return Err(IntelError::InvalidInput(format!(
                "inconsistent total_parts in '{}': {} != {expected_total}",
                p.filename, p.total_parts
            )));
        }
        let d = validate_iso_calendar_date(&p.snapshot_date)?;
        if d != expected_date {
            return Err(IntelError::InvalidInput(format!(
                "mixed snapshot dates detected in '{}': '{}' != '{expected_date}'",
                p.filename, p.snapshot_date
            )));
        }
        if p.part_index == 0 || p.part_index > expected_total {
            return Err(IntelError::InvalidInput(format!(
                "out-of-range part index {} in '{}' (expected 1..={expected_total})",
                p.part_index, p.filename
            )));
        }
        if !seen_indices.insert(p.part_index) {
            return Err(IntelError::InvalidInput(format!(
                "duplicate part index {} in '{}'",
                p.part_index, p.filename
            )));
        }
        if !seen_exact_names.insert(p.filename.clone()) {
            return Err(IntelError::InvalidInput(format!(
                "duplicate multipart filename '{}'",
                p.filename
            )));
        }
        if !seen_ascii_lower.insert(p.filename.to_ascii_lowercase())
            || !seen_unicode_norm.insert(normalize_search_text(&p.filename))
        {
            return Err(IntelError::InvalidInput(format!(
                "case-equivalent multipart filename collision on '{}'",
                p.filename
            )));
        }
    }
    if seen_indices.len() as u32 != expected_total {
        return Err(IntelError::InvalidInput(format!(
            "incomplete multipart release: got {} of {expected_total} part(s)",
            seen_indices.len()
        )));
    }
    Ok(())
}

/// Download specification for one part of an opt-in multipart bulk dataset release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartDownloadPart {
    pub part: MultipartPart,
    pub url: String,
    pub expected_sha256: String,
    pub expected_bytes: u64,
}

/// Official dataset origins allowed for opt-in multipart staging.
pub const ALLOWED_MULTIPART_HOSTS: &[&str] = &[
    "download.companieshouse.gov.uk",
    "www.sec.gov",
    "data.sec.gov",
    "goldencopy.gleif.org",
    "api.gleif.org",
    "files.data.gouv.fr",
];

pub fn validate_multipart_source_url(raw: &str) -> Result<()> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| {
        IntelError::InvalidInput(format!("invalid multipart dataset URL '{raw}': {e}"))
    })?;
    if parsed.scheme() != "https" {
        return Err(IntelError::InvalidInput(format!(
            "multipart dataset URL must use https://: '{raw}'"
        )));
    }
    validate_outbound_url(&parsed).map_err(|e| {
        IntelError::InvalidInput(format!("disallowed multipart dataset URL '{raw}': {e}"))
    })?;
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    if !ALLOWED_MULTIPART_HOSTS.contains(&host.as_str()) {
        return Err(IntelError::InvalidInput(format!(
            "multipart dataset host '{host}' is not in the allowed official dataset origins ({})",
            ALLOWED_MULTIPART_HOSTS.join(", ")
        )));
    }
    Ok(())
}

/// Read and parse a bounded multipart manifest JSON file (missing/oversized/malformed -> exit 3).
pub fn load_multipart_manifest(path: &Path) -> Result<Vec<MultipartDownloadPart>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "multipart manifest file not found".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "multipart manifest path must be a regular file".to_string(),
        ));
    }
    if meta.len() > MAX_MULTIPART_MANIFEST_BYTES {
        return Err(IntelError::InvalidInput(format!(
            "multipart manifest exceeds maximum allowed size ({MAX_MULTIPART_MANIFEST_BYTES} bytes)"
        )));
    }
    let raw = std::fs::read(path)?;
    serde_json::from_slice(&raw)
        .map_err(|e| IntelError::InvalidInput(format!("invalid multipart manifest JSON: {e}")))
}

/// Shared validation for preview, staging, and activation; returns checked total expected bytes.
pub fn validate_multipart_download_parts(parts: &[MultipartDownloadPart]) -> Result<u64> {
    let meta: Vec<MultipartPart> = parts.iter().map(|p| p.part.clone()).collect();
    validate_multipart_release(&meta)?;
    let mut total_expected_bytes = 0u64;
    for p in parts {
        validate_multipart_source_url(&p.url)?;
        if p.expected_sha256.len() != 64
            || !p.expected_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(IntelError::InvalidInput(format!(
                "invalid expected_sha256 for multipart file '{}' (expected 64 hex chars)",
                p.part.filename
            )));
        }
        if p.expected_bytes == 0 {
            return Err(IntelError::InvalidInput(format!(
                "invalid expected_bytes=0 for multipart file '{}' (must be > 0)",
                p.part.filename
            )));
        }
        total_expected_bytes = total_expected_bytes
            .checked_add(p.expected_bytes)
            .ok_or_else(|| {
                IntelError::InvalidInput(
                    "multipart expected_bytes sum overflows 64-bit integer".to_string(),
                )
            })?;
    }
    Ok(total_expected_bytes)
}

#[derive(Debug, Clone, Serialize)]
pub struct MultipartDownloadPlan {
    pub snapshot_date: String,
    pub total_parts: u32,
    pub total_expected_bytes: u64,
    pub max_disk_bytes: u64,
    pub fits_budget: bool,
    pub files: Vec<String>,
}

/// Guarded dry-run preview for multipart bulk dataset downloads (zero network calls).
pub fn preview_multipart_download(
    parts: &[MultipartDownloadPart],
    max_disk_bytes: u64,
) -> Result<MultipartDownloadPlan> {
    let total_expected_bytes = validate_multipart_download_parts(parts)?;
    let mut files: Vec<String> = parts.iter().map(|p| p.part.filename.clone()).collect();
    files.sort();
    Ok(MultipartDownloadPlan {
        snapshot_date: parts[0].part.snapshot_date.trim().to_string(),
        total_parts: parts[0].part.total_parts,
        total_expected_bytes,
        max_disk_bytes,
        fits_budget: total_expected_bytes <= max_disk_bytes,
        files,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct MultipartStagingResult {
    pub snapshot_date: String,
    pub parts_verified: u32,
    pub parts_fetched: u32,
    pub parts_resumed_from_staging: u32,
    pub total_bytes_staged: u64,
    pub staged_files: Vec<String>,
}

fn hash_open_file_bounded(file: &mut File) -> Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Guarded, resumable opt-in staging for multipart bulk datasets via the unified `Scheduler`.
/// - Validates the complete multipart set from ONE `snapshot_date` BEFORE fetching anything.
/// - Rejects aggregate byte estimates exceeding `max_disk_bytes`.
/// - Hashes already-staged files with bounded streaming reads and skips verified parts.
/// - On mismatch, leaves any preexisting staged file UNTOUCHED until a complete verified
///   replacement is ready and persisted atomically.
/// - Never follows staged symlinks or activates a partial snapshot into SQLite.
/// - Note: the online transport layer (`Scheduler::fetch`) still buffers individual HTTP response
///   bodies up to `expected_bytes + 1024`; offline activation (`activate_multipart_ch`) is completely
///   independent of the online transport and streams local parts directly.
pub async fn stage_multipart_download(
    scheduler: &crate::scheduler::Scheduler,
    parts: &[MultipartDownloadPart],
    staging_dir: &Path,
    max_disk_bytes: u64,
) -> Result<MultipartStagingResult> {
    let plan = preview_multipart_download(parts, max_disk_bytes)?;
    if !plan.fits_budget {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: plan.total_expected_bytes,
            limit_bytes: max_disk_bytes,
            reason: "multipart dataset download exceeds configured disk budget".to_string(),
        });
    }
    std::fs::create_dir_all(staging_dir)?;

    let mut ordered: Vec<&MultipartDownloadPart> = parts.iter().collect();
    ordered.sort_by_key(|p| p.part.part_index);

    let mut parts_fetched = 0u32;
    let mut parts_resumed = 0u32;
    let mut total_bytes = 0u64;
    let mut staged_files = Vec::new();

    for item in ordered {
        let fname = &item.part.filename;
        validate_bare_multipart_filename(fname)?;
        let dest = staging_dir.join(fname);
        match std::fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IntelError::UnsafeArchive(format!(
                        "refusing to read or overwrite symlink in staging directory: '{fname}'"
                    )));
                }
                if !meta.is_file() {
                    return Err(IntelError::InvalidInput(format!(
                        "staging destination '{fname}' exists and is not a regular file"
                    )));
                }
                let mut existing_file = File::open(&dest)?;
                let (existing_sha, existing_len) = hash_open_file_bounded(&mut existing_file)?;
                if existing_len == item.expected_bytes
                    && existing_sha.eq_ignore_ascii_case(&item.expected_sha256)
                {
                    parts_resumed += 1;
                    total_bytes = total_bytes.saturating_add(existing_len);
                    staged_files.push(dest.display().to_string());
                    continue;
                }
                // Mismatching preexisting file: leave it completely untouched until a verified
                // replacement has been fetched, hashed, and atomically persisted!
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(IntelError::Io(e)),
        }

        let spec = crate::scheduler::FetchSpec {
            provider: "bulk-datasets".to_string(),
            url: item.url.clone(),
            accept: "*/*".to_string(),
            scope: "public".to_string(),
            user_agent: scheduler.config.user_agent.clone(),
            ttl_secs: 0,
            negative_ttl_secs: 0,
            max_bytes: item.expected_bytes.max(1).saturating_add(1024),
            default_rps: 0.5,
            max_rps: 1.0,
            allow_negative_cache: false,
        };
        let res = scheduler.fetch(spec).await?;
        if res.status_code != 200 {
            return Err(IntelError::Dataset(format!(
                "multipart fetch for '{}' returned HTTP {}",
                fname, res.status_code
            )));
        }
        let actual_sha = hex::encode(Sha256::digest(&res.body));
        if !actual_sha.eq_ignore_ascii_case(&item.expected_sha256) {
            return Err(IntelError::Dataset(format!(
                "SHA-256 mismatch for '{fname}': expected {}, got {actual_sha}",
                item.expected_sha256
            )));
        }
        if res.body.len() as u64 != item.expected_bytes {
            return Err(IntelError::Dataset(format!(
                "byte-size mismatch for '{fname}': expected {}, got {}",
                item.expected_bytes,
                res.body.len()
            )));
        }
        // Check remaining disk budget before staging replacement temp file.
        let current_staged_bytes = dir_size(staging_dir);
        let existing_len = std::fs::symlink_metadata(&dest)
            .map(|m| m.len())
            .unwrap_or(0);
        let projected = current_staged_bytes
            .saturating_sub(existing_len)
            .saturating_add(res.body.len() as u64);
        if projected > max_disk_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: projected,
                limit_bytes: max_disk_bytes,
                reason: "staging multipart replacement exceeds --max-disk budget".to_string(),
            });
        }
        let mut tmp = tempfile::NamedTempFile::new_in(staging_dir)?;
        std::io::Write::write_all(&mut tmp, &res.body)?;
        std::io::Write::flush(&mut tmp)?;
        tmp.persist(&dest).map_err(|e| IntelError::Io(e.error))?;
        parts_fetched += 1;
        total_bytes = total_bytes.saturating_add(res.body.len() as u64);
        staged_files.push(dest.display().to_string());
    }

    Ok(MultipartStagingResult {
        snapshot_date: plan.snapshot_date,
        parts_verified: plan.total_parts,
        parts_fetched,
        parts_resumed_from_staging: parts_resumed,
        total_bytes_staged: total_bytes,
        staged_files,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct MultipartPartReport {
    pub part_index: u32,
    pub filename: String,
    pub raw_bytes: u64,
    pub raw_sha256: String,
    pub csv_bytes: u64,
    pub csv_sha256: String,
    pub input_rows: u64,
    pub duplicate_rows: u64,
    pub unique_rows_added: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultipartActivationReport {
    pub dry_run: bool,
    pub dataset_id: String,
    pub dataset_namespace: String,
    pub origin_kind: String,
    pub effective_date: String,
    pub version: String,
    pub sha256: String,
    pub parts_verified: u32,
    pub input_rows: u64,
    pub duplicate_rows: u64,
    pub row_count: u64,
    pub byte_size: u64,
    pub raw_byte_size: u64,
    pub reused_existing: bool,
    pub already_active: bool,
    pub parts: Vec<MultipartPartReport>,
    pub action: String,
    pub notes: Vec<String>,
}

/// Deterministic versioned aggregate SHA-256 over canonical multipart release metadata and verified
/// part digests (ordered strictly by `part_index`, independent of local paths, clock times,
/// JSON property order, or manifest array order).
///
/// Encoding (`v1`):
/// - domain separator: `"company-intel:multipart-release:v1\0"`
/// - `dataset_id` + `"\0"` + `snapshot_date` + `"\0"` + `total_parts` (u32 BE)
/// - for each part in `1..=total_parts`:
///   - `part_index` (u32 BE)
///   - `raw_bytes` (u64 BE) + lowercase `raw_sha256` + `"\0"`
///   - `csv_bytes` (u64 BE) + lowercase `csv_sha256` + `"\0"`
pub fn compute_multipart_aggregate_sha256(
    dataset_id: &str,
    snapshot_date: &str,
    ordered_parts: &[MultipartPartReport],
) -> String {
    let mut h = Sha256::new();
    h.update(b"company-intel:multipart-release:v1\0");
    h.update(dataset_id.as_bytes());
    h.update(b"\0");
    h.update(snapshot_date.as_bytes());
    h.update(b"\0");
    h.update((ordered_parts.len() as u32).to_be_bytes());
    for p in ordered_parts {
        h.update(p.part_index.to_be_bytes());
        h.update(p.raw_bytes.to_be_bytes());
        h.update(p.raw_sha256.to_ascii_lowercase().as_bytes());
        h.update(b"\0");
        h.update(p.csv_bytes.to_be_bytes());
        h.update(p.csv_sha256.to_ascii_lowercase().as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

fn validate_ch_multipart_restrictions(
    dataset_id: &str,
    parts: &[MultipartDownloadPart],
) -> Result<u64> {
    if dataset_id != companies_house::SOURCE_ID {
        return Err(IntelError::InvalidInput(format!(
            "offline multipart activation currently supports '{}' only (got '{dataset_id}')",
            companies_house::SOURCE_ID
        )));
    }
    let total_raw = validate_multipart_download_parts(parts)?;
    for item in parts {
        let parsed = url::Url::parse(item.url.trim()).map_err(|e| {
            IntelError::InvalidInput(format!(
                "invalid multipart URL for '{}': {e}",
                item.part.filename
            ))
        })?;
        let host = parsed
            .host_str()
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_default();
        if host != "download.companieshouse.gov.uk" {
            return Err(IntelError::InvalidInput(format!(
                "companies-house-basic multipart activation requires host 'download.companieshouse.gov.uk' (got '{host}' for '{}')",
                item.part.filename
            )));
        }
        let _ = classify_ch_snapshot_extension(Path::new(&item.part.filename))?;
    }
    Ok(total_raw)
}

struct MultipartStageRequest<'a> {
    data_dir: &'a Path,
    stage_parent: Option<&'a Path>,
    scratch_inside_data_dir: bool,
    dataset_id: &'a str,
    parts: &'a [MultipartDownloadPart],
    staging_dir: &'a Path,
    base_ver: &'a str,
    max_disk_bytes: u64,
    sample_mode: bool,
}

struct StagedMultipartOutcome {
    stager: ChDiskStager,
    part_reports: Vec<MultipartPartReport>,
    snapshot_date: String,
    agg_sha: String,
    total_csv_bytes: u64,
    total_raw_bytes: u64,
    is_sample_content: bool,
}

fn run_multipart_stage_and_validate(
    req: &MultipartStageRequest<'_>,
) -> Result<StagedMultipartOutcome> {
    let data_dir = req.data_dir;
    let dataset_id = req.dataset_id;
    let parts = req.parts;
    let staging_dir = req.staging_dir;
    let base_ver = req.base_ver;
    let max_disk_bytes = req.max_disk_bytes;
    let sample_mode = req.sample_mode;
    let _total_declared_raw = validate_ch_multipart_restrictions(dataset_id, parts)?;
    let stage_meta = match std::fs::metadata(staging_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "multipart staging directory not found".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !stage_meta.is_dir() {
        return Err(IntelError::InvalidInput(
            "multipart --staging-dir must be a directory".to_string(),
        ));
    }

    let snapshot_date = parts[0].part.snapshot_date.trim().to_string();
    let mut ordered: Vec<&MultipartDownloadPart> = parts.iter().collect();
    ordered.sort_by_key(|p| p.part.part_index);

    let existing_bytes = if data_dir.exists() {
        dir_size(data_dir)
    } else {
        0
    };
    let initial_remaining = max_disk_bytes.saturating_sub(existing_bytes);
    if initial_remaining == 0 {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: existing_bytes,
            limit_bytes: max_disk_bytes,
            reason: "no disk budget remaining before multipart validation".to_string(),
        });
    }

    let mut stager = ChDiskStager::open(req.stage_parent, req.scratch_inside_data_dir)?;
    let mut part_reports = Vec::with_capacity(ordered.len());
    let mut expected_schema: Option<ChSchemaSignature> = None;
    let mut total_csv_bytes = 0u64;
    let mut total_raw_bytes = 0u64;

    for item in ordered {
        let fname = &item.part.filename;
        let part_path = staging_dir.join(fname);
        let pmeta = match std::fs::symlink_metadata(&part_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(IntelError::InvalidInput(format!(
                    "missing staged multipart file '{fname}' for part {}",
                    item.part.part_index
                )));
            }
            Err(e) => return Err(IntelError::Io(e)),
        };
        if pmeta.file_type().is_symlink() {
            return Err(IntelError::UnsafeArchive(format!(
                "refusing to follow symlink for staged multipart part {} ('{fname}')",
                item.part.part_index
            )));
        }
        if !pmeta.is_file() {
            return Err(IntelError::InvalidInput(format!(
                "staged multipart part {} ('{fname}') is not a regular file",
                item.part.part_index
            )));
        }

        // Open ONCE and keep this exact file handle for pre-verification, parsing, and post-verification
        // so the exact verified bytes are parsed with zero TOCTOU window and zero extra disk copy.
        let mut handle = File::open(&part_path)?;
        let (pre_sha, pre_len) = hash_open_file_bounded(&mut handle)?;
        if pre_len != item.expected_bytes {
            return Err(IntelError::InvalidInput(format!(
                "staged part {} ('{fname}') byte-size mismatch: expected {}, got {pre_len}",
                item.part.part_index, item.expected_bytes
            )));
        }
        if !pre_sha.eq_ignore_ascii_case(&item.expected_sha256) {
            return Err(IntelError::InvalidInput(format!(
                "staged part {} ('{fname}') SHA-256 mismatch against manifest",
                item.part.part_index
            )));
        }
        handle.seek(SeekFrom::Start(0))?;
        let parse_handle = handle.try_clone()?;

        let is_zip = classify_ch_snapshot_extension(Path::new(fname))?;
        let remaining_csv_budget =
            max_disk_bytes.saturating_sub(existing_bytes.saturating_add(total_csv_bytes));
        if remaining_csv_budget == 0 {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: existing_bytes.saturating_add(total_csv_bytes),
                limit_bytes: max_disk_bytes,
                reason: "expanded multipart CSV bytes exceed --max-disk budget".to_string(),
            });
        }

        let mut part_unique_added = 0u64;
        let mut part_duplicates = 0u64;
        let stream_summary = stream_ch_snapshot_open_file(
            parse_handle,
            is_zip,
            base_ver,
            item.part.part_index,
            remaining_csv_budget,
            |row_num, row| {
                if stager.ingest_row(
                    item.part.part_index,
                    row_num,
                    &row,
                    data_dir,
                    max_disk_bytes,
                )? {
                    part_unique_added += 1;
                } else {
                    part_duplicates += 1;
                }
                Ok(())
            },
        )?;

        // Re-verify the exact same open OS file descriptor after parsing (TOCTOU guard).
        let (post_sha, post_len) = hash_open_file_bounded(&mut handle)?;
        if post_len != item.expected_bytes || !post_sha.eq_ignore_ascii_case(&item.expected_sha256)
        {
            return Err(IntelError::InvalidInput(format!(
                "staged part {} ('{fname}') changed during parsing; refusing to activate",
                item.part.part_index
            )));
        }

        if let Some(prev_schema) = expected_schema {
            if stream_summary.schema != prev_schema {
                return Err(IntelError::InvalidInput(format!(
                    "incompatible CSV schema in part {} ('{fname}'): parsed columns {:?} do not match part 1 columns {:?}",
                    item.part.part_index,
                    stream_summary.schema.describe(),
                    prev_schema.describe()
                )));
            }
        } else {
            expected_schema = Some(stream_summary.schema);
        }

        total_csv_bytes = total_csv_bytes.saturating_add(stream_summary.csv_bytes);
        total_raw_bytes = total_raw_bytes.saturating_add(pre_len);
        part_reports.push(MultipartPartReport {
            part_index: item.part.part_index,
            filename: fname.clone(),
            raw_bytes: pre_len,
            raw_sha256: pre_sha,
            csv_bytes: stream_summary.csv_bytes,
            csv_sha256: stream_summary.csv_sha256,
            input_rows: stream_summary.input_rows,
            duplicate_rows: part_duplicates,
            unique_rows_added: part_unique_added,
        });
    }

    stager.finish_staging(data_dir, max_disk_bytes)?;

    let agg_sha = compute_multipart_aggregate_sha256(dataset_id, &snapshot_date, &part_reports);
    let is_sample_content = part_reports
        .iter()
        .any(|p| is_known_sample_digest(&p.csv_sha256))
        || stager.matches_bundled_ch_sample()?;
    if is_sample_content && !sample_mode {
        return Err(IntelError::InvalidInput(
            "refusing to activate known bundled sample fixture split/repackaged across multipart files as a normal registry dataset. Pass --sample-dataset to isolate it."
                .to_string(),
        ));
    }

    Ok(StagedMultipartOutcome {
        stager,
        part_reports,
        snapshot_date,
        agg_sha,
        total_csv_bytes,
        total_raw_bytes,
        is_sample_content,
    })
}

/// Strictly read-only dry-run of offline multipart activation (never creates missing `--data-dir`
/// or writes to SQLite). Produces the exact same aggregate digest and counts as real activation.
pub fn dry_run_activate_multipart_ch(
    data_dir: &Path,
    dataset_id: &str,
    parts: &[MultipartDownloadPart],
    staging_dir: &Path,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<MultipartActivationReport> {
    let namespace = if sample_mode { "sample" } else { "normal" };
    let snapshot_date_hint = parts
        .first()
        .map(|p| p.part.snapshot_date.trim().to_string())
        .unwrap_or_default();
    let base_ver = if sample_mode {
        format!("sample:{snapshot_date_hint}")
    } else {
        snapshot_date_hint
    };

    let staged = run_multipart_stage_and_validate(&MultipartStageRequest {
        data_dir,
        stage_parent: None,
        scratch_inside_data_dir: false,
        dataset_id,
        parts,
        staging_dir,
        base_ver: &base_ver,
        max_disk_bytes,
        sample_mode,
    })?;

    let origin_kind = if staged.is_sample_content {
        "known_sample_fixture"
    } else if sample_mode {
        "sample_isolated_local"
    } else {
        "user_supplied_local"
    };
    let preview = preview_ch_version_readonly(
        data_dir,
        namespace,
        &base_ver,
        Some(&staged.snapshot_date),
        &staged.agg_sha,
        staged.stager.unique_rows,
    )?;

    let report = MultipartActivationReport {
        dry_run: true,
        dataset_id: dataset_id.to_string(),
        dataset_namespace: namespace.to_string(),
        origin_kind: origin_kind.to_string(),
        effective_date: staged.snapshot_date,
        version: preview.version.clone(),
        sha256: staged.agg_sha,
        parts_verified: staged.part_reports.len() as u32,
        input_rows: staged.stager.input_rows,
        duplicate_rows: staged.stager.duplicate_rows,
        row_count: staged.stager.unique_rows,
        byte_size: staged.total_csv_bytes,
        raw_byte_size: staged.total_raw_bytes,
        reused_existing: preview.reused_existing,
        already_active: preview.already_active,
        parts: staged.part_reports,
        action: if preview.already_active {
            format!(
                "dry-run verified all multipart files (no-op: identical release already active as {})",
                preview.version
            )
        } else {
            format!(
                "dry-run verified all multipart files (would activate {})",
                preview.version
            )
        },
        notes: vec![
            "Dry run made ZERO network requests and ZERO persistent state changes.".to_string(),
            "Manifest SHA-256 digests confirm agreement with supplied metadata only; publisher authenticity remains unverified."
                .to_string(),
            "Unindexed CSV columns outside the 10 retained business fields are validated syntactically and ignored for deduplication."
                .to_string(),
        ],
    };
    drop(staged.stager);
    Ok(report)
}

/// Offline atomic multipart activation for UK Companies House Basic releases.
/// Never opens network connections, never mutates staged files, validates every part in canonical
/// order across boundaries, and publishes once inside a serialized SQLite transaction.
pub fn activate_multipart_ch(
    store: &Store,
    dataset_id: &str,
    parts: &[MultipartDownloadPart],
    staging_dir: &Path,
    max_disk_bytes: u64,
    sample_mode: bool,
) -> Result<MultipartActivationReport> {
    let namespace = if sample_mode { "sample" } else { "normal" };
    let snapshot_date_hint = parts
        .first()
        .map(|p| p.part.snapshot_date.trim().to_string())
        .unwrap_or_default();
    let base_ver = if sample_mode {
        format!("sample:{snapshot_date_hint}")
    } else {
        snapshot_date_hint
    };
    let is_memory = store.db_path == Path::new(":memory:");
    let stage_parent = if is_memory {
        None
    } else {
        Some(store.data_dir.join("staging"))
    };

    let mut staged = run_multipart_stage_and_validate(&MultipartStageRequest {
        data_dir: &store.data_dir,
        stage_parent: stage_parent.as_deref(),
        scratch_inside_data_dir: !is_memory,
        dataset_id,
        parts,
        staging_dir,
        base_ver: &base_ver,
        max_disk_bytes,
        sample_mode,
    })?;

    let origin_kind = if staged.is_sample_content {
        "known_sample_fixture"
    } else if sample_mode {
        "sample_isolated_local"
    } else {
        "user_supplied_local"
    };

    let now = Utc::now();
    let src_url = format!(
        "multipart://{}/{}#parts={}",
        companies_house::SOURCE_ID,
        staged.snapshot_date,
        staged.part_reports.len()
    );
    let ext_scratch = staged.stager.external_scratch_bytes();
    let req = ChStagePublishRequest {
        base_version: &base_ver,
        namespace,
        origin_kind,
        source_url: &src_url,
        retrieved_at: &now.to_rfc3339(),
        effective_date: Some(&staged.snapshot_date),
        sha256: &staged.agg_sha,
        byte_size: staged.total_csv_bytes,
        unique_row_count: staged.stager.unique_rows,
        max_disk_bytes,
        external_scratch_bytes: ext_scratch,
    };
    let outcome = store.activate_ch_snapshot_from_stage(staged.stager.conn(), &req)?;
    let input_rows = staged.stager.input_rows;
    let duplicate_rows = staged.stager.duplicate_rows;
    let unique_rows = staged.stager.unique_rows;
    drop(staged.stager);

    let action = if outcome.already_active {
        format!(
            "idempotent no-op: identical multipart release already active (namespace={namespace}, origin={origin_kind})"
        )
    } else if outcome.reused_existing {
        format!(
            "reactivated existing identical multipart release without rewriting rows (namespace={namespace}, origin={origin_kind})"
        )
    } else {
        format!(
            "verified all parts and atomically activated (namespace={namespace}, origin={origin_kind})"
        )
    };

    Ok(MultipartActivationReport {
        dry_run: false,
        dataset_id: dataset_id.to_string(),
        dataset_namespace: namespace.to_string(),
        origin_kind: origin_kind.to_string(),
        effective_date: staged.snapshot_date,
        version: outcome.version,
        sha256: staged.agg_sha,
        parts_verified: staged.part_reports.len() as u32,
        input_rows,
        duplicate_rows,
        row_count: unique_rows,
        byte_size: staged.total_csv_bytes,
        raw_byte_size: staged.total_raw_bytes,
        reused_existing: outcome.reused_existing,
        already_active: outcome.already_active,
        parts: staged.part_reports,
        action,
        notes: vec![
            "Previous active snapshot preserved until commit; earlier versions remain available to pinned runs."
                .to_string(),
            "Manifest SHA-256 digests confirm agreement with supplied metadata only; publisher authenticity remains unverified."
                .to_string(),
            "Accounts and PSC datasets remain separate.".to_string(),
        ],
    })
}
