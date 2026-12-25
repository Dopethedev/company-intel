use crate::error::{IntelError, Result};
use crate::normalize::{
    normalize_and_validate_ch_company_number, normalize_name_for_retrieval, normalize_ticker,
    normalize_uk_company_number,
};
use crate::sources::companies_house::{ch_row_differing_fields, normalize_ch_opt_field};
use crate::store::{Store, dir_size};
use fs2::FileExt;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct DatasetInfo {
    pub dataset_id: String,
    pub version: String,
    pub source_url: String,
    pub retrieved_at: String,
    pub effective_date: Option<String>,
    pub sha256: Option<String>,
    pub byte_size: u64,
    pub row_count: u64,
    pub is_active: bool,
    pub dataset_namespace: String,
    pub origin_kind: String,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChCompanyRow {
    pub dataset_version: String,
    pub company_number: String,
    pub company_name: String,
    pub company_status: Option<String>,
    pub company_category: Option<String>,
    pub country_of_origin: Option<String>,
    pub reg_address_post_town: Option<String>,
    pub reg_address_country: Option<String>,
    pub reg_address_postcode: Option<String>,
    pub incorporation_date: Option<String>,
    pub sic_code_1: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecTickerRow {
    pub dataset_version: String,
    pub cik: String,
    pub ticker: String,
    pub name: String,
    pub exchange: Option<String>,
}

pub type TickerIndex = BTreeMap<String, BTreeSet<String>>;

/// Consistent result of a version-aware `sec-tickers` lookup (metadata + matched rows read atomically).
#[derive(Debug, Clone)]
pub struct TickerLookupResult {
    pub dataset: Option<DatasetInfo>,
    pub rows: Vec<SecTickerRow>,
    /// One of: `"ok"`, `"not_found"`, `"prerequisite_missing"`, `"unavailable"`, `"invalid_input"`.
    pub status: &'static str,
    pub detail: String,
}

impl Store {
    pub fn list_datasets(&self) -> Result<Vec<DatasetInfo>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                        sha256, byte_size, row_count, is_active,
                        dataset_namespace, origin_kind, quarantined
                 FROM datasets ORDER BY dataset_id, dataset_namespace, retrieved_at DESC",
            )?;
            let rows = stmt
                .query_map([], map_dataset_info)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn active_dataset(&self, dataset_id: &str) -> Result<Option<DatasetInfo>> {
        self.active_dataset_ns(dataset_id, "normal")
    }

    pub fn active_dataset_ns(
        &self,
        dataset_id: &str,
        namespace: &str,
    ) -> Result<Option<DatasetInfo>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                        sha256, byte_size, row_count, is_active,
                        dataset_namespace, origin_kind, quarantined
                 FROM datasets
                 WHERE dataset_id = ?1 AND dataset_namespace = ?2
                   AND is_active = 1 AND quarantined = 0
                 LIMIT 1",
                params![dataset_id, namespace],
                map_dataset_info,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    pub fn get_dataset(&self, dataset_id: &str, version: &str) -> Result<Option<DatasetInfo>> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                        sha256, byte_size, row_count, is_active,
                        dataset_namespace, origin_kind, quarantined
                 FROM datasets
                 WHERE dataset_id = ?1 AND version = ?2
                 LIMIT 1",
                params![dataset_id, version],
                map_dataset_info,
            )
            .optional()
            .map_err(Into::into)
        })
    }

    pub fn active_datasets_ns(
        &self,
        namespace: &str,
    ) -> Result<std::collections::BTreeMap<String, DatasetInfo>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                        sha256, byte_size, row_count, is_active,
                        dataset_namespace, origin_kind, quarantined
                 FROM datasets
                 WHERE dataset_namespace = ?1 AND is_active = 1 AND quarantined = 0",
            )?;
            let mut map = std::collections::BTreeMap::new();
            let iter = stmt.query_map(params![namespace], map_dataset_info)?;
            for item in iter {
                let info = item?;
                map.insert(info.dataset_id.clone(), info);
            }
            Ok(map)
        })
    }

    pub fn active_dataset_versions(&self) -> Result<std::collections::BTreeMap<String, String>> {
        self.active_dataset_versions_ns("normal")
    }

    pub fn active_dataset_versions_ns(
        &self,
        namespace: &str,
    ) -> Result<std::collections::BTreeMap<String, String>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dataset_id, version FROM datasets
                 WHERE dataset_namespace = ?1 AND is_active = 1 AND quarantined = 0",
            )?;
            let mut map = std::collections::BTreeMap::new();
            let iter = stmt.query_map(params![namespace], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for item in iter {
                let (id, ver) = item?;
                map.insert(id, ver);
            }
            Ok(map)
        })
    }

    /// Atomically import and activate a Companies House basic snapshot version within a namespace.
    /// A `sample` import can NEVER deactivate or overwrite a `normal` dataset.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_ch_snapshot(
        &self,
        version: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: Option<&str>,
        byte_size: u64,
        rows: &[ChCompanyRow],
    ) -> Result<()> {
        self.activate_ch_snapshot_ns(
            version,
            "normal",
            "user_supplied_local",
            source_url,
            retrieved_at,
            effective_date,
            sha256,
            byte_size,
            rows,
        )
    }
}

#[derive(Debug, Clone)]
pub struct ChStagePublishRequest<'a> {
    pub base_version: &'a str,
    pub namespace: &'a str,
    pub origin_kind: &'a str,
    pub source_url: &'a str,
    pub retrieved_at: &'a str,
    pub effective_date: Option<&'a str>,
    pub sha256: &'a str,
    pub byte_size: u64,
    pub unique_row_count: u64,
    pub max_disk_bytes: u64,
    pub external_scratch_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ChStagePublishOutcome {
    pub version: String,
    pub reused_existing: bool,
    pub already_active: bool,
}

#[derive(Debug, Clone)]
pub struct ChDryRunVersionPreview {
    pub version: String,
    pub already_active: bool,
    pub reused_existing: bool,
}

fn acquire_datasets_lock(data_dir: &Path, db_path: &Path) -> Result<Option<std::fs::File>> {
    if db_path == Path::new(":memory:") {
        return Ok(None);
    }
    let locks_dir = data_dir.join("locks");
    std::fs::create_dir_all(&locks_dir)?;
    let lock_path = locks_dir.join("datasets.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)?;
    file.lock_exclusive()?;
    Ok(Some(file))
}

fn find_matching_ch_version_in_conn(
    conn: &Connection,
    namespace: &str,
    base_version: &str,
    effective_date: Option<&str>,
    content_sha256: &str,
) -> Result<Option<DatasetInfo>> {
    let mut stmt = conn.prepare(
        "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                sha256, byte_size, row_count, is_active,
                dataset_namespace, origin_kind, quarantined
         FROM datasets
         WHERE dataset_id = 'companies-house-basic'
           AND dataset_namespace = ?1
           AND sha256 = ?2
         ORDER BY is_active DESC, retrieved_at DESC",
    )?;
    let candidates = stmt
        .query_map(params![namespace, content_sha256], map_dataset_info)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let prefix = format!("{base_version}+");
    for ds in candidates {
        let same_date = match (effective_date, ds.effective_date.as_deref()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => ds.version == base_version || ds.version.starts_with(&prefix),
            _ => false,
        };
        if same_date {
            return Ok(Some(ds));
        }
    }
    Ok(None)
}

fn allocate_distinct_ch_version_in_conn(
    conn: &Connection,
    base_version: &str,
    content_sha256: &str,
) -> Result<String> {
    let exists = |ver: &str| -> Result<bool> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM datasets WHERE dataset_id = 'companies-house-basic' AND version = ?1 LIMIT 1",
                params![ver],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    };
    if !exists(base_version)? {
        return Ok(base_version.to_string());
    }
    let short12: String = content_sha256.chars().take(12).collect();
    let cand12 = format!("{base_version}+{short12}");
    if !exists(&cand12)? {
        return Ok(cand12);
    }
    let short16: String = content_sha256.chars().take(16).collect();
    let cand16 = format!("{base_version}+{short16}");
    if !exists(&cand16)? {
        return Ok(cand16);
    }
    let full = format!("{base_version}+{content_sha256}");
    if !exists(&full)? {
        return Ok(full);
    }
    for n in 2u64..10_000 {
        let cand = format!("{base_version}+{short12}-{n}");
        if !exists(&cand)? {
            return Ok(cand);
        }
    }
    Err(IntelError::Fatal(
        "could not allocate a distinct Companies House dataset version".to_string(),
    ))
}

/// Strictly read-only version & quarantine preview for `--dry-run` against an optional existing state dir.
/// Never creates directories, never opens read/write, and never mutates SQLite or WAL.
pub fn preview_ch_version_readonly(
    data_dir: &Path,
    namespace: &str,
    base_version: &str,
    effective_date: Option<&str>,
    content_sha256: &str,
    expected_unique_rows: u64,
) -> Result<ChDryRunVersionPreview> {
    let db_path = data_dir.join("intel.db");
    if !db_path.is_file() {
        return Ok(ChDryRunVersionPreview {
            version: base_version.to_string(),
            already_active: false,
            reused_existing: false,
        });
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "query_only", "ON")?;

    let schema_ver = crate::store::migrations::schema_version(&conn)?;
    if schema_ver > crate::store::migrations::MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(IntelError::InvalidInput(format!(
            "unsupported database schema version {schema_ver} (maximum supported is {})",
            crate::store::migrations::MAX_SUPPORTED_SCHEMA_VERSION
        )));
    }
    if schema_ver < 5 {
        return Ok(ChDryRunVersionPreview {
            version: base_version.to_string(),
            already_active: false,
            reused_existing: false,
        });
    }

    if let Some(existing) = find_matching_ch_version_in_conn(
        &conn,
        namespace,
        base_version,
        effective_date,
        content_sha256,
    )? {
        if existing.quarantined {
            return Err(IntelError::InvalidInput(format!(
                "refusing to reuse quarantined Companies House dataset version '{}'",
                existing.version
            )));
        }
        if existing.row_count != expected_unique_rows {
            return Err(IntelError::Fatal(format!(
                "stored dataset '{}' has row_count={} which disagrees with verified unique_rows={expected_unique_rows}",
                existing.version, existing.row_count
            )));
        }
        return Ok(ChDryRunVersionPreview {
            version: existing.version,
            already_active: existing.is_active,
            reused_existing: true,
        });
    }

    let allocated = allocate_distinct_ch_version_in_conn(&conn, base_version, content_sha256)?;
    Ok(ChDryRunVersionPreview {
        version: allocated,
        already_active: false,
        reused_existing: false,
    })
}

/// Strictly read-only active dataset map for catalog `--dry-run` without initializing a missing state dir.
pub fn active_dataset_versions_readonly(
    data_dir: &Path,
    namespace: &str,
) -> Result<BTreeMap<String, String>> {
    let db_path = data_dir.join("intel.db");
    if !db_path.is_file() {
        return Ok(BTreeMap::new());
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "query_only", "ON")?;
    let schema_ver = crate::store::migrations::schema_version(&conn)?;
    if schema_ver > crate::store::migrations::MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(IntelError::InvalidInput(format!(
            "unsupported database schema version {schema_ver}"
        )));
    }
    if schema_ver < 5 {
        return Ok(BTreeMap::new());
    }
    let mut stmt = conn.prepare(
        "SELECT dataset_id, version FROM datasets
         WHERE dataset_namespace = ?1 AND is_active = 1 AND quarantined = 0",
    )?;
    let mut map = BTreeMap::new();
    let iter = stmt.query_map(params![namespace], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for item in iter {
        let (id, ver) = item?;
        map.insert(id, ver);
    }
    Ok(map)
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub fn activate_ch_snapshot_ns(
        &self,
        version: &str,
        namespace: &str,
        origin_kind: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: Option<&str>,
        byte_size: u64,
        rows: &[ChCompanyRow],
    ) -> Result<()> {
        if version.trim().is_empty() {
            return Err(IntelError::InvalidInput(
                "Companies House snapshot version cannot be empty".into(),
            ));
        }
        if !matches!(namespace, "normal" | "sample") {
            return Err(IntelError::InvalidInput(format!(
                "unsupported dataset namespace '{namespace}'"
            )));
        }
        if rows.is_empty() {
            return Err(IntelError::InvalidInput(
                "refusing to activate empty Companies House snapshot (0 rows); active snapshot preserved".into(),
            ));
        }

        // Enforce strict normalization, exact-duplicate collapsing, and conflict rejection
        // even when called directly through the library API (never last-writer-wins!).
        let mut unique: BTreeMap<String, (usize, ChCompanyRow)> = BTreeMap::new();
        for (idx, raw_row) in rows.iter().enumerate() {
            let row_pos = idx + 1;
            let canonical_num = normalize_and_validate_ch_company_number(&raw_row.company_number)
                .map_err(|e| {
                IntelError::InvalidInput(format!(
                    "row {row_pos}: invalid Companies House company_number ({e})"
                ))
            })?;
            let trimmed_name = raw_row.company_name.trim();
            if trimmed_name.is_empty() {
                return Err(IntelError::InvalidInput(format!(
                    "row {row_pos}: missing required company_name"
                )));
            }
            let normalized = ChCompanyRow {
                dataset_version: version.to_string(),
                company_number: canonical_num.clone(),
                company_name: trimmed_name.to_string(),
                company_status: normalize_ch_opt_field(raw_row.company_status.as_deref()),
                company_category: normalize_ch_opt_field(raw_row.company_category.as_deref()),
                country_of_origin: normalize_ch_opt_field(raw_row.country_of_origin.as_deref()),
                reg_address_post_town: normalize_ch_opt_field(
                    raw_row.reg_address_post_town.as_deref(),
                ),
                reg_address_country: normalize_ch_opt_field(raw_row.reg_address_country.as_deref()),
                reg_address_postcode: normalize_ch_opt_field(
                    raw_row.reg_address_postcode.as_deref(),
                ),
                incorporation_date: normalize_ch_opt_field(raw_row.incorporation_date.as_deref()),
                sic_code_1: normalize_ch_opt_field(raw_row.sic_code_1.as_deref()),
            };
            if let Some((first_pos, existing)) = unique.get(&canonical_num) {
                let diffs = ch_row_differing_fields(existing, &normalized);
                if !diffs.is_empty() {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting Companies House records at row {row_pos} (first seen at row {first_pos}): differing field(s): {}",
                        diffs.join(", ")
                    )));
                }
            } else {
                unique.insert(canonical_num, (row_pos, normalized));
            }
        }
        let expected_count = unique.len() as u64;

        let _lock = acquire_datasets_lock(&self.data_dir, &self.db_path)?;
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(existing) = get_dataset_conn(&tx, "companies-house-basic", version)? {
                if existing.quarantined {
                    return Err(IntelError::InvalidInput(format!(
                        "refusing to reuse or reactivate quarantined Companies House snapshot '{version}'"
                    )));
                }
                if existing.dataset_namespace != namespace {
                    return Err(IntelError::InvalidInput(format!(
                        "dataset version '{version}' belongs to namespace '{}' (cannot activate in '{namespace}')",
                        existing.dataset_namespace
                    )));
                }
                let same_sha = sha256.is_some() && existing.sha256.as_deref() == sha256;
                if same_sha && existing.row_count == expected_count {
                    let stored_rows: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM ch_companies WHERE dataset_version = ?1",
                        params![version],
                        |r| r.get(0),
                    )?;
                    if stored_rows as u64 != expected_count {
                        return Err(IntelError::Fatal(format!(
                            "stored row count ({stored_rows}) for companies-house-basic@{version} does not match expected {expected_count}"
                        )));
                    }
                    if !existing.is_active {
                        tx.execute(
                            "UPDATE datasets SET is_active = 0
                             WHERE dataset_id = 'companies-house-basic' AND dataset_namespace = ?1",
                            params![namespace],
                        )?;
                        tx.execute(
                            "UPDATE datasets SET is_active = 1
                             WHERE dataset_id = 'companies-house-basic' AND version = ?1",
                            params![version],
                        )?;
                        tx.commit()?;
                    }
                    return Ok(());
                }
                return Err(IntelError::InvalidInput(format!(
                    "Companies House dataset version '{version}' already exists with different content; allocate a distinct version instead of overwriting"
                )));
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT INTO ch_companies (
                        dataset_version, company_number, company_name, name_retrieval,
                        company_status, company_category, country_of_origin,
                        reg_address_post_town, reg_address_country, reg_address_postcode,
                        incorporation_date, sic_code_1
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                )?;
                for (_, row) in unique.values() {
                    let nr = normalize_name_for_retrieval(&row.company_name);
                    stmt.execute(params![
                        version,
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
                    ])?;
                }
            }
            let persisted: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ch_companies WHERE dataset_version = ?1",
                params![version],
                |r| r.get(0),
            )?;
            if persisted as u64 != expected_count {
                return Err(IntelError::Fatal(format!(
                    "persisted Companies House row count ({persisted}) disagreed with unique row count ({expected_count})"
                )));
            }
            tx.execute(
                "UPDATE datasets SET is_active = 0
                 WHERE dataset_id = 'companies-house-basic' AND dataset_namespace = ?1",
                params![namespace],
            )?;
            tx.execute(
                "INSERT INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
                ) VALUES ('companies-house-basic', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, 0)",
                params![
                    version,
                    source_url,
                    retrieved_at,
                    effective_date,
                    sha256,
                    byte_size as i64,
                    expected_count as i64,
                    namespace,
                    origin_kind,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Stream-publish a validated, deduplicated disk-staged Companies House snapshot (`ch_stage`)
    /// inside a serialized `BEGIN IMMEDIATE` transaction with full disk-budget checks,
    /// same-date idempotence, collision-safe version allocation, and persisted count verification.
    pub fn activate_ch_snapshot_from_stage(
        &self,
        stage_conn: &Connection,
        req: &ChStagePublishRequest<'_>,
    ) -> Result<ChStagePublishOutcome> {
        if req.base_version.trim().is_empty() {
            return Err(IntelError::InvalidInput(
                "Companies House snapshot version cannot be empty".into(),
            ));
        }
        if !matches!(req.namespace, "normal" | "sample") {
            return Err(IntelError::InvalidInput(format!(
                "unsupported dataset namespace '{}'",
                req.namespace
            )));
        }
        if req.unique_row_count == 0 {
            return Err(IntelError::InvalidInput(
                "refusing to activate empty Companies House snapshot (0 rows); active snapshot preserved".into(),
            ));
        }

        let _lock = acquire_datasets_lock(&self.data_dir, &self.db_path)?;
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;

            // 1. Check whether identical verified content for this date/version family already exists.
            if let Some(existing) = find_matching_ch_version_in_conn(
                &tx,
                req.namespace,
                req.base_version,
                req.effective_date,
                req.sha256,
            )? {
                if existing.quarantined {
                    return Err(IntelError::InvalidInput(format!(
                        "refusing to reuse or reactivate quarantined Companies House snapshot '{}'",
                        existing.version
                    )));
                }
                let stored_rows: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM ch_companies WHERE dataset_version = ?1",
                    params![existing.version],
                    |r| r.get(0),
                )?;
                if stored_rows as u64 != req.unique_row_count
                    || existing.row_count != req.unique_row_count
                {
                    return Err(IntelError::Fatal(format!(
                        "existing snapshot '{}' row count ({stored_rows}/{}) disagreed with verified unique count ({})",
                        existing.version, existing.row_count, req.unique_row_count
                    )));
                }
                if existing.is_active {
                    // True no-op: do not mutate datasets or ch_companies!
                    return Ok(ChStagePublishOutcome {
                        version: existing.version,
                        reused_existing: true,
                        already_active: true,
                    });
                }
                // Reactivate identical inactive version WITHOUT deleting or rewriting ch_companies rows!
                tx.execute(
                    "UPDATE datasets SET is_active = 0
                     WHERE dataset_id = 'companies-house-basic' AND dataset_namespace = ?1",
                    params![req.namespace],
                )?;
                tx.execute(
                    "UPDATE datasets SET is_active = 1
                     WHERE dataset_id = 'companies-house-basic' AND version = ?1",
                    params![existing.version],
                )?;
                tx.commit()?;
                return Ok(ChStagePublishOutcome {
                    version: existing.version,
                    reused_existing: true,
                    already_active: false,
                });
            }

            // 2. Allocate a collision-safe distinct version inside the write transaction.
            let version =
                allocate_distinct_ch_version_in_conn(&tx, req.base_version, req.sha256)?;

            // 3. Stream from disk-backed `ch_stage` in bounded keyset pages (zero full-table RAM copy).
            let mut select_stmt = stage_conn.prepare(
                "SELECT company_number, company_name, name_retrieval,
                        company_status, company_category, country_of_origin,
                        reg_address_post_town, reg_address_country, reg_address_postcode,
                        incorporation_date, sic_code_1
                 FROM ch_stage
                 WHERE company_number > ?1
                 ORDER BY company_number ASC
                 LIMIT 2000",
            )?;
            let mut insert_stmt = tx.prepare(
                "INSERT INTO ch_companies (
                    dataset_version, company_number, company_name, name_retrieval,
                    company_status, company_category, country_of_origin,
                    reg_address_post_town, reg_address_country, reg_address_postcode,
                    incorporation_date, sic_code_1
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?;

            let mut cursor = String::new();
            let mut copied = 0u64;
            loop {
                let mut rows_in_page = 0usize;
                let mut last_num = String::new();
                let mut iter = select_stmt.query(params![cursor])?;
                while let Some(r) = iter.next()? {
                    let num: String = r.get(0)?;
                    let name: String = r.get(1)?;
                    let nr: String = r.get(2)?;
                    let status: Option<String> = r.get(3)?;
                    let cat: Option<String> = r.get(4)?;
                    let origin: Option<String> = r.get(5)?;
                    let town: Option<String> = r.get(6)?;
                    let country: Option<String> = r.get(7)?;
                    let postcode: Option<String> = r.get(8)?;
                    let inc: Option<String> = r.get(9)?;
                    let sic: Option<String> = r.get(10)?;
                    insert_stmt.execute(params![
                        version, num, name, nr, status, cat, origin, town, country, postcode, inc,
                        sic
                    ])?;
                    last_num = num;
                    rows_in_page += 1;
                    copied += 1;
                }
                drop(iter);
                if rows_in_page == 0 {
                    break;
                }
                cursor = last_num;

                // Periodically enforce actual disk budget during SQLite growth (DB + WAL + scratch).
                if self.db_path != Path::new(":memory:") {
                    let used = dir_size(&self.data_dir).saturating_add(req.external_scratch_bytes);
                    if used > req.max_disk_bytes {
                        return Err(IntelError::DiskBudgetExhausted {
                            used_bytes: used,
                            limit_bytes: req.max_disk_bytes,
                            reason: "Companies House snapshot publication exceeded --max-disk budget".to_string(),
                        });
                    }
                }
            }
            drop(insert_stmt);
            drop(select_stmt);

            let persisted: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ch_companies WHERE dataset_version = ?1",
                params![version],
                |r| r.get(0),
            )?;
            if copied != req.unique_row_count || persisted as u64 != req.unique_row_count {
                return Err(IntelError::Fatal(format!(
                    "persisted Companies House row count ({persisted}/{copied}) disagreed with staged unique count ({})",
                    req.unique_row_count
                )));
            }

            tx.execute(
                "UPDATE datasets SET is_active = 0
                 WHERE dataset_id = 'companies-house-basic' AND dataset_namespace = ?1",
                params![req.namespace],
            )?;
            tx.execute(
                "INSERT INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
                ) VALUES ('companies-house-basic', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, 0)",
                params![
                    version,
                    req.source_url,
                    req.retrieved_at,
                    req.effective_date,
                    req.sha256,
                    req.byte_size as i64,
                    req.unique_row_count as i64,
                    req.namespace,
                    req.origin_kind,
                ],
            )?;

            if self.db_path != Path::new(":memory:") {
                let used = dir_size(&self.data_dir).saturating_add(req.external_scratch_bytes);
                if used > req.max_disk_bytes {
                    return Err(IntelError::DiskBudgetExhausted {
                        used_bytes: used,
                        limit_bytes: req.max_disk_bytes,
                        reason: "Companies House snapshot publication exceeded --max-disk budget before commit".to_string(),
                    });
                }
            }

            tx.commit()?;
            Ok(ChStagePublishOutcome {
                version,
                reused_existing: false,
                already_active: false,
            })
        })
    }

    pub fn lookup_ch_by_number(
        &self,
        number: &str,
        pinned_version: Option<&str>,
    ) -> Result<Option<(ChCompanyRow, Option<String>)>> {
        let norm = normalize_uk_company_number(number);
        self.with_conn(|conn| {
            let ver = match pinned_version {
                Some(v) => v.to_string(),
                None => match conn
                    .query_row(
                        "SELECT version FROM datasets WHERE dataset_id='companies-house-basic' AND dataset_namespace='normal' AND is_active=1 AND quarantined=0 LIMIT 1",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                {
                    Some(v) => v,
                    None => return Ok(None),
                },
            };
            let eff: Option<String> = conn
                .query_row(
                    "SELECT effective_date FROM datasets WHERE dataset_id='companies-house-basic' AND version=?1",
                    params![ver],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let row = conn
                .query_row(
                    "SELECT dataset_version, company_number, company_name, company_status,
                            company_category, country_of_origin, reg_address_post_town,
                            reg_address_country, reg_address_postcode, incorporation_date, sic_code_1
                     FROM ch_companies
                     WHERE dataset_version = ?1 AND company_number = ?2",
                    params![ver, norm],
                    map_ch_row,
                )
                .optional()?;
            Ok(row.map(|r| (r, eff)))
        })
    }

    pub fn search_ch_by_name(
        &self,
        name: &str,
        limit: usize,
        pinned_version: Option<&str>,
    ) -> Result<(Vec<ChCompanyRow>, Option<String>)> {
        let nr = normalize_name_for_retrieval(name);
        if nr.is_empty() {
            return Ok((Vec::new(), None));
        }
        self.with_conn(|conn| {
            let ver = match pinned_version {
                Some(v) => v.to_string(),
                None => match conn
                    .query_row(
                        "SELECT version FROM datasets WHERE dataset_id='companies-house-basic' AND dataset_namespace='normal' AND is_active=1 AND quarantined=0 LIMIT 1",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                {
                    Some(v) => v,
                    None => return Ok((Vec::new(), None)),
                },
            };
            let eff: Option<String> = conn
                .query_row(
                    "SELECT effective_date FROM datasets WHERE dataset_id='companies-house-basic' AND version=?1",
                    params![ver],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let like = format!("{nr}%");
            let mut stmt = conn.prepare(
                "SELECT dataset_version, company_number, company_name, company_status,
                        company_category, country_of_origin, reg_address_post_town,
                        reg_address_country, reg_address_postcode, incorporation_date, sic_code_1
                 FROM ch_companies
                 WHERE dataset_version = ?1 AND name_retrieval LIKE ?2
                 ORDER BY CASE WHEN name_retrieval = ?3 THEN 0 ELSE 1 END, company_name ASC
                 LIMIT ?4",
            )?;
            let rows = stmt
                .query_map(params![ver, like, nr, limit as i64], map_ch_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok((rows, eff))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activate_sec_tickers(
        &self,
        version: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: Option<&str>,
        byte_size: u64,
        rows: &[SecTickerRow],
    ) -> Result<()> {
        self.activate_sec_tickers_ns(
            version,
            "normal",
            "user_supplied_local",
            source_url,
            retrieved_at,
            effective_date,
            sha256,
            byte_size,
            rows,
        )
    }

    /// Atomically import and activate a SEC tickers snapshot within an isolated namespace.
    /// A `sample` import can NEVER deactivate or overwrite a `normal` dataset.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_sec_tickers_ns(
        &self,
        version: &str,
        namespace: &str,
        origin_kind: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: Option<&str>,
        byte_size: u64,
        rows: &[SecTickerRow],
    ) -> Result<()> {
        if !matches!(namespace, "normal" | "sample") {
            return Err(IntelError::Dataset(format!(
                "invalid dataset namespace '{namespace}' (expected 'normal' or 'sample')"
            )));
        }
        if version.trim().is_empty() {
            return Err(IntelError::Dataset(
                "SEC tickers snapshot version cannot be empty".into(),
            ));
        }
        if rows.is_empty() {
            return Err(IntelError::Dataset(
                "refusing to activate empty SEC tickers snapshot (0 rows); active snapshot preserved".into(),
            ));
        }
        let _lock = acquire_datasets_lock(&self.data_dir, &self.db_path)?;
        self.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
            // Refuse overwriting an existing snapshot belonging to a different namespace or quarantined.
            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT dataset_namespace, quarantined FROM datasets
                     WHERE dataset_id = 'sec-tickers' AND version = ?1",
                    params![version],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok();
            if let Some((existing_ns, quarantined)) = existing {
                if existing_ns != namespace {
                    return Err(IntelError::Dataset(format!(
                        "refusing to overwrite sec-tickers@{version} in namespace '{existing_ns}' from namespace '{namespace}'"
                    )));
                }
                if quarantined != 0 {
                    return Err(IntelError::Dataset(format!(
                        "refusing to overwrite quarantined sec-tickers@{version}"
                    )));
                }
            }
            tx.execute(
                "DELETE FROM sec_tickers WHERE dataset_version = ?1",
                params![version],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO sec_tickers (
                        dataset_version, cik, ticker, name, name_retrieval, exchange
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for row in rows {
                    let norm_tk = normalize_ticker(&row.ticker).ok_or_else(|| {
                        IntelError::Dataset(format!(
                            "refusing to store invalid ticker '{}' in sec-tickers@{version}",
                            row.ticker
                        ))
                    })?;
                    let norm_cik = crate::normalize::normalize_cik(&row.cik)
                        .unwrap_or_else(|| row.cik.trim().to_string());
                    stmt.execute(params![
                        version,
                        norm_cik,
                        norm_tk,
                        row.name.trim(),
                        normalize_name_for_retrieval(&row.name),
                        row.exchange,
                    ])?;
                }
            }
            let persisted_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM sec_tickers WHERE dataset_version = ?1",
                params![version],
                |r| r.get(0),
            )?;
            tx.execute(
                "UPDATE datasets SET is_active = 0
                 WHERE dataset_id = 'sec-tickers' AND dataset_namespace = ?1",
                params![namespace],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
                ) VALUES ('sec-tickers', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, 0)",
                params![
                    version,
                    source_url,
                    retrieved_at,
                    effective_date,
                    sha256,
                    byte_size as i64,
                    persisted_count,
                    namespace,
                    origin_kind,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn lookup_sec_ticker(&self, ticker: &str) -> Result<Vec<SecTickerRow>> {
        self.lookup_sec_ticker_ns(ticker, "normal")
    }

    pub fn lookup_sec_ticker_ns(&self, ticker: &str, namespace: &str) -> Result<Vec<SecTickerRow>> {
        Ok(self
            .lookup_sec_ticker_ns_pinned(ticker, namespace, None, None)?
            .rows)
    }

    /// Version-aware `sec-tickers` lookup inside one short consistent read transaction.
    /// - When `pinned_version` is `Some(ver)`, queries that exact snapshot version (even if inactive),
    ///   verifying namespace, quarantine status, and optional SHA-256 digest. NEVER falls back to active.
    /// - When `pinned_version` is `None`, queries the active unquarantined snapshot in `namespace`.
    /// - Database errors propagate as `Err(...)` instead of being masked as absence.
    pub fn lookup_sec_ticker_ns_pinned(
        &self,
        ticker: &str,
        namespace: &str,
        pinned_version: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<TickerLookupResult> {
        let Some(norm_tk) = normalize_ticker(ticker) else {
            return Ok(TickerLookupResult {
                dataset: None,
                rows: Vec::new(),
                status: "invalid_input",
                detail: format!("'{ticker}' is not a valid ticker symbol"),
            });
        };
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let ds = match pinned_version {
                Some(ver) => {
                    let found = tx
                        .query_row(
                            "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                                    sha256, byte_size, row_count, is_active,
                                    dataset_namespace, origin_kind, quarantined
                             FROM datasets
                             WHERE dataset_id = 'sec-tickers' AND version = ?1
                             LIMIT 1",
                            params![ver],
                            map_dataset_info,
                        )
                        .optional()?;
                    let Some(ds) = found else {
                        return Ok(TickerLookupResult {
                            dataset: None,
                            rows: Vec::new(),
                            status: "prerequisite_missing",
                            detail: format!(
                                "pinned dataset sec-tickers@{ver} is missing; refusing to fall back to the active snapshot"
                            ),
                        });
                    };
                    if ds.dataset_namespace != namespace || ds.quarantined {
                        return Ok(TickerLookupResult {
                            dataset: Some(ds.clone()),
                            rows: Vec::new(),
                            status: "unavailable",
                            detail: format!(
                                "pinned dataset sec-tickers@{ver} incompatible (namespace={}, expected={namespace}, quarantined={})",
                                ds.dataset_namespace, ds.quarantined
                            ),
                        });
                    }
                    ds
                }
                None => {
                    let found = tx
                        .query_row(
                            "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                                    sha256, byte_size, row_count, is_active,
                                    dataset_namespace, origin_kind, quarantined
                             FROM datasets
                             WHERE dataset_id = 'sec-tickers' AND dataset_namespace = ?1
                               AND is_active = 1 AND quarantined = 0
                             LIMIT 1",
                            params![namespace],
                            map_dataset_info,
                        )
                        .optional()?;
                    let Some(ds) = found else {
                        return Ok(TickerLookupResult {
                            dataset: None,
                            rows: Vec::new(),
                            status: "prerequisite_missing",
                            detail: if namespace == "sample" {
                                "No sample SEC tickers snapshot imported in the isolated sample namespace. Run `intel --sample-dataset datasets update sec-tickers --from fixtures/sec_tickers_sample.json`.".to_string()
                            } else {
                                "No local SEC tickers snapshot imported. Run `intel datasets update sec-tickers --from <company_tickers_exchange.json>` to enable ticker crosswalk lookups.".to_string()
                            },
                        });
                    };
                    ds
                }
            };

            if let Some(exp_sha) = expected_sha256 {
                if ds.sha256.as_deref() != Some(exp_sha) {
                    return Ok(TickerLookupResult {
                        dataset: Some(ds.clone()),
                        rows: Vec::new(),
                        status: "unavailable",
                        detail: format!(
                            "pinned dataset sec-tickers@{} sha256 mismatch (expected {exp_sha}, stored {:?}); refusing to use rows",
                            ds.version, ds.sha256
                        ),
                    });
                }
            }

            let mut stmt = tx.prepare(
                "SELECT dataset_version, cik, ticker, name, exchange
                 FROM sec_tickers
                 WHERE dataset_version = ?1 AND UPPER(ticker) = ?2
                 ORDER BY cik ASC, COALESCE(exchange, '') ASC",
            )?;
            let rows = stmt
                .query_map(params![ds.version, norm_tk], |r| {
                    Ok(SecTickerRow {
                        dataset_version: r.get(0)?,
                        cik: r.get(1)?,
                        ticker: r.get(2)?,
                        name: r.get(3)?,
                        exchange: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            tx.commit()?;
            let status = if rows.is_empty() { "not_found" } else { "ok" };
            let detail = if rows.is_empty() {
                format!(
                    "ticker '{norm_tk}' not found in sec-tickers@{} (namespace={}, sha256={})",
                    ds.version,
                    ds.dataset_namespace,
                    ds.sha256.as_deref().unwrap_or("unknown")
                )
            } else {
                format!(
                    "matched {} row(s) for ticker '{norm_tk}' in sec-tickers@{} (namespace={}, sha256={})",
                    rows.len(),
                    ds.version,
                    ds.dataset_namespace,
                    ds.sha256.as_deref().unwrap_or("unknown")
                )
            };
            Ok(TickerLookupResult {
                dataset: Some(ds),
                rows,
                status,
                detail,
            })
        })
    }

    /// Read the active `sec-tickers` snapshot metadata and ticker->CIKs map in one consistent read
    /// (used by zero-network dry-run preflight so 10k-row CSVs do not run N+1 queries).
    pub fn load_active_sec_ticker_index_ns(
        &self,
        namespace: &str,
    ) -> Result<Option<(DatasetInfo, TickerIndex)>> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let found = tx
                .query_row(
                    "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                            sha256, byte_size, row_count, is_active,
                            dataset_namespace, origin_kind, quarantined
                     FROM datasets
                     WHERE dataset_id = 'sec-tickers' AND dataset_namespace = ?1
                       AND is_active = 1 AND quarantined = 0
                     LIMIT 1",
                    params![namespace],
                    map_dataset_info,
                )
                .optional()?;
            let Some(ds) = found else {
                return Ok(None);
            };
            let map = load_sec_ticker_map_conn(&tx, &ds.version)?;
            tx.commit()?;
            Ok(Some((ds, map)))
        })
    }

    pub fn search_sec_tickers_by_name(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<SecTickerRow>> {
        self.search_sec_tickers_by_name_ns(name, limit, "normal")
    }

    pub fn search_sec_tickers_by_name_ns(
        &self,
        name: &str,
        limit: usize,
        namespace: &str,
    ) -> Result<Vec<SecTickerRow>> {
        let nr = normalize_name_for_retrieval(name);
        if nr.is_empty() {
            return Ok(Vec::new());
        }
        let like = format!("{nr}%");
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT s.dataset_version, s.cik, s.ticker, s.name, s.exchange
                 FROM sec_tickers s
                 JOIN datasets d
                   ON d.dataset_id = 'sec-tickers'
                  AND d.version = s.dataset_version
                  AND d.dataset_namespace = ?4
                  AND d.is_active = 1
                  AND d.quarantined = 0
                 WHERE s.name_retrieval LIKE ?1
                 ORDER BY CASE WHEN s.name_retrieval = ?2 THEN 0 ELSE 1 END, s.name ASC
                 LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(params![like, nr, limit as i64, namespace], |r| {
                    Ok(SecTickerRow {
                        dataset_version: r.get(0)?,
                        cik: r.get(1)?,
                        ticker: r.get(2)?,
                        name: r.get(3)?,
                        exchange: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

fn map_dataset_info(r: &rusqlite::Row<'_>) -> rusqlite::Result<DatasetInfo> {
    Ok(DatasetInfo {
        dataset_id: r.get(0)?,
        version: r.get(1)?,
        source_url: r.get(2)?,
        retrieved_at: r.get(3)?,
        effective_date: r.get(4)?,
        sha256: r.get(5)?,
        byte_size: r.get::<_, i64>(6)? as u64,
        row_count: r.get::<_, i64>(7)? as u64,
        is_active: r.get::<_, i64>(8)? != 0,
        dataset_namespace: r.get(9)?,
        origin_kind: r.get(10)?,
        quarantined: r.get::<_, i64>(11)? != 0,
    })
}

fn map_ch_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ChCompanyRow> {
    Ok(ChCompanyRow {
        dataset_version: r.get(0)?,
        company_number: r.get(1)?,
        company_name: r.get(2)?,
        company_status: r.get(3)?,
        company_category: r.get(4)?,
        country_of_origin: r.get(5)?,
        reg_address_post_town: r.get(6)?,
        reg_address_country: r.get(7)?,
        reg_address_postcode: r.get(8)?,
        incorporation_date: r.get(9)?,
        sic_code_1: r.get(10)?,
    })
}

pub(crate) fn load_sec_ticker_map_conn(
    conn: &rusqlite::Connection,
    dataset_version: &str,
) -> Result<TickerIndex> {
    let mut stmt = conn.prepare(
        "SELECT UPPER(ticker), cik FROM sec_tickers WHERE dataset_version = ?1 ORDER BY cik ASC",
    )?;
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rows = stmt.query(params![dataset_version])?;
    while let Some(r) = rows.next()? {
        let tk: String = r.get(0)?;
        let cik: String = r.get(1)?;
        let norm_tk = normalize_ticker(&tk).unwrap_or(tk);
        map.entry(norm_tk).or_default().insert(cik);
    }
    Ok(map)
}

pub(crate) fn get_dataset_conn(
    conn: &rusqlite::Connection,
    dataset_id: &str,
    version: &str,
) -> Result<Option<DatasetInfo>> {
    conn.query_row(
        "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                sha256, byte_size, row_count, is_active,
                dataset_namespace, origin_kind, quarantined
         FROM datasets
         WHERE dataset_id = ?1 AND version = ?2
         LIMIT 1",
        params![dataset_id, version],
        map_dataset_info,
    )
    .optional()
    .map_err(Into::into)
}

fn table_exists(conn: &rusqlite::Connection, table_name: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table_name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn ensure_psc_tables(conn: &rusqlite::Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ch_psc_entries (
            dataset_version TEXT NOT NULL,
            record_key TEXT NOT NULL,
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
            source_etag TEXT,
            PRIMARY KEY (dataset_version, record_key)
        );
        CREATE INDEX IF NOT EXISTS idx_ch_psc_company ON ch_psc_entries(dataset_version, company_number);",
    )?;
    Ok(())
}

fn ensure_sanctions_tables(conn: &rusqlite::Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sanctions_entries (
            dataset_id TEXT NOT NULL,
            dataset_version TEXT NOT NULL,
            entry_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            primary_name TEXT NOT NULL,
            name_exact TEXT NOT NULL,
            name_retrieval TEXT NOT NULL,
            programs_json TEXT NOT NULL,
            countries_json TEXT NOT NULL,
            listed_on TEXT,
            remarks TEXT,
            PRIMARY KEY (dataset_id, dataset_version, entry_id)
        );
        CREATE INDEX IF NOT EXISTS idx_sanctions_name_ret
            ON sanctions_entries(dataset_id, dataset_version, name_retrieval);
        CREATE TABLE IF NOT EXISTS sanctions_aliases (
            dataset_id TEXT NOT NULL,
            dataset_version TEXT NOT NULL,
            entry_id TEXT NOT NULL,
            alias_name TEXT NOT NULL,
            alias_exact TEXT NOT NULL,
            alias_retrieval TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sanctions_alias_entry
            ON sanctions_aliases(dataset_id, dataset_version, entry_id);
        CREATE INDEX IF NOT EXISTS idx_sanctions_alias_ret
            ON sanctions_aliases(dataset_id, dataset_version, alias_retrieval);",
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct PscLookupOutcome {
    pub company_number: String,
    pub dataset_loaded: bool,
    pub dataset_version: Option<String>,
    pub effective_date: Option<String>,
    pub origin_kind: Option<String>,
    pub entries: Vec<crate::sources::ch_psc::ChPscEntry>,
    pub ceased_omitted: u64,
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub fn activate_ch_psc_snapshot_ns(
        &self,
        version: &str,
        namespace: &str,
        origin_kind: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: &str,
        byte_size: u64,
        stage_conn: &rusqlite::Connection,
        expected_unique_rows: u64,
        max_disk_bytes: u64,
    ) -> Result<()> {
        if version.trim().is_empty() || !matches!(namespace, "normal" | "sample") {
            return Err(IntelError::InvalidInput(
                "invalid PSC snapshot version or namespace".into(),
            ));
        }
        if expected_unique_rows == 0 {
            return Err(IntelError::InvalidInput(
                "refusing to activate empty UK PSC snapshot (0 rows)".into(),
            ));
        }
        let _lock = acquire_datasets_lock(&self.data_dir, &self.db_path)?;
        self.with_conn(|conn| {
            ensure_psc_tables(conn)?;
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(existing) =
                get_dataset_conn(&tx, crate::sources::ch_psc::SOURCE_ID, version)?
            {
                if existing.quarantined {
                    return Err(IntelError::InvalidInput(format!(
                        "refusing to reuse quarantined PSC snapshot '{version}'"
                    )));
                }
                if existing.dataset_namespace != namespace {
                    return Err(IntelError::InvalidInput(format!(
                        "PSC version '{version}' belongs to namespace '{}'",
                        existing.dataset_namespace
                    )));
                }
                if existing.sha256.as_deref() == Some(sha256)
                    && existing.row_count == expected_unique_rows
                {
                    if !existing.is_active {
                        tx.execute(
                            "UPDATE datasets SET is_active = 0 WHERE dataset_id = ?1 AND dataset_namespace = ?2",
                            params![crate::sources::ch_psc::SOURCE_ID, namespace],
                        )?;
                        tx.execute(
                            "UPDATE datasets SET is_active = 1 WHERE dataset_id = ?1 AND version = ?2",
                            params![crate::sources::ch_psc::SOURCE_ID, version],
                        )?;
                        tx.commit()?;
                    }
                    return Ok(());
                }
                return Err(IntelError::InvalidInput(format!(
                    "PSC dataset version '{version}' already exists with different content"
                )));
            }

            {
                let mut select = stage_conn.prepare(
                    "SELECT record_key, company_number, kind, name, name_retrieval,
                            natures_of_control_json, notified_on, ceased_on, is_active,
                            nationality, country_of_residence, dob_year_month,
                            rle_country_registered, rle_place_registered, rle_legal_form,
                            rle_reg_number, statement, source_etag
                     FROM psc_stage",
                )?;
                let mut insert = tx.prepare(
                    "INSERT INTO ch_psc_entries (
                        dataset_version, record_key, company_number, kind, name, name_retrieval,
                        natures_of_control_json, notified_on, ceased_on, is_active,
                        nationality, country_of_residence, dob_year_month,
                        rle_country_registered, rle_place_registered, rle_legal_form,
                        rle_reg_number, statement, source_etag
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                )?;
                let mut copied = 0u64;
                let mut rows = select.query([])?;
                while let Some(r) = rows.next()? {
                    insert.execute(params![
                        version,
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<String>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                    ])?;
                    copied += 1;
                    if copied % 2000 == 0 && self.db_path != Path::new(":memory:") {
                        let used = dir_size(&self.data_dir);
                        if used > max_disk_bytes {
                            return Err(IntelError::DiskBudgetExhausted {
                                used_bytes: used,
                                limit_bytes: max_disk_bytes,
                                reason: "UK PSC snapshot publication exceeded --max-disk budget".into(),
                            });
                        }
                    }
                }
            }

            let persisted: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ch_psc_entries WHERE dataset_version = ?1",
                params![version],
                |r| r.get(0),
            )?;
            if persisted as u64 != expected_unique_rows {
                return Err(IntelError::Fatal(format!(
                    "persisted PSC row count ({persisted}) disagreed with unique staged count ({expected_unique_rows})"
                )));
            }

            tx.execute(
                "UPDATE datasets SET is_active = 0 WHERE dataset_id = ?1 AND dataset_namespace = ?2",
                params![crate::sources::ch_psc::SOURCE_ID, namespace],
            )?;
            tx.execute(
                "INSERT INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, 0)",
                params![
                    crate::sources::ch_psc::SOURCE_ID,
                    version,
                    source_url,
                    retrieved_at,
                    effective_date,
                    sha256,
                    byte_size as i64,
                    expected_unique_rows as i64,
                    namespace,
                    origin_kind,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn lookup_ch_psc_by_company_ns(
        &self,
        company_number: &str,
        namespace: &str,
        include_ceased: bool,
    ) -> Result<PscLookupOutcome> {
        let norm = normalize_and_validate_ch_company_number(company_number)?;
        self.with_conn(|conn| {
            let active: Option<DatasetInfo> = conn
                .query_row(
                    "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                            sha256, byte_size, row_count, is_active,
                            dataset_namespace, origin_kind, quarantined
                     FROM datasets
                     WHERE dataset_id = ?1 AND dataset_namespace = ?2
                       AND is_active = 1 AND quarantined = 0
                     LIMIT 1",
                    params![crate::sources::ch_psc::SOURCE_ID, namespace],
                    map_dataset_info,
                )
                .optional()?;
            let Some(ds) = active else {
                return Ok(PscLookupOutcome {
                    company_number: norm,
                    dataset_loaded: false,
                    dataset_version: None,
                    effective_date: None,
                    origin_kind: None,
                    entries: Vec::new(),
                    ceased_omitted: 0,
                });
            };
            if !table_exists(conn, "ch_psc_entries")? {
                return Ok(PscLookupOutcome {
                    company_number: norm,
                    dataset_loaded: false,
                    dataset_version: None,
                    effective_date: None,
                    origin_kind: None,
                    entries: Vec::new(),
                    ceased_omitted: 0,
                });
            }
            let mut stmt = conn.prepare(
                "SELECT record_key, company_number, kind, name, name_retrieval,
                        natures_of_control_json, notified_on, ceased_on, is_active,
                        nationality, country_of_residence, dob_year_month,
                        rle_country_registered, rle_place_registered, rle_legal_form,
                        rle_reg_number, statement, source_etag
                 FROM ch_psc_entries
                 WHERE dataset_version = ?1 AND company_number = ?2
                 ORDER BY is_active DESC, notified_on ASC, name ASC",
            )?;
            let mut entries = Vec::new();
            let mut ceased_omitted = 0u64;
            let iter = stmt.query_map(params![ds.version, norm], |r| {
                let noc_json: String = r.get(5)?;
                let natures: Vec<String> = serde_json::from_str(&noc_json).unwrap_or_default();
                Ok(crate::sources::ch_psc::ChPscEntry {
                    record_key: r.get(0)?,
                    company_number: r.get(1)?,
                    kind: r.get(2)?,
                    name: r.get(3)?,
                    name_retrieval: r.get(4)?,
                    natures_of_control: natures,
                    notified_on: r.get(6)?,
                    ceased_on: r.get(7)?,
                    is_active: r.get::<_, i64>(8)? != 0,
                    nationality: r.get(9)?,
                    country_of_residence: r.get(10)?,
                    dob_year_month: r.get(11)?,
                    rle_country_registered: r.get(12)?,
                    rle_place_registered: r.get(13)?,
                    rle_legal_form: r.get(14)?,
                    rle_reg_number: r.get(15)?,
                    statement: r.get(16)?,
                    source_etag: r.get(17)?,
                })
            })?;
            for item in iter {
                let e = item?;
                if !include_ceased && !e.is_active {
                    ceased_omitted += 1;
                    continue;
                }
                entries.push(e);
            }
            Ok(PscLookupOutcome {
                company_number: norm,
                dataset_loaded: true,
                dataset_version: Some(ds.version),
                effective_date: ds.effective_date,
                origin_kind: Some(ds.origin_kind),
                entries,
                ceased_omitted,
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activate_sanctions_snapshot_ns(
        &self,
        dataset_id: &str,
        version: &str,
        namespace: &str,
        origin_kind: &str,
        source_url: &str,
        retrieved_at: &str,
        effective_date: Option<&str>,
        sha256: &str,
        byte_size: u64,
        entries: &[crate::sources::sanctions::SanctionsEntry],
    ) -> Result<()> {
        if version.trim().is_empty() || !matches!(namespace, "normal" | "sample") {
            return Err(IntelError::InvalidInput(
                "invalid sanctions snapshot version or namespace".into(),
            ));
        }
        if entries.is_empty() {
            return Err(IntelError::InvalidInput(
                "refusing to activate empty sanctions snapshot (0 entries)".into(),
            ));
        }
        let _lock = acquire_datasets_lock(&self.data_dir, &self.db_path)?;
        self.with_conn(|conn| {
            ensure_sanctions_tables(conn)?;
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(existing) = get_dataset_conn(&tx, dataset_id, version)? {
                if existing.quarantined {
                    return Err(IntelError::InvalidInput(format!(
                        "refusing to reuse quarantined sanctions snapshot '{dataset_id}@{version}'"
                    )));
                }
                if existing.dataset_namespace != namespace {
                    return Err(IntelError::InvalidInput(format!(
                        "sanctions version '{dataset_id}@{version}' belongs to namespace '{}'",
                        existing.dataset_namespace
                    )));
                }
                if existing.sha256.as_deref() == Some(sha256)
                    && existing.row_count == entries.len() as u64
                {
                    if !existing.is_active {
                        tx.execute(
                            "UPDATE datasets SET is_active = 0 WHERE dataset_id = ?1 AND dataset_namespace = ?2",
                            params![dataset_id, namespace],
                        )?;
                        tx.execute(
                            "UPDATE datasets SET is_active = 1 WHERE dataset_id = ?1 AND version = ?2",
                            params![dataset_id, version],
                        )?;
                        tx.commit()?;
                    }
                    return Ok(());
                }
                return Err(IntelError::InvalidInput(format!(
                    "sanctions dataset version '{dataset_id}@{version}' already exists with different content"
                )));
            }

            {
                let mut ins_entry = tx.prepare(
                    "INSERT INTO sanctions_entries (
                        dataset_id, dataset_version, entry_id, entity_type,
                        primary_name, name_exact, name_retrieval,
                        programs_json, countries_json, listed_on, remarks
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                )?;
                let mut ins_alias = tx.prepare(
                    "INSERT INTO sanctions_aliases (
                        dataset_id, dataset_version, entry_id, alias_name, alias_exact, alias_retrieval
                    ) VALUES (?1,?2,?3,?4,?5,?6)",
                )?;
                for e in entries {
                    let name_exact = crate::normalize::normalize_name_exact(&e.primary_name);
                    let name_ret = normalize_name_for_retrieval(&e.primary_name);
                    let programs_json = serde_json::to_string(&e.programs)?;
                    let countries_json = serde_json::to_string(&e.countries)?;
                    ins_entry.execute(params![
                        dataset_id,
                        version,
                        e.entry_id,
                        e.entity_type,
                        e.primary_name,
                        name_exact,
                        name_ret,
                        programs_json,
                        countries_json,
                        e.listed_on,
                        e.remarks,
                    ])?;
                    for alias in &e.aliases {
                        let ae = crate::normalize::normalize_name_exact(alias);
                        let ar = normalize_name_for_retrieval(alias);
                        if !ae.is_empty() {
                            ins_alias.execute(params![
                                dataset_id,
                                version,
                                e.entry_id,
                                alias,
                                ae,
                                ar,
                            ])?;
                        }
                    }
                }
            }

            let persisted: i64 = tx.query_row(
                "SELECT COUNT(*) FROM sanctions_entries WHERE dataset_id = ?1 AND dataset_version = ?2",
                params![dataset_id, version],
                |r| r.get(0),
            )?;
            if persisted as usize != entries.len() {
                return Err(IntelError::Fatal(format!(
                    "persisted sanctions count ({persisted}) disagreed with parsed entries ({})",
                    entries.len()
                )));
            }

            tx.execute(
                "UPDATE datasets SET is_active = 0 WHERE dataset_id = ?1 AND dataset_namespace = ?2",
                params![dataset_id, namespace],
            )?;
            tx.execute(
                "INSERT INTO datasets (
                    dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, 0)",
                params![
                    dataset_id,
                    version,
                    source_url,
                    retrieved_at,
                    effective_date,
                    sha256,
                    byte_size as i64,
                    persisted,
                    namespace,
                    origin_kind,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn screen_name_against_sanctions_ns(
        &self,
        query_name: &str,
        query_country: Option<&str>,
        requested_lists: &[crate::sources::sanctions::SanctionsListKind],
        namespace: &str,
    ) -> Result<crate::sources::sanctions::SanctionsScreenResult> {
        use crate::sources::sanctions::{
            SanctionsListCoverage, SanctionsMatch, SanctionsScreenResult, sanctions_disclaimer,
            score_sanctions_name_match,
        };
        let norm_country = query_country.and_then(crate::normalize::normalize_country);
        self.with_conn(|conn| {
            let has_tables = table_exists(conn, "sanctions_entries")?
                && table_exists(conn, "sanctions_aliases")?;
            let mut coverage = Vec::new();
            let mut missing = Vec::new();
            let mut matches: Vec<SanctionsMatch> = Vec::new();
            let mut any_loaded = false;

            for list in requested_lists {
                let ds_id = list.dataset_id();
                let active: Option<DatasetInfo> = conn
                    .query_row(
                        "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                                sha256, byte_size, row_count, is_active,
                                dataset_namespace, origin_kind, quarantined
                         FROM datasets
                         WHERE dataset_id = ?1 AND dataset_namespace = ?2
                           AND is_active = 1 AND quarantined = 0
                         LIMIT 1",
                        params![ds_id, namespace],
                        map_dataset_info,
                    )
                    .optional()?;
                let Some(ds) = active.filter(|_| has_tables) else {
                    missing.push(list.label().to_string());
                    coverage.push(SanctionsListCoverage {
                        dataset_id: ds_id.to_string(),
                        list_label: list.label().to_string(),
                        version: None,
                        effective_date: None,
                        origin_kind: None,
                        entry_count: 0,
                        loaded: false,
                    });
                    continue;
                };
                any_loaded = true;
                coverage.push(SanctionsListCoverage {
                    dataset_id: ds_id.to_string(),
                    list_label: list.label().to_string(),
                    version: Some(ds.version.clone()),
                    effective_date: ds.effective_date.clone(),
                    origin_kind: Some(ds.origin_kind.clone()),
                    entry_count: ds.row_count,
                    loaded: true,
                });

                // Load primary entries and aliases for this list version; official lists are small enough
                // (~10k-30k entries) for fast, exact + fuzzy offline scoring with zero missed fuzzy hits.
                let mut alias_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
                {
                    let mut astmt = conn.prepare(
                        "SELECT entry_id, alias_name FROM sanctions_aliases
                         WHERE dataset_id = ?1 AND dataset_version = ?2",
                    )?;
                    let aiter = astmt.query_map(params![ds_id, ds.version], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?;
                    for pair in aiter {
                        let (eid, aname) = pair?;
                        alias_map.entry(eid).or_default().push(aname);
                    }
                }

                let mut estmt = conn.prepare(
                    "SELECT entry_id, entity_type, primary_name, programs_json, countries_json, listed_on, remarks
                     FROM sanctions_entries
                     WHERE dataset_id = ?1 AND dataset_version = ?2",
                )?;
                let eiter = estmt.query_map(params![ds_id, ds.version], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                })?;

                for row in eiter {
                    let (eid, etype, pname, pjson, cjson, listed_on, remarks) = row?;
                    let mut best: Option<(&'static str, f64, String, bool)> = None;
                    if let Some((mk, sc)) = score_sanctions_name_match(query_name, &pname) {
                        best = Some((mk, sc, pname.clone(), false));
                    }
                    if let Some(aliases) = alias_map.get(&eid) {
                        for al in aliases {
                            if let Some((mk, sc)) = score_sanctions_name_match(query_name, al) {
                                if best.as_ref().map(|b| sc > b.1).unwrap_or(true) {
                                    best = Some((mk, sc, al.clone(), true));
                                }
                            }
                        }
                    }
                    if let Some((mk, sc, matched_name, is_alias)) = best {
                        let programs: Vec<String> = serde_json::from_str(&pjson).unwrap_or_default();
                        let countries: Vec<String> = serde_json::from_str(&cjson).unwrap_or_default();
                        let country_hint_match = norm_country.as_ref().map(|qc| {
                            !countries.is_empty() && countries.iter().any(|c| c.eq_ignore_ascii_case(qc))
                        });
                        matches.push(SanctionsMatch {
                            dataset_id: ds_id.to_string(),
                            list_label: list.label().to_string(),
                            entry_id: eid,
                            entity_type: etype,
                            primary_name: pname,
                            matched_name,
                            is_alias,
                            match_kind: mk.to_string(),
                            score: sc,
                            country_hint_match,
                            programs,
                            countries,
                            listed_on,
                            remarks,
                            dataset_version: ds.version.clone(),
                            effective_date: ds.effective_date.clone(),
                        });
                    }
                }
            }

            matches.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.dataset_id.cmp(&b.dataset_id))
                    .then_with(|| a.entry_id.cmp(&b.entry_id))
            });

            let status = if !any_loaded {
                "incomplete_lists_missing"
            } else if matches.iter().any(|m| m.match_kind == "exact" || m.match_kind == "exact_core_name") {
                "possible_exact_match"
            } else if !matches.is_empty() {
                "possible_fuzzy_match"
            } else {
                "no_match_in_loaded_lists"
            };

            Ok(SanctionsScreenResult {
                query_name: query_name.to_string(),
                query_country: norm_country,
                status: status.to_string(),
                lists_checked: coverage,
                lists_missing: missing,
                matches,
                disclaimer: sanctions_disclaimer(),
            })
        })
    }
}
