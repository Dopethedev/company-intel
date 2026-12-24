use crate::error::{IntelError, Result};
use crate::normalize::{
    matches_primary_sic_code, normalize_exact_filter_text, normalize_search_text,
    validate_uk_sic_code,
};
use crate::security::csv_formula_safe;
use crate::sources::companies_house;
use crate::store::datasets::DatasetInfo;
use crate::store::migrations::MAX_SUPPORTED_SCHEMA_VERSION;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;

pub const DISCOVER_DEFAULT_LIMIT: u64 = 25;
pub const DISCOVER_MAX_LIMIT: u64 = 100;

pub const DISCOVER_SCOPE_NOTE: &str = "Registry entries only; cannot establish site ownership, headcount, trading activity, or suitability as a customer.";
pub const DISCOVER_SIC_SCOPE_NOTE: &str =
    "SIC filter matches primary SICCode.SicText_1 only (secondary SIC codes are not indexed).";

#[derive(Debug, Clone)]
pub struct DiscoverQuery {
    pub dataset_id: String,
    pub q: Option<String>,
    pub town: Option<String>,
    pub status: Option<String>,
    pub sic: Option<String>,
    pub page: u64,
    pub limit: u64,
    pub export_path: Option<PathBuf>,
    pub sample_dataset: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverRow {
    pub number: String,
    pub listed_name: String,
    pub listed_status: Option<String>,
    pub listed_town: Option<String>,
    pub primary_sic: Option<String>,
    pub record_ref: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverReport {
    pub dataset_id: String,
    pub dataset_namespace: String,
    pub origin_kind: String,
    pub synthetic_demo: bool,
    pub version: String,
    pub effective_date: Option<String>,
    pub sha256: Option<String>,
    pub matched_count: u64,
    pub page: u64,
    pub limit: u64,
    pub rows: Vec<DiscoverRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_path: Option<String>,
    pub scope_note: String,
    pub sic_scope_note: String,
}

fn missing_dataset_message(sample_dataset: bool) -> String {
    if sample_dataset {
        "No active UK Companies House snapshot imported in the isolated sample namespace. Import one first, e.g.:\n  intel --offline --data-dir <STATE> --sample-dataset datasets update companies-house-basic --from fixtures/companies_house_sample.csv --effective-date 2026-03-01".to_string()
    } else {
        "No active UK Companies House snapshot imported in the normal namespace. Import one first, e.g.:\n  intel --offline --data-dir <STATE> datasets update companies-house-basic --from <snapshot.csv|zip> --effective-date <YYYY-MM-DD>".to_string()
    }
}

fn validate_export_destination(dest: &Path) -> Result<PathBuf> {
    if dest.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "--export path cannot be empty".to_string(),
        ));
    }
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(IntelError::InvalidInput(
            "export destination already exists; refusing to overwrite".to_string(),
        ));
    }
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let meta = match std::fs::metadata(&parent) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "export destination parent directory does not exist".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !meta.is_dir() {
        return Err(IntelError::InvalidInput(
            "export destination parent path is not a directory".to_string(),
        ));
    }
    Ok(parent)
}

/// Strictly read-only offline discovery over the active non-quarantined UK Companies House snapshot.
/// Never creates directories, opens SQLite read/write, runs migrations, touches watchlists/cache,
/// or performs network/DNS calls.
pub fn run_discover_readonly(data_dir: &Path, query: &DiscoverQuery) -> Result<DiscoverReport> {
    if query.dataset_id != companies_house::SOURCE_ID {
        return Err(IntelError::InvalidInput(format!(
            "unsupported dataset id '{}' for discover (supported: {})",
            query.dataset_id,
            companies_house::SOURCE_ID
        )));
    }
    if query.page == 0 {
        return Err(IntelError::InvalidInput(
            "--page must be >= 1 (1-based pagination)".to_string(),
        ));
    }
    if query.limit == 0 || query.limit > DISCOVER_MAX_LIMIT {
        return Err(IntelError::InvalidInput(format!(
            "--limit must be between 1 and {DISCOVER_MAX_LIMIT}"
        )));
    }
    let offset = (query.page - 1)
        .checked_mul(query.limit)
        .ok_or_else(|| IntelError::InvalidInput("--page / --limit pagination overflow".into()))?;
    let _ = offset
        .checked_add(query.limit)
        .ok_or_else(|| IntelError::InvalidInput("--page / --limit pagination overflow".into()))?;

    let q_norm = match query.q.as_deref() {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(IntelError::InvalidInput(
                    "--q filter cannot be blank".to_string(),
                ));
            }
            Some(normalize_search_text(raw))
        }
        None => None,
    };
    let town_norm = match query.town.as_deref() {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(IntelError::InvalidInput(
                    "--town filter cannot be blank".to_string(),
                ));
            }
            Some(normalize_exact_filter_text(raw))
        }
        None => None,
    };
    let status_norm = match query.status.as_deref() {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(IntelError::InvalidInput(
                    "--status filter cannot be blank".to_string(),
                ));
            }
            Some(normalize_exact_filter_text(raw))
        }
        None => None,
    };
    let sic_norm = match query.sic.as_deref() {
        Some(raw) => Some(validate_uk_sic_code(raw)?),
        None => None,
    };

    let export_parent = match query.export_path.as_deref() {
        Some(dest) => Some(validate_export_destination(dest)?),
        None => None,
    };

    let db_path = data_dir.join("intel.db");
    let db_meta = match std::fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(missing_dataset_message(
                query.sample_dataset,
            )));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if db_meta.file_type().is_symlink() || !db_meta.is_file() {
        return Err(IntelError::InvalidInput(
            "storage intel.db must be a regular file".to_string(),
        ));
    }

    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "query_only", "ON")?;

    let schema_ver = crate::store::migrations::schema_version(&conn)?;
    if schema_ver > MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(IntelError::InvalidInput(format!(
            "unsupported database schema version {schema_ver} (maximum supported is {MAX_SUPPORTED_SCHEMA_VERSION})"
        )));
    }
    if schema_ver < 5 {
        return Err(IntelError::InvalidInput(missing_dataset_message(
            query.sample_dataset,
        )));
    }

    let namespace = if query.sample_dataset {
        "sample"
    } else {
        "normal"
    };

    // Single consistent read-only SQLite snapshot covering dataset selection, count, page, and export.
    let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Deferred)?;
    let ds: DatasetInfo = tx
        .query_row(
            "SELECT dataset_id, version, source_url, retrieved_at, effective_date,
                    sha256, byte_size, row_count, is_active,
                    dataset_namespace, origin_kind, quarantined
             FROM datasets
             WHERE dataset_id = 'companies-house-basic'
               AND dataset_namespace = ?1
               AND is_active = 1
               AND quarantined = 0
             LIMIT 1",
            params![namespace],
            |r| {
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
            },
        )
        .optional()?
        .ok_or_else(|| IntelError::InvalidInput(missing_dataset_message(query.sample_dataset)))?;

    let mut sql = String::from(
        "SELECT company_number, company_name, company_status, reg_address_post_town, sic_code_1
         FROM ch_companies
         WHERE dataset_version = ?1",
    );
    if status_norm.is_some() {
        sql.push_str(" AND company_status IS NOT NULL");
    }
    if town_norm.is_some() {
        sql.push_str(" AND reg_address_post_town IS NOT NULL");
    }
    if sic_norm.is_some() {
        sql.push_str(" AND sic_code_1 IS NOT NULL");
    }
    sql.push_str(" ORDER BY company_number ASC");

    let mut csv_writer = if let Some(ref parent) = export_parent {
        let tmp = NamedTempFile::new_in(parent)?;
        let mut wtr = csv::Writer::from_writer(BufWriter::with_capacity(64 * 1024, tmp));
        wtr.write_record([
            "row_id",
            "registry",
            "number",
            "listed_name",
            "listed_status",
            "listed_town",
            "primary_sic",
            "dataset_namespace",
            "snapshot_version",
            "snapshot_sha256",
            "record_ref",
        ])?;
        Some(wtr)
    } else {
        None
    };

    let sha_str = ds.sha256.as_deref().unwrap_or("");
    let mut stmt = tx.prepare(&sql)?;
    let mut cursor = stmt.query(params![ds.version])?;

    let mut matched_count = 0u64;
    let mut exported_count = 0u64;
    let mut page_rows = Vec::with_capacity(query.limit.min(DISCOVER_MAX_LIMIT) as usize);

    while let Some(r) = cursor.next()? {
        let number: String = r.get(0)?;
        let name: String = r.get(1)?;
        let status: Option<String> = r.get(2)?;
        let town: Option<String> = r.get(3)?;
        let sic: Option<String> = r.get(4)?;

        if let Some(ref want_status) = status_norm {
            if !status
                .as_deref()
                .is_some_and(|s| normalize_exact_filter_text(s) == *want_status)
            {
                continue;
            }
        }
        if let Some(ref want_town) = town_norm {
            if !town
                .as_deref()
                .is_some_and(|t| normalize_exact_filter_text(t) == *want_town)
            {
                continue;
            }
        }
        if let Some(ref want_sic) = sic_norm {
            if !matches_primary_sic_code(sic.as_deref(), want_sic) {
                continue;
            }
        }
        if let Some(ref want_q) = q_norm {
            let name_match = normalize_search_text(&name).contains(want_q.as_str());
            let num_match = number.to_ascii_lowercase().contains(want_q.as_str());
            if !name_match && !num_match {
                continue;
            }
        }

        matched_count += 1;
        let record_ref = format!("dataset:{SOURCE_ID}@{}:GB:{number}", ds.version);

        if let Some(ref mut wtr) = csv_writer {
            let row_id = format!("GB:{number}");
            wtr.write_record([
                csv_formula_safe(&row_id),
                csv_formula_safe("GB"),
                csv_formula_safe(&number),
                csv_formula_safe(&name),
                csv_formula_safe(status.as_deref().unwrap_or("")),
                csv_formula_safe(town.as_deref().unwrap_or("")),
                csv_formula_safe(sic.as_deref().unwrap_or("")),
                csv_formula_safe(&ds.dataset_namespace),
                csv_formula_safe(&ds.version),
                csv_formula_safe(sha_str),
                csv_formula_safe(&record_ref),
            ])?;
            exported_count += 1;
        }

        if matched_count > offset && (page_rows.len() as u64) < query.limit {
            page_rows.push(DiscoverRow {
                number,
                listed_name: name,
                listed_status: status,
                listed_town: town,
                primary_sic: sic,
                record_ref,
            });
        }
    }
    drop(cursor);
    drop(stmt);
    drop(tx);

    let (exported_count_opt, export_path_opt) =
        if let (Some(wtr), Some(dest)) = (csv_writer, query.export_path.as_deref()) {
            let mut buf_writer = wtr
                .into_inner()
                .map_err(|e| IntelError::Io(e.into_error()))?;
            std::io::Write::flush(&mut buf_writer)?;
            let tmp = buf_writer
                .into_inner()
                .map_err(|e| IntelError::Io(e.into_error()))?;
            tmp.persist_noclobber(dest).map_err(|e| {
                if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                    IntelError::InvalidInput(
                        "export destination already exists; refusing to overwrite".to_string(),
                    )
                } else {
                    IntelError::Io(e.error)
                }
            })?;
            (Some(exported_count), Some(dest.display().to_string()))
        } else {
            (None, None)
        };

    let synthetic_demo = ds.dataset_namespace == "sample"
        || ds.origin_kind == "known_sample_fixture"
        || ds.origin_kind == "sample_isolated_local";

    Ok(DiscoverReport {
        dataset_id: ds.dataset_id,
        dataset_namespace: ds.dataset_namespace,
        origin_kind: ds.origin_kind,
        synthetic_demo,
        version: ds.version,
        effective_date: ds.effective_date,
        sha256: ds.sha256,
        matched_count,
        page: query.page,
        limit: query.limit,
        rows: page_rows,
        exported_count: exported_count_opt,
        export_path: export_path_opt,
        scope_note: DISCOVER_SCOPE_NOTE.to_string(),
        sic_scope_note: DISCOVER_SIC_SCOPE_NOTE.to_string(),
    })
}

const SOURCE_ID: &str = companies_house::SOURCE_ID;

/// Strip control characters and ANSI escapes for safe human terminal display (never alters JSON).
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip CSI ANSI escape sequences like ESC [ ... m
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                while let Some(&nc) = chars.peek() {
                    let _ = chars.next();
                    if ('@'..='~').contains(&nc) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || c == '\n' || c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub fn render_discover_human(rep: &DiscoverReport) -> String {
    let mut out = String::new();
    if rep.synthetic_demo {
        out.push_str("[SAMPLE / SYNTHETIC DATASET — isolated namespace, not live registry data]\n");
    }
    let sha_short: String = rep
        .sha256
        .as_deref()
        .map(|s| s.chars().take(12).collect())
        .unwrap_or_else(|| "-".to_string());
    out.push_str(&format!(
        "Discover {}  version={}  namespace={}  origin={}  effective={}  sha256={}...\n",
        rep.dataset_id,
        sanitize_terminal_text(&rep.version),
        rep.dataset_namespace,
        rep.origin_kind,
        rep.effective_date.as_deref().unwrap_or("-"),
        sha_short,
    ));
    out.push_str(&format!(
        "Matched: {}  (showing {} on page {}, limit {})\n",
        rep.matched_count,
        rep.rows.len(),
        rep.page,
        rep.limit,
    ));
    if let Some(exp) = rep.exported_count {
        out.push_str(&format!(
            "Exported: {} row(s) -> {}\n",
            exp,
            rep.export_path.as_deref().unwrap_or("-")
        ));
    }
    if rep.rows.is_empty() {
        out.push_str("  (no matching registry entries)\n");
    } else {
        out.push_str(&format!(
            "  {:<10}  {:<36}  {:<12}  {:<18}  {}\n",
            "NUMBER", "LISTED NAME", "STATUS", "TOWN", "PRIMARY SIC"
        ));
        for row in &rep.rows {
            out.push_str(&format!(
                "  {:<10}  {:<36}  {:<12}  {:<18}  {}\n",
                sanitize_terminal_text(&row.number),
                sanitize_terminal_text(&row.listed_name),
                sanitize_terminal_text(row.listed_status.as_deref().unwrap_or("-")),
                sanitize_terminal_text(row.listed_town.as_deref().unwrap_or("-")),
                sanitize_terminal_text(row.primary_sic.as_deref().unwrap_or("-")),
            ));
        }
    }
    out.push_str(&format!("Note: {}\n", rep.sic_scope_note));
    out.push_str(&format!("Scope: {}\n", rep.scope_note));
    out
}
