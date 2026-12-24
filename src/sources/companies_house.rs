use crate::error::{IntelError, Result};
use crate::model::{Candidate, Evidence, Freshness, RetrievalMode, SourceReport, SubjectKind};
use crate::normalize::{normalize_and_validate_ch_company_number, normalize_uk_company_number};
use crate::security::safe_archive_join;
use crate::sources::{SourceDescriptor, make_candidate_id, make_evidence_id};
use crate::store::Store;
use crate::store::datasets::ChCompanyRow;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

pub const SOURCE_ID: &str = "companies-house-basic";
pub const DOWNLOAD_INDEX_URL: &str = "https://download.companieshouse.gov.uk/en_output.html";

pub const MAX_CH_ZIP_ENTRIES: usize = 1024;
pub const MAX_CH_ZIP_NAME_BYTES: usize = 1024;
pub const MAX_CH_CSV_HEADERS: usize = 256;
pub const MAX_CH_CSV_FIELD_BYTES: usize = 64 * 1024;
pub const MAX_CH_CSV_RECORD_BYTES: usize = 512 * 1024;

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "UK Companies House Basic Data Product (local snapshot)",
        docs_url: "https://www.gov.uk/guidance/companies-house-data-products",
        verified_date: "2026-12-22",
        auth_required: false,
        prerequisites: "Optional local snapshot import (`intel datasets update companies-house-basic --from <file.csv|file.zip>`). Live CH API requires an API key and is excluded from the keyless path.",
        supported_identifiers: &["gb:number", "name"],
        supported_fields: &[
            "legal_name",
            "registry_id",
            "jurisdiction",
            "company_status",
            "company_category",
            "registered_address",
            "incorporation_date",
            "sic",
        ],
        quota_scope: "0 API calls (100% local SQLite index)",
        reuse_note: "Open Government Licence v3.0 (UK Companies House). Accounts & PSC are separate bulk downloads.",
        default_ttl_secs: 30 * 24 * 3600,
    }
}

pub fn lookup_by_number(
    store: &Store,
    number: &str,
    now: DateTime<Utc>,
) -> (Option<Candidate>, SourceReport) {
    lookup_by_number_ns(store, number, "normal", now)
}

pub fn lookup_by_number_ns(
    store: &Store,
    number: &str,
    namespace: &str,
    now: DateTime<Utc>,
) -> (Option<Candidate>, SourceReport) {
    lookup_by_number_ns_pinned(store, number, namespace, None, now)
}

pub fn lookup_by_number_ns_pinned(
    store: &Store,
    number: &str,
    namespace: &str,
    pinned_version: Option<&str>,
    now: DateTime<Utc>,
) -> (Option<Candidate>, SourceReport) {
    let norm = normalize_uk_company_number(number);
    let active_res = match pinned_version {
        Some(ver) => match store.get_dataset(SOURCE_ID, ver) {
            Ok(Some(ds)) if ds.dataset_namespace == namespace && !ds.quarantined => Ok(Some(ds)),
            Ok(Some(ds)) => {
                return (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "unavailable",
                        format!(
                            "pinned dataset {SOURCE_ID}@{ver} incompatible (namespace={}, quarantined={})",
                            ds.dataset_namespace, ds.quarantined
                        ),
                        None,
                        None,
                    ),
                );
            }
            Ok(None) => {
                return (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "prerequisite_missing",
                        format!(
                            "pinned dataset {SOURCE_ID}@{ver} is missing; refusing to mix snapshot versions"
                        ),
                        None,
                        None,
                    ),
                );
            }
            Err(e) => Err(e),
        },
        None => store.active_dataset_ns(SOURCE_ID, namespace),
    };
    let active = match active_res {
        Ok(Some(ds)) => ds,
        Ok(None) => {
            return (
                None,
                SourceReport::ok(
                    SOURCE_ID,
                    "prerequisite_missing",
                    if namespace == "sample" {
                        "No sample UK Companies House dataset imported in the isolated sample namespace. Run `intel datasets update companies-house-basic --from fixtures/companies_house_sample.csv --sample-dataset`."
                    } else {
                        "UK Companies House basic snapshot is not imported locally. Run `intel datasets update companies-house-basic --from <snapshot.csv|zip>` to enable offline GB lookups."
                    },
                    None,
                    None,
                ),
            );
        }
        Err(e) => {
            return (
                None,
                SourceReport::ok(SOURCE_ID, "unavailable", e.to_string(), None, None),
            );
        }
    };

    let mode = if active.origin_kind == "known_sample_fixture" || namespace == "sample" {
        RetrievalMode::FixtureSynthetic
    } else {
        RetrievalMode::LocalDataset
    };

    match store.lookup_ch_by_number(&norm, Some(&active.version)) {
        Ok(Some((row, eff))) => {
            let cand =
                ch_row_to_candidate(row, eff, &active.version, &active.origin_kind, mode, now);
            (
                Some(cand),
                SourceReport::ok(
                    SOURCE_ID,
                    "ok",
                    format!(
                        "matched GB:{norm} in local snapshot {} (origin={}, effective={})",
                        active.version,
                        active.origin_kind,
                        active.effective_date.as_deref().unwrap_or("unknown")
                    ),
                    Some(Freshness::Snapshot),
                    Some(mode),
                ),
            )
        }
        Ok(None) => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "not_found",
                format!("GB:{norm} not found in local snapshot {}", active.version),
                Some(Freshness::Snapshot),
                Some(mode),
            ),
        ),
        Err(e) => (
            None,
            SourceReport::ok(SOURCE_ID, "unavailable", e.to_string(), None, None),
        ),
    }
}

pub fn search_by_name(
    store: &Store,
    name: &str,
    limit: usize,
    now: DateTime<Utc>,
) -> (Vec<Candidate>, SourceReport) {
    search_by_name_ns(store, name, limit, "normal", now)
}

pub fn search_by_name_ns(
    store: &Store,
    name: &str,
    limit: usize,
    namespace: &str,
    now: DateTime<Utc>,
) -> (Vec<Candidate>, SourceReport) {
    search_by_name_ns_pinned(store, name, limit, namespace, None, now)
}

pub fn search_by_name_ns_pinned(
    store: &Store,
    name: &str,
    limit: usize,
    namespace: &str,
    pinned_version: Option<&str>,
    now: DateTime<Utc>,
) -> (Vec<Candidate>, SourceReport) {
    let active_res = match pinned_version {
        Some(ver) => match store.get_dataset(SOURCE_ID, ver) {
            Ok(Some(ds)) if ds.dataset_namespace == namespace && !ds.quarantined => Ok(Some(ds)),
            Ok(Some(ds)) => {
                return (
                    Vec::new(),
                    SourceReport::ok(
                        SOURCE_ID,
                        "unavailable",
                        format!(
                            "pinned dataset {SOURCE_ID}@{ver} incompatible (namespace={}, quarantined={})",
                            ds.dataset_namespace, ds.quarantined
                        ),
                        None,
                        None,
                    ),
                );
            }
            Ok(None) => {
                return (
                    Vec::new(),
                    SourceReport::ok(
                        SOURCE_ID,
                        "prerequisite_missing",
                        format!(
                            "pinned dataset {SOURCE_ID}@{ver} is missing; refusing to mix snapshot versions"
                        ),
                        None,
                        None,
                    ),
                );
            }
            Err(e) => Err(e),
        },
        None => store.active_dataset_ns(SOURCE_ID, namespace),
    };
    let active = match active_res {
        Ok(Some(ds)) => ds,
        Ok(None) => {
            return (
                Vec::new(),
                SourceReport::ok(
                    SOURCE_ID,
                    "prerequisite_missing",
                    "UK Companies House basic snapshot not imported locally.",
                    None,
                    None,
                ),
            );
        }
        Err(e) => {
            return (
                Vec::new(),
                SourceReport::ok(SOURCE_ID, "unavailable", e.to_string(), None, None),
            );
        }
    };

    let mode = if active.origin_kind == "known_sample_fixture" || namespace == "sample" {
        RetrievalMode::FixtureSynthetic
    } else {
        RetrievalMode::LocalDataset
    };

    match store.search_ch_by_name(name, limit, Some(&active.version)) {
        Ok((rows, eff)) => {
            let count = rows.len();
            let cands = rows
                .into_iter()
                .map(|r| {
                    ch_row_to_candidate(
                        r,
                        eff.clone(),
                        &active.version,
                        &active.origin_kind,
                        mode,
                        now,
                    )
                })
                .collect();
            (
                cands,
                SourceReport::ok(
                    SOURCE_ID,
                    "ok",
                    format!(
                        "found {count} local UK candidates in snapshot {} (origin={})",
                        active.version, active.origin_kind
                    ),
                    Some(Freshness::Snapshot),
                    Some(mode),
                ),
            )
        }
        Err(e) => (
            Vec::new(),
            SourceReport::ok(SOURCE_ID, "unavailable", e.to_string(), None, None),
        ),
    }
}

fn ch_row_to_candidate(
    row: ChCompanyRow,
    effective_date: Option<String>,
    version: &str,
    origin_kind: &str,
    retrieval_mode: RetrievalMode,
    now: DateTime<Utc>,
) -> Candidate {
    let num = row.company_number.clone();
    let candidate_id = make_candidate_id(SOURCE_ID, "GB", &num);
    // Honest provenance: NEVER cite an unvisited official URL as proof of locally supplied content!
    let record_ref = format!("dataset:{SOURCE_ID}@{version}:GB:{num}");
    let cross_check_url =
        format!("https://find-and-update.company-information.service.gov.uk/company/{num}");
    let mut fields = Vec::new();
    let mut add_ev = |field: &str, val: Value, col: &str, reason: &str| {
        fields.push(Evidence {
            evidence_id: make_evidence_id(&candidate_id, field, SOURCE_ID, &record_ref),
            subject_id: candidate_id.clone(),
            subject_kind: SubjectKind::LegalEntity,
            field_name: field.to_string(),
            value: val,
            source_name: SOURCE_ID.to_string(),
            record_ref: record_ref.clone(),
            locator: format!("ch_companies[{num}].{col}"),
            observed_at: now,
            effective_date: effective_date.clone(),
            dataset_or_digest: Some(format!("snapshot:{version} ({origin_kind})")),
            retrieval_mode,
            freshness: Freshness::Snapshot,
            selection_reason: format!(
                "{reason} [local index match; cross-check URL (not fetched): {cross_check_url}]"
            ),
            excerpt: None,
            rule_version: None,
            input_evidence_ids: Vec::new(),
            content_retained: true,
        });
    };

    add_ev(
        "legal_name",
        Value::String(row.company_name.clone()),
        "CompanyName",
        "UK Companies House official company name",
    );
    add_ev(
        "registry_id",
        Value::String(format!("GB:{num}")),
        "CompanyNumber",
        "UK Companies House scoped registration number (leading zeroes preserved)",
    );
    add_ev(
        "jurisdiction",
        Value::String("GB".to_string()),
        "CountryOfOrigin",
        "UK Companies House register jurisdiction",
    );
    if let Some(st) = &row.company_status {
        add_ev(
            "company_status",
            Value::String(st.clone()),
            "CompanyStatus",
            "UK Companies House status",
        );
    }
    if let Some(cat) = &row.company_category {
        add_ev(
            "company_category",
            Value::String(cat.clone()),
            "CompanyCategory",
            "UK Companies House legal form",
        );
    }
    if row.reg_address_post_town.is_some() || row.reg_address_postcode.is_some() {
        let addr = [
            row.reg_address_post_town.as_deref(),
            row.reg_address_postcode.as_deref(),
            row.reg_address_country.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        add_ev(
            "registered_address",
            Value::String(addr),
            "RegAddress",
            "UK Companies House registered office",
        );
    }
    if let Some(inc) = &row.incorporation_date {
        add_ev(
            "incorporation_date",
            Value::String(inc.clone()),
            "IncorporationDate",
            "UK Companies House incorporation date",
        );
    }
    if let Some(sic) = &row.sic_code_1 {
        add_ev(
            "sic",
            Value::String(sic.clone()),
            "SICCode.SicText_1",
            "UK SIC code",
        );
    }

    Candidate {
        candidate_id,
        subject_kind: SubjectKind::LegalEntity,
        source_name: SOURCE_ID.to_string(),
        display_name: row.company_name.clone(),
        legal_name: Some(row.company_name),
        jurisdiction: Some("GB".to_string()),
        country: Some("GB".to_string()),
        city: row.reg_address_post_town,
        lei: None,
        cik: None,
        registry: Some("GB".to_string()),
        registry_number: Some(num),
        company_status: row.company_status,
        lei_registration_status: None,
        record_ref: Some(record_ref),
        effective_date,
        dataset_or_digest: Some(format!("snapshot:{version} ({origin_kind})")),
        retrieval_mode,
        freshness: Freshness::Snapshot,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields,
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    }
}

/// Bitmask identifying which canonical retained Companies House business columns are present
/// in a CSV header, independent of column ordering or alias spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChSchemaSignature {
    pub present_mask: u16,
}

impl ChSchemaSignature {
    pub fn describe(self) -> Vec<&'static str> {
        const NAMES: [&str; 10] = [
            "company_name",
            "company_number",
            "company_status",
            "company_category",
            "country_of_origin",
            "reg_address_post_town",
            "reg_address_country",
            "reg_address_postcode",
            "incorporation_date",
            "sic_code_1",
        ];
        NAMES
            .iter()
            .enumerate()
            .filter_map(|(bit, name)| ((self.present_mask & (1u16 << bit)) != 0).then_some(*name))
            .collect()
    }
}

/// Summary of one streamed Companies House CSV (standalone or extracted from a single-CSV ZIP).
#[derive(Debug, Clone)]
pub struct ChStreamSummary {
    /// SHA-256 over the exact decompressed CSV byte stream (including UTF-8 BOM and line endings).
    pub csv_sha256: String,
    /// Exact decompressed CSV byte count (including UTF-8 BOM and line endings).
    pub csv_bytes: u64,
    /// Number of non-blank data rows parsed from this CSV.
    pub input_rows: u64,
    /// Canonical retained-column schema signature (order- and alias-independent).
    pub schema: ChSchemaSignature,
}

/// Normalize optional string fields identically across parsing, staging, and store paths.
pub fn normalize_ch_opt_field(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Compare all retained business fields of two normalized `ChCompanyRow` records.
/// Returns the names of any differing fields (empty when records are logically identical).
///
/// Unindexed CSV columns outside these 10 retained business fields are validated syntactically
/// during CSV parsing and ignored for deduplication and persistence.
pub fn ch_row_differing_fields(a: &ChCompanyRow, b: &ChCompanyRow) -> Vec<&'static str> {
    let mut diffs = Vec::new();
    if a.company_name.trim() != b.company_name.trim() {
        diffs.push("company_name");
    }
    if normalize_ch_opt_field(a.company_status.as_deref())
        != normalize_ch_opt_field(b.company_status.as_deref())
    {
        diffs.push("company_status");
    }
    if normalize_ch_opt_field(a.company_category.as_deref())
        != normalize_ch_opt_field(b.company_category.as_deref())
    {
        diffs.push("company_category");
    }
    if normalize_ch_opt_field(a.country_of_origin.as_deref())
        != normalize_ch_opt_field(b.country_of_origin.as_deref())
    {
        diffs.push("country_of_origin");
    }
    if normalize_ch_opt_field(a.reg_address_post_town.as_deref())
        != normalize_ch_opt_field(b.reg_address_post_town.as_deref())
    {
        diffs.push("reg_address_post_town");
    }
    if normalize_ch_opt_field(a.reg_address_country.as_deref())
        != normalize_ch_opt_field(b.reg_address_country.as_deref())
    {
        diffs.push("reg_address_country");
    }
    if normalize_ch_opt_field(a.reg_address_postcode.as_deref())
        != normalize_ch_opt_field(b.reg_address_postcode.as_deref())
    {
        diffs.push("reg_address_postcode");
    }
    if normalize_ch_opt_field(a.incorporation_date.as_deref())
        != normalize_ch_opt_field(b.incorporation_date.as_deref())
    {
        diffs.push("incorporation_date");
    }
    if normalize_ch_opt_field(a.sic_code_1.as_deref())
        != normalize_ch_opt_field(b.sic_code_1.as_deref())
    {
        diffs.push("sic_code_1");
    }
    diffs
}

struct BudgetHashingBomReader<R: Read> {
    inner: R,
    hasher: Sha256,
    total_bytes: u64,
    max_bytes: u64,
    budget_exceeded: bool,
    bom_checked: bool,
    pending: [u8; 3],
    pending_pos: usize,
    pending_len: usize,
}

impl<R: Read> BudgetHashingBomReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            total_bytes: 0,
            max_bytes,
            budget_exceeded: false,
            bom_checked: false,
            pending: [0u8; 3],
            pending_pos: 0,
            pending_len: 0,
        }
    }

    fn account_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let next = self.total_bytes.saturating_add(bytes.len() as u64);
        if next > self.max_bytes {
            self.total_bytes = next;
            self.budget_exceeded = true;
            return Err(std::io::Error::other(
                "Companies House CSV stream exceeded --max-disk byte budget",
            ));
        }
        self.total_bytes = next;
        self.hasher.update(bytes);
        Ok(())
    }

    fn ensure_bom_checked(&mut self) -> std::io::Result<()> {
        if self.bom_checked {
            return Ok(());
        }
        let mut head = [0u8; 3];
        let mut filled = 0usize;
        while filled < 3 {
            let n = self.inner.read(&mut head[filled..])?;
            if n == 0 {
                break;
            }
            self.account_raw(&head[filled..filled + n])?;
            filled += n;
        }
        self.bom_checked = true;
        if filled == 3 && head == [0xEF, 0xBB, 0xBF] {
            // BOM hashed and counted in byte_size, stripped only from CSV parser input.
            self.pending_pos = 0;
            self.pending_len = 0;
        } else {
            self.pending[..filled].copy_from_slice(&head[..filled]);
            self.pending_pos = 0;
            self.pending_len = filled;
        }
        Ok(())
    }

    /// Drain any remaining unread bytes to EOF so ZIP CRC-32 validation always completes
    /// and `total_bytes` / `hasher` cover the entire stream.
    fn drain_to_eof(&mut self) -> std::io::Result<()> {
        self.ensure_bom_checked()?;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = self.inner.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.account_raw(&buf[..n])?;
        }
        Ok(())
    }

    fn finalize(self) -> (String, u64) {
        (hex::encode(self.hasher.finalize()), self.total_bytes)
    }
}

impl<R: Read> Read for BudgetHashingBomReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.ensure_bom_checked()?;
        if self.pending_pos < self.pending_len {
            let avail = self.pending_len - self.pending_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            return Ok(n);
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.account_raw(&buf[..n])?;
        }
        Ok(n)
    }
}

struct ResolvedChHeaders {
    header_len: usize,
    name_i: usize,
    num_i: usize,
    status_i: Option<usize>,
    cat_i: Option<usize>,
    origin_i: Option<usize>,
    town_i: Option<usize>,
    country_i: Option<usize>,
    postcode_i: Option<usize>,
    inc_i: Option<usize>,
    sic_i: Option<usize>,
    schema: ChSchemaSignature,
}

fn resolve_ch_headers(headers: &csv::StringRecord, part_index: u32) -> Result<ResolvedChHeaders> {
    if headers.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: CSV header row is empty"
        )));
    }
    if headers.len() > MAX_CH_CSV_HEADERS {
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: CSV header count {} exceeds limit {MAX_CH_CSV_HEADERS}",
            headers.len()
        )));
    }
    let mut total_header_bytes = 0usize;
    for (idx, h) in headers.iter().enumerate() {
        if h.len() > MAX_CH_CSV_FIELD_BYTES {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: CSV header column {} exceeds max field size {MAX_CH_CSV_FIELD_BYTES} bytes",
                idx + 1
            )));
        }
        total_header_bytes = total_header_bytes.saturating_add(h.len());
        if total_header_bytes > MAX_CH_CSV_RECORD_BYTES {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: CSV header row exceeds max record size {MAX_CH_CSV_RECORD_BYTES} bytes"
            )));
        }
    }

    let find_unique = |label: &str, aliases: &[&str]| -> Result<Option<usize>> {
        let mut found: Option<usize> = None;
        for (i, h) in headers.iter().enumerate() {
            let trimmed = h.trim();
            if aliases.iter().any(|a| trimmed.eq_ignore_ascii_case(a)) {
                if found.is_some() {
                    return Err(IntelError::InvalidInput(format!(
                        "part {part_index}: ambiguous or duplicate header columns for '{label}'"
                    )));
                }
                found = Some(i);
            }
        }
        Ok(found)
    };

    let name_i =
        find_unique("CompanyName", &["CompanyName", "company_name"])?.ok_or_else(|| {
            IntelError::InvalidInput(format!(
                "part {part_index}: CSV missing required CompanyName header"
            ))
        })?;
    let num_i =
        find_unique("CompanyNumber", &["CompanyNumber", "company_number"])?.ok_or_else(|| {
            IntelError::InvalidInput(format!(
                "part {part_index}: CSV missing required CompanyNumber header"
            ))
        })?;
    let status_i = find_unique("CompanyStatus", &["CompanyStatus", "company_status"])?;
    let cat_i = find_unique("CompanyCategory", &["CompanyCategory", "company_category"])?;
    let origin_i = find_unique("CountryOfOrigin", &["CountryOfOrigin", "country_of_origin"])?;
    let town_i = find_unique("RegAddress.PostTown", &["RegAddress.PostTown", "post_town"])?;
    let country_i = find_unique("RegAddress.Country", &["RegAddress.Country", "country"])?;
    let postcode_i = find_unique("RegAddress.PostCode", &["RegAddress.PostCode", "postcode"])?;
    let inc_i = find_unique(
        "IncorporationDate",
        &["IncorporationDate", "incorporation_date"],
    )?;
    let sic_i = find_unique("SICCode.SicText_1", &["SICCode.SicText_1", "sic_code_1"])?;

    let mut mask = (1u16 << 0) | (1u16 << 1);
    if status_i.is_some() {
        mask |= 1u16 << 2;
    }
    if cat_i.is_some() {
        mask |= 1u16 << 3;
    }
    if origin_i.is_some() {
        mask |= 1u16 << 4;
    }
    if town_i.is_some() {
        mask |= 1u16 << 5;
    }
    if country_i.is_some() {
        mask |= 1u16 << 6;
    }
    if postcode_i.is_some() {
        mask |= 1u16 << 7;
    }
    if inc_i.is_some() {
        mask |= 1u16 << 8;
    }
    if sic_i.is_some() {
        mask |= 1u16 << 9;
    }

    Ok(ResolvedChHeaders {
        header_len: headers.len(),
        name_i,
        num_i,
        status_i,
        cat_i,
        origin_i,
        town_i,
        country_i,
        postcode_i,
        inc_i,
        sic_i,
        schema: ChSchemaSignature { present_mask: mask },
    })
}

/// Stream and validate a Companies House CSV from any `Read`, invoking `on_row(logical_row_index, row)`
/// for each valid non-blank data row without buffering the entire file or row list in memory.
///
/// Blank-line policy: truly empty lines (`\n`/`\r\n`, skipped by the CSV parser outside quotes)
/// and whitespace-only single-field lines when `header_len > 1` are ignored; rows containing
/// field delimiters with missing required values or inconsistent column widths are rejected.
pub fn stream_ch_csv_reader<R, F>(
    reader: R,
    version_placeholder: &str,
    part_index: u32,
    max_csv_bytes: u64,
    mut on_row: F,
) -> Result<ChStreamSummary>
where
    R: Read,
    F: FnMut(u64, ChCompanyRow) -> Result<()>,
{
    let wrapped = BudgetHashingBomReader::new(reader, max_csv_bytes);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(wrapped);

    let headers = match rdr.headers() {
        Ok(h) => h.clone(),
        Err(e) => {
            if rdr.get_ref().budget_exceeded {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: rdr.get_ref().total_bytes,
                    limit_bytes: max_csv_bytes,
                    reason: "Companies House CSV exceeded --max-disk budget".to_string(),
                });
            }
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: failed to parse CSV headers: {e}"
            )));
        }
    };
    let cols = resolve_ch_headers(&headers, part_index)?;

    let mut rec = csv::StringRecord::new();
    let mut logical_row = 0u64;
    loop {
        match rdr.read_record(&mut rec) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => {
                if rdr.get_ref().budget_exceeded {
                    return Err(IntelError::DiskBudgetExhausted {
                        used_bytes: rdr.get_ref().total_bytes,
                        limit_bytes: max_csv_bytes,
                        reason: "Companies House CSV stream exceeded --max-disk budget".to_string(),
                    });
                }
                return Err(IntelError::InvalidInput(format!(
                    "part {part_index} after row {logical_row}: malformed CSV record: {e}"
                )));
            }
        }

        // Documented blank-line policy: ignore whitespace-only single-token lines outside quotes.
        if cols.header_len > 1 && rec.len() == 1 && rec.get(0).is_some_and(|s| s.trim().is_empty())
        {
            continue;
        }

        logical_row += 1;

        // Official UK Companies House BasicCompanyData CSV exports occasionally hard-wrap
        // very long records (>1500 bytes, e.g. 10 long PreviousName columns) across a newline
        // immediately before a field separator comma `,`, leaving a leading-comma continuation
        // line (`cont.get(0) == Some("")`) whose remaining fields complete the exact header width.
        // Reassemble ONLY when CompanyName + CompanyNumber are already present and the combined
        // width matches `cols.header_len` exactly; all genuinely truncated/malformed rows still fail.
        if rec.len() < cols.header_len && rec.len() > cols.name_i && rec.len() > cols.num_i {
            let mut merged: Vec<String> = rec.iter().map(|s| s.to_string()).collect();
            let mut wraps = 0usize;
            while merged.len() < cols.header_len && wraps < 4 {
                let mut cont = csv::StringRecord::new();
                match rdr.read_record(&mut cont) {
                    Ok(true) if cont.len() >= 2 && cont.get(0) == Some("") => {
                        merged.extend(cont.iter().skip(1).map(|s| s.to_string()));
                        wraps += 1;
                    }
                    Ok(true) | Ok(false) => break,
                    Err(e) => {
                        if rdr.get_ref().budget_exceeded {
                            return Err(IntelError::DiskBudgetExhausted {
                                used_bytes: rdr.get_ref().total_bytes,
                                limit_bytes: max_csv_bytes,
                                reason: "Companies House CSV stream exceeded --max-disk budget"
                                    .to_string(),
                            });
                        }
                        return Err(IntelError::InvalidInput(format!(
                            "part {part_index} after row {logical_row}: malformed CSV record: {e}"
                        )));
                    }
                }
            }
            if merged.len() == cols.header_len {
                rec = csv::StringRecord::from(merged);
            }
        }

        if rec.len() != cols.header_len {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index} row {logical_row}: inconsistent CSV column count (expected {}, got {})",
                cols.header_len,
                rec.len()
            )));
        }

        let mut rec_bytes = 0usize;
        for (fi, field) in rec.iter().enumerate() {
            if field.len() > MAX_CH_CSV_FIELD_BYTES {
                return Err(IntelError::InvalidInput(format!(
                    "part {part_index} row {logical_row} col {}: field length exceeds {MAX_CH_CSV_FIELD_BYTES} bytes",
                    fi + 1
                )));
            }
            rec_bytes = rec_bytes.saturating_add(field.len());
            if rec_bytes > MAX_CH_CSV_RECORD_BYTES {
                return Err(IntelError::InvalidInput(format!(
                    "part {part_index} row {logical_row}: record length exceeds {MAX_CH_CSV_RECORD_BYTES} bytes"
                )));
            }
        }

        let raw_name = rec.get(cols.name_i).unwrap_or("").trim();
        let raw_num = rec.get(cols.num_i).unwrap_or("").trim();
        if raw_name.is_empty() {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index} row {logical_row}: missing required CompanyName"
            )));
        }
        if raw_num.is_empty() {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index} row {logical_row}: missing required CompanyNumber"
            )));
        }
        let canonical_num = normalize_and_validate_ch_company_number(raw_num).map_err(|e| {
            IntelError::InvalidInput(format!(
                "part {part_index} row {logical_row}: invalid CompanyNumber ({e})"
            ))
        })?;

        let row = ChCompanyRow {
            dataset_version: version_placeholder.to_string(),
            company_number: canonical_num,
            company_name: raw_name.to_string(),
            company_status: normalize_ch_opt_field(cols.status_i.and_then(|i| rec.get(i))),
            company_category: normalize_ch_opt_field(cols.cat_i.and_then(|i| rec.get(i))),
            country_of_origin: normalize_ch_opt_field(cols.origin_i.and_then(|i| rec.get(i))),
            reg_address_post_town: normalize_ch_opt_field(cols.town_i.and_then(|i| rec.get(i))),
            reg_address_country: normalize_ch_opt_field(cols.country_i.and_then(|i| rec.get(i))),
            reg_address_postcode: normalize_ch_opt_field(cols.postcode_i.and_then(|i| rec.get(i))),
            incorporation_date: normalize_ch_opt_field(cols.inc_i.and_then(|i| rec.get(i))),
            sic_code_1: normalize_ch_opt_field(cols.sic_i.and_then(|i| rec.get(i))),
        };
        on_row(logical_row, row)?;
    }

    let mut inner = rdr.into_inner();
    if let Err(e) = inner.drain_to_eof() {
        if inner.budget_exceeded {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: inner.total_bytes,
                limit_bytes: max_csv_bytes,
                reason: "Companies House CSV stream exceeded --max-disk budget".to_string(),
            });
        }
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: stream read/CRC verification failed: {e}"
        )));
    }
    if logical_row == 0 {
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: Companies House snapshot contained 0 valid rows"
        )));
    }

    let (csv_sha256, csv_bytes) = inner.finalize();
    Ok(ChStreamSummary {
        csv_sha256,
        csv_bytes,
        input_rows: logical_row,
        schema: cols.schema,
    })
}

/// Detect whether a filename/path has a supported Companies House extension (`.csv` or `.zip`).
pub fn classify_ch_snapshot_extension(path: &Path) -> Result<bool> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "zip" => Ok(true),
        "csv" => Ok(false),
        _ => Err(IntelError::InvalidInput(
            "unsupported Companies House snapshot file type (expected .csv or .zip)".to_string(),
        )),
    }
}

/// Stream a Companies House snapshot from an already-open file handle (`is_zip = true` for `.zip`,
/// `false` for `.csv`). Inspects every ZIP member before selecting a single regular CSV member,
/// enforces archive safety & size bounds, and drains to EOF so ZIP CRC errors are always detected.
pub fn stream_ch_snapshot_open_file<F>(
    file: File,
    is_zip: bool,
    version_placeholder: &str,
    part_index: u32,
    max_uncompressed_bytes: u64,
    on_row: F,
) -> Result<ChStreamSummary>
where
    F: FnMut(u64, ChCompanyRow) -> Result<()>,
{
    if !is_zip {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: snapshot input is not a regular file"
            )));
        }
        if meta.len() > max_uncompressed_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: meta.len(),
                limit_bytes: max_uncompressed_bytes,
                reason: "Companies House CSV exceeds --max-disk budget".to_string(),
            });
        }
        let reader = BufReader::with_capacity(64 * 1024, file);
        return stream_ch_csv_reader(
            reader,
            version_placeholder,
            part_index,
            max_uncompressed_bytes,
            on_row,
        );
    }

    let mut archive =
        zip::ZipArchive::new(BufReader::with_capacity(64 * 1024, file)).map_err(|e| {
            IntelError::InvalidInput(format!("part {part_index}: invalid zip archive: {e}"))
        })?;

    if archive.len() > MAX_CH_ZIP_ENTRIES {
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: zip archive has {} entries (limit {MAX_CH_ZIP_ENTRIES})",
            archive.len()
        )));
    }

    let tmp_base = Path::new("staging_check");
    let mut selected_csv: Option<(usize, u64)> = None;
    let mut csv_count = 0usize;

    // Inspect EVERY member before selecting or reading any entry.
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| {
            IntelError::InvalidInput(format!("part {part_index}: invalid zip entry header: {e}"))
        })?;
        let name = entry.name();
        if name.len() > MAX_CH_ZIP_NAME_BYTES {
            return Err(IntelError::UnsafeArchive(format!(
                "part {part_index}: zip member name exceeds {MAX_CH_ZIP_NAME_BYTES} bytes"
            )));
        }
        if name.contains('\0') || name.contains('\\') {
            return Err(IntelError::UnsafeArchive(format!(
                "part {part_index}: unsafe zip member path separator or NUL byte"
            )));
        }
        let _ = safe_archive_join(tmp_base, name)?;
        let is_symlink = entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000);
        if is_symlink {
            return Err(IntelError::UnsafeArchive(format!(
                "part {part_index}: symlink member is not permitted inside snapshot archive"
            )));
        }
        if entry.is_dir() {
            continue;
        }
        if !name.to_ascii_lowercase().ends_with(".csv") {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: ZIP archive contains unsupported non-CSV member; expected exactly one regular .csv file"
            )));
        }
        csv_count += 1;
        if csv_count > 1 {
            return Err(IntelError::InvalidInput(format!(
                "part {part_index}: ZIP archive contains multiple CSV members; single-file import requires exactly one CSV. Split or stage separate parts and use `intel datasets activate-multipart`."
            )));
        }
        selected_csv = Some((i, entry.size()));
    }

    let (csv_idx, declared_size) = selected_csv.ok_or_else(|| {
        IntelError::InvalidInput(format!(
            "part {part_index}: ZIP archive contained no CSV file"
        ))
    })?;
    if declared_size > max_uncompressed_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: declared_size,
            limit_bytes: max_uncompressed_bytes,
            reason: "uncompressed Companies House CSV exceeds --max-disk budget".to_string(),
        });
    }

    let entry = archive.by_index(csv_idx).map_err(|e| {
        IntelError::InvalidInput(format!(
            "part {part_index}: cannot open zip CSV member: {e}"
        ))
    })?;
    let summary = stream_ch_csv_reader(
        entry,
        version_placeholder,
        part_index,
        max_uncompressed_bytes,
        on_row,
    )?;
    if summary.csv_bytes != declared_size {
        return Err(IntelError::InvalidInput(format!(
            "part {part_index}: decompressed CSV byte count ({}) does not match ZIP header size ({declared_size})",
            summary.csv_bytes
        )));
    }
    Ok(summary)
}

/// Stream a Companies House snapshot from a local path (`.csv` or `.zip`).
pub fn stream_ch_snapshot_file<F>(
    path: &Path,
    version_placeholder: &str,
    part_index: u32,
    max_uncompressed_bytes: u64,
    on_row: F,
) -> Result<ChStreamSummary>
where
    F: FnMut(u64, ChCompanyRow) -> Result<()>,
{
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntelError::InvalidInput(
                "Companies House snapshot file not found".to_string(),
            ));
        }
        Err(e) => return Err(IntelError::Io(e)),
    };
    if !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "Companies House snapshot path must be a regular file".to_string(),
        ));
    }
    let is_zip = classify_ch_snapshot_extension(path)?;
    let file = File::open(path)?;
    stream_ch_snapshot_open_file(
        file,
        is_zip,
        version_placeholder,
        part_index,
        max_uncompressed_bytes,
        on_row,
    )
}

/// Safely parse a UK Companies House Basic CSV or ZIP snapshot with strict header/row validation,
/// exact-duplicate collapsing, conflict rejection, and expansion/path-traversal caps.
pub fn parse_snapshot_file(
    path: &Path,
    version: &str,
    max_uncompressed_bytes: u64,
) -> Result<(Vec<ChCompanyRow>, String, u64)> {
    let mut by_num: BTreeMap<String, (u64, ChCompanyRow)> = BTreeMap::new();
    let summary = stream_ch_snapshot_file(
        path,
        version,
        1,
        max_uncompressed_bytes,
        |row_num, row| {
            if let Some((first_row, existing)) = by_num.get(&row.company_number) {
                let diffs = ch_row_differing_fields(existing, &row);
                if !diffs.is_empty() {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting Companies House records at part 1 row {row_num} (first seen at part 1 row {first_row}): differing field(s): {}",
                        diffs.join(", ")
                    )));
                }
            } else {
                by_num.insert(row.company_number.clone(), (row_num, row));
            }
            Ok(())
        },
    )?;
    let rows: Vec<ChCompanyRow> = by_num.into_values().map(|(_, r)| r).collect();
    Ok((rows, summary.csv_sha256, summary.csv_bytes))
}

/// Strictly parse Companies House CSV bytes in memory (deduplicating exact matches and rejecting conflicts).
pub fn parse_ch_csv(bytes: &[u8], version: &str) -> Result<Vec<ChCompanyRow>> {
    let mut by_num: BTreeMap<String, (u64, ChCompanyRow)> = BTreeMap::new();
    let _ = stream_ch_csv_reader(
        bytes,
        version,
        1,
        (bytes.len() as u64).max(1),
        |row_num, row| {
            if let Some((first_row, existing)) = by_num.get(&row.company_number) {
                let diffs = ch_row_differing_fields(existing, &row);
                if !diffs.is_empty() {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting Companies House records at part 1 row {row_num} (first seen at part 1 row {first_row}): differing field(s): {}",
                        diffs.join(", ")
                    )));
                }
            } else {
                by_num.insert(row.company_number.clone(), (row_num, row));
            }
            Ok(())
        },
    )?;
    Ok(by_num.into_values().map(|(_, r)| r).collect())
}
