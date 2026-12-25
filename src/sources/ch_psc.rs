use crate::error::{IntelError, Result};
use crate::normalize::{normalize_and_validate_ch_company_number, normalize_name_for_retrieval};
use crate::security::safe_archive_join;
use crate::sources::SourceDescriptor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub const SOURCE_ID: &str = "companies-house-psc";
pub const DOWNLOAD_INDEX_URL: &str = "https://download.companieshouse.gov.uk/en_pscdata.html";

pub const MAX_PSC_ZIP_ENTRIES: usize = 64;
pub const MAX_PSC_LINE_BYTES: usize = 256 * 1024;

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "UK Companies House PSC Beneficial Ownership (local snapshot)",
        docs_url: "https://download.companieshouse.gov.uk/en_pscdata.html",
        verified_date: "2026-12-25",
        auth_required: false,
        prerequisites: "Optional local snapshot import (`intel datasets update companies-house-psc --from <psc-snapshot.zip|jsonl>`).",
        supported_identifiers: &["gb:number"],
        supported_fields: &[
            "psc_entries",
            "psc_name",
            "psc_kind",
            "psc_natures_of_control",
            "psc_notified_on",
            "psc_ceased_on",
            "psc_rle_registration",
        ],
        quota_scope: "0 API calls (100% local SQLite index)",
        reuse_note: "Open Government Licence v3.0 (UK Companies House). Captures Persons with Significant Control & Relevant Legal Entities (not a live filing guarantee).",
        default_ttl_secs: 30 * 24 * 3600,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChPscEntry {
    pub record_key: String,
    pub company_number: String,
    pub kind: String,
    pub name: String,
    pub name_retrieval: String,
    pub natures_of_control: Vec<String>,
    pub notified_on: Option<String>,
    pub ceased_on: Option<String>,
    pub is_active: bool,
    pub nationality: Option<String>,
    pub country_of_residence: Option<String>,
    /// Public snapshot granularity only (`YYYY-MM`). Never stores full day-of-birth.
    pub dob_year_month: Option<String>,
    pub rle_country_registered: Option<String>,
    pub rle_place_registered: Option<String>,
    pub rle_legal_form: Option<String>,
    pub rle_reg_number: Option<String>,
    pub statement: Option<String>,
    pub source_etag: Option<String>,
}

pub struct PscStreamSummary {
    pub raw_sha256: String,
    pub raw_bytes: u64,
    pub input_rows: u64,
    pub duplicate_rows: u64,
    pub unique_rows: u64,
}

/// Format UK Companies House `natures_of_control` codes into plain-English compliance labels.
pub fn humanize_control_code(code: &str) -> String {
    match code.trim() {
        "ownership-of-shares-25-to-50-percent" => "25–50% shares".to_string(),
        "ownership-of-shares-50-to-75-percent" => "50–75% shares".to_string(),
        "ownership-of-shares-75-to-100-percent" | "ownership-of-shares-75-to-hundred-percent" => {
            "75–100% shares".to_string()
        }
        "voting-rights-25-to-50-percent" => "25–50% voting rights".to_string(),
        "voting-rights-50-to-75-percent" => "50–75% voting rights".to_string(),
        "voting-rights-75-to-100-percent" | "voting-rights-75-to-hundred-percent" => {
            "75–100% voting rights".to_string()
        }
        "right-to-appoint-and-remove-directors" => "Right to appoint/remove directors".to_string(),
        "significant-influence-or-control" => "Significant influence or control".to_string(),
        "right-to-share-surplus-assets-25-to-50-percent" => "25–50% surplus assets".to_string(),
        "right-to-share-surplus-assets-50-to-75-percent" => "50–75% surplus assets".to_string(),
        "right-to-share-surplus-assets-75-to-100-percent"
        | "right-to-share-surplus-assets-75-to-hundred-percent" => {
            "75–100% surplus assets".to_string()
        }
        other => other.replace('-', " "),
    }
}

fn opt_clean_str(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn build_psc_name(data: &Value, kind: &str) -> String {
    if let Some(name) = opt_clean_str(data.get("name")) {
        return name;
    }
    if let Some(ne) = data.get("name_elements").and_then(|v| v.as_object()) {
        let mut parts = Vec::new();
        for key in [
            "title",
            "forename",
            "other_forenames",
            "middle_name",
            "surname",
        ] {
            if let Some(p) = ne.get(key).and_then(|v| v.as_str()).map(str::trim) {
                if !p.is_empty() {
                    parts.push(p);
                }
            }
        }
        if !parts.is_empty() {
            return parts.join(" ");
        }
    }
    if kind.contains("super-secure") {
        return "Super-secure PSC (details legally suppressed)".to_string();
    }
    if kind.contains("statement") {
        if let Some(stmt) = opt_clean_str(data.get("statement")) {
            return stmt.replace('-', " ");
        }
        return "PSC register statement".to_string();
    }
    "(unnamed PSC)".to_string()
}

/// Deterministic canonical record key so exact duplicate lines collapse idempotently.
pub fn compute_psc_record_key(entry: &ChPscEntry) -> String {
    let mut h = Sha256::new();
    for field in [
        entry.company_number.as_str(),
        entry.kind.as_str(),
        entry.name.as_str(),
        entry.notified_on.as_deref().unwrap_or(""),
        entry.ceased_on.as_deref().unwrap_or(""),
        entry.dob_year_month.as_deref().unwrap_or(""),
        entry.rle_reg_number.as_deref().unwrap_or(""),
        entry.rle_country_registered.as_deref().unwrap_or(""),
        entry.statement.as_deref().unwrap_or(""),
    ] {
        h.update(field.as_bytes());
        h.update(b"\0");
    }
    for n in &entry.natures_of_control {
        h.update(n.as_bytes());
        h.update(b"\x1f");
    }
    hex::encode(h.finalize())[..32].to_string()
}

pub fn parse_psc_json_line(line: &str, line_num: u64) -> Result<Option<ChPscEntry>> {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        IntelError::InvalidInput(format!("PSC line {line_num}: invalid JSON ({e})"))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        IntelError::InvalidInput(format!("PSC line {line_num}: expected JSON object"))
    })?;
    let raw_cn = obj
        .get("company_number")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            IntelError::InvalidInput(format!("PSC line {line_num}: missing company_number"))
        })?;
    let company_number = normalize_and_validate_ch_company_number(raw_cn).map_err(|e| {
        IntelError::InvalidInput(format!(
            "PSC line {line_num}: invalid company_number '{raw_cn}' ({e})"
        ))
    })?;
    let data = obj.get("data").unwrap_or(&val);
    let kind = opt_clean_str(data.get("kind")).unwrap_or_else(|| "unknown-psc-kind".to_string());
    let name = build_psc_name(data, &kind);
    let name_retrieval = if kind.contains("statement") || kind.contains("super-secure") {
        String::new()
    } else {
        normalize_name_for_retrieval(&name)
    };

    let mut natures: Vec<String> = data
        .get("natures_of_control")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    natures.sort_unstable();
    natures.dedup();

    let notified_on = opt_clean_str(data.get("notified_on"));
    let ceased_on = opt_clean_str(data.get("ceased_on"));
    let is_active = ceased_on.is_none();

    let dob_year_month = data.get("date_of_birth").and_then(|dob| {
        let y = dob.get("year").and_then(|v| v.as_i64())?;
        let m = dob.get("month").and_then(|v| v.as_i64())?;
        if (1850..=2100).contains(&y) && (1..=12).contains(&m) {
            Some(format!("{y:04}-{m:02}"))
        } else {
            None
        }
    });

    let ident = data.get("identification");
    let rle_country_registered = ident.and_then(|i| opt_clean_str(i.get("country_registered")));
    let rle_place_registered = ident.and_then(|i| opt_clean_str(i.get("place_registered")));
    let rle_legal_form = ident.and_then(|i| opt_clean_str(i.get("legal_form")));
    let rle_reg_number = ident.and_then(|i| opt_clean_str(i.get("registration_number")));

    let mut entry = ChPscEntry {
        record_key: String::new(),
        company_number,
        kind,
        name,
        name_retrieval,
        natures_of_control: natures,
        notified_on,
        ceased_on,
        is_active,
        nationality: opt_clean_str(data.get("nationality")),
        country_of_residence: opt_clean_str(data.get("country_of_residence")),
        dob_year_month,
        rle_country_registered,
        rle_place_registered,
        rle_legal_form,
        rle_reg_number,
        statement: opt_clean_str(data.get("statement")),
        source_etag: opt_clean_str(data.get("etag")),
    };
    entry.record_key = compute_psc_record_key(&entry);
    Ok(Some(entry))
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
    limit: u64,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes = self.bytes.saturating_add(n as u64);
            if self.bytes > self.limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "PSC uncompressed data exceeded limit ({} bytes)",
                        self.limit
                    ),
                ));
            }
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

pub fn stream_psc_jsonl_reader<R, F>(
    reader: R,
    max_bytes: u64,
    mut on_entry: F,
) -> Result<PscStreamSummary>
where
    R: Read,
    F: FnMut(ChPscEntry) -> Result<bool>,
{
    let hashing = HashingReader {
        inner: reader,
        hasher: Sha256::new(),
        bytes: 0,
        limit: max_bytes,
    };
    let mut br = BufReader::with_capacity(64 * 1024, hashing);
    let mut buf = Vec::with_capacity(4096);
    let mut line_num = 0u64;
    let mut input_rows = 0u64;
    let mut unique_rows = 0u64;
    let mut duplicate_rows = 0u64;

    loop {
        buf.clear();
        let n = br
            .by_ref()
            .take((MAX_PSC_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|e| IntelError::InvalidInput(format!("failed reading PSC snapshot: {e}")))?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_PSC_LINE_BYTES && !buf.ends_with(b"\n") {
            return Err(IntelError::InvalidInput(format!(
                "PSC line {} exceeded {MAX_PSC_LINE_BYTES} byte safety cap",
                line_num + 1
            )));
        }
        line_num += 1;
        let text = std::str::from_utf8(&buf).map_err(|e| {
            IntelError::InvalidInput(format!("PSC line {line_num}: invalid UTF-8 ({e})"))
        })?;
        if let Some(entry) = parse_psc_json_line(text, line_num)? {
            input_rows += 1;
            if on_entry(entry)? {
                unique_rows += 1;
            } else {
                duplicate_rows += 1;
            }
        }
    }

    if input_rows == 0 {
        return Err(IntelError::InvalidInput(
            "UK Companies House PSC snapshot contained 0 valid records".into(),
        ));
    }
    let inner = br.into_inner();
    let raw_sha256 = hex::encode(inner.hasher.finalize());
    Ok(PscStreamSummary {
        raw_sha256,
        raw_bytes: inner.bytes,
        input_rows,
        duplicate_rows,
        unique_rows,
    })
}

pub fn stream_psc_file<F>(path: &Path, max_bytes: u64, on_entry: F) -> Result<PscStreamSummary>
where
    F: FnMut(ChPscEntry) -> Result<bool>,
{
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "PSC snapshot path must be a regular non-symlink file".into(),
        ));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_zip = match ext.as_str() {
        "zip" => true,
        "jsonl" | "json" | "txt" => false,
        _ => {
            return Err(IntelError::InvalidInput(
                "unsupported UK PSC snapshot file type (expected .zip, .jsonl, .json, or .txt)"
                    .into(),
            ));
        }
    };
    let file = File::open(path)?;
    if !is_zip {
        if meta.len() > max_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: meta.len(),
                limit_bytes: max_bytes,
                reason: "PSC snapshot file exceeds --max-disk budget".into(),
            });
        }
        return stream_psc_jsonl_reader(file, max_bytes, on_entry);
    }

    let mut archive = zip::ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| IntelError::InvalidInput(format!("invalid PSC zip archive: {e}")))?;
    if archive.len() > MAX_PSC_ZIP_ENTRIES {
        return Err(IntelError::InvalidInput(format!(
            "PSC zip archive has {} entries (limit {MAX_PSC_ZIP_ENTRIES})",
            archive.len()
        )));
    }
    let tmp_base = Path::new("psc_check");
    let mut selected: Option<usize> = None;
    let mut data_count = 0usize;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| IntelError::InvalidInput(format!("invalid PSC zip header: {e}")))?;
        let name = entry.name();
        safe_archive_join(tmp_base, name)?;
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(IntelError::InvalidInput(format!(
                    "PSC zip archive contains symlink entry '{name}'"
                )));
            }
        }
        if entry.is_dir() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".txt") || lower.ends_with(".jsonl") || lower.ends_with(".json") {
            if entry.size() > max_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: entry.size(),
                    limit_bytes: max_bytes,
                    reason: "PSC zip member exceeds --max-disk budget".into(),
                });
            }
            data_count += 1;
            selected = Some(i);
        }
    }
    if data_count != 1 {
        return Err(IntelError::InvalidInput(format!(
            "expected exactly 1 JSON-lines member in PSC zip archive (found {data_count})"
        )));
    }
    let idx = selected.unwrap();
    let entry = archive
        .by_index(idx)
        .map_err(|e| IntelError::InvalidInput(format!("failed opening PSC zip member: {e}")))?;
    stream_psc_jsonl_reader(entry, max_bytes, on_entry)
}

/// Canonical SHA-256 of parsed PSC entries — invariant to file packaging, whitespace, and row order.
pub fn canonical_psc_entries_digest(entries: &[ChPscEntry]) -> String {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for e in entries {
        keys.insert(e.record_key.as_str());
    }
    let mut h = Sha256::new();
    for k in keys {
        h.update(k.as_bytes());
        h.update(b"\x1e");
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_individual_rle_super_secure_and_statement_psc_records() {
        let ind = r#"{"company_number":"445790","data":{"kind":"individual-person-with-significant-control","name_elements":{"title":"Ms","forename":"Jane","surname":"Example"},"natures_of_control":["ownership-of-shares-50-to-75-percent","right-to-appoint-and-remove-directors"],"notified_on":"2020-01-15","date_of_birth":{"year":1982,"month":7},"nationality":"British"}}"#;
        let rle = r#"{"company_number":"00445790","data":{"kind":"corporate-entity-person-with-significant-control","name":"ACME HOLDINGS LTD","natures_of_control":["ownership-of-shares-75-to-hundred-percent"],"notified_on":"2019-06-01","ceased_on":"2024-03-10","identification":{"country_registered":"United Kingdom","registration_number":"08765432","legal_form":"Private Limited Company"}}}"#;
        let sup = r#"{"company_number":"00445790","data":{"kind":"super-secure-person-with-significant-control"}}"#;
        let stmt = r#"{"company_number":"00445790","data":{"kind":"psc-statement","statement":"no-individual-or-entity-with-signficant-control"}}"#;

        let e1 = parse_psc_json_line(ind, 1).unwrap().unwrap();
        assert_eq!(e1.company_number, "00445790");
        assert_eq!(e1.name, "Ms Jane Example");
        assert_eq!(e1.dob_year_month.as_deref(), Some("1982-07"));
        assert!(e1.is_active);
        assert_eq!(
            humanize_control_code(&e1.natures_of_control[0]),
            "50–75% shares"
        );

        let e2 = parse_psc_json_line(rle, 2).unwrap().unwrap();
        assert!(!e2.is_active);
        assert_eq!(e2.rle_reg_number.as_deref(), Some("08765432"));

        let e3 = parse_psc_json_line(sup, 3).unwrap().unwrap();
        assert!(e3.name.contains("suppressed"));

        let e4 = parse_psc_json_line(stmt, 4).unwrap().unwrap();
        assert!(e4.statement.is_some());
    }
}
