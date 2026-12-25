use crate::error::{IntelError, Result};
use crate::normalize::{normalize_country, normalize_name_exact, normalize_name_for_retrieval};
use crate::security::safe_archive_join;
use crate::sources::SourceDescriptor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

pub const SOURCE_ID: &str = "sanctions";
pub const DATASET_OFAC: &str = "sanctions-ofac";
pub const DATASET_EU: &str = "sanctions-eu";
pub const DATASET_UK: &str = "sanctions-uk";
pub const DATASET_UN: &str = "sanctions-un";

pub const MAX_SANCTIONS_FILE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_SANCTIONS_ZIP_ENTRIES: usize = 64;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_TEXT_BYTES: usize = 512 * 1024;

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "Offline Official Sanctions Lists (OFAC / EU / UK FCDO / UN)",
        docs_url: "https://sanctionssearch.ofac.treas.gov/",
        verified_date: "2026-12-25",
        auth_required: false,
        prerequisites: "Optional local official list imports (`intel datasets update sanctions-ofac|sanctions-eu|sanctions-uk|sanctions-un --from <file.xml|csv|zip>`).",
        supported_identifiers: &["name", "alias", "sanctions_ref"],
        supported_fields: &[
            "sanctions_status",
            "sanctions_matches",
            "sanctions_lists_checked",
        ],
        quota_scope: "0 API calls (100% offline local SQLite index)",
        reuse_note: "Public government sanctions lists (US OFAC public domain, EU FSF, UK OGL v3.0, UN SC). Name matches require human compliance review — never automated adverse determinations or global clearance claims.",
        default_ttl_secs: 24 * 3600,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SanctionsListKind {
    Ofac,
    Eu,
    Uk,
    Un,
}

impl SanctionsListKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ofac" | "ofac-sdn" | "sanctions-ofac" => Ok(Self::Ofac),
            "eu" | "eu-fsf" | "sanctions-eu" => Ok(Self::Eu),
            "uk" | "uk-fcdo" | "fcdo" | "ofsi" | "sanctions-uk" => Ok(Self::Uk),
            "un" | "un-consolidated" | "sanctions-un" => Ok(Self::Un),
            other => Err(IntelError::InvalidInput(format!(
                "unknown sanctions list '{other}' (expected ofac, eu, uk, or un)"
            ))),
        }
    }

    pub fn dataset_id(self) -> &'static str {
        match self {
            Self::Ofac => DATASET_OFAC,
            Self::Eu => DATASET_EU,
            Self::Uk => DATASET_UK,
            Self::Un => DATASET_UN,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ofac => "US OFAC SDN",
            Self::Eu => "EU Financial Sanctions (FSF)",
            Self::Uk => "UK FCDO Sanctions List",
            Self::Un => "UN Security Council Consolidated",
        }
    }

    pub fn official_url(self) -> &'static str {
        match self {
            Self::Ofac => "https://www.treasury.gov/ofac/downloads/sdn.csv",
            Self::Eu => {
                "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions"
            }
            Self::Uk => "https://www.gov.uk/government/publications/the-uk-sanctions-list",
            Self::Un => "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
        }
    }

    pub fn license(self) -> &'static str {
        match self {
            Self::Ofac => "Public Domain (US Department of the Treasury)",
            Self::Eu => "European Commission Reuse Policy (official FSF data)",
            Self::Uk => "Open Government Licence v3.0 (UK FCDO)",
            Self::Un => "United Nations Official Public Record",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionsEntry {
    pub entry_id: String,
    pub list_kind: String,
    pub entity_type: String, // "entity" | "individual" | "vessel" | "aircraft" | "unknown"
    pub primary_name: String,
    pub aliases: Vec<String>,
    pub programs: Vec<String>,
    pub countries: Vec<String>,
    pub remarks: Option<String>,
    pub listed_on: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionsParsedSnapshot {
    pub list_kind: SanctionsListKind,
    pub raw_sha256: String,
    pub raw_bytes: u64,
    pub entries: Vec<SanctionsEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionsListCoverage {
    pub dataset_id: String,
    pub list_label: String,
    pub version: Option<String>,
    pub effective_date: Option<String>,
    pub origin_kind: Option<String>,
    pub entry_count: u64,
    pub loaded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionsMatch {
    pub dataset_id: String,
    pub list_label: String,
    pub entry_id: String,
    pub entity_type: String,
    pub primary_name: String,
    pub matched_name: String,
    pub is_alias: bool,
    pub match_kind: String, // "exact" | "exact_core_name" | "fuzzy_high"
    pub score: f64,
    pub country_hint_match: Option<bool>,
    pub programs: Vec<String>,
    pub countries: Vec<String>,
    pub listed_on: Option<String>,
    pub remarks: Option<String>,
    pub dataset_version: String,
    pub effective_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanctionsScreenResult {
    pub query_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_country: Option<String>,
    /// One of: `possible_exact_match`, `possible_fuzzy_match`, `no_match_in_loaded_lists`, `incomplete_lists_missing`.
    pub status: String,
    pub lists_checked: Vec<SanctionsListCoverage>,
    pub lists_missing: Vec<String>,
    pub matches: Vec<SanctionsMatch>,
    pub disclaimer: String,
}

pub fn normalize_entity_type(raw: &str) -> &'static str {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("indiv") || lower.contains("person") || lower.contains("human") {
        "individual"
    } else if lower.contains("vessel") || lower.contains("ship") {
        "vessel"
    } else if lower.contains("aircraft") || lower.contains("plane") {
        "aircraft"
    } else if lower.contains("entit")
        || lower.contains("org")
        || lower.contains("corp")
        || lower.contains("enterprise")
        || lower == "-0-"
        || lower.is_empty()
    {
        "entity"
    } else {
        "unknown"
    }
}

fn clean_ofac_field(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t == "-0-" {
        None
    } else {
        Some(t.to_string())
    }
}

fn dedup_non_empty(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in items {
        let t = raw.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

pub fn canonical_sanctions_digest(entries: &[SanctionsEntry]) -> String {
    let mut keys: Vec<String> = entries
        .iter()
        .map(|e| {
            let mut aliases = e.aliases.clone();
            aliases.sort_unstable();
            aliases.dedup();
            format!(
                "{}\0{}\0{}\0{}\0{}",
                e.list_kind,
                e.entry_id,
                e.entity_type,
                e.primary_name.trim(),
                aliases.join("\x1f")
            )
        })
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let mut h = Sha256::new();
    for k in keys {
        h.update(k.as_bytes());
        h.update(b"\x1e");
    }
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// Bounded zero-dependency XML reader (anti-XXE, depth/size capped, O(n))
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum XmlEvent {
    Start {
        local_name: String,
        attrs: BTreeMap<String, String>,
        self_closing: bool,
    },
    End {
        local_name: String,
    },
    Text(String),
}

fn xml_unescape_bounded(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_end = (i + 16).min(bytes.len());
            if let Some(rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let ent = &s[i + 1..i + 1 + rel];
                let decoded = match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel + 2;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_ns(name: &str) -> String {
    let local = name.rsplit(':').next().unwrap_or(name);
    local.to_ascii_lowercase()
}

fn parse_xml_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let key = strip_ns(&raw[name_start..i]);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let val = xml_unescape_bounded(&raw[val_start..i]);
            map.insert(key, val);
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            map.insert(key, xml_unescape_bounded(&raw[val_start..i]));
        }
    }
    map
}

fn walk_xml_safe<F>(input: &str, mut on_event: F) -> Result<()>
where
    F: FnMut(XmlEvent) -> Result<()>,
{
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut i = 0usize;
    let bytes = text.as_bytes();
    let mut depth = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = text[i..].find('<') else {
            let tail = &text[i..];
            if !tail.trim().is_empty() {
                on_event(XmlEvent::Text(xml_unescape_bounded(tail)))?;
            }
            break;
        };
        if rel_lt > 0 {
            let chunk = &text[i..i + rel_lt];
            if !chunk.trim().is_empty() {
                if chunk.len() > MAX_XML_TEXT_BYTES {
                    return Err(IntelError::InvalidInput(
                        "sanctions XML text node exceeded safety limit".into(),
                    ));
                }
                on_event(XmlEvent::Text(xml_unescape_bounded(chunk)))?;
            }
            i += rel_lt;
        }

        if text[i..].starts_with("<!--") {
            let end = text[i + 4..].find("-->").ok_or_else(|| {
                IntelError::InvalidInput("unterminated XML comment in sanctions file".into())
            })?;
            i += 4 + end + 3;
            continue;
        }
        if text[i..].starts_with("<![CDATA[") {
            let end = text[i + 9..].find("]]>").ok_or_else(|| {
                IntelError::InvalidInput("unterminated CDATA section in sanctions file".into())
            })?;
            let cdata = &text[i + 9..i + 9 + end];
            if cdata.len() > MAX_XML_TEXT_BYTES {
                return Err(IntelError::InvalidInput(
                    "sanctions XML CDATA exceeded safety limit".into(),
                ));
            }
            if !cdata.trim().is_empty() {
                on_event(XmlEvent::Text(cdata.to_string()))?;
            }
            i += 9 + end + 3;
            continue;
        }
        if text[i..].starts_with("<?") {
            let end = text[i + 2..].find("?>").ok_or_else(|| {
                IntelError::InvalidInput("unterminated XML declaration in sanctions file".into())
            })?;
            i += 2 + end + 2;
            continue;
        }
        let upper_prefix: String = text[i..].chars().take(16).collect();
        let upper_prefix = upper_prefix.to_ascii_uppercase();
        if upper_prefix.starts_with("<!DOCTYPE") || upper_prefix.starts_with("<!ENTITY") {
            return Err(IntelError::InvalidInput(
                "sanctions XML rejected: DOCTYPE / ENTITY declarations are disallowed for XXE safety".into(),
            ));
        }
        if text[i..].starts_with("</") {
            let gt = text[i + 2..]
                .find('>')
                .ok_or_else(|| IntelError::InvalidInput("unterminated XML closing tag".into()))?;
            let tag = strip_ns(text[i + 2..i + 2 + gt].trim());
            depth = depth.saturating_sub(1);
            on_event(XmlEvent::End { local_name: tag })?;
            i += 2 + gt + 1;
            continue;
        }

        // Opening or self-closing tag (respect quotes inside attributes).
        let mut j = i + 1;
        let mut in_quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            return Err(IntelError::InvalidInput(
                "unterminated XML start tag".into(),
            ));
        }
        let mut inner = text[i + 1..j].trim();
        let self_closing = if let Some(stripped) = inner.strip_suffix('/') {
            inner = stripped.trim();
            true
        } else {
            false
        };
        let split_pos = inner
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let local_name = strip_ns(&inner[..split_pos]);
        let attrs = if split_pos < inner.len() {
            parse_xml_attrs(&inner[split_pos..])
        } else {
            BTreeMap::new()
        };
        if !self_closing {
            depth += 1;
            if depth > MAX_XML_DEPTH {
                return Err(IntelError::InvalidInput(format!(
                    "sanctions XML nesting exceeded limit ({MAX_XML_DEPTH})"
                )));
            }
        }
        on_event(XmlEvent::Start {
            local_name,
            attrs,
            self_closing,
        })?;
        i = j + 1;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Format-specific parsers
// ---------------------------------------------------------------------------

pub fn parse_ofac_csv(bytes: &[u8], alt_bytes: Option<&[u8]>) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut by_id: BTreeMap<String, SanctionsEntry> = BTreeMap::new();

    for (idx, rec_res) in rdr.records().enumerate() {
        let rec = rec_res.map_err(|e| {
            IntelError::InvalidInput(format!("OFAC CSV row {}: invalid CSV ({e})", idx + 1))
        })?;
        let c0 = rec.get(0).unwrap_or("").trim();
        if c0.is_empty() {
            continue;
        }
        // Skip optional header row if present.
        if idx == 0 && (c0.eq_ignore_ascii_case("ent_num") || c0.eq_ignore_ascii_case("id")) {
            continue;
        }
        let name = rec.get(1).unwrap_or("").trim();
        if name.is_empty() || name == "-0-" {
            continue;
        }
        let sdn_type = rec.get(2).unwrap_or("");
        let program_raw = rec.get(3).unwrap_or("");
        let programs = program_raw
            .split([';', ']'])
            .filter_map(|p| {
                clean_ofac_field(p.trim_matches(|c: char| c == '[' || c.is_whitespace()))
            })
            .collect();
        let remarks = rec.get(11).and_then(clean_ofac_field);
        let entry = SanctionsEntry {
            entry_id: c0.to_string(),
            list_kind: "ofac".to_string(),
            entity_type: normalize_entity_type(sdn_type).to_string(),
            primary_name: name.to_string(),
            aliases: Vec::new(),
            programs: dedup_non_empty(programs),
            countries: Vec::new(),
            remarks,
            listed_on: None,
        };
        by_id.insert(entry.entry_id.clone(), entry);
    }

    if let Some(alt_raw) = alt_bytes {
        let alt_text = strip_bom(alt_raw)?;
        let mut ardr = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(alt_text.as_bytes());
        for (idx, rec_res) in ardr.records().enumerate() {
            let rec = rec_res.map_err(|e| {
                IntelError::InvalidInput(format!("OFAC ALT CSV row {}: {e}", idx + 1))
            })?;
            let id = rec.get(0).unwrap_or("").trim();
            if idx == 0 && id.eq_ignore_ascii_case("ent_num") {
                continue;
            }
            if let Some(alias) = rec.get(3).and_then(clean_ofac_field) {
                if let Some(entry) = by_id.get_mut(id) {
                    entry.aliases.push(alias);
                }
            }
        }
    }

    let mut out: Vec<SanctionsEntry> = by_id.into_values().collect();
    for e in &mut out {
        e.aliases = dedup_non_empty(std::mem::take(&mut e.aliases));
    }
    Ok(out)
}

pub fn parse_ofac_xml(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut entries = Vec::new();
    let mut cur: Option<SanctionsEntry> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut aka_first = String::new();
    let mut aka_last = String::new();
    let mut first_name = String::new();
    let mut last_name = String::new();

    walk_xml_safe(&text, |ev| match ev {
        XmlEvent::Start {
            local_name,
            self_closing,
            ..
        } => {
            buf.clear();
            if local_name == "sdnentry" {
                cur = Some(SanctionsEntry {
                    entry_id: String::new(),
                    list_kind: "ofac".to_string(),
                    entity_type: "entity".to_string(),
                    primary_name: String::new(),
                    aliases: Vec::new(),
                    programs: Vec::new(),
                    countries: Vec::new(),
                    remarks: None,
                    listed_on: None,
                });
                first_name.clear();
                last_name.clear();
            } else if local_name == "aka" {
                aka_first.clear();
                aka_last.clear();
            }
            if !self_closing {
                stack.push(local_name);
            }
            Ok(())
        }
        XmlEvent::Text(t) => {
            buf.push_str(&t);
            Ok(())
        }
        XmlEvent::End { local_name } => {
            let val = buf.trim().to_string();
            buf.clear();
            let in_aka = stack.iter().any(|s| s == "aka");
            let in_addr = stack.iter().any(|s| s == "address");
            if let Some(ref mut e) = cur {
                if !val.is_empty() {
                    match local_name.as_str() {
                        "uid" if !in_aka && !in_addr => e.entry_id = val,
                        "firstname" if in_aka => aka_first = val,
                        "lastname" if in_aka => aka_last = val,
                        "firstname" => first_name = val,
                        "lastname" => last_name = val,
                        "sdntype" => e.entity_type = normalize_entity_type(&val).to_string(),
                        "program" => e.programs.push(val),
                        "country" if in_addr => {
                            e.countries.push(normalize_country(&val).unwrap_or(val));
                        }
                        "remarks" => e.remarks = Some(val),
                        _ => {}
                    }
                }
                if local_name == "aka" {
                    let full = join_name_parts(&[&aka_first, &aka_last]);
                    if !full.is_empty() {
                        e.aliases.push(full);
                    }
                }
            }
            if local_name == "sdnentry" {
                if let Some(mut e) = cur.take() {
                    let primary = join_name_parts(&[&first_name, &last_name]);
                    if !primary.is_empty() && !e.entry_id.is_empty() {
                        e.primary_name = primary;
                        e.aliases = dedup_non_empty(e.aliases);
                        e.programs = dedup_non_empty(e.programs);
                        e.countries = dedup_non_empty(e.countries);
                        entries.push(e);
                    }
                }
            }
            stack.pop();
            Ok(())
        }
    })?;
    Ok(entries)
}

pub fn parse_eu_fsf_xml(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut entries = Vec::new();
    let mut cur: Option<SanctionsEntry> = None;

    walk_xml_safe(&text, |ev| match ev {
        XmlEvent::Start {
            local_name, attrs, ..
        } => {
            match local_name.as_str() {
                "sanctionentity" => {
                    let id = attrs
                        .get("eureferencenumber")
                        .or_else(|| attrs.get("logicalid"))
                        .cloned()
                        .unwrap_or_default();
                    cur = Some(SanctionsEntry {
                        entry_id: id,
                        list_kind: "eu".to_string(),
                        entity_type: "entity".to_string(),
                        primary_name: String::new(),
                        aliases: Vec::new(),
                        programs: Vec::new(),
                        countries: Vec::new(),
                        remarks: None,
                        listed_on: None,
                    });
                }
                "subjecttype" => {
                    if let (Some(e), Some(code)) = (cur.as_mut(), attrs.get("code")) {
                        e.entity_type = if code.eq_ignore_ascii_case("person") {
                            "individual".to_string()
                        } else {
                            normalize_entity_type(code).to_string()
                        };
                    }
                }
                "namealias" => {
                    if let Some(e) = cur.as_mut() {
                        let whole = attrs
                            .get("wholename")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                join_name_parts(&[
                                    attrs.get("firstname").map(String::as_str).unwrap_or(""),
                                    attrs.get("middlename").map(String::as_str).unwrap_or(""),
                                    attrs.get("lastname").map(String::as_str).unwrap_or(""),
                                ])
                            });
                        if !whole.is_empty() {
                            if e.primary_name.is_empty() {
                                e.primary_name = whole;
                            } else {
                                e.aliases.push(whole);
                            }
                        }
                    }
                }
                "regulation" => {
                    if let Some(e) = cur.as_mut() {
                        if let Some(num) = attrs.get("numbertitle") {
                            e.programs.push(num.clone());
                        }
                        if e.listed_on.is_none() {
                            e.listed_on = attrs.get("publicationdate").cloned();
                        }
                    }
                }
                "address" | "citizenship" => {
                    if let Some(e) = cur.as_mut() {
                        if let Some(cc) = attrs
                            .get("countryiso2code")
                            .or_else(|| attrs.get("countrydescription"))
                        {
                            if !cc.trim().is_empty() && cc.trim() != "00" {
                                e.countries
                                    .push(normalize_country(cc).unwrap_or_else(|| cc.clone()));
                            }
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
        XmlEvent::End { local_name } => {
            if local_name == "sanctionentity" {
                if let Some(mut e) = cur.take() {
                    if !e.entry_id.is_empty() && !e.primary_name.is_empty() {
                        e.aliases = dedup_non_empty(e.aliases);
                        e.programs = dedup_non_empty(e.programs);
                        e.countries = dedup_non_empty(e.countries);
                        entries.push(e);
                    }
                }
            }
            Ok(())
        }
        XmlEvent::Text(_) => Ok(()),
    })?;
    Ok(entries)
}

pub fn parse_eu_fsf_csv(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let first_line = text.lines().next().unwrap_or("");
    let delim = if first_line.matches(';').count() >= first_line.matches(',').count() {
        b';'
    } else {
        b','
    };
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delim)
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| IntelError::InvalidInput(format!("EU FSF CSV header error: {e}")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let find_col = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let c_id = find_col(&[
        "entity_eureferencenumber",
        "entity_eu_referencenumber",
        "eu_referencenumber",
        "entity_logicalid",
        "logicalid",
    ])
    .ok_or_else(|| {
        IntelError::InvalidInput("EU FSF CSV missing reference/logical ID column".into())
    })?;
    let c_name = find_col(&["naal_wholename", "fullname", "wholename"]);
    let c_first = find_col(&["naal_firstname", "firstname"]);
    let c_last = find_col(&["naal_lastname", "lastname"]);
    let c_type = find_col(&["entity_subjecttype", "subjecttype"]);
    let c_reg = find_col(&[
        "entity_regulation_numbertitle",
        "reg_numbertitle",
        "regulation_type",
    ]);
    let c_date = find_col(&[
        "entity_regulation_publicationdate",
        "entity_publicationdate",
    ]);
    let c_country = find_col(&["addr_countryiso2code", "address_country", "citizenship"]);

    let mut by_id: BTreeMap<String, SanctionsEntry> = BTreeMap::new();
    for (idx, rec_res) in rdr.records().enumerate() {
        let rec = rec_res
            .map_err(|e| IntelError::InvalidInput(format!("EU FSF CSV row {}: {e}", idx + 2)))?;
        let id = rec.get(c_id).unwrap_or("").trim();
        if id.is_empty() {
            continue;
        }
        let name = c_name
            .and_then(|c| rec.get(c))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                join_name_parts(&[
                    c_first.and_then(|c| rec.get(c)).unwrap_or(""),
                    c_last.and_then(|c| rec.get(c)).unwrap_or(""),
                ])
            });
        let entry = by_id
            .entry(id.to_string())
            .or_insert_with(|| SanctionsEntry {
                entry_id: id.to_string(),
                list_kind: "eu".to_string(),
                entity_type: c_type
                    .and_then(|c| rec.get(c))
                    .map(normalize_entity_type)
                    .unwrap_or("entity")
                    .to_string(),
                primary_name: String::new(),
                aliases: Vec::new(),
                programs: Vec::new(),
                countries: Vec::new(),
                remarks: None,
                listed_on: c_date
                    .and_then(|c| rec.get(c))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
        if !name.is_empty() {
            if entry.primary_name.is_empty() {
                entry.primary_name = name;
            } else if entry.primary_name != name {
                entry.aliases.push(name);
            }
        }
        if let Some(reg) = c_reg
            .and_then(|c| rec.get(c))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry.programs.push(reg.to_string());
        }
        if let Some(cc) = c_country
            .and_then(|c| rec.get(c))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry
                .countries
                .push(normalize_country(cc).unwrap_or_else(|| cc.to_string()));
        }
    }
    let mut out = Vec::new();
    for mut e in by_id.into_values() {
        if !e.primary_name.is_empty() {
            e.aliases = dedup_non_empty(e.aliases);
            e.programs = dedup_non_empty(e.programs);
            e.countries = dedup_non_empty(e.countries);
            out.push(e);
        }
    }
    Ok(out)
}

pub fn parse_uk_fcdo_xml(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut entries = Vec::new();
    let mut cur: Option<SanctionsEntry> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut name_parts: [String; 6] = Default::default();
    let mut name_type = String::new();

    walk_xml_safe(&text, |ev| match ev {
        XmlEvent::Start {
            local_name,
            self_closing,
            ..
        } => {
            buf.clear();
            if local_name == "designation" {
                cur = Some(SanctionsEntry {
                    entry_id: String::new(),
                    list_kind: "uk".to_string(),
                    entity_type: "entity".to_string(),
                    primary_name: String::new(),
                    aliases: Vec::new(),
                    programs: Vec::new(),
                    countries: Vec::new(),
                    remarks: None,
                    listed_on: None,
                });
            } else if local_name == "name" {
                name_parts = Default::default();
                name_type.clear();
            }
            if !self_closing {
                stack.push(local_name);
            }
            Ok(())
        }
        XmlEvent::Text(t) => {
            buf.push_str(&t);
            Ok(())
        }
        XmlEvent::End { local_name } => {
            let val = buf.trim().to_string();
            buf.clear();
            if let Some(ref mut e) = cur {
                if !val.is_empty() {
                    match local_name.as_str() {
                        "uniqueid" => e.entry_id = val,
                        "individualentityship" => {
                            e.entity_type = normalize_entity_type(&val).to_string()
                        }
                        "regimename" | "sanctionsimposed" => e.programs.push(val),
                        "lastupdated" | "datedesignated" if e.listed_on.is_none() => {
                            e.listed_on = Some(val)
                        }
                        "otherinformation" => e.remarks = Some(val),
                        "country" => e.countries.push(normalize_country(&val).unwrap_or(val)),
                        "name1" => name_parts[0] = val,
                        "name2" => name_parts[1] = val,
                        "name3" => name_parts[2] = val,
                        "name4" => name_parts[3] = val,
                        "name5" => name_parts[4] = val,
                        "name6" => name_parts[5] = val,
                        "nametype" => name_type = val,
                        _ => {}
                    }
                }
                if local_name == "name" {
                    let full = join_name_parts(&[
                        &name_parts[0],
                        &name_parts[1],
                        &name_parts[2],
                        &name_parts[3],
                        &name_parts[4],
                        &name_parts[5],
                    ]);
                    if !full.is_empty() {
                        let is_primary = name_type.to_ascii_lowercase().contains("primary")
                            || e.primary_name.is_empty();
                        if is_primary && name_type.to_ascii_lowercase().contains("primary") {
                            if !e.primary_name.is_empty() && e.primary_name != full {
                                let old = std::mem::replace(&mut e.primary_name, full);
                                e.aliases.push(old);
                            } else {
                                e.primary_name = full;
                            }
                        } else if e.primary_name.is_empty() {
                            e.primary_name = full;
                        } else {
                            e.aliases.push(full);
                        }
                    }
                }
            }
            if local_name == "designation" {
                if let Some(mut e) = cur.take() {
                    if !e.entry_id.is_empty() && !e.primary_name.is_empty() {
                        e.aliases = dedup_non_empty(e.aliases);
                        e.programs = dedup_non_empty(e.programs);
                        e.countries = dedup_non_empty(e.countries);
                        entries.push(e);
                    }
                }
            }
            stack.pop();
            Ok(())
        }
    })?;
    Ok(entries)
}

pub fn parse_uk_fcdo_csv(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| IntelError::InvalidInput(format!("UK FCDO CSV header error: {e}")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let find_col = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let c_id = find_col(&["unique id", "uniqueid"])
        .ok_or_else(|| IntelError::InvalidInput("UK FCDO CSV missing 'Unique ID' column".into()))?;
    let c_type = find_col(&[
        "individual, entity or ship",
        "group type",
        "individualentityship",
    ]);
    let c_regime = find_col(&["regime name", "regime", "sanctions imposed"]);
    let c_date = find_col(&["last updated", "date designated"]);
    let c_country = find_col(&["country", "address country"]);
    let c_n: [Option<usize>; 6] = [
        find_col(&["name 1", "name1"]),
        find_col(&["name 2", "name2"]),
        find_col(&["name 3", "name3"]),
        find_col(&["name 4", "name4"]),
        find_col(&["name 5", "name5"]),
        find_col(&["name 6", "name6"]),
    ];
    let c_name_type = find_col(&["name type", "nametype"]);

    let mut by_id: BTreeMap<String, SanctionsEntry> = BTreeMap::new();
    for (idx, rec_res) in rdr.records().enumerate() {
        let rec = rec_res
            .map_err(|e| IntelError::InvalidInput(format!("UK FCDO CSV row {}: {e}", idx + 2)))?;
        let id = rec.get(c_id).unwrap_or("").trim();
        if id.is_empty() {
            continue;
        }
        let parts: Vec<&str> = c_n
            .iter()
            .map(|opt| opt.and_then(|c| rec.get(c)).unwrap_or(""))
            .collect();
        let full = join_name_parts(&parts);
        let nt = c_name_type
            .and_then(|c| rec.get(c))
            .unwrap_or("")
            .to_ascii_lowercase();
        let entry = by_id
            .entry(id.to_string())
            .or_insert_with(|| SanctionsEntry {
                entry_id: id.to_string(),
                list_kind: "uk".to_string(),
                entity_type: c_type
                    .and_then(|c| rec.get(c))
                    .map(normalize_entity_type)
                    .unwrap_or("entity")
                    .to_string(),
                primary_name: String::new(),
                aliases: Vec::new(),
                programs: Vec::new(),
                countries: Vec::new(),
                remarks: None,
                listed_on: c_date
                    .and_then(|c| rec.get(c))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
        if !full.is_empty() {
            if nt.contains("primary") {
                if !entry.primary_name.is_empty() && entry.primary_name != full {
                    let old = std::mem::replace(&mut entry.primary_name, full);
                    entry.aliases.push(old);
                } else {
                    entry.primary_name = full;
                }
            } else if entry.primary_name.is_empty() {
                entry.primary_name = full;
            } else if entry.primary_name != full {
                entry.aliases.push(full);
            }
        }
        if let Some(reg) = c_regime
            .and_then(|c| rec.get(c))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry.programs.push(reg.to_string());
        }
        if let Some(cc) = c_country
            .and_then(|c| rec.get(c))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry
                .countries
                .push(normalize_country(cc).unwrap_or_else(|| cc.to_string()));
        }
    }
    let mut out = Vec::new();
    for mut e in by_id.into_values() {
        if !e.primary_name.is_empty() {
            e.aliases = dedup_non_empty(e.aliases);
            e.programs = dedup_non_empty(e.programs);
            e.countries = dedup_non_empty(e.countries);
            out.push(e);
        }
    }
    Ok(out)
}

pub fn parse_un_xml(bytes: &[u8]) -> Result<Vec<SanctionsEntry>> {
    let text = strip_bom(bytes)?;
    let mut entries = Vec::new();
    let mut cur: Option<SanctionsEntry> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut names: [String; 4] = Default::default();
    let mut ref_num = String::new();
    let mut data_id = String::new();

    walk_xml_safe(&text, |ev| match ev {
        XmlEvent::Start {
            local_name,
            self_closing,
            ..
        } => {
            buf.clear();
            if local_name == "individual" || local_name == "entity" {
                names = Default::default();
                ref_num.clear();
                data_id.clear();
                cur = Some(SanctionsEntry {
                    entry_id: String::new(),
                    list_kind: "un".to_string(),
                    entity_type: if local_name == "individual" {
                        "individual".to_string()
                    } else {
                        "entity".to_string()
                    },
                    primary_name: String::new(),
                    aliases: Vec::new(),
                    programs: Vec::new(),
                    countries: Vec::new(),
                    remarks: None,
                    listed_on: None,
                });
            }
            if !self_closing {
                stack.push(local_name);
            }
            Ok(())
        }
        XmlEvent::Text(t) => {
            buf.push_str(&t);
            Ok(())
        }
        XmlEvent::End { local_name } => {
            let val = buf.trim().to_string();
            buf.clear();
            let in_alias = stack
                .iter()
                .any(|s| s == "individual_alias" || s == "entity_alias");
            if let Some(ref mut e) = cur {
                if !val.is_empty() {
                    match local_name.as_str() {
                        "dataid" => data_id = val,
                        "reference_number" => ref_num = val,
                        "first_name" => names[0] = val,
                        "second_name" => names[1] = val,
                        "third_name" => names[2] = val,
                        "fourth_name" => names[3] = val,
                        "alias_name" if in_alias => e.aliases.push(val),
                        "un_list_type" => e.programs.push(val),
                        "listed_on" => e.listed_on = Some(val),
                        "comments1" => e.remarks = Some(val),
                        "country" => e.countries.push(normalize_country(&val).unwrap_or(val)),
                        _ => {}
                    }
                }
            }
            if local_name == "individual" || local_name == "entity" {
                if let Some(mut e) = cur.take() {
                    let primary = join_name_parts(&[&names[0], &names[1], &names[2], &names[3]]);
                    let id = if !ref_num.is_empty() {
                        ref_num.clone()
                    } else {
                        data_id.clone()
                    };
                    if !id.is_empty() && !primary.is_empty() {
                        e.entry_id = id;
                        e.primary_name = primary;
                        e.aliases = dedup_non_empty(e.aliases);
                        e.programs = dedup_non_empty(e.programs);
                        e.countries = dedup_non_empty(e.countries);
                        entries.push(e);
                    }
                }
            }
            stack.pop();
            Ok(())
        }
    })?;
    Ok(entries)
}

fn strip_bom(bytes: &[u8]) -> Result<String> {
    let slice = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|e| IntelError::InvalidInput(format!("sanctions file is not valid UTF-8: {e}")))
}

fn join_name_parts(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<(Vec<u8>, bool)> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IntelError::InvalidInput(
            "sanctions file path must be a regular non-symlink file".into(),
        ));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_zip = ext == "zip";
    let is_xml = ext == "xml";
    if !is_zip && !is_xml && ext != "csv" {
        return Err(IntelError::InvalidInput(
            "unsupported sanctions file type (expected .xml, .csv, or .zip)".into(),
        ));
    }
    let file = File::open(path)?;
    if !is_zip {
        if meta.len() > max_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: meta.len(),
                limit_bytes: max_bytes,
                reason: "sanctions file exceeds --max-disk budget".into(),
            });
        }
        let mut buf = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
        file.take(max_bytes + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > max_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: buf.len() as u64,
                limit_bytes: max_bytes,
                reason: "sanctions file exceeds --max-disk budget".into(),
            });
        }
        return Ok((buf, is_xml));
    }

    let mut archive = zip::ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(|e| IntelError::InvalidInput(format!("invalid sanctions zip archive: {e}")))?;
    if archive.len() > MAX_SANCTIONS_ZIP_ENTRIES {
        return Err(IntelError::InvalidInput(format!(
            "sanctions zip archive has {} entries (limit {MAX_SANCTIONS_ZIP_ENTRIES})",
            archive.len()
        )));
    }
    let tmp_base = Path::new("sanctions_check");
    let mut selected: Option<(usize, bool)> = None;
    let mut count = 0usize;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| IntelError::InvalidInput(format!("invalid sanctions zip entry: {e}")))?;
        let name = entry.name();
        safe_archive_join(tmp_base, name)?;
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(IntelError::InvalidInput(format!(
                    "sanctions zip archive contains symlink entry '{name}'"
                )));
            }
        }
        if entry.is_dir() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".xml") || lower.ends_with(".csv") {
            if entry.size() > max_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: entry.size(),
                    limit_bytes: max_bytes,
                    reason: "sanctions zip member exceeds --max-disk budget".into(),
                });
            }
            count += 1;
            selected = Some((i, lower.ends_with(".xml")));
        }
    }
    if count != 1 {
        return Err(IntelError::InvalidInput(format!(
            "expected exactly 1 XML or CSV member in sanctions zip archive (found {count})"
        )));
    }
    let (idx, member_is_xml) = selected.unwrap();
    let mut entry = archive.by_index(idx).map_err(|e| {
        IntelError::InvalidInput(format!("failed opening sanctions zip member: {e}"))
    })?;
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: buf.len() as u64,
            limit_bytes: max_bytes,
            reason: "sanctions zip member exceeds --max-disk budget".into(),
        });
    }
    Ok((buf, member_is_xml))
}

pub fn load_sanctions_snapshot(
    list_kind: SanctionsListKind,
    path: &Path,
    alt_path: Option<&Path>,
    max_bytes: u64,
) -> Result<SanctionsParsedSnapshot> {
    let cap = max_bytes.min(MAX_SANCTIONS_FILE_BYTES);
    let (bytes, is_xml) = read_bounded_file(path, cap)?;
    let alt_bytes = match alt_path {
        Some(ap) if list_kind == SanctionsListKind::Ofac => {
            let (ab, alt_is_xml) = read_bounded_file(ap, cap)?;
            if alt_is_xml {
                return Err(IntelError::InvalidInput(
                    "OFAC --alt file must be a CSV file (ALT.CSV)".into(),
                ));
            }
            Some(ab)
        }
        Some(_) => {
            return Err(IntelError::InvalidInput(
                "--alt is only supported for US OFAC CSV imports".into(),
            ));
        }
        None => None,
    };

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    if let Some(ref ab) = alt_bytes {
        hasher.update(b"\0ALT\0");
        hasher.update(ab);
    }
    let raw_sha256 = hex::encode(hasher.finalize());
    let raw_bytes = bytes.len() as u64 + alt_bytes.as_ref().map(|b| b.len() as u64).unwrap_or(0);

    let entries = match (list_kind, is_xml) {
        (SanctionsListKind::Ofac, false) => parse_ofac_csv(&bytes, alt_bytes.as_deref())?,
        (SanctionsListKind::Ofac, true) => parse_ofac_xml(&bytes)?,
        (SanctionsListKind::Eu, true) => parse_eu_fsf_xml(&bytes)?,
        (SanctionsListKind::Eu, false) => parse_eu_fsf_csv(&bytes)?,
        (SanctionsListKind::Uk, true) => parse_uk_fcdo_xml(&bytes)?,
        (SanctionsListKind::Uk, false) => parse_uk_fcdo_csv(&bytes)?,
        (SanctionsListKind::Un, true) => parse_un_xml(&bytes)?,
        (SanctionsListKind::Un, false) => {
            return Err(IntelError::InvalidInput(
                "UN Security Council consolidated list must be XML".into(),
            ));
        }
    };

    if entries.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{} sanctions snapshot contained 0 valid entries",
            list_kind.label()
        )));
    }

    Ok(SanctionsParsedSnapshot {
        list_kind,
        raw_sha256,
        raw_bytes,
        entries,
    })
}

// ---------------------------------------------------------------------------
// Conservative matching helpers (never claims clearance on missing lists!)
// ---------------------------------------------------------------------------

pub fn dice_bigram_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    if ca.len() < 2 || cb.len() < 2 {
        return 0.0;
    }
    let mut map_a: BTreeMap<(char, char), usize> = BTreeMap::new();
    for w in ca.windows(2) {
        *map_a.entry((w[0], w[1])).or_insert(0) += 1;
    }
    let mut overlap = 0usize;
    for w in cb.windows(2) {
        if let Some(cnt) = map_a.get_mut(&(w[0], w[1])) {
            if *cnt > 0 {
                *cnt -= 1;
                overlap += 1;
            }
        }
    }
    (2.0 * overlap as f64) / ((ca.len() - 1 + cb.len() - 1) as f64)
}

/// Score a query company/person name against one sanctions candidate name/alias.
/// Returns `Some((match_kind, score))` when strong enough for human review.
pub fn score_sanctions_name_match(
    query_name: &str,
    candidate_name: &str,
) -> Option<(&'static str, f64)> {
    let q_exact = normalize_name_exact(query_name);
    let c_exact = normalize_name_exact(candidate_name);
    if q_exact.is_empty() || c_exact.is_empty() {
        return None;
    }
    if q_exact == c_exact {
        return Some(("exact", 1.0));
    }
    let q_core = normalize_name_for_retrieval(query_name);
    let c_core = normalize_name_for_retrieval(candidate_name);
    if !q_core.is_empty() && q_core.len() >= 4 && q_core == c_core {
        return Some(("exact_core_name", 0.96));
    }
    if q_core.len() < 5 || c_core.len() < 5 {
        return None;
    }
    let dice = dice_bigram_similarity(&q_core, &c_core);
    let q_tokens: BTreeSet<&str> = q_core.split_whitespace().collect();
    let c_tokens: BTreeSet<&str> = c_core.split_whitespace().collect();
    let inter = q_tokens.intersection(&c_tokens).count() as f64;
    let union = q_tokens.union(&c_tokens).count() as f64;
    let jaccard = if union == 0.0 { 0.0 } else { inter / union };
    let score = (0.55 * dice + 0.45 * jaccard).min(0.95);
    if dice >= 0.88 || (dice >= 0.80 && jaccard >= 0.67) || score >= 0.85 {
        Some(("fuzzy_high", (score * 1000.0).round() / 1000.0))
    } else {
        None
    }
}

pub fn sanctions_disclaimer() -> String {
    "Local snapshot screening aid only — NOT legal advice, PEP/adverse-media screening, or global sanctions clearance. Any exact or fuzzy name match requires human compliance review; absence of a match applies ONLY to the loaded snapshots listed above.".to_string()
}

pub fn render_sanctions_human(r: &SanctionsScreenResult) -> String {
    let mut out = format!(
        "Sanctions screen: '{}'{} -> {}\n",
        r.query_name,
        r.query_country
            .as_deref()
            .map(|c| format!(" ({c})"))
            .unwrap_or_default(),
        r.status.to_ascii_uppercase()
    );
    let loaded: Vec<String> = r
        .lists_checked
        .iter()
        .filter(|l| l.loaded)
        .map(|l| {
            format!(
                "{} ({} entries, eff={})",
                l.list_label,
                l.entry_count,
                l.effective_date.as_deref().unwrap_or("unknown")
            )
        })
        .collect();
    if !loaded.is_empty() {
        out.push_str(&format!("  checked : {}\n", loaded.join("; ")));
    }
    if !r.lists_missing.is_empty() {
        out.push_str(&format!("  missing : {}\n", r.lists_missing.join(", ")));
    }
    for m in &r.matches {
        out.push_str(&format!(
            "  MATCH [{} {:.2}] {} #{} ({}) '{}' via '{}'{}\n",
            m.match_kind,
            m.score,
            m.list_label,
            m.entry_id,
            m.entity_type,
            m.primary_name,
            m.matched_name,
            if m.is_alias { " [alias]" } else { "" }
        ));
    }
    out.push_str(&format!("  note    : {}\n", r.disclaimer));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ofac_csv_alt_and_rejects_xxe() {
        let sdn = "1001,\"ACME SANCTIONED TRADING LTD\",\"-0- \",\"TESTPROG\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"-0-\",\"Synthetic remark\"\n";
        let alt = "1001,2001,\"a.k.a.\",\"ACME GLOBAL EXPORT\",\"-0-\"\n";
        let rows = parse_ofac_csv(sdn.as_bytes(), Some(alt.as_bytes())).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].aliases, vec!["ACME GLOBAL EXPORT"]);
        assert_eq!(rows[0].entity_type, "entity");
        assert!(
            score_sanctions_name_match("Acme Global Export LLC", &rows[0].aliases[0]).is_some()
        );

        let xxe = b"<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><sdnList/>";
        assert!(parse_ofac_xml(xxe).is_err());
    }

    #[test]
    fn parses_eu_uk_and_un_xml_formats() {
        let eu = br#"<export><sanctionEntity euReferenceNumber="EU.123.45" logicalId="99"><subjectType code="enterprise"/><regulation numberTitle="Reg 2024/1" publicationDate="2024-01-10"/><nameAlias wholeName="Synthetix Energy SA"/><nameAlias wholeName="Synth Energy"/><address countryIso2Code="FR"/></sanctionEntity></export>"#;
        let eu_rows = parse_eu_fsf_xml(eu).unwrap();
        assert_eq!(eu_rows.len(), 1);
        assert_eq!(eu_rows[0].primary_name, "Synthetix Energy SA");
        assert_eq!(eu_rows[0].aliases, vec!["Synth Energy"]);

        let uk = br#"<Designations><Designation><UniqueID>RUS0001</UniqueID><IndividualEntityShip>Entity</IndividualEntityShip><RegimeName>Test Regime</RegimeName><Names><Name><Name6>Northern Freight Co</Name6><NameType>Primary Name</NameType></Name><Name><Name6>N Freight</Name6><NameType>AKA</NameType></Name></Names></Designation></Designations>"#;
        let uk_rows = parse_uk_fcdo_xml(uk).unwrap();
        assert_eq!(uk_rows.len(), 1);
        assert_eq!(uk_rows[0].entry_id, "RUS0001");
        assert_eq!(uk_rows[0].primary_name, "Northern Freight Co");

        let un = br#"<CONSOLIDATED_LIST><ENTITIES><ENTITY><DATAID>55</DATAID><REFERENCE_NUMBER>QDe.099</REFERENCE_NUMBER><FIRST_NAME>Test Shell Corp</FIRST_NAME><UN_LIST_TYPE>Sample</UN_LIST_TYPE><ENTITY_ALIAS><ALIAS_NAME>TS Corp</ALIAS_NAME></ENTITY_ALIAS></ENTITY></ENTITIES></CONSOLIDATED_LIST>"#;
        let un_rows = parse_un_xml(un).unwrap();
        assert_eq!(un_rows.len(), 1);
        assert_eq!(un_rows[0].entry_id, "QDe.099");
        assert_eq!(un_rows[0].aliases, vec!["TS Corp"]);
    }
}
