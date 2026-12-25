use crate::config::DEFAULT_LEGAL_TTL_SECS;
use crate::error::{IntelError, Result};
use crate::model::{Freshness, RetrievalMode};
use crate::normalize::normalize_country;
use crate::scheduler::{FetchSpec, Scheduler};
use crate::sources::{SourceDescriptor, url_encode};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub const SOURCE_ID: &str = "eu-vies";
pub const DEFAULT_BASE: &str = "https://ec.europa.eu/taxation_customs/vies/rest-api";

/// Supported EU VIES member-state prefixes (27 EU states using `EL` for Greece + `XI` Northern Ireland).
pub const VIES_MEMBER_STATES: &[&str] = &[
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR", "HU", "IE", "IT",
    "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "XI",
];

static VAT_PATTERNS: LazyLock<BTreeMap<&'static str, Regex>> = LazyLock::new(|| {
    let defs: &[(&str, &str)] = &[
        ("AT", r"^U\d{8}$"),
        ("BE", r"^[01]\d{9}$"),
        ("BG", r"^\d{9,10}$"),
        ("CY", r"^\d{8}[A-Z]$"),
        ("CZ", r"^\d{8,10}$"),
        ("DE", r"^\d{9}$"),
        ("DK", r"^\d{8}$"),
        ("EE", r"^\d{9}$"),
        ("EL", r"^\d{9}$"),
        ("ES", r"^[A-Z0-9]\d{7}[A-Z0-9]$"),
        ("FI", r"^\d{8}$"),
        ("FR", r"^[A-HJ-NP-Z0-9]{2}\d{9}$"),
        ("HR", r"^\d{11}$"),
        ("HU", r"^\d{8}$"),
        ("IE", r"^(\d{7}[A-Z]{1,2}|\d[A-Z+*]\d{5}[A-Z])$"),
        ("IT", r"^\d{11}$"),
        ("LT", r"^(\d{9}|\d{12})$"),
        ("LU", r"^\d{8}$"),
        ("LV", r"^\d{11}$"),
        ("MT", r"^\d{8}$"),
        ("NL", r"^\d{9}B\d{2}$"),
        ("PL", r"^\d{10}$"),
        ("PT", r"^\d{9}$"),
        ("RO", r"^\d{2,10}$"),
        ("SE", r"^\d{12}$"),
        ("SI", r"^\d{8}$"),
        ("SK", r"^\d{10}$"),
        ("XI", r"^(\d{9}|\d{12}|GD\d{3}|HA\d{3})$"),
    ];
    defs.iter()
        .map(|(cc, pat)| (*cc, Regex::new(pat).expect("valid VAT regex")))
        .collect()
});

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "EU VIES VAT Validation REST API",
        docs_url: "https://ec.europa.eu/taxation_customs/vies/",
        verified_date: "2026-12-25",
        auth_required: false,
        prerequisites: "EU/XI VAT number (zero API key). Honors --offline and --replay; national database outages report unavailable rather than invalid.",
        supported_identifiers: &["eu_vat"],
        supported_fields: &[
            "vat_number",
            "vat_valid",
            "vat_legal_name",
            "vat_address",
            "vat_request_identifier",
        ],
        quota_scope: "European Commission VIES shared service (paced conservatively at 1 req/s; member states enforce per-MS concurrency caps)",
        reuse_note: "Official European Commission public VAT validation service. Some member states (e.g. Germany) withhold name/address as '---'.",
        default_ttl_secs: DEFAULT_LEGAL_TTL_SECS,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedVat {
    /// VIES country code (`EL` for Greece, `XI` for Northern Ireland).
    pub country_code: String,
    /// Normalized VAT body without the leading 2-letter country prefix.
    pub number: String,
    /// Full canonical VAT ID (`country_code + number`).
    pub full: String,
}

/// Normalize and locally validate an EU/XI VAT number (zero network calls).
/// Accepts optional spaces, dots, hyphens, and optional `country_hint` (normalizing `GR` -> `EL`).
pub fn normalize_eu_vat(
    raw: &str,
    country_hint: Option<&str>,
) -> std::result::Result<NormalizedVat, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '.' | '-' | '/'))
        .collect::<String>()
        .to_ascii_uppercase();

    if cleaned.len() < 4
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'*')
    {
        return Err(format!("'{raw}' is not a valid EU VAT format"));
    }

    let hint_cc = match country_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => {
            let norm = normalize_country(h).unwrap_or_else(|| h.to_ascii_uppercase());
            Some(if norm == "GR" { "EL".to_string() } else { norm })
        }
        None => None,
    };

    let (prefix_cc, number) = {
        let first2 = &cleaned[..2];
        if first2.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mapped = if first2 == "GR" { "EL" } else { first2 };
            if VIES_MEMBER_STATES.contains(&mapped) {
                (Some(mapped.to_string()), cleaned[2..].to_string())
            } else if hint_cc.is_none() {
                return Err(format!(
                    "'{first2}' is not a supported EU VIES member state prefix (use EL for Greece, XI for Northern Ireland)"
                ));
            } else {
                (None, cleaned.clone())
            }
        } else {
            (None, cleaned.clone())
        }
    };

    let cc = match (prefix_cc, hint_cc) {
        (Some(p), Some(h)) if p != h => {
            return Err(format!("VAT prefix '{p}' conflicts with --country '{h}'"));
        }
        (Some(p), _) => p,
        (None, Some(h)) => h,
        (None, None) => {
            return Err(format!(
                "VAT number '{raw}' is missing its 2-letter EU country prefix and no --country hint was supplied"
            ));
        }
    };

    if !VIES_MEMBER_STATES.contains(&cc.as_str()) {
        return Err(format!(
            "country '{cc}' is not covered by EU VIES (EU-27 + XI only)"
        ));
    }

    let Some(re) = VAT_PATTERNS.get(cc.as_str()) else {
        return Err(format!("unsupported VIES member state '{cc}'"));
    };
    if !re.is_match(&number) {
        return Err(format!(
            "VAT number '{cc}{number}' does not match expected {cc} format"
        ));
    }

    Ok(NormalizedVat {
        full: format!("{cc}{number}"),
        country_code: cc,
        number,
    })
}

/// Disposition returned by `check_eu_vat`. Never confuses member-state outages with invalid numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VatStatus {
    Valid,
    Invalid,
    Unavailable,
    InvalidInput,
    Deferred,
}

impl VatStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
            Self::InvalidInput => "invalid_input",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VatCheckResult {
    pub input_vat: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_vat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vat_number: Option<String>,
    pub status: VatStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub details_withheld_by_member_state: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_identifier: Option<String>,
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_mode: Option<RetrievalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<Freshness>,
    pub detail: String,
}

fn clean_vies_text(raw: Option<&str>) -> (Option<String>, bool) {
    let Some(s) = raw else {
        return (None, false);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return (None, false);
    }
    if trimmed == "---" || trimmed == "--" || trimmed == "-" {
        return (None, true);
    }
    (
        Some(trimmed.replace("\r\n", ", ").replace('\n', ", ")),
        false,
    )
}

fn is_transient_vies_error(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "MS_UNAVAILABLE"
            | "MS_MAX_CONCURRENT_REQ"
            | "GLOBAL_MAX_CONCURRENT_REQ"
            | "TIMEOUT"
            | "SERVICE_UNAVAILABLE"
            | "SERVER_BUSY"
            | "VAT_BLOCKED"
            | "IP_BLOCKED"
            | "UNAVAILABLE"
    )
}

/// Parse an official EU VIES REST JSON payload strictly without treating outages as invalid.
#[allow(clippy::too_many_arguments)]
pub fn parse_vies_response(
    norm: &NormalizedVat,
    input_vat: &str,
    url: &str,
    body: &[u8],
    body_sha256: &str,
    observed_at: DateTime<Utc>,
    retrieval_mode: RetrievalMode,
    freshness: Freshness,
) -> Result<VatCheckResult> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| IntelError::InvalidInput(format!("invalid EU VIES JSON response: {e}")))?;
    if !val.is_object() {
        return Err(IntelError::InvalidInput(
            "EU VIES response root must be a JSON object".into(),
        ));
    }

    let user_error = val
        .get("userError")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let is_valid_opt = val
        .get("isValid")
        .or_else(|| val.get("valid"))
        .and_then(|v| v.as_bool());

    let request_date = val
        .get("requestDate")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let request_identifier = val
        .get("requestIdentifier")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (legal_name, name_withheld) = clean_vies_text(val.get("name").and_then(|v| v.as_str()));
    let (address, addr_withheld) = clean_vies_text(val.get("address").and_then(|v| v.as_str()));
    let withheld = name_withheld || addr_withheld;

    let (status, is_valid, detail) = if let Some(ref err_code) = user_error {
        let upper = err_code.to_ascii_uppercase();
        if is_transient_vies_error(&upper) {
            (
                VatStatus::Unavailable,
                None,
                format!("VIES member state service reported {upper}; NOT treated as invalid"),
            )
        } else if upper == "INVALID_INPUT" || upper == "INVALID_REQUESTER_INFO" {
            (
                VatStatus::InvalidInput,
                None,
                format!("VIES rejected request input ({upper})"),
            )
        } else if upper == "VALID" || is_valid_opt == Some(true) {
            (
                VatStatus::Valid,
                Some(true),
                if withheld {
                    format!(
                        "{} confirmed valid by EU VIES (name/address withheld by member state privacy policy)",
                        norm.full
                    )
                } else {
                    format!("{} confirmed valid by EU VIES", norm.full)
                },
            )
        } else if upper == "INVALID" || is_valid_opt == Some(false) {
            (
                VatStatus::Invalid,
                Some(false),
                format!("{} reported invalid by EU VIES ({upper})", norm.full),
            )
        } else {
            (
                VatStatus::Unavailable,
                None,
                format!(
                    "VIES returned unrecognized userError '{err_code}'; NOT treated as invalid"
                ),
            )
        }
    } else {
        match is_valid_opt {
            Some(true) => (
                VatStatus::Valid,
                Some(true),
                if withheld {
                    format!(
                        "{} confirmed valid by EU VIES (name/address withheld by member state privacy policy)",
                        norm.full
                    )
                } else {
                    format!("{} confirmed valid by EU VIES", norm.full)
                },
            ),
            Some(false) => (
                VatStatus::Invalid,
                Some(false),
                format!("{} reported invalid by EU VIES", norm.full),
            ),
            None => (
                VatStatus::Unavailable,
                None,
                "VIES response omitted both isValid and userError; NOT treated as invalid"
                    .to_string(),
            ),
        }
    };

    Ok(VatCheckResult {
        input_vat: input_vat.to_string(),
        normalized_vat: Some(norm.full.clone()),
        country_code: Some(norm.country_code.clone()),
        vat_number: Some(norm.number.clone()),
        status,
        is_valid,
        user_error,
        legal_name,
        address,
        details_withheld_by_member_state: withheld,
        request_date,
        request_identifier,
        source_url: Some(url.to_string()),
        body_sha256: Some(body_sha256.to_string()),
        observed_at: Some(observed_at),
        retrieval_mode: Some(retrieval_mode),
        freshness: Some(freshness),
        detail,
    })
}

/// Validate a single EU/XI VAT number through the shared Scheduler (cache, offline boundary, replay, rate cap).
/// `allow_negative_cache` stays `false` because national VAT outages/updates can make false responses transient.
pub async fn check_eu_vat(
    scheduler: &Scheduler,
    raw_vat: &str,
    country_hint: Option<&str>,
) -> VatCheckResult {
    let norm = match normalize_eu_vat(raw_vat, country_hint) {
        Ok(n) => n,
        Err(reason) => {
            return VatCheckResult {
                input_vat: raw_vat.to_string(),
                normalized_vat: None,
                country_code: None,
                vat_number: None,
                status: VatStatus::InvalidInput,
                is_valid: None,
                user_error: None,
                legal_name: None,
                address: None,
                details_withheld_by_member_state: false,
                request_date: None,
                request_identifier: None,
                source_url: None,
                body_sha256: None,
                observed_at: None,
                retrieval_mode: None,
                freshness: None,
                detail: reason,
            };
        }
    };

    let url = format!(
        "{DEFAULT_BASE}/ms/{}/vat/{}",
        url_encode(&norm.country_code),
        url_encode(&norm.number)
    );
    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: url.clone(),
        accept: "application/json".to_string(),
        scope: "public".to_string(),
        user_agent: scheduler.config.user_agent.clone(),
        ttl_secs: scheduler.config.legal_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes.min(256 * 1024),
        default_rps: 1.0,
        max_rps: 2.0,
        allow_negative_cache: false,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 200 => match parse_vies_response(
            &norm,
            raw_vat,
            &url,
            &res.body,
            &res.body_sha256,
            res.fetched_at,
            res.retrieval_mode,
            res.freshness,
        ) {
            Ok(out) => out,
            Err(err) => VatCheckResult {
                input_vat: raw_vat.to_string(),
                normalized_vat: Some(norm.full),
                country_code: Some(norm.country_code),
                vat_number: Some(norm.number),
                status: VatStatus::Unavailable,
                is_valid: None,
                user_error: None,
                legal_name: None,
                address: None,
                details_withheld_by_member_state: false,
                request_date: None,
                request_identifier: None,
                source_url: Some(url),
                body_sha256: Some(res.body_sha256),
                observed_at: Some(res.fetched_at),
                retrieval_mode: Some(res.retrieval_mode),
                freshness: Some(res.freshness),
                detail: err.to_string(),
            },
        },
        Ok(res) => VatCheckResult {
            input_vat: raw_vat.to_string(),
            normalized_vat: Some(norm.full),
            country_code: Some(norm.country_code),
            vat_number: Some(norm.number),
            status: VatStatus::Unavailable,
            is_valid: None,
            user_error: None,
            legal_name: None,
            address: None,
            details_withheld_by_member_state: false,
            request_date: None,
            request_identifier: None,
            source_url: Some(url),
            body_sha256: Some(res.body_sha256),
            observed_at: Some(res.fetched_at),
            retrieval_mode: Some(res.retrieval_mode),
            freshness: Some(res.freshness),
            detail: format!(
                "EU VIES returned HTTP {} (NOT treated as invalid)",
                res.status_code
            ),
        },
        Err(err) => {
            let status = if matches!(
                err,
                IntelError::OfflineBlocked { .. }
                    | IntelError::BudgetExhausted { .. }
                    | IntelError::RateLimited { .. }
                    | IntelError::DiskBudgetExhausted { .. }
            ) {
                VatStatus::Deferred
            } else {
                VatStatus::Unavailable
            };
            VatCheckResult {
                input_vat: raw_vat.to_string(),
                normalized_vat: Some(norm.full),
                country_code: Some(norm.country_code),
                vat_number: Some(norm.number),
                status,
                is_valid: None,
                user_error: None,
                legal_name: None,
                address: None,
                details_withheld_by_member_state: false,
                request_date: None,
                request_identifier: None,
                source_url: Some(url),
                body_sha256: None,
                observed_at: None,
                retrieval_mode: None,
                freshness: None,
                detail: err.to_string(),
            }
        }
    }
}

pub fn render_vat_human(r: &VatCheckResult) -> String {
    let mut out = format!(
        "EU VIES VAT check: {} -> {}\n",
        r.normalized_vat.as_deref().unwrap_or(&r.input_vat),
        r.status.as_str().to_ascii_uppercase()
    );
    out.push_str(&format!("  detail    : {}\n", r.detail));
    if let Some(ref name) = r.legal_name {
        out.push_str(&format!("  legal_name: {name}\n"));
    }
    if let Some(ref addr) = r.address {
        out.push_str(&format!("  address   : {addr}\n"));
    }
    if r.details_withheld_by_member_state {
        out.push_str("  privacy   : name/address withheld by member state ('---')\n");
    }
    if let Some(ref req_id) = r.request_identifier {
        out.push_str(&format!("  proof_id  : {req_id}\n"));
    }
    if let Some(ref dt) = r.request_date {
        out.push_str(&format!("  checked_at: {dt}\n"));
    }
    if let Some(mode) = r.retrieval_mode {
        out.push_str(&format!("  mode      : {mode:?}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_eu_vat_prefixes_and_rejects_bad_formats() {
        let de = normalize_eu_vat("de 123.456-789", None).unwrap();
        assert_eq!(de.full, "DE123456789");
        let el = normalize_eu_vat("GR 094014201", None).unwrap();
        assert_eq!(el.country_code, "EL");
        assert_eq!(el.full, "EL094014201");
        let nl = normalize_eu_vat("123456789B01", Some("NL")).unwrap();
        assert_eq!(nl.full, "NL123456789B01");
        assert!(normalize_eu_vat("DE123456789", Some("FR")).is_err());
        assert!(normalize_eu_vat("US123456789", None).is_err());
        assert!(normalize_eu_vat("DE123", None).is_err());
    }

    #[test]
    fn vies_outage_is_unavailable_not_invalid_and_strips_dashes() {
        let norm = normalize_eu_vat("DE123456789", None).unwrap();
        let now = Utc::now();
        let valid_body = br#"{"isValid":true,"userError":"VALID","name":"---","address":"---","requestDate":"2026-12-25T10:00:00Z"}"#;
        let ok = parse_vies_response(
            &norm,
            "DE123456789",
            "https://example.invalid",
            valid_body,
            "abc",
            now,
            RetrievalMode::OfflineReplay,
            Freshness::Fresh,
        )
        .unwrap();
        assert_eq!(ok.status, VatStatus::Valid);
        assert_eq!(ok.legal_name, None);
        assert!(ok.details_withheld_by_member_state);

        let down_body =
            br#"{"isValid":false,"userError":"MS_UNAVAILABLE","name":"---","address":"---"}"#;
        let down = parse_vies_response(
            &norm,
            "DE123456789",
            "https://example.invalid",
            down_body,
            "def",
            now,
            RetrievalMode::OfflineReplay,
            Freshness::Fresh,
        )
        .unwrap();
        assert_eq!(down.status, VatStatus::Unavailable);
        assert_eq!(down.is_valid, None);
    }
}
