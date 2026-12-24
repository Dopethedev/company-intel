use idna::domain_to_ascii;
use psl::Psl;
use regex::Regex;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
use url::Url;

static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static NON_ALNUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\p{L}\p{N}\s]+").unwrap());

/// Common shared hosting / platform suffixes where a bare host cannot identify a single tenant.
const SHARED_PLATFORM_DOMAINS: &[&str] = &[
    "github.io",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "herokuapp.com",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "squarespace.com",
    "wixsite.com",
    "shopify.com",
    "myshopify.com",
    "substack.com",
    "notion.site",
    "webflow.io",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "x.com",
    "twitter.com",
    "youtube.com",
    "medium.com",
    "crunchbase.com",
    "greenhouse.io",
    "lever.co",
    "ashbyhq.com",
];

/// Normalize Unicode (NFKC), trim, and collapse internal whitespace. Preserves case & suffixes.
pub fn normalize_text(input: &str) -> String {
    let nfkc: String = input.nfkc().collect();
    WS_RE.replace_all(nfkc.trim(), " ").into_owned()
}

/// Normalize Unicode text consistently for case-insensitive, composed/decomposed-insensitive
/// substring search (preserves diacritics so `étoile` matches `ÉTOILE` and `e\u{0301}toile`).
pub fn normalize_search_text(input: &str) -> String {
    let nfc: String = input.nfc().collect();
    let lower: String = nfc.trim().chars().flat_map(|c| c.to_lowercase()).collect();
    lower.nfc().collect()
}

/// Normalize Unicode text for exact case-insensitive and whitespace-collapsed comparison
/// (used by offline discovery `--town` and `--status` filters).
pub fn normalize_exact_filter_text(input: &str) -> String {
    let collapsed = normalize_text(input);
    normalize_search_text(&collapsed)
}

/// Validate a 5-digit ASCII UK SIC code filter (e.g., `62012`, `62020`).
pub fn validate_uk_sic_code(input: &str) -> crate::error::Result<String> {
    let trimmed = input.trim();
    if trimmed.len() == 5 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Ok(trimmed.to_string())
    } else {
        Err(crate::error::IntelError::InvalidInput(format!(
            "invalid --sic code '{trimmed}': expected exactly 5 ASCII digits (e.g. 62012)"
        )))
    }
}

/// Match an exact 5-digit leading UK SIC code in `SICCode.SicText_1`
/// (accepts bare `62020` or `62020 - Description`, rejects `620201` or `62020A` and `None`).
pub fn matches_primary_sic_code(sic_text: Option<&str>, code5: &str) -> bool {
    let Some(raw) = sic_text else {
        return false;
    };
    let trimmed = raw.trim();
    if !trimmed.starts_with(code5) {
        return false;
    }
    match trimmed[code5.len()..].chars().next() {
        None => true,
        Some(ch) => !ch.is_ascii_alphanumeric(),
    }
}

/// Normalize a name for exact display-insensitive comparison (retains legal suffixes!).
/// Collapses dotted single-letter abbreviations such as `P.L.C.` -> `plc` and `L.T.D.` -> `ltd`.
pub fn normalize_name_exact(input: &str) -> String {
    let cleaned = normalize_text(input).to_lowercase();
    let no_punct = NON_ALNUM_RE.replace_all(&cleaned, " ");
    let collapsed = WS_RE.replace_all(no_punct.trim(), " ");
    let tokens: Vec<&str> = collapsed.split_whitespace().collect();
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].len() == 1 && tokens[i].bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut joined = String::from(tokens[i]);
            let mut j = i + 1;
            while j < tokens.len()
                && tokens[j].len() == 1
                && tokens[j].bytes().all(|b| b.is_ascii_alphabetic())
            {
                joined.push_str(tokens[j]);
                j += 1;
            }
            if j - i >= 2 {
                out.push(joined);
                i = j;
                continue;
            }
        }
        out.push(tokens[i].to_string());
        i += 1;
    }
    out.join(" ")
}

/// Strip common legal suffixes **only for candidate retrieval**, never for final exact equality.
pub fn normalize_name_for_retrieval(input: &str) -> String {
    let exact = normalize_name_exact(input);
    let suffixes = [
        "incorporated",
        "corporation",
        "company",
        "limited",
        "inc",
        "corp",
        "llc",
        "llp",
        "lp",
        "ltd",
        "plc",
        "co",
        "gmbh",
        "ag",
        "sa",
        "sas",
        "sarl",
        "bv",
        "nv",
        "ab",
        "oy",
        "aps",
        "as",
        "srl",
        "spa",
        "pte",
        "pty",
        "se",
        "kg",
        "ohg",
    ];
    let mut tokens: Vec<&str> = exact.split_whitespace().collect();
    loop {
        if tokens.len() <= 1 {
            break;
        }
        if tokens.len() >= 3 && tokens[tokens.len() - 3..] == ["limited", "liability", "company"] {
            if tokens.len() > 3 {
                tokens.truncate(tokens.len() - 3);
                continue;
            }
            break;
        }
        let tail = tokens[tokens.len() - 1];
        if suffixes.contains(&tail) {
            tokens.pop();
        } else {
            break;
        }
    }
    tokens.join(" ")
}

/// Simple token Jaccard similarity in `[0.0, 1.0]`.
pub fn token_similarity(a: &str, b: &str) -> f64 {
    let na = normalize_name_for_retrieval(a);
    let nb = normalize_name_for_retrieval(b);
    if na.is_empty() || nb.is_empty() {
        return 0.0;
    }
    if na == nb {
        return 1.0;
    }
    let sa: std::collections::HashSet<&str> = na.split_whitespace().collect();
    let sb: std::collections::HashSet<&str> = nb.split_whitespace().collect();
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count() as f64;
    if union == 0.0 { 0.0 } else { inter / union }
}

/// Normalize a country hint to uppercase ISO-3166-1 alpha-2 if valid.
pub fn normalize_country(input: &str) -> Option<String> {
    let t = normalize_text(input).to_ascii_uppercase();
    match t.as_str() {
        "UK" | "GREAT BRITAIN" | "UNITED KINGDOM" => Some("GB".to_string()),
        "USA" | "UNITED STATES" | "UNITED STATES OF AMERICA" | "U.S." | "U.S.A." => {
            Some("US".to_string())
        }
        "GERMANY" | "DEUTSCHLAND" => Some("DE".to_string()),
        "FRANCE" => Some("FR".to_string()),
        "CANADA" => Some("CA".to_string()),
        "IRELAND" => Some("IE".to_string()),
        "NETHERLANDS" => Some("NL".to_string()),
        "SINGAPORE" => Some("SG".to_string()),
        "AUSTRALIA" => Some("AU".to_string()),
        s if s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()) => Some(s.to_string()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDomain {
    /// Full normalized host in ASCII punycode (lowercase, no trailing dot).
    pub host: String,
    /// Registrable domain (eTLD+1) using Mozilla Public Suffix List.
    pub registrable_domain: String,
    /// Optional canonical URL preserving path for tenant hosts.
    pub canonical_url: String,
    /// True if the host belongs to a shared hosting/platform domain.
    pub is_shared_platform: bool,
}

/// Normalize a domain or URL without losing IDNs or tenant paths.
pub fn normalize_domain_or_url(input: &str) -> Option<NormalizedDomain> {
    let raw = normalize_text(input);
    if raw.is_empty() || raw.contains(' ') {
        return None;
    }
    let with_scheme = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.clone()
    } else if raw.contains("://") {
        return None;
    } else {
        format!("https://{raw}")
    };
    let parsed = Url::parse(&with_scheme).ok()?;
    let host_raw = parsed.host_str()?.trim_end_matches('.');
    if host_raw.is_empty() || !host_raw.contains('.') {
        return None;
    }
    let host = domain_to_ascii(host_raw).ok()?.to_ascii_lowercase();
    // Reject bare IP addresses as "company domains".
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let psl_domain = psl::List
        .domain(host.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| host.clone());

    let is_shared_platform = SHARED_PLATFORM_DOMAINS
        .iter()
        .any(|p| psl_domain == *p || host == *p || host.ends_with(&format!(".{p}")));

    let path = parsed.path();
    let canonical_url = if is_shared_platform && path != "/" && !path.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}/")
    };

    Some(NormalizedDomain {
        host,
        registrable_domain: psl_domain,
        canonical_url,
        is_shared_platform,
    })
}

/// Heuristic: does this string look like a domain or URL rather than a company name?
pub fn looks_like_domain(input: &str) -> bool {
    let t = input.trim();
    if t.is_empty() || t.contains(' ') {
        return false;
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        return normalize_domain_or_url(t).is_some();
    }
    // Avoid mistaking trailing legal abbreviations like "Inc." or "Ltd." for domains.
    if t.ends_with('.') {
        return false;
    }
    normalize_domain_or_url(t).is_some()
}

/// Normalize an LEI (20 alphanumeric chars uppercase). Returns None if invalid shape.
pub fn normalize_lei(input: &str) -> Option<String> {
    let s: String = normalize_text(input)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if s.len() == 20 && s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(s)
    } else {
        None
    }
}

/// Normalize an SEC CIK preserving exact digits and padding to 10 characters as a **string**.
pub fn normalize_cik(input: &str) -> Option<String> {
    let s = normalize_text(input);
    let stripped = s
        .strip_prefix("CIK")
        .or_else(|| s.strip_prefix("cik"))
        .unwrap_or(&s)
        .trim();
    if stripped.is_empty() || stripped.len() > 10 || !stripped.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{:0>10}", stripped))
}

/// Normalize a market ticker symbol for deterministic crosswalk matching.
/// Preserves legitimate punctuation (`.`, `-`, `/`) as in `BRK.B`, `BF-B`, or `PR/A`,
/// while rejecting empty, whitespace-only, internal-whitespace, control, or malformed symbols.
pub fn normalize_ticker(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 24 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'-' | b'/'))
    {
        return None;
    }
    // Reject trailing bare separator such as "ABC-" or "ABC.".
    if matches!(bytes[bytes.len() - 1], b'.' | b'-' | b'/') {
        return None;
    }
    // Reject consecutive punctuation separators such as "A..B" or "A--B".
    if bytes
        .windows(2)
        .any(|w| matches!(w[0], b'.' | b'-' | b'/') && matches!(w[1], b'.' | b'-' | b'/'))
    {
        return None;
    }
    Some(trimmed.to_ascii_uppercase())
}

/// Validate a raw optional ticker input without discarding malformed values.
pub fn validate_supplied_ticker(ticker: Option<&str>) -> Option<SuppliedIdIssue> {
    let raw = ticker.map(str::trim).filter(|s| !s.is_empty())?;
    if normalize_ticker(raw).is_none() {
        Some(SuppliedIdIssue {
            field: "ticker",
            raw_value: raw.to_string(),
            status: "malformed",
            message: format!(
                "supplied ticker symbol '{raw}' is malformed (expected 1-24 ASCII alphanumeric characters with optional '.', '-', or '/' class/share separators)"
            ),
        })
    } else {
        None
    }
}

/// UK Companies House registration authority sub-scopes per GLEIF RA list:
/// - `RA000585`: Companies House (England and Wales)
/// - `RA000586`: Companies House (Northern Ireland)
/// - `RA000587`: Companies House (Scotland)
/// - `Any`: umbrella UK Companies House scope (`GB`, `UK`, `GB-CH`, `COMPANIES-HOUSE`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkSubScope {
    Any,
    EnglandWales,
    NorthernIreland,
    Scotland,
}

impl UkSubScope {
    pub fn canonical_code(self) -> &'static str {
        match self {
            Self::Any => "GB",
            Self::EnglandWales => "RA000585",
            Self::NorthernIreland => "RA000586",
            Self::Scotland => "RA000587",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "UK Companies House",
            Self::EnglandWales => "Companies House (England and Wales, RA000585)",
            Self::NorthernIreland => "Companies House (Northern Ireland, RA000586)",
            Self::Scotland => "Companies House (Scotland, RA000587)",
        }
    }

    /// True only when two UK sub-scopes can refer to the same register jurisdiction.
    /// `Any` (broad `GB` / `GB-CH`) is compatible with any specific UK sub-scope;
    /// distinct specific sub-scopes (e.g. `RA000585` vs `RA000587`) are incompatible.
    pub fn compatible_with(self, other: Self) -> bool {
        matches!((self, other), (Self::Any, _) | (_, Self::Any)) || self == other
    }
}

/// Centralized interpretation of a registry namespace token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterScope {
    /// UK Companies House (umbrella or specific GLEIF RA sub-scope).
    Uk(UkSubScope),
    /// Legacy ambiguous `CH` code (collides with ISO 3166 country code for Switzerland).
    /// NEVER silently routed to UK Companies House.
    AmbiguousCh,
    /// Unrecognized / non-UK normalized registry code (e.g. `DE`, `FR`, `RA000304`, `US-DE`).
    Other(String),
}

impl RegisterScope {
    pub fn is_uk(&self) -> bool {
        matches!(self, Self::Uk(_))
    }

    pub fn uk_subscope(&self) -> Option<UkSubScope> {
        match self {
            Self::Uk(sub) => Some(*sub),
            _ => None,
        }
    }
}

/// Outcome of comparing two scoped registration identifiers using centralized scope rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterComparison {
    /// Compatible scopes and matching normalized registration numbers.
    ExactMatch,
    /// Same register scope family, but registration numbers differ.
    NumberMismatch,
    /// Same UK register family, but incompatible jurisdiction sub-scopes (e.g. RA000585 vs SC045551).
    ScopeConflict {
        left_scope: UkSubScope,
        right_scope: UkSubScope,
    },
    /// Distinct register families (e.g. GB vs DE, or ambiguous CH vs GB).
    DifferentFamily,
}

/// Classify a raw registry namespace consistently across routing, normalization, scoring, and dry-run.
///
/// Unambiguous UK Companies House spellings: `GB`, `UK`, `GB-CH`, `UK-CH`, `COMPANIES-HOUSE`,
/// `GB-COMPANIES-HOUSE`, `RA000585` (England & Wales), `RA000586` (Northern Ireland), `RA000587` (Scotland).
/// Legacy `CH` is ALWAYS treated as `AmbiguousCh` to avoid silently conflating Switzerland and UK Companies House.
pub fn classify_register_scope(input: &str) -> RegisterScope {
    match normalize_registry(input).as_str() {
        "GB" | "UK" | "GB-CH" | "UK-CH" | "GB-COMPANIES-HOUSE" | "COMPANIES-HOUSE" => {
            RegisterScope::Uk(UkSubScope::Any)
        }
        "RA000585" | "GB-EW" | "GB-EAW" => RegisterScope::Uk(UkSubScope::EnglandWales),
        "RA000586" | "GB-NI" => RegisterScope::Uk(UkSubScope::NorthernIreland),
        "RA000587" | "GB-SCT" | "GB-SC" => RegisterScope::Uk(UkSubScope::Scotland),
        "CH" => RegisterScope::AmbiguousCh,
        other => RegisterScope::Other(other.to_string()),
    }
}

/// Normalize a registry namespace (e.g., `gb`, `GB`, `us-de`, `RA000598`).
pub fn normalize_registry(input: &str) -> String {
    normalize_text(input).to_ascii_uppercase()
}

/// True when the raw registry unambiguously targets UK Companies House (umbrella or RA000585/86/87).
/// Legacy ambiguous `CH` returns `false`.
pub fn is_uk_register_code(input: &str) -> bool {
    classify_register_scope(input).is_uk()
}

/// Return true if a registration number looks like a Swiss UID (`CHE-...`).
pub fn looks_like_swiss_uid(input: &str) -> bool {
    let norm = normalize_text(input).to_ascii_uppercase();
    norm.starts_with("CHE-") || norm.starts_with("CHE") && norm.len() >= 12
}

/// Infer the documented UK Companies House jurisdiction sub-scope from a company number prefix.
/// Returns `None` for unknown/foreign/non-standard formats (never guesses!).
///
/// Documented Companies House prefixes:
/// - `SC`, `SO`, `SL` (Scotland -> `RA000587`)
/// - `NI`, `NC`, `R0` (Northern Ireland -> `RA000586`)
/// - pure digits (1..=8 digits), `OC`, `LP` (England & Wales -> `RA000585`)
pub fn infer_uk_subscope_from_number(input: &str) -> Option<UkSubScope> {
    let cleaned = normalize_uk_company_number(input);
    if cleaned.len() != 8 {
        return None;
    }
    let bytes = cleaned.as_bytes();
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return Some(UkSubScope::EnglandWales);
    }
    let prefix = &cleaned[..2];
    let rest = &cleaned[2..];
    let rest_valid = rest.len() == 6
        && rest[..5].bytes().all(|b| b.is_ascii_digit())
        && rest.as_bytes()[5].is_ascii_alphanumeric();
    if !rest_valid {
        return None;
    }
    match prefix {
        "SC" | "SO" | "SL" => Some(UkSubScope::Scotland),
        "NI" | "NC" | "R0" => Some(UkSubScope::NorthernIreland),
        "OC" | "LP" => Some(UkSubScope::EnglandWales),
        _ => None,
    }
}

/// Resolve the effective UK sub-scope of a `(registry, number)` pair.
/// If the registry names a specific sub-scope (`RA000585`/`RA000586`/`RA000587`), that wins as declared;
/// otherwise infer from the documented number prefix when the registry is broad `GB`/`UK`/`GB-CH`.
pub fn effective_uk_subscope(registry: &str, number: &str) -> Option<UkSubScope> {
    match classify_register_scope(registry) {
        RegisterScope::Uk(UkSubScope::Any) => {
            Some(infer_uk_subscope_from_number(number).unwrap_or(UkSubScope::Any))
        }
        RegisterScope::Uk(sub) => Some(sub),
        _ => None,
    }
}

/// Check whether a declared UK register scope (e.g. `RA000585`) conflicts with a number's own
/// documented prefix (e.g. `SC045551` -> Scotland `RA000587`).
pub fn check_uk_query_scope_mismatch(
    registry: &str,
    number: &str,
) -> Option<(UkSubScope, UkSubScope)> {
    let RegisterScope::Uk(declared) = classify_register_scope(registry) else {
        return None;
    };
    if declared == UkSubScope::Any {
        return None;
    }
    let inferred = infer_uk_subscope_from_number(number)?;
    if declared.compatible_with(inferred) {
        None
    } else {
        Some((declared, inferred))
    }
}

/// Normalize a registration number preserving leading zeroes and alphanumeric characters.
pub fn normalize_registry_number(input: &str) -> String {
    let s = normalize_text(input).to_ascii_uppercase();
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '/')
        .collect()
}

/// UK Companies House numbers are 8 chars (e.g., `00445790`, `SC123456`, `NI012345`).
/// Preserves alphanumeric prefixes and left-pads pure numeric strings to 8 digits.
pub fn normalize_uk_company_number(input: &str) -> String {
    let cleaned = normalize_registry_number(input);
    if !cleaned.is_empty() && cleaned.len() < 8 && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        format!("{:0>8}", cleaned)
    } else {
        cleaned
    }
}

/// Strictly validate and canonicalize a UK Companies House company number from registry rows.
///
/// Accepts:
/// - 1 to 8 ASCII digits (left-padded to 8 digits, e.g. `6100` -> `00006100`)
/// - Standard 8-character Companies House prefixed identifiers:
///   - 2 ASCII letters + 5 ASCII digits + 1 ASCII alphanumeric (e.g. `SC123458`, `NI000123`,
///     `OC301234`, `SO301234`, `SL012345`, `FC012345`, `RC000123`, `CE012345`, `IP01234R`, etc.)
///   - Northern Ireland legacy `R0` + 5 ASCII digits + 1 ASCII alphanumeric (`R0000123`)
///
/// Rejects blank strings, punctuation/spaces/foreign UIDs (e.g. `CHE-105.909.036`), and
/// wrong-length tokens instead of silently discarding or guessing.
pub fn normalize_and_validate_ch_company_number(input: &str) -> crate::error::Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(crate::error::IntelError::InvalidInput(
            "missing required UK company number".to_string(),
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(crate::error::IntelError::InvalidInput(
            "unsupported UK company number format (expected 1-8 digits or 8-character Companies House prefixed number)".to_string(),
        ));
    }
    let norm = normalize_uk_company_number(trimmed);
    if norm.len() != 8 {
        return Err(crate::error::IntelError::InvalidInput(
            "unsupported UK company number length (expected 8 canonical characters)".to_string(),
        ));
    }
    let b = norm.as_bytes();
    let all_digits = b.iter().all(|c| c.is_ascii_digit());
    let two_letter_prefix = b[0].is_ascii_uppercase()
        && b[1].is_ascii_uppercase()
        && b[2..7].iter().all(|c| c.is_ascii_digit())
        && b[7].is_ascii_alphanumeric();
    // Official UK Companies House Registered / Industrial & Provident Societies (`IP`, `RS`, `SP`)
    // carry 1-4 letter registry suffixes (e.g. `RS0001FI`, `SP1847RS`, `SP015CUS`, `SP15BENS`, `IP2725OR`),
    // plus rare legacy double-prefix `IPIP` + 4 digits (e.g. `IPIP2960`).
    let registered_society_suffix = matches!(&b[0..2], b"IP" | b"RS" | b"SP") && {
        let digit_count = b[2..].iter().take_while(|c| c.is_ascii_digit()).count();
        (2..=5).contains(&digit_count)
            && b[2 + digit_count..].iter().all(|c| c.is_ascii_uppercase())
    };
    let ipip_legacy = &b[0..4] == b"IPIP" && b[4..8].iter().all(|c| c.is_ascii_digit());
    let r0_prefix = b[0] == b'R'
        && b[1] == b'0'
        && b[2..7].iter().all(|c| c.is_ascii_digit())
        && b[7].is_ascii_alphanumeric();
    if all_digits || two_letter_prefix || registered_society_suffix || ipip_legacy || r0_prefix {
        Ok(norm)
    } else {
        Err(crate::error::IntelError::InvalidInput(
            "unsupported UK company number pattern".to_string(),
        ))
    }
}

/// Compare two `(registry, number)` pairs using centralized scope compatibility rules.
pub fn compare_register_ids(
    reg_a: &str,
    num_a: &str,
    reg_b: &str,
    num_b: &str,
) -> RegisterComparison {
    let sa = classify_register_scope(reg_a);
    let sb = classify_register_scope(reg_b);
    match (sa, sb) {
        (RegisterScope::Uk(_), RegisterScope::Uk(_)) => {
            let eff_a = effective_uk_subscope(reg_a, num_a).unwrap_or(UkSubScope::Any);
            let eff_b = effective_uk_subscope(reg_b, num_b).unwrap_or(UkSubScope::Any);
            let na = normalize_uk_company_number(num_a);
            let nb = normalize_uk_company_number(num_b);
            if !eff_a.compatible_with(eff_b) {
                return RegisterComparison::ScopeConflict {
                    left_scope: eff_a,
                    right_scope: eff_b,
                };
            }
            if na == nb {
                RegisterComparison::ExactMatch
            } else {
                RegisterComparison::NumberMismatch
            }
        }
        (RegisterScope::Other(a), RegisterScope::Other(b)) if a == b => {
            if normalize_registry_number(num_a) == normalize_registry_number(num_b) {
                RegisterComparison::ExactMatch
            } else {
                RegisterComparison::NumberMismatch
            }
        }
        _ => RegisterComparison::DifferentFamily,
    }
}

/// Format a scoped identifier key like `GB:00445790` or `RA000587:SC045551`.
/// Preserves raw normalized authority code; only left-pads numeric strings for unambiguous UK scopes.
pub fn scoped_registry_key(registry: &str, number: &str) -> String {
    let reg = normalize_registry(registry);
    let num = if is_uk_register_code(&reg) {
        normalize_uk_company_number(number)
    } else {
        normalize_registry_number(number)
    };
    format!("{reg}:{num}")
}

/// Issue detected while validating raw supplied identifiers on a lookup/CSV row.
/// Ensures malformed, ambiguous, or unsupported values NEVER silently disappear into `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppliedIdIssue {
    pub field: &'static str,
    pub raw_value: String,
    /// One of: `"malformed"`, `"ambiguous"`, `"unsupported"`, `"scope_mismatch"`.
    pub status: &'static str,
    pub message: String,
}

/// Validate all supplied identifiers on a raw input without discarding malformed values.
pub fn validate_supplied_identifiers(
    lei: Option<&str>,
    cik: Option<&str>,
    registry: Option<&str>,
    number: Option<&str>,
    country: Option<&str>,
) -> Vec<SuppliedIdIssue> {
    let mut issues = Vec::new();
    if let Some(raw) = lei.map(str::trim).filter(|s| !s.is_empty()) {
        if normalize_lei(raw).is_none() {
            issues.push(SuppliedIdIssue {
                field: "lei",
                raw_value: raw.to_string(),
                status: "malformed",
                message: format!(
                    "supplied LEI '{raw}' is malformed (expected 20 alphanumeric characters)"
                ),
            });
        }
    }
    if let Some(raw) = cik.map(str::trim).filter(|s| !s.is_empty()) {
        if normalize_cik(raw).is_none() {
            issues.push(SuppliedIdIssue {
                field: "cik",
                raw_value: raw.to_string(),
                status: "malformed",
                message: format!(
                    "supplied SEC CIK '{raw}' is malformed (expected 1-10 digits, optional 'CIK' prefix)"
                ),
            });
        }
    }
    let reg_trim = registry.map(str::trim).filter(|s| !s.is_empty());
    let num_trim = number.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(r), Some(n)) = (reg_trim, num_trim) {
        let country_norm = country.and_then(normalize_country);
        match classify_register_scope(r) {
            RegisterScope::AmbiguousCh => {
                if looks_like_swiss_uid(n) {
                    issues.push(SuppliedIdIssue {
                        field: "registry",
                        raw_value: format!("{r}:{n}"),
                        status: "unsupported",
                        message: format!(
                            "registry scope 'CH' with Swiss-format number '{n}' is unsupported (no Swiss commercial register adapter is currently installed). Do not treat 'CH' as UK Companies House."
                        ),
                    });
                } else {
                    let ctx = country_norm
                        .as_deref()
                        .map(|c| format!(" with country '{c}'"))
                        .unwrap_or_default();
                    issues.push(SuppliedIdIssue {
                        field: "registry",
                        raw_value: format!("{r}:{n}"),
                        status: "ambiguous",
                        message: format!(
                            "legacy registry code 'CH'{ctx} is ambiguous (ISO country code for Switzerland vs legacy Companies House alias); refusing to silently route to UK Companies House. Use 'GB', 'GB-CH', 'RA000585' (England & Wales), 'RA000586' (Northern Ireland), or 'RA000587' (Scotland) for UK Companies House. No Swiss commercial register adapter is installed."
                        ),
                    });
                }
            }
            RegisterScope::Uk(_) => {
                if let Some((declared, inferred)) = check_uk_query_scope_mismatch(r, n) {
                    issues.push(SuppliedIdIssue {
                        field: "registry",
                        raw_value: format!("{r}:{n}"),
                        status: "scope_mismatch",
                        message: format!(
                            "declared UK register scope '{}' ({}) disagrees with company number '{}' prefix which belongs to '{}' ({})",
                            declared.canonical_code(),
                            declared.label(),
                            n,
                            inferred.canonical_code(),
                            inferred.label(),
                        ),
                    });
                }
            }
            RegisterScope::Other(_) => {}
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_leading_zeroes_in_cik_and_uk_number() {
        assert_eq!(normalize_cik("320193").as_deref(), Some("0000320193"));
        assert_eq!(normalize_cik("0000320193").as_deref(), Some("0000320193"));
        assert_eq!(
            normalize_cik("CIK0000320193").as_deref(),
            Some("0000320193")
        );
        assert_eq!(normalize_uk_company_number("445790"), "00445790");
        assert_eq!(normalize_uk_company_number("SC123456"), "SC123456");
    }

    #[test]
    fn keeps_legal_suffixes_for_exact_and_strips_for_retrieval() {
        assert_eq!(
            normalize_name_exact("Northstar Labs Ltd."),
            "northstar labs ltd"
        );
        assert_eq!(
            normalize_name_for_retrieval("Northstar Labs Limited"),
            "northstar labs"
        );
        assert_eq!(
            normalize_name_for_retrieval("Northstar Labs Ltd."),
            normalize_name_for_retrieval("Northstar Labs Limited")
        );
    }

    #[test]
    fn flags_shared_platforms_and_handles_idns() {
        let gh = normalize_domain_or_url("https://acme.github.io/docs").unwrap();
        assert!(gh.is_shared_platform);
        // PSL treats github.io as a private public suffix, so acme.github.io is the tenant domain.
        assert_eq!(gh.registrable_domain, "acme.github.io");
        assert_eq!(gh.canonical_url, "https://acme.github.io/docs");

        let idn = normalize_domain_or_url("https://bücher.example/").unwrap();
        assert_eq!(idn.host, "xn--bcher-kva.example");
        assert!(!idn.is_shared_platform);
    }

    #[test]
    fn normalizes_country_hints() {
        assert_eq!(normalize_country("uk").as_deref(), Some("GB"));
        assert_eq!(normalize_country("United States").as_deref(), Some("US"));
        assert_eq!(normalize_country("de").as_deref(), Some("DE"));
        assert_eq!(normalize_country("invalid-country"), None);
    }
}
