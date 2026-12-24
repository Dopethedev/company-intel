use crate::error::{IntelError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use url::Url;

/// Validate an outbound URL scheme and port per OWASP SSRF prevention guidance.
pub fn validate_outbound_url(url: &Url) -> Result<()> {
    match url.scheme() {
        "https" | "http" => {}
        other => {
            return Err(IntelError::SsrfBlocked(format!(
                "disallowed URL scheme '{other}'"
            )));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(IntelError::SsrfBlocked(
            "credentials in URLs are forbidden".to_string(),
        ));
    }
    if let Some(port) = url.port() {
        if port != 80 && port != 443 {
            return Err(IntelError::SsrfBlocked(format!(
                "disallowed port {port}; only 80 and 443 are permitted"
            )));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| IntelError::SsrfBlocked("missing URL host".to_string()))?;

    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
    {
        return Err(IntelError::SsrfBlocked(format!(
            "disallowed local/internal host '{host}'"
        )));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        validate_ip(ip)?;
    }
    // Handle bracketed IPv6 literal returned by url::Url::host_str().
    if lower.starts_with('[') && lower.ends_with(']') {
        if let Ok(ip) = lower[1..lower.len() - 1].parse::<Ipv6Addr>() {
            validate_ip(IpAddr::V6(ip))?;
        }
    }
    Ok(())
}

/// Refuse loopback, private, link-local, documentation, multicast, unspecified, and cloud metadata IPs.
pub fn validate_ip(ip: IpAddr) -> Result<()> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_ipv4(mapped);
            }
            let seg = v6.segments();
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && !(seg[6] == 0 && (seg[7] == 0 || seg[7] == 1))
            {
                let compat = Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));
                return validate_ipv4(compat);
            }
            let seg0 = seg[0];
            // Block embedded-IPv4, transition, site-local, discard, benchmarking, and documentation ranges.
            let is_nat64_well_known = seg0 == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0;
            let is_nat64_local = seg0 == 0x0064 && seg[1] == 0xff9b && seg[2] == 1;
            let is_ipv4_translated = seg0 == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0;
            let is_6to4 = seg0 == 0x2002;
            let is_teredo = seg0 == 0x2001 && seg[1] == 0;
            let is_discard = seg0 == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            let is_benchmark = seg0 == 0x2001 && seg[1] == 0x0002 && seg[2] == 0;
            let is_site_local = (seg0 & 0xffc0) == 0xfec0;
            let is_doc_3fff = seg0 == 0x3fff && (seg[1] & 0xf000) == 0;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7
                || (seg0 & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (seg0 & 0xffc0) == 0xfe80
                // Documentation 2001:db8::/32
                || (seg0 == 0x2001 && seg[1] == 0x0db8)
                || is_nat64_well_known
                || is_nat64_local
                || is_ipv4_translated
                || is_6to4
                || is_teredo
                || is_discard
                || is_benchmark
                || is_site_local
                || is_doc_3fff
            {
                return Err(IntelError::SsrfBlocked(format!(
                    "disallowed IPv6 address {v6}"
                )));
            }
            Ok(())
        }
    }
}

fn validate_ipv4(v4: Ipv4Addr) -> Result<()> {
    let oct = v4.octets();
    let is_this_network = oct[0] == 0;
    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
    let is_ietf_protocol = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
    let is_6to4_relay = oct[0] == 192 && oct[1] == 88 && oct[2] == 99;
    let is_doc = (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113);
    let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    let is_reserved = oct[0] >= 240;

    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || is_this_network
        || is_cgnat
        || is_ietf_protocol
        || is_6to4_relay
        || is_doc
        || is_benchmark
        || is_reserved
    {
        return Err(IntelError::SsrfBlocked(format!(
            "disallowed IPv4 address {v4}"
        )));
    }
    Ok(())
}

/// Remove sensitive query parameters (e.g., api_key, token, secret) before storing or logging URLs.
pub fn sanitize_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return raw.to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if url.query().is_some() {
        let sensitive = [
            "api_key",
            "apikey",
            "key",
            "token",
            "access_token",
            "secret",
            "password",
            "auth",
            "sig",
            "signature",
        ];
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| {
                let lk = k.to_ascii_lowercase();
                if sensitive
                    .iter()
                    .any(|s| lk == *s || lk.contains("token") || lk.contains("secret"))
                {
                    (k.into_owned(), "REDACTED".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    url.to_string()
}

/// Reject unsafe archive member paths (zip-slip protection).
pub fn safe_archive_join(base_dir: &Path, entry_name: &str) -> Result<PathBuf> {
    if entry_name.contains('\0') || entry_name.contains('\\') {
        return Err(IntelError::UnsafeArchive(format!(
            "unsafe path characters in archive: '{entry_name}'"
        )));
    }
    let entry_path = Path::new(entry_name);
    if entry_path.is_absolute() {
        return Err(IntelError::UnsafeArchive(format!(
            "absolute path in archive: '{entry_name}'"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in entry_path.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(IntelError::UnsafeArchive(format!(
                    "unsafe path traversal in archive: '{entry_name}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(IntelError::UnsafeArchive(format!(
            "empty archive path: '{entry_name}'"
        )));
    }
    Ok(base_dir.join(clean))
}

/// Version prefix for lossless, spreadsheet-safe, ASCII-only canonical row keys.
pub const ROW_KEY_PREFIX: &str = "rk1:";

/// Encode a canonical UTF-8 `row_id` into a reversible, spreadsheet-safe machine key (`rk1:<hex>`).
///
/// The output starts with `r` and uses only `[0-9a-frk1:]`, so spreadsheets never execute it as a
/// formula, coerce it to a number, strip leading zeroes, or collide on literal apostrophes.
pub fn encode_row_key(canonical_row_id: &str) -> String {
    format!(
        "{ROW_KEY_PREFIX}{}",
        hex::encode(canonical_row_id.as_bytes())
    )
}

/// Decode a versioned `rk1:<hex>` machine key back into its exact canonical UTF-8 `row_id`.
pub fn decode_row_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    let Some(hex_part) = trimmed.strip_prefix(ROW_KEY_PREFIX) else {
        return Err(IntelError::InvalidInput(format!(
            "row_key '{trimmed}' is missing required '{ROW_KEY_PREFIX}' prefix"
        )));
    };
    let bytes = hex::decode(hex_part)
        .map_err(|e| IntelError::InvalidInput(format!("invalid row_key '{trimmed}': {e}")))?;
    String::from_utf8(bytes).map_err(|e| {
        IntelError::InvalidInput(format!("row_key '{trimmed}' is not valid UTF-8: {e}"))
    })
}

/// Spreadsheet-safe CSV formula injection mitigation (OWASP CSV Injection).
/// Prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with a single quote `'`.
pub fn csv_formula_safe(value: &str) -> String {
    let Some(first) = value.chars().next() else {
        return String::new();
    };
    let first_non_ws = value
        .chars()
        .find(|c| !c.is_whitespace() && *c != '\u{FEFF}' && !c.is_control());
    if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
        || matches!(first_non_ws, Some('=' | '+' | '-' | '@'))
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_targets() {
        assert!(validate_outbound_url(&Url::parse("http://127.0.0.1/").unwrap()).is_err());
        assert!(
            validate_outbound_url(&Url::parse("http://169.254.169.254/latest").unwrap()).is_err()
        );
        assert!(validate_outbound_url(&Url::parse("http://10.0.0.1/").unwrap()).is_err());
        assert!(validate_outbound_url(&Url::parse("http://[::1]/").unwrap()).is_err());
        assert!(validate_outbound_url(&Url::parse("http://[fe80::1]/").unwrap()).is_err());
        assert!(validate_outbound_url(&Url::parse("file:///etc/passwd").unwrap()).is_err());
        assert!(
            validate_outbound_url(&Url::parse("https://api.gleif.org:8443/").unwrap()).is_err()
        );
        assert!(
            validate_outbound_url(&Url::parse("https://user:pass@api.gleif.org/").unwrap())
                .is_err()
        );
        assert!(
            validate_outbound_url(&Url::parse("https://api.gleif.org/api/v1/lei-records").unwrap())
                .is_ok()
        );
    }

    #[test]
    fn blocks_ipv4_mapped_ipv6_private() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(validate_ip(mapped).is_err());
    }

    #[test]
    fn protects_against_zip_slip_and_csv_injection() {
        assert!(safe_archive_join(Path::new("/tmp/x"), "../evil").is_err());
        assert!(safe_archive_join(Path::new("/tmp/x"), "/etc/passwd").is_err());
        assert!(safe_archive_join(Path::new("/tmp/x"), "data/companies.csv").is_ok());

        assert_eq!(
            csv_formula_safe("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(csv_formula_safe("+1+1"), "'+1+1");
        assert_eq!(csv_formula_safe("Acme Corp"), "Acme Corp");
    }

    #[test]
    fn redacts_tokens_in_urls() {
        assert_eq!(
            sanitize_url("https://api.example/v1?api_key=secret123&page=2"),
            "https://api.example/v1?api_key=REDACTED&page=2"
        );
    }

    #[test]
    fn row_key_round_trips_losslessly_and_is_spreadsheet_safe() {
        let cases = [
            "@acct",
            "'@acct",
            "+001",
            "'+001",
            "-7",
            "=1+1",
            "00123",
            "123",
            "1e5",
            "it's",
            "''double",
            "\tleading-tab",
            "\rleading-cr",
            "αβγ-東京-🏢",
            "row with spaces",
            "",
        ];
        let mut seen_keys = std::collections::HashSet::new();
        for raw in cases {
            let key = encode_row_key(raw);
            assert!(key.starts_with(ROW_KEY_PREFIX));
            assert!(
                key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':'),
                "key must be pure ASCII spreadsheet-safe: {key}"
            );
            assert!(
                !matches!(
                    key.bytes().next(),
                    Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
                ),
                "key must never trigger spreadsheet formulas: {key}"
            );
            assert!(seen_keys.insert(key.clone()), "collision for '{raw}'");
            assert_eq!(decode_row_key(&key).unwrap(), raw);
        }
        assert_ne!(encode_row_key("@acct"), encode_row_key("'@acct"));
        assert_ne!(encode_row_key("+001"), encode_row_key("'+001"));
        assert!(decode_row_key("bad:1234").is_err());
        assert!(decode_row_key("rk1:zz").is_err());
        assert!(decode_row_key("rk1:ff").is_err());
    }
}
