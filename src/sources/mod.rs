pub mod ch_psc;
pub mod companies_house;
pub mod gleif;
pub mod gleif_l2;
pub mod jobs;
pub mod sanctions;
pub mod sec;
pub mod sirene;
pub mod site;
pub mod vies;

use serde::Serialize;

/// Static metadata declared by every source adapter.
#[derive(Debug, Clone, Serialize)]
pub struct SourceDescriptor {
    pub id: &'static str,
    pub display_name: &'static str,
    pub docs_url: &'static str,
    pub verified_date: &'static str,
    pub auth_required: bool,
    pub prerequisites: &'static str,
    pub supported_identifiers: &'static [&'static str],
    pub supported_fields: &'static [&'static str],
    pub quota_scope: &'static str,
    pub reuse_note: &'static str,
    pub default_ttl_secs: i64,
}

pub fn all_descriptors() -> Vec<SourceDescriptor> {
    vec![
        gleif::descriptor(),
        sec::descriptor(),
        companies_house::descriptor(),
        ch_psc::descriptor(),
        vies::descriptor(),
        sanctions::descriptor(),
        site::descriptor(),
        jobs::descriptor(),
    ]
}

/// Deterministic helper to make stable candidate IDs without losing leading zeroes.
pub fn make_candidate_id(source: &str, scope: &str, id: &str) -> String {
    format!(
        "{}:{}:{}",
        source.to_ascii_lowercase(),
        scope.to_ascii_uppercase(),
        id
    )
}

/// Deterministic evidence ID derived from subject, field, source, and record ref.
pub fn make_evidence_id(subject_id: &str, field: &str, source: &str, record_ref: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(subject_id.as_bytes());
    h.update(b"\0");
    h.update(field.as_bytes());
    h.update(b"\0");
    h.update(source.as_bytes());
    h.update(b"\0");
    h.update(record_ref.as_bytes());
    format!("ev_{}", &hex::encode(h.finalize())[..12])
}

/// Minimal percent-encoding for query parameters.
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
