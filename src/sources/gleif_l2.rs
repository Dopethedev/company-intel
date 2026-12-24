use crate::error::{IntelError, Result};
use crate::normalize::normalize_lei;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;

pub const SOURCE_ID: &str = "gleif-level2";
pub const ROLE_DIRECT: &str = "IS_DIRECTLY_CONSOLIDATED_BY";
pub const ROLE_ULTIMATE: &str = "IS_ULTIMATELY_CONSOLIDATED_BY";
pub const EXC_CAT_DIRECT: &str = "DIRECT_ACCOUNTING_CONSOLIDATION_PARENT";
pub const EXC_CAT_ULTIMATE: &str = "ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT";
pub const FRESHNESS_POLICY: &str = "lapsed_retained_with_caveat";
const MAX_DIAGNOSTICS: usize = 200;
const MAX_EXCLUDED_STORED: usize = 50_000;

/// Known non-accounting GLEIF Level 2 relationship types excluded without marking coverage corrupt.
const KNOWN_NON_ACCOUNTING_TYPES: &[&str] = &[
    "IS_FUND-MANAGED_BY",
    "IS_SUBFUND_OF",
    "IS_FEEDER_TO",
    "IS_INTERNATIONAL_BRANCH_OF",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GleifPeriod {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    /// Original header slot label (e.g. `"1"`, `"2"`, `"compact"`), excluded from semantic equality
    /// so identical periods placed in different slots compare equal and deduplicate deterministically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_slot: Option<String>,
}

type TemporalKey = (u8, String);
type PeriodSemanticKey<'a> = (Option<&'a str>, Option<TemporalKey>, Option<TemporalKey>);
type TripleKey<'a> = (&'a str, &'a str, &'a str);
type ClaimInterval = (String, String, String, Option<String>, Option<String>);
type IntervalRef<'a> = (&'a Option<String>, &'a Option<String>);

impl GleifPeriod {
    fn semantic_key(&self) -> PeriodSemanticKey<'_> {
        (
            self.period_type.as_deref(),
            self.start_date.as_deref().map(temporal_semantic_key),
            self.end_date.as_deref().map(temporal_semantic_key),
        )
    }
}

impl PartialEq for GleifPeriod {
    fn eq(&self, other: &Self) -> bool {
        self.semantic_key() == other.semantic_key()
    }
}

impl Eq for GleifPeriod {}

impl PartialOrd for GleifPeriod {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GleifPeriod {
    fn cmp(&self, other: &Self) -> Ordering {
        self.semantic_key().cmp(&other.semantic_key())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GleifRelationship {
    pub child_lei: String,
    pub parent_lei: String,
    /// `IS_DIRECTLY_CONSOLIDATED_BY` or `IS_ULTIMATELY_CONSOLIDATED_BY`.
    pub relationship_type: String,
    pub relationship_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_status: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub typed_periods: Vec<GleifPeriod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GleifException {
    pub lei: String,
    pub exception_category: String,
    pub exception_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExcludedRelationship {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_status: Option<String>,
    /// One of `invalid`, `unsupported`, `annulled`, `duplicate`, `pending`, `missing`, `contradictory`.
    pub category: String,
    pub reason_code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub typed_periods: Vec<GleifPeriod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_number: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupDiagnostic {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_number: Option<u64>,
    /// `"relationships"` or `"exceptions"`.
    pub file_role: String,
    /// `"error"`, `"warning"`, or `"info"`.
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type: Option<String>,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInputFingerprint {
    /// Logical role: `"current"`, `"before"`, or `"after"`.
    pub role: String,
    /// Base filename only (never includes private absolute paths).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub sha256: String,
    pub bytes: u64,
    pub exceptions_supplied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions_bytes: Option<u64>,
    pub coverage_incomplete: bool,
    pub header_only: bool,
    pub period_format: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGlobalSummary {
    pub total_confirmed: usize,
    pub total_historical: usize,
    pub total_disputed: usize,
    pub total_excluded: usize,
    pub total_exceptions: usize,
    pub total_cycle_edges_flagged: usize,
    pub duplicate_edges_skipped: usize,
    pub duplicate_exceptions_skipped: usize,
    pub total_data_rows: usize,
    pub accounting_rows_seen: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsupported_relationship_types: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown_relationship_types: BTreeMap<String, usize>,
    pub header_only: bool,
    pub coverage_incomplete: bool,
    pub exceptions_supplied: bool,
    pub exceptions_header_only: bool,
    pub exceptions_coverage_incomplete: bool,
    pub period_format: String,
    pub registration_column_present: bool,
    pub freshness_policy: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorporateGroupGraph {
    /// Confirmed acyclic, non-competing active (open/unterminated) accounting relationships only.
    pub relationships: Vec<GleifRelationship>,
    /// Valid inactive/retired historical accounting edges preserved separately from active conflicts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub historical_relationships: Vec<GleifRelationship>,
    /// Observed accounting edges requiring review (cycles, self-loops, competing parents,
    /// contradictory exceptions, status/period contradictions, overlapping inactive/annulled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disputed_relationships: Vec<GleifRelationship>,
    /// Excluded records (annulled, duplicate, missing/invented status, pending, invalid dates, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_relationships: Vec<ExcludedRelationship>,
    #[serde(default)]
    pub excluded_count: usize,
    #[serde(default)]
    pub excluded_truncated: bool,
    pub exceptions: Vec<GleifException>,
    pub duplicate_edges_skipped: usize,
    pub cycle_edges_flagged: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<GroupDiagnostic>,
    #[serde(default)]
    pub diagnostics_total: usize,
    #[serde(default)]
    pub diagnostics_truncated: bool,
    #[serde(default)]
    pub coverage_incomplete: bool,
    #[serde(default)]
    pub header_only: bool,
    #[serde(default)]
    pub total_data_rows: usize,
    #[serde(default)]
    pub accounting_rows_seen: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsupported_relationship_types: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown_relationship_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub duplicate_exceptions_skipped: usize,
    #[serde(default)]
    pub exceptions_supplied: bool,
    #[serde(default)]
    pub exceptions_header_only: bool,
    #[serde(default)]
    pub exceptions_coverage_incomplete: bool,
    #[serde(default)]
    pub period_format: String,
    #[serde(default)]
    pub registration_column_present: bool,
    #[serde(default)]
    pub freshness_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_fingerprint: Option<GroupInputFingerprint>,
    /// Exact unbounded per-LEI-role review defect flags so bounding `diagnostics` never hides
    /// a review trigger affecting a specific entity/role.
    #[serde(skip)]
    entity_role_errors: BTreeMap<(String, Option<String>), BTreeSet<String>>,
    /// Exact unbounded per-LEI-role excluded record presence (covers cases beyond MAX_EXCLUDED_STORED).
    #[serde(skip)]
    entity_role_excluded: BTreeMap<(String, Option<String>), BTreeSet<String>>,
}

impl CorporateGroupGraph {
    /// Return confirmed acyclic direct parents for a child LEI (never merges identities!).
    pub fn direct_parents(&self, lei: &str) -> Vec<&GleifRelationship> {
        self.relationships
            .iter()
            .filter(|r| r.child_lei == lei && r.relationship_type == ROLE_DIRECT)
            .collect()
    }

    /// Return confirmed acyclic ultimate accounting-consolidation parents for a child LEI.
    pub fn ultimate_parents(&self, lei: &str) -> Vec<&GleifRelationship> {
        self.relationships
            .iter()
            .filter(|r| r.child_lei == lei && r.relationship_type == ROLE_ULTIMATE)
            .collect()
    }

    /// Return confirmed acyclic reverse child links ONLY where directly reported in Level 2 records.
    pub fn reported_children(&self, parent_lei: &str) -> Vec<&GleifRelationship> {
        self.relationships
            .iter()
            .filter(|r| r.parent_lei == parent_lei)
            .collect()
    }

    /// Return disputed/cyclic/conflicting observed edges touching an LEI (preserved for human review).
    pub fn disputed_for(&self, lei: &str) -> Vec<&GleifRelationship> {
        self.disputed_relationships
            .iter()
            .filter(|r| r.child_lei == lei || r.parent_lei == lei)
            .collect()
    }

    /// Return historical/inactive edges touching an LEI.
    pub fn historical_for(&self, lei: &str) -> Vec<&GleifRelationship> {
        self.historical_relationships
            .iter()
            .filter(|r| r.child_lei == lei || r.parent_lei == lei)
            .collect()
    }

    /// Return excluded records touching an LEI.
    pub fn excluded_for(&self, lei: &str) -> Vec<&ExcludedRelationship> {
        self.excluded_relationships
            .iter()
            .filter(|r| r.child_lei.as_deref() == Some(lei) || r.parent_lei.as_deref() == Some(lei))
            .collect()
    }

    /// Return reporting exceptions for an LEI (an absence without an exception leaves parentage unknown!).
    pub fn exceptions_for(&self, lei: &str) -> Vec<&GleifException> {
        self.exceptions.iter().filter(|e| e.lei == lei).collect()
    }

    /// Return cycle/self-loop flag strings strictly touching `lei` (never discloses unrelated LEIs).
    pub fn cycle_flags_for(&self, lei: &str) -> Vec<String> {
        self.disputed_relationships
            .iter()
            .filter(|r| {
                (r.child_lei == lei || r.parent_lei == lei)
                    && r.review_reasons
                        .iter()
                        .any(|rs| rs == "cycle" || rs == "self_loop")
            })
            .map(format_cycle_flag)
            .collect()
    }

    /// Return diagnostics scoped strictly to `lei` (plus unscoped structural corruption warnings
    /// without disclosing unrelated entity LEIs).
    pub fn diagnostics_for(&self, lei: &str) -> Vec<&GroupDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.scope_lei.as_deref() == Some(lei) || d.scope_lei.is_none())
            .collect()
    }

    pub fn global_summary(&self) -> GroupGlobalSummary {
        GroupGlobalSummary {
            total_confirmed: self.relationships.len(),
            total_historical: self.historical_relationships.len(),
            total_disputed: self.disputed_relationships.len(),
            total_excluded: self.excluded_count,
            total_exceptions: self.exceptions.len(),
            total_cycle_edges_flagged: self.cycle_edges_flagged.len(),
            duplicate_edges_skipped: self.duplicate_edges_skipped,
            duplicate_exceptions_skipped: self.duplicate_exceptions_skipped,
            total_data_rows: self.total_data_rows,
            accounting_rows_seen: self.accounting_rows_seen,
            unsupported_relationship_types: self.unsupported_relationship_types.clone(),
            unknown_relationship_types: self.unknown_relationship_types.clone(),
            header_only: self.header_only,
            coverage_incomplete: self.coverage_incomplete,
            exceptions_supplied: self.exceptions_supplied,
            exceptions_header_only: self.exceptions_header_only,
            exceptions_coverage_incomplete: self.exceptions_coverage_incomplete,
            period_format: self.period_format.clone(),
            registration_column_present: self.registration_column_present,
            freshness_policy: self.freshness_policy.clone(),
        }
    }

    pub fn has_any_material_incompleteness(&self) -> bool {
        self.coverage_incomplete || self.exceptions_coverage_incomplete
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEvidenceRef {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_number: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleComparison {
    pub relationship_type: String,
    /// One of `review`, `unchanged`, `changed`, `newly_observed`, `no_longer_observed`,
    /// `reported_inactive`, `exception`, `unknown`.
    pub state: String,
    pub before_parent_lei: Option<String>,
    pub after_parent_lei: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before_refs: Vec<GroupEvidenceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after_refs: Vec<GroupEvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupComparisonInputs {
    pub before: GroupInputFingerprint,
    pub after: GroupInputFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupComparison {
    pub lei: String,
    pub ordering_note: String,
    pub policy_note: String,
    pub inputs: GroupComparisonInputs,
    pub direct: RoleComparison,
    pub ultimate: RoleComparison,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    pub lei: String,
    pub direct_parents: Vec<GleifRelationship>,
    pub ultimate_parents: Vec<GleifRelationship>,
    pub reported_children: Vec<GleifRelationship>,
    pub disputed_relationships: Vec<GleifRelationship>,
    pub historical_relationships: Vec<GleifRelationship>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_relationships: Vec<ExcludedRelationship>,
    pub exceptions: Vec<GleifException>,
    pub duplicate_edges_skipped: usize,
    pub cycle_edges_flagged: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<GroupDiagnostic>,
    pub global_summary: GroupGlobalSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_fingerprint: Option<GroupInputFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<GroupComparison>,
}

fn format_cycle_flag(rel: &GleifRelationship) -> String {
    format!(
        "{} -> {} ({})",
        rel.child_lei, rel.parent_lei, rel.relationship_type
    )
}

fn strip_bom_once(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

fn base_filename(path: &Path) -> Option<String> {
    path.file_name().map(|n| n.to_string_lossy().into_owned())
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(mut self) -> Result<(String, u64)> {
        io::copy(&mut self, &mut io::sink())?;
        Ok((hex::encode(self.hasher.finalize()), self.bytes))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeriodIndex(String);

impl PeriodIndex {
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let stripped = raw.trim_start_matches('0');
        if stripped.is_empty() {
            return None;
        }
        Some(Self(stripped.to_string()))
    }
}

impl PartialOrd for PeriodIndex {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PeriodIndex {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.len().cmp(&other.0.len()).then(self.0.cmp(&other.0))
    }
}

#[derive(Debug, Clone, Default)]
struct PeriodSlotCols {
    period_type: Option<usize>,
    start_date: Option<usize>,
    end_date: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeriodFormat {
    None,
    CompactUntyped,
    LegacySingleUntyped,
    Typed,
}

impl PeriodFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CompactUntyped => "compact_untyped",
            Self::LegacySingleUntyped => "legacy_single_untyped",
            Self::Typed => "typed",
        }
    }
}

struct RrHeaderMap {
    expected_len: usize,
    raw_headers_lower: Vec<String>,
    child_i: usize,
    parent_i: usize,
    type_i: usize,
    status_i: usize,
    reg_status_i: Option<usize>,
    compact_start_i: Option<usize>,
    compact_end_i: Option<usize>,
    period_slots: BTreeMap<PeriodIndex, PeriodSlotCols>,
    period_format: PeriodFormat,
}

struct ExcHeaderMap {
    expected_len: usize,
    raw_headers_lower: Vec<String>,
    lei_i: usize,
    cat_i: usize,
    reason_cols: Vec<usize>,
}

fn validate_and_normalize_headers(rec: &csv::StringRecord, role: &str) -> Result<Vec<String>> {
    if rec.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: CSV file has no headers"
        )));
    }
    let mut headers = Vec::with_capacity(rec.len());
    let mut empty_positions = Vec::new();
    let mut seen: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, raw) in rec.iter().enumerate() {
        let cleaned = if i == 0 { strip_bom_once(raw) } else { raw }.trim();
        let pos = i + 1;
        if cleaned.is_empty() {
            empty_positions.push(pos);
        } else {
            let lower = cleaned.to_ascii_lowercase();
            seen.entry(lower).or_default().push(pos);
        }
        headers.push(cleaned.to_string());
    }
    if !empty_positions.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: CSV header contains empty column name(s) at 1-based position(s) {empty_positions:?}"
        )));
    }
    let dups: Vec<(String, Vec<usize>)> = seen.into_iter().filter(|(_, p)| p.len() > 1).collect();
    if !dups.is_empty() {
        let detail = dups
            .iter()
            .map(|(k, p)| format!("'{k}' at columns {p:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(IntelError::InvalidInput(format!(
            "{role}: CSV contains duplicate header name(s): {detail}"
        )));
    }
    Ok(headers)
}

fn map_unique_alias(
    headers: &[String],
    canonical: &str,
    aliases: &[&str],
    role: &str,
) -> Result<Option<usize>> {
    let mut matches = Vec::new();
    for (i, h) in headers.iter().enumerate() {
        if aliases.iter().any(|a| h.eq_ignore_ascii_case(a)) {
            matches.push((i, h.as_str()));
        }
    }
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].0)),
        _ => {
            let detail = matches
                .iter()
                .map(|(i, h)| format!("'{h}' (col {})", i + 1))
                .collect::<Vec<_>>()
                .join(", ");
            Err(IntelError::InvalidInput(format!(
                "{role}: ambiguous duplicate mapping for {canonical}: {detail}"
            )))
        }
    }
}

fn build_rr_header_map(headers: &[String]) -> Result<RrHeaderMap> {
    let role = "GLEIF RR CSV";
    let child_i = map_unique_alias(
        headers,
        "child_lei",
        &[
            "Relationship.StartNode.NodeID",
            "child_lei",
            "start_node_id",
        ],
        role,
    )?;
    let parent_i = map_unique_alias(
        headers,
        "parent_lei",
        &["Relationship.EndNode.NodeID", "parent_lei", "end_node_id"],
        role,
    )?;
    let type_i = map_unique_alias(
        headers,
        "relationship_type",
        &["Relationship.RelationshipType", "relationship_type"],
        role,
    )?;
    let status_i = map_unique_alias(
        headers,
        "relationship_status",
        &["Relationship.RelationshipStatus", "relationship_status"],
        role,
    )?;
    let reg_status_i = map_unique_alias(
        headers,
        "registration_status",
        &["Registration.RegistrationStatus", "registration_status"],
        role,
    )?;
    let compact_start_i = map_unique_alias(headers, "start_date", &["start_date"], role)?;
    let compact_end_i = map_unique_alias(headers, "end_date", &["end_date"], role)?;

    let mut missing = Vec::new();
    if child_i.is_none() {
        missing.push("Relationship.StartNode.NodeID / child_lei");
    }
    if parent_i.is_none() {
        missing.push("Relationship.EndNode.NodeID / parent_lei");
    }
    if type_i.is_none() {
        missing.push("Relationship.RelationshipType / relationship_type");
    }
    if status_i.is_none() {
        missing.push("Relationship.RelationshipStatus / relationship_status");
    }
    if !missing.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: unrecognized layout; missing required column(s): {}",
            missing.join(", ")
        )));
    }

    let mut period_slots: BTreeMap<PeriodIndex, PeriodSlotCols> = BTreeMap::new();
    for (i, h) in headers.iter().enumerate() {
        let lower = h.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("relationship.period.") {
            let mut parts = rest.split('.');
            let (Some(idx_raw), Some(field_raw), None) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if !matches!(field_raw, "periodtype" | "startdate" | "enddate") {
                continue;
            }
            let pid = PeriodIndex::parse(idx_raw).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "{role}: invalid Relationship.Period index '{idx_raw}' in header '{h}' (col {})",
                    i + 1
                ))
            })?;
            let slot = period_slots.entry(pid.clone()).or_default();
            let target = match field_raw {
                "periodtype" => &mut slot.period_type,
                "startdate" => &mut slot.start_date,
                "enddate" => &mut slot.end_date,
                _ => unreachable!(),
            };
            if let Some(prev) = *target {
                return Err(IntelError::InvalidInput(format!(
                    "{role}: ambiguous duplicate period column for slot {} field '{}' (cols {} and {})",
                    pid.0,
                    field_raw,
                    prev + 1,
                    i + 1
                )));
            }
            *target = Some(i);
        }
    }

    let has_compact = compact_start_i.is_some() || compact_end_i.is_some();
    let period_format = if has_compact && !period_slots.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: ambiguous mixture of compact date columns (start_date/end_date) and indexed Relationship.Period.N.* columns"
        )));
    } else if has_compact {
        PeriodFormat::CompactUntyped
    } else if period_slots.is_empty() {
        PeriodFormat::None
    } else if period_slots.len() == 1
        && period_slots
            .values()
            .next()
            .is_some_and(|s| s.period_type.is_none())
    {
        PeriodFormat::LegacySingleUntyped
    } else if period_slots.values().any(|s| s.period_type.is_none()) {
        return Err(IntelError::InvalidInput(format!(
            "{role}: ambiguous mixture of typed and untyped (or multiple untyped) Relationship.Period.N.* slots"
        )));
    } else {
        PeriodFormat::Typed
    };

    Ok(RrHeaderMap {
        expected_len: headers.len(),
        raw_headers_lower: headers.iter().map(|h| h.to_ascii_lowercase()).collect(),
        child_i: child_i.unwrap(),
        parent_i: parent_i.unwrap(),
        type_i: type_i.unwrap(),
        status_i: status_i.unwrap(),
        reg_status_i,
        compact_start_i,
        compact_end_i,
        period_slots,
        period_format,
    })
}

fn build_exc_header_map(headers: &[String]) -> Result<ExcHeaderMap> {
    let role = "GLEIF Exceptions CSV";
    let lei_i = map_unique_alias(headers, "lei", &["LEI", "lei"], role)?;
    let cat_i = map_unique_alias(
        headers,
        "exception_category",
        &[
            "Exception.Category",
            "ExceptionCategory",
            "exception_category",
        ],
        role,
    )?;
    let reason_single = map_unique_alias(
        headers,
        "exception_reason",
        &["Exception.Reason", "ExceptionReason", "exception_reason"],
        role,
    )?;
    // Official GLEIF REPEX 2.1 Golden Copy CSV uses numbered columns Exception.Reason.1 .. Exception.Reason.5.
    let mut numbered_reasons: BTreeMap<u32, usize> = BTreeMap::new();
    for (idx, raw_h) in headers.iter().enumerate() {
        let lower = raw_h.trim().to_ascii_lowercase();
        let suffix = lower
            .strip_prefix("exception.reason.")
            .or_else(|| lower.strip_prefix("exceptionreason."))
            .or_else(|| lower.strip_prefix("exception_reason_"));
        if let Some(num_str) = suffix
            && !num_str.is_empty()
            && num_str.bytes().all(|b| b.is_ascii_digit())
            && let Ok(slot) = num_str.parse::<u32>()
            && slot >= 1
            && numbered_reasons.insert(slot, idx).is_some()
        {
            return Err(IntelError::InvalidInput(format!(
                "{role}: duplicate numbered exception reason column for slot {slot}"
            )));
        }
    }
    if reason_single.is_some() && !numbered_reasons.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: ambiguous layout mixing single Exception.Reason and numbered Exception.Reason.N columns"
        )));
    }
    let reason_cols: Vec<usize> = if let Some(i) = reason_single {
        vec![i]
    } else {
        numbered_reasons.into_values().collect()
    };
    let mut missing = Vec::new();
    if lei_i.is_none() {
        missing.push("LEI");
    }
    if cat_i.is_none() {
        missing.push("Exception.Category / ExceptionCategory");
    }
    if reason_cols.is_empty() {
        missing.push("Exception.Reason / ExceptionReason");
    }
    if !missing.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "{role}: unrecognized layout; missing required column(s): {}",
            missing.join(", ")
        )));
    }
    Ok(ExcHeaderMap {
        expected_len: headers.len(),
        raw_headers_lower: headers.iter().map(|h| h.to_ascii_lowercase()).collect(),
        lei_i: lei_i.unwrap(),
        cat_i: cat_i.unwrap(),
        reason_cols,
    })
}

fn is_repeated_header(rec: &csv::StringRecord, raw_headers_lower: &[String]) -> bool {
    if rec.len() != raw_headers_lower.len() {
        return false;
    }
    rec.iter().enumerate().all(|(i, raw)| {
        let s = if i == 0 { strip_bom_once(raw) } else { raw }.trim();
        s.eq_ignore_ascii_case(&raw_headers_lower[i])
    })
}

fn is_all_blank_row(rec: &csv::StringRecord) -> bool {
    rec.iter().all(|c| c.trim().is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedTemporal {
    Date(NaiveDate),
    Timestamp(DateTime<Utc>),
}

/// Strictly parse ISO calendar date `YYYY-MM-DD` or RFC 3339 timestamp with explicit offset (`Z` or `±HH:MM`).
fn parse_temporal(raw: &str) -> Option<ParsedTemporal> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() == 10 {
        if b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        if !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        {
            return None;
        }
        let y: i32 = s[0..4].parse().ok()?;
        let m: u32 = s[5..7].parse().ok()?;
        let d: u32 = s[8..10].parse().ok()?;
        if !(1..=9999).contains(&y) {
            return None;
        }
        return NaiveDate::from_ymd_opt(y, m, d).map(ParsedTemporal::Date);
    }

    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    for (start, end) in [(0, 4), (5, 7), (8, 10), (11, 13), (14, 16), (17, 19)] {
        if !b[start..end].iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    let y: i32 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    let hh: u32 = s[11..13].parse().ok()?;
    let mm: u32 = s[14..16].parse().ok()?;
    let ss: u32 = s[17..19].parse().ok()?;
    if !(1..=9999).contains(&y) || NaiveDate::from_ymd_opt(y, m, d).is_none() {
        return None;
    }
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let mut pos = 19usize;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
    }
    let tz = &b[pos..];
    if tz == b"Z" {
        // valid UTC offset
    } else if tz.len() == 6
        && matches!(tz[0], b'+' | b'-')
        && tz[1].is_ascii_digit()
        && tz[2].is_ascii_digit()
        && tz[3] == b':'
        && tz[4].is_ascii_digit()
        && tz[5].is_ascii_digit()
    {
        let oh: u32 = s[pos + 1..pos + 3].parse().ok()?;
        let om: u32 = s[pos + 4..pos + 6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
    } else {
        return None;
    }

    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| ParsedTemporal::Timestamp(dt.to_utc()))
}

fn temporal_semantic_key(raw: &str) -> (u8, String) {
    match parse_temporal(raw) {
        Some(ParsedTemporal::Date(d)) => (0, d.format("%Y-%m-%d").to_string()),
        Some(ParsedTemporal::Timestamp(ts)) => {
            (1, ts.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
        }
        None => (2, raw.trim().to_string()),
    }
}

fn temporal_start_utc(t: ParsedTemporal) -> DateTime<Utc> {
    match t {
        ParsedTemporal::Date(d) => d.and_time(NaiveTime::MIN).and_utc(),
        ParsedTemporal::Timestamp(ts) => ts,
    }
}

fn temporal_end_utc(t: ParsedTemporal) -> DateTime<Utc> {
    match t {
        ParsedTemporal::Date(d) => d
            .and_time(NaiveTime::from_hms_nano_opt(23, 59, 59, 999_999_999).unwrap())
            .and_utc(),
        ParsedTemporal::Timestamp(ts) => ts,
    }
}

fn start_le_end(start: ParsedTemporal, end: ParsedTemporal) -> bool {
    match (start, end) {
        (ParsedTemporal::Date(s), ParsedTemporal::Date(e)) => s <= e,
        (ParsedTemporal::Timestamp(s), ParsedTemporal::Timestamp(e)) => s <= e,
        (ParsedTemporal::Date(_), ParsedTemporal::Timestamp(e)) => temporal_start_utc(start) <= e,
        (ParsedTemporal::Timestamp(s), ParsedTemporal::Date(_)) => s <= temporal_end_utc(end),
    }
}

fn start_after_end(start: ParsedTemporal, end: ParsedTemporal) -> bool {
    !start_le_end(start, end)
}

fn intervals_overlap(
    a_start: Option<&str>,
    a_end: Option<&str>,
    b_start: Option<&str>,
    b_end: Option<&str>,
) -> bool {
    let as_p = a_start.and_then(parse_temporal);
    let ae_p = a_end.and_then(parse_temporal);
    let bs_p = b_start.and_then(parse_temporal);
    let be_p = b_end.and_then(parse_temporal);
    if let (Some(s), Some(e)) = (as_p, be_p)
        && start_after_end(s, e)
    {
        return false;
    }
    if let (Some(s), Some(e)) = (bs_p, ae_p)
        && start_after_end(s, e)
    {
        return false;
    }
    true
}

fn role_exception_category(role: &str) -> Option<&'static str> {
    match role {
        ROLE_DIRECT => Some(EXC_CAT_DIRECT),
        ROLE_ULTIMATE => Some(EXC_CAT_ULTIMATE),
        _ => None,
    }
}

fn get_opt(rec: &csv::StringRecord, i: usize) -> Option<String> {
    rec.get(i)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Default)]
struct DiagSink {
    items: Vec<GroupDiagnostic>,
    total: usize,
    truncated: bool,
    entity_role_errors: BTreeMap<(String, Option<String>), BTreeSet<String>>,
}

impl DiagSink {
    fn push(&mut self, diag: GroupDiagnostic) {
        self.total += 1;
        if diag.severity == "error"
            && let Some(ref lei) = diag.scope_lei
        {
            self.entity_role_errors
                .entry((lei.clone(), diag.relationship_type.clone()))
                .or_default()
                .insert(diag.code.clone());
        }
        if self.items.len() < MAX_DIAGNOSTICS {
            self.items.push(diag);
        } else {
            self.truncated = true;
        }
    }
}

#[derive(Default)]
struct ExcludedSink {
    items: Vec<ExcludedRelationship>,
    count: usize,
    truncated: bool,
    entity_role_excluded: BTreeMap<(String, Option<String>), BTreeSet<String>>,
}

impl ExcludedSink {
    fn push(&mut self, ex: ExcludedRelationship) {
        self.count += 1;
        if let Some(ref lei) = ex.child_lei {
            self.entity_role_excluded
                .entry((lei.clone(), ex.relationship_type.clone()))
                .or_default()
                .insert(ex.reason_code.clone());
        }
        if self.items.len() < MAX_EXCLUDED_STORED {
            self.items.push(ex);
        } else {
            self.truncated = true;
        }
    }
}

enum StatusEligibility {
    Active {
        freshness: Option<String>,
    },
    Historical {
        freshness: Option<String>,
    },
    Disputed {
        reason_code: &'static str,
        message: String,
    },
    Excluded {
        category: &'static str,
        reason_code: &'static str,
        message: String,
    },
}

fn classify_statuses(
    rel_status: &str,
    reg_status: Option<&str>,
    has_reg_col: bool,
) -> StatusEligibility {
    match rel_status {
        "ACTIVE" => {
            if !has_reg_col {
                return StatusEligibility::Active { freshness: None };
            }
            match reg_status.unwrap_or("MISSING") {
                "PUBLISHED" => StatusEligibility::Active { freshness: None },
                "LAPSED" => StatusEligibility::Active {
                    freshness: Some("lapsed".to_string()),
                },
                "RETIRED" => StatusEligibility::Disputed {
                    reason_code: "registration_status_contradicts_active",
                    message: "relationship_status is ACTIVE while registration_status is RETIRED"
                        .to_string(),
                },
                "ANNULLED" => StatusEligibility::Excluded {
                    category: "annulled",
                    reason_code: "registration_annulled",
                    message: "registration_status is ANNULLED; cannot confirm an active parent"
                        .to_string(),
                },
                "DUPLICATE" => StatusEligibility::Excluded {
                    category: "duplicate",
                    reason_code: "registration_duplicate",
                    message: "registration_status is DUPLICATE; cannot confirm an active parent"
                        .to_string(),
                },
                "PENDING_VALIDATION" | "PENDING_TRANSFER" | "PENDING_ARCHIVAL" => {
                    StatusEligibility::Excluded {
                        category: "pending",
                        reason_code: "registration_pending",
                        message: format!(
                            "registration_status is {}; pending records cannot confirm an active parent",
                            reg_status.unwrap_or("MISSING")
                        ),
                    }
                }
                "MISSING" => StatusEligibility::Excluded {
                    category: "missing",
                    reason_code: "missing_registration_status",
                    message: "Registration.RegistrationStatus is missing on an ACTIVE record"
                        .to_string(),
                },
                other => StatusEligibility::Excluded {
                    category: "unsupported",
                    reason_code: "registration_not_usable",
                    message: format!(
                        "unsupported or non-usable registration_status '{other}' on an ACTIVE record"
                    ),
                },
            }
        }
        "INACTIVE" => {
            if !has_reg_col {
                return StatusEligibility::Historical { freshness: None };
            }
            match reg_status.unwrap_or("MISSING") {
                "PUBLISHED" | "RETIRED" => StatusEligibility::Historical { freshness: None },
                "LAPSED" => StatusEligibility::Historical {
                    freshness: Some("lapsed".to_string()),
                },
                "ANNULLED" => StatusEligibility::Excluded {
                    category: "annulled",
                    reason_code: "registration_annulled",
                    message: "INACTIVE record carries registration_status ANNULLED".to_string(),
                },
                "DUPLICATE" => StatusEligibility::Excluded {
                    category: "duplicate",
                    reason_code: "registration_duplicate",
                    message: "INACTIVE record carries registration_status DUPLICATE".to_string(),
                },
                "PENDING_VALIDATION" | "PENDING_TRANSFER" | "PENDING_ARCHIVAL" => {
                    StatusEligibility::Excluded {
                        category: "pending",
                        reason_code: "registration_pending",
                        message: format!(
                            "INACTIVE record carries pending registration_status {}",
                            reg_status.unwrap_or("MISSING")
                        ),
                    }
                }
                "MISSING" => StatusEligibility::Excluded {
                    category: "missing",
                    reason_code: "missing_registration_status",
                    message: "Registration.RegistrationStatus is missing on an INACTIVE record"
                        .to_string(),
                },
                other => StatusEligibility::Excluded {
                    category: "unsupported",
                    reason_code: "registration_not_usable",
                    message: format!(
                        "unsupported registration_status '{other}' on an INACTIVE record"
                    ),
                },
            }
        }
        "RETIRED" => {
            if !has_reg_col {
                return StatusEligibility::Historical { freshness: None };
            }
            match reg_status.unwrap_or("MISSING") {
                "PUBLISHED" | "RETIRED" => StatusEligibility::Historical { freshness: None },
                "LAPSED" => StatusEligibility::Historical {
                    freshness: Some("lapsed".to_string()),
                },
                other => StatusEligibility::Excluded {
                    category: "unsupported",
                    reason_code: "registration_not_usable",
                    message: format!(
                        "non-usable registration_status '{other}' on a RETIRED record"
                    ),
                },
            }
        }
        "NULL" => match reg_status.unwrap_or("MISSING") {
            "ANNULLED" => StatusEligibility::Excluded {
                category: "annulled",
                reason_code: "null_annulled",
                message: "record is NULL/ANNULLED; withdrawn in error and cannot confirm a parent"
                    .to_string(),
            },
            "DUPLICATE" => StatusEligibility::Excluded {
                category: "duplicate",
                reason_code: "null_duplicate",
                message: "record is NULL/DUPLICATE; superseded duplicate cannot confirm a parent"
                    .to_string(),
            },
            other => StatusEligibility::Excluded {
                category: "missing",
                reason_code: "null_relationship_status",
                message: format!(
                    "relationship_status is NULL (registration_status={other}); cannot confirm a parent"
                ),
            },
        },
        "ANNULLED" => StatusEligibility::Excluded {
            category: "annulled",
            reason_code: "annulled_relationship_status",
            message: "relationship_status is ANNULLED; cannot confirm a parent or valid history"
                .to_string(),
        },
        "DUPLICATE" => StatusEligibility::Excluded {
            category: "duplicate",
            reason_code: "duplicate_relationship_status",
            message: "relationship_status is DUPLICATE; cannot confirm a parent or valid history"
                .to_string(),
        },
        "MISSING" => StatusEligibility::Excluded {
            category: "missing",
            reason_code: "missing_relationship_status",
            message: "Relationship.RelationshipStatus is blank or missing".to_string(),
        },
        other => StatusEligibility::Excluded {
            category: "unsupported",
            reason_code: "unsupported_relationship_status",
            message: format!(
                "unsupported relationship_status '{other}'; only affirmative ACTIVE/INACTIVE/RETIRED values are eligible"
            ),
        },
    }
}

/// Convenience helper parsing two in-memory byte slices.
pub fn parse_gleif_level2_csv(
    rr_bytes: &[u8],
    exceptions_bytes: Option<&[u8]>,
) -> Result<CorporateGroupGraph> {
    parse_gleif_level2_reader(rr_bytes, exceptions_bytes)
}

/// Open local files with contextual `InvalidInput` (exit 3) diagnostics and return the graph with
/// exact consumed-byte SHA-256 fingerprints (basenames only; never records private absolute paths).
pub fn parse_gleif_level2_files(
    rr_path: &Path,
    exceptions_path: Option<&Path>,
    role: &str,
) -> Result<(CorporateGroupGraph, GroupInputFingerprint)> {
    let meta = std::fs::metadata(rr_path).map_err(|e| {
        IntelError::InvalidInput(format!("unreadable relationships file ({role}): {e}"))
    })?;
    if meta.is_dir() {
        return Err(IntelError::InvalidInput(format!(
            "unreadable relationships file ({role}): expected a CSV file, got a directory"
        )));
    }
    let rr_file = std::fs::File::open(rr_path).map_err(|e| {
        IntelError::InvalidInput(format!("unreadable relationships file ({role}): {e}"))
    })?;
    let rr_reader = io::BufReader::with_capacity(64 * 1024, rr_file);
    let exc_reader = match exceptions_path {
        Some(p) => {
            let em = std::fs::metadata(p).map_err(|e| {
                IntelError::InvalidInput(format!("unreadable exceptions file ({role}): {e}"))
            })?;
            if em.is_dir() {
                return Err(IntelError::InvalidInput(format!(
                    "unreadable exceptions file ({role}): expected a CSV file, got a directory"
                )));
            }
            let f = std::fs::File::open(p).map_err(|e| {
                IntelError::InvalidInput(format!("unreadable exceptions file ({role}): {e}"))
            })?;
            Some(io::BufReader::with_capacity(64 * 1024, f))
        }
        None => None,
    };
    let (mut graph, mut fp) =
        parse_gleif_level2_reader_with_fingerprints(rr_reader, exc_reader, role)?;
    fp.filename = base_filename(rr_path);
    fp.exceptions_filename = exceptions_path.and_then(base_filename);
    graph.input_fingerprint = Some(fp.clone());
    Ok((graph, fp))
}

/// Streaming reader preserving the existing public signature.
pub fn parse_gleif_level2_reader<R1: Read, R2: Read>(
    rr_reader: R1,
    exceptions_reader: Option<R2>,
) -> Result<CorporateGroupGraph> {
    let (graph, _) =
        parse_gleif_level2_reader_with_fingerprints(rr_reader, exceptions_reader, "current")?;
    Ok(graph)
}

/// Streaming parser computing exact consumed-byte SHA-256 fingerprints and applying conservative,
/// order-independent, cross-type graph validation.
pub fn parse_gleif_level2_reader_with_fingerprints<R1: Read, R2: Read>(
    rr_reader: R1,
    exceptions_reader: Option<R2>,
    role: &str,
) -> Result<(CorporateGroupGraph, GroupInputFingerprint)> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(HashingReader::new(rr_reader));

    let mut rec_iter = rdr.records();
    let header_rec = rec_iter
        .next()
        .ok_or_else(|| {
            IntelError::InvalidInput("GLEIF RR CSV: file is empty (missing header row)".to_string())
        })?
        .map_err(|e| IntelError::InvalidInput(format!("GLEIF RR CSV: invalid header row: {e}")))?;
    let headers = validate_and_normalize_headers(&header_rec, "GLEIF RR CSV")?;
    let hmap = build_rr_header_map(&headers)?;
    let has_reg_col = hmap.reg_status_i.is_some();

    let mut diags = DiagSink::default();
    let mut excluded = ExcludedSink::default();
    let mut active_set: BTreeSet<GleifRelationship> = BTreeSet::new();
    let mut historical_set: BTreeSet<GleifRelationship> = BTreeSet::new();
    let mut disputed_seed: BTreeMap<GleifRelationship, BTreeSet<String>> = BTreeMap::new();
    let mut annulled_claims: Vec<ClaimInterval> = Vec::new();
    let mut duplicate_claims: Vec<ClaimInterval> = Vec::new();
    let mut unsupported_relationship_types: BTreeMap<String, usize> = BTreeMap::new();
    let mut unknown_relationship_types: BTreeMap<String, usize> = BTreeMap::new();
    let mut duplicate_edges_skipped = 0usize;
    let mut total_data_rows = 0usize;
    let mut accounting_rows_seen = 0usize;
    let mut coverage_incomplete = false;

    for (idx_zero, res) in rec_iter.enumerate() {
        // Use 1-based logical CSV record numbers (header = 1, first data row = 2) because
        // `csv-core`'s `Position::line()` is off by one on CRLF-terminated records.
        let row_number = (idx_zero as u64) + 2;
        let rec = match res {
            Ok(r) => r,
            Err(e) => {
                coverage_incomplete = true;
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "relationships".to_string(),
                    severity: "error".to_string(),
                    scope_lei: None,
                    relationship_type: None,
                    code: "csv_parse_error".to_string(),
                    message: format!("CSV parse error: {e}"),
                });
                continue;
            }
        };
        if is_all_blank_row(&rec) {
            continue;
        }
        if is_repeated_header(&rec, &hmap.raw_headers_lower) {
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "warning".to_string(),
                scope_lei: None,
                relationship_type: None,
                code: "repeated_header".to_string(),
                message: "repeated CSV header row encountered inside data body and skipped"
                    .to_string(),
            });
            continue;
        }
        total_data_rows += 1;

        if rec.len() != hmap.expected_len {
            coverage_incomplete = true;
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "error".to_string(),
                scope_lei: None,
                relationship_type: None,
                code: "row_column_count_mismatch".to_string(),
                message: format!(
                    "expected {} columns from header, found {}",
                    hmap.expected_len,
                    rec.len()
                ),
            });
            continue;
        }

        let raw_child = get_opt(&rec, hmap.child_i);
        let raw_parent = get_opt(&rec, hmap.parent_i);
        let raw_type = get_opt(&rec, hmap.type_i);
        let raw_status = get_opt(&rec, hmap.status_i);
        let raw_reg = hmap.reg_status_i.and_then(|i| get_opt(&rec, i));

        let Some(rt) = raw_type else {
            let scoped = raw_child.as_deref().and_then(normalize_lei);
            if scoped.is_none() {
                coverage_incomplete = true;
            }
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "error".to_string(),
                scope_lei: scoped.clone(),
                relationship_type: None,
                code: "missing_relationship_type".to_string(),
                message: "Relationship.RelationshipType is missing".to_string(),
            });
            excluded.push(ExcludedRelationship {
                child_lei: scoped,
                parent_lei: raw_parent.as_deref().and_then(normalize_lei),
                relationship_type: None,
                relationship_status: raw_status.map(|s| s.to_ascii_uppercase()),
                registration_status: raw_reg.map(|s| s.to_ascii_uppercase()),
                category: "missing".to_string(),
                reason_code: "missing_relationship_type".to_string(),
                message: "Relationship.RelationshipType is missing".to_string(),
                start_date: None,
                end_date: None,
                typed_periods: Vec::new(),
                row_number: Some(row_number),
            });
            continue;
        };

        let rtype = rt.to_ascii_uppercase();
        if KNOWN_NON_ACCOUNTING_TYPES.contains(&rtype.as_str()) {
            *unsupported_relationship_types.entry(rtype).or_insert(0) += 1;
            continue;
        }
        if rtype != ROLE_DIRECT && rtype != ROLE_ULTIMATE {
            let scoped = raw_child.as_deref().and_then(normalize_lei);
            if scoped.is_none() {
                coverage_incomplete = true;
            }
            *unknown_relationship_types.entry(rtype.clone()).or_insert(0) += 1;
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "error".to_string(),
                scope_lei: scoped.clone(),
                relationship_type: None,
                code: "unknown_relationship_type".to_string(),
                message: format!(
                    "unrecognized relationship type '{rtype}' excluded from accounting consolidation graph"
                ),
            });
            excluded.push(ExcludedRelationship {
                child_lei: scoped,
                parent_lei: raw_parent.as_deref().and_then(normalize_lei),
                relationship_type: Some(rtype.clone()),
                relationship_status: raw_status.map(|s| s.to_ascii_uppercase()),
                registration_status: raw_reg.map(|s| s.to_ascii_uppercase()),
                category: "unsupported".to_string(),
                reason_code: "unknown_relationship_type".to_string(),
                message: format!("unrecognized relationship type '{rtype}'"),
                start_date: None,
                end_date: None,
                typed_periods: Vec::new(),
                row_number: Some(row_number),
            });
            continue;
        }

        accounting_rows_seen += 1;

        let child_opt = raw_child.as_deref().and_then(normalize_lei);
        let parent_opt = raw_parent.as_deref().and_then(normalize_lei);
        let (Some(child_lei), Some(parent_lei)) = (child_opt.clone(), parent_opt.clone()) else {
            coverage_incomplete = true;
            let code = if child_opt.is_none() {
                "invalid_child_lei"
            } else {
                "invalid_parent_lei"
            };
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "error".to_string(),
                scope_lei: child_opt.clone(),
                relationship_type: Some(rtype.clone()),
                code: code.to_string(),
                message: format!(
                    "accounting row has invalid/missing LEI (child={:?}, parent={:?})",
                    raw_child.as_deref(),
                    raw_parent.as_deref()
                ),
            });
            excluded.push(ExcludedRelationship {
                child_lei: child_opt,
                parent_lei: parent_opt,
                relationship_type: Some(rtype),
                relationship_status: raw_status.map(|s| s.to_ascii_uppercase()),
                registration_status: raw_reg.map(|s| s.to_ascii_uppercase()),
                category: "invalid".to_string(),
                reason_code: code.to_string(),
                message: "invalid or missing LEI on accounting relationship row".to_string(),
                start_date: None,
                end_date: None,
                typed_periods: Vec::new(),
                row_number: Some(row_number),
            });
            continue;
        };

        // Extract and strictly validate periods according to header slot indices and types.
        let mut rel_periods: Vec<GleifPeriod> = Vec::new();
        let mut all_typed_periods: Vec<GleifPeriod> = Vec::new();
        let mut rel_period_error: Option<(&'static str, String)> = None;

        match hmap.period_format {
            PeriodFormat::None => {}
            PeriodFormat::CompactUntyped => {
                let s = hmap.compact_start_i.and_then(|i| get_opt(&rec, i));
                let e = hmap.compact_end_i.and_then(|i| get_opt(&rec, i));
                if s.is_some() || e.is_some() {
                    if let Some(err) = validate_period_pair(s.as_deref(), e.as_deref()) {
                        rel_period_error = Some(err);
                    }
                    let gp = GleifPeriod {
                        period_type: None,
                        start_date: s,
                        end_date: e,
                        source_slot: Some("compact".to_string()),
                    };
                    all_typed_periods.push(gp.clone());
                    rel_periods.push(gp);
                }
            }
            PeriodFormat::LegacySingleUntyped => {
                if let Some((pid, slot)) = hmap.period_slots.iter().next() {
                    let s = slot.start_date.and_then(|i| get_opt(&rec, i));
                    let e = slot.end_date.and_then(|i| get_opt(&rec, i));
                    if s.is_some() || e.is_some() {
                        if let Some(err) = validate_period_pair(s.as_deref(), e.as_deref()) {
                            rel_period_error = Some(err);
                        }
                        let gp = GleifPeriod {
                            period_type: None,
                            start_date: s,
                            end_date: e,
                            source_slot: Some(pid.0.clone()),
                        };
                        all_typed_periods.push(gp.clone());
                        rel_periods.push(gp);
                    }
                }
            }
            PeriodFormat::Typed => {
                for (pid, slot) in &hmap.period_slots {
                    let pt_raw = slot.period_type.and_then(|i| get_opt(&rec, i));
                    let s = slot.start_date.and_then(|i| get_opt(&rec, i));
                    let e = slot.end_date.and_then(|i| get_opt(&rec, i));
                    if pt_raw.is_none() && s.is_none() && e.is_none() {
                        continue;
                    }
                    let Some(pt_str) = pt_raw else {
                        rel_period_error.get_or_insert((
                            "missing_period_type",
                            format!("Relationship.Period.{} has dates without periodType", pid.0),
                        ));
                        continue;
                    };
                    let pt = pt_str.to_ascii_uppercase();
                    if pt == "RELATIONSHIP_PERIOD" {
                        if s.is_none() && e.is_none() {
                            rel_period_error.get_or_insert((
                                "empty_relationship_period",
                                format!(
                                    "Relationship.Period.{} declares RELATIONSHIP_PERIOD with both startDate and endDate blank",
                                    pid.0
                                ),
                            ));
                            continue;
                        }
                        if let Some(err) = validate_period_pair(s.as_deref(), e.as_deref()) {
                            rel_period_error.get_or_insert((
                                err.0,
                                format!("Relationship.Period.{}: {}", pid.0, err.1),
                            ));
                        }
                        let gp = GleifPeriod {
                            period_type: Some(pt),
                            start_date: s,
                            end_date: e,
                            source_slot: Some(pid.0.clone()),
                        };
                        all_typed_periods.push(gp.clone());
                        rel_periods.push(gp);
                    } else if matches!(pt.as_str(), "ACCOUNTING_PERIOD" | "DOCUMENT_FILING_PERIOD")
                    {
                        if let Some((code, msg)) = validate_period_pair(s.as_deref(), e.as_deref())
                        {
                            let err_code = if code == "invalid_date" {
                                "invalid_non_relationship_date"
                            } else {
                                "reversed_non_relationship_period"
                            };
                            rel_period_error.get_or_insert((
                                err_code,
                                format!("Relationship.Period.{} ({pt}): {msg}", pid.0),
                            ));
                        }
                        all_typed_periods.push(GleifPeriod {
                            period_type: Some(pt),
                            start_date: s,
                            end_date: e,
                            source_slot: Some(pid.0.clone()),
                        });
                    } else {
                        rel_period_error.get_or_insert((
                            "unknown_period_type",
                            format!(
                                "Relationship.Period.{} has unknown periodType '{pt}'",
                                pid.0
                            ),
                        ));
                        all_typed_periods.push(GleifPeriod {
                            period_type: Some(pt),
                            start_date: s,
                            end_date: e,
                            source_slot: Some(pid.0.clone()),
                        });
                    }
                }
            }
        }

        // Canonicalize periods independently of slot order (deduplicating exact semantic repeats,
        // with deterministic raw-string tie-breaking so equivalent timezone offsets never depend on slot order).
        let period_sort = |a: &GleifPeriod, b: &GleifPeriod| {
            a.cmp(b)
                .then_with(|| a.start_date.cmp(&b.start_date))
                .then_with(|| a.end_date.cmp(&b.end_date))
        };
        all_typed_periods.sort_by(period_sort);
        all_typed_periods.dedup();
        rel_periods.sort_by(period_sort);
        rel_periods.dedup();

        let rel_status = raw_status
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_else(|| "MISSING".to_string());
        let reg_status_norm = if has_reg_col {
            Some(
                raw_reg
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_else(|| "MISSING".to_string()),
            )
        } else {
            None
        };

        if let Some((err_code, err_msg)) = rel_period_error {
            let (first_s, first_e) = rel_periods
                .first()
                .map(|p| (p.start_date.clone(), p.end_date.clone()))
                .unwrap_or((None, None));
            diags.push(GroupDiagnostic {
                row_number: Some(row_number),
                file_role: "relationships".to_string(),
                severity: "error".to_string(),
                scope_lei: Some(child_lei.clone()),
                relationship_type: Some(rtype.clone()),
                code: err_code.to_string(),
                message: err_msg.clone(),
            });
            excluded.push(ExcludedRelationship {
                child_lei: Some(child_lei),
                parent_lei: Some(parent_lei),
                relationship_type: Some(rtype),
                relationship_status: Some(rel_status),
                registration_status: reg_status_norm,
                category: "invalid".to_string(),
                reason_code: err_code.to_string(),
                message: err_msg,
                start_date: first_s,
                end_date: first_e,
                typed_periods: all_typed_periods,
                row_number: Some(row_number),
            });
            continue;
        }

        let elig = classify_statuses(&rel_status, reg_status_norm.as_deref(), has_reg_col);

        // Record annulled/duplicate overlap markers (for same-file conflict detection).
        if matches!(
            &elig,
            StatusEligibility::Excluded { reason_code, .. }
                if matches!(*reason_code, "null_annulled" | "annulled_relationship_status" | "registration_annulled")
        ) {
            if rel_periods.is_empty() {
                annulled_claims.push((
                    child_lei.clone(),
                    parent_lei.clone(),
                    rtype.clone(),
                    None,
                    None,
                ));
            } else {
                for p in &rel_periods {
                    annulled_claims.push((
                        child_lei.clone(),
                        parent_lei.clone(),
                        rtype.clone(),
                        p.start_date.clone(),
                        p.end_date.clone(),
                    ));
                }
            }
        } else if matches!(
            &elig,
            StatusEligibility::Excluded { reason_code, .. }
                if matches!(*reason_code, "null_duplicate" | "duplicate_relationship_status" | "registration_duplicate")
        ) {
            if rel_periods.is_empty() {
                duplicate_claims.push((
                    child_lei.clone(),
                    parent_lei.clone(),
                    rtype.clone(),
                    None,
                    None,
                ));
            } else {
                for p in &rel_periods {
                    duplicate_claims.push((
                        child_lei.clone(),
                        parent_lei.clone(),
                        rtype.clone(),
                        p.start_date.clone(),
                        p.end_date.clone(),
                    ));
                }
            }
        }

        match elig {
            StatusEligibility::Excluded {
                category,
                reason_code,
                message,
            } => {
                let (s, e) = rel_periods
                    .first()
                    .map(|p| (p.start_date.clone(), p.end_date.clone()))
                    .unwrap_or((None, None));
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "relationships".to_string(),
                    severity: "warning".to_string(),
                    scope_lei: Some(child_lei.clone()),
                    relationship_type: Some(rtype.clone()),
                    code: reason_code.to_string(),
                    message: message.clone(),
                });
                excluded.push(ExcludedRelationship {
                    child_lei: Some(child_lei),
                    parent_lei: Some(parent_lei),
                    relationship_type: Some(rtype),
                    relationship_status: Some(rel_status),
                    registration_status: reg_status_norm,
                    category: category.to_string(),
                    reason_code: reason_code.to_string(),
                    message,
                    start_date: s,
                    end_date: e,
                    typed_periods: all_typed_periods,
                    row_number: Some(row_number),
                });
            }
            StatusEligibility::Disputed {
                reason_code,
                message,
            } => {
                let (s, e) = rel_periods
                    .first()
                    .map(|p| (p.start_date.clone(), p.end_date.clone()))
                    .unwrap_or((None, None));
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "relationships".to_string(),
                    severity: "error".to_string(),
                    scope_lei: Some(child_lei.clone()),
                    relationship_type: Some(rtype.clone()),
                    code: reason_code.to_string(),
                    message,
                });
                let rel = GleifRelationship {
                    child_lei,
                    parent_lei,
                    relationship_type: rtype,
                    relationship_status: rel_status,
                    registration_status: reg_status_norm,
                    start_date: s,
                    end_date: e,
                    source_name: SOURCE_ID.to_string(),
                    typed_periods: all_typed_periods,
                    freshness: None,
                    review_reasons: Vec::new(),
                };
                disputed_seed
                    .entry(rel)
                    .or_default()
                    .insert(reason_code.to_string());
            }
            StatusEligibility::Active { freshness } => {
                if freshness.as_deref() == Some("lapsed") {
                    diags.push(GroupDiagnostic {
                        row_number: Some(row_number),
                        file_role: "relationships".to_string(),
                        severity: "warning".to_string(),
                        scope_lei: Some(child_lei.clone()),
                        relationship_type: Some(rtype.clone()),
                        code: "lapsed_registration".to_string(),
                        message: "Registration.RegistrationStatus is LAPSED; retained as a stale freshness caveat (not treated as termination)".to_string(),
                    });
                }
                if rel_periods.len() > 1 {
                    let msg = "ACTIVE row contains multiple incompatible RELATIONSHIP_PERIOD entries; refusing to choose by slot position".to_string();
                    diags.push(GroupDiagnostic {
                        row_number: Some(row_number),
                        file_role: "relationships".to_string(),
                        severity: "error".to_string(),
                        scope_lei: Some(child_lei.clone()),
                        relationship_type: Some(rtype.clone()),
                        code: "ambiguous_relationship_periods".to_string(),
                        message: msg,
                    });
                    let rel = GleifRelationship {
                        child_lei,
                        parent_lei,
                        relationship_type: rtype,
                        relationship_status: rel_status,
                        registration_status: reg_status_norm,
                        start_date: None,
                        end_date: None,
                        source_name: SOURCE_ID.to_string(),
                        typed_periods: all_typed_periods,
                        freshness,
                        review_reasons: Vec::new(),
                    };
                    disputed_seed
                        .entry(rel)
                        .or_default()
                        .insert("ambiguous_relationship_periods".to_string());
                    continue;
                }
                let (s, e) = rel_periods
                    .first()
                    .map(|p| (p.start_date.clone(), p.end_date.clone()))
                    .unwrap_or((None, None));
                if e.is_some() {
                    let msg = "ACTIVE record carries a closed RELATIONSHIP_PERIOD endDate; status contradicts period evidence".to_string();
                    diags.push(GroupDiagnostic {
                        row_number: Some(row_number),
                        file_role: "relationships".to_string(),
                        severity: "error".to_string(),
                        scope_lei: Some(child_lei.clone()),
                        relationship_type: Some(rtype.clone()),
                        code: "status_period_contradiction".to_string(),
                        message: msg,
                    });
                    let rel = GleifRelationship {
                        child_lei,
                        parent_lei,
                        relationship_type: rtype,
                        relationship_status: rel_status,
                        registration_status: reg_status_norm,
                        start_date: s,
                        end_date: e,
                        source_name: SOURCE_ID.to_string(),
                        typed_periods: all_typed_periods,
                        freshness,
                        review_reasons: Vec::new(),
                    };
                    disputed_seed
                        .entry(rel)
                        .or_default()
                        .insert("status_period_contradiction".to_string());
                    continue;
                }
                let rel = GleifRelationship {
                    child_lei,
                    parent_lei,
                    relationship_type: rtype,
                    relationship_status: rel_status,
                    registration_status: reg_status_norm,
                    start_date: s,
                    end_date: None,
                    source_name: SOURCE_ID.to_string(),
                    typed_periods: all_typed_periods,
                    freshness,
                    review_reasons: Vec::new(),
                };
                if !active_set.insert(rel) {
                    duplicate_edges_skipped += 1;
                }
            }
            StatusEligibility::Historical { freshness } => {
                if freshness.as_deref() == Some("lapsed") {
                    diags.push(GroupDiagnostic {
                        row_number: Some(row_number),
                        file_role: "relationships".to_string(),
                        severity: "warning".to_string(),
                        scope_lei: Some(child_lei.clone()),
                        relationship_type: Some(rtype.clone()),
                        code: "lapsed_registration".to_string(),
                        message: "Historical record carries Registration.RegistrationStatus LAPSED"
                            .to_string(),
                    });
                }
                if rel_periods.is_empty() {
                    let rel = GleifRelationship {
                        child_lei,
                        parent_lei,
                        relationship_type: rtype,
                        relationship_status: rel_status,
                        registration_status: reg_status_norm,
                        start_date: None,
                        end_date: None,
                        source_name: SOURCE_ID.to_string(),
                        typed_periods: all_typed_periods,
                        freshness,
                        review_reasons: Vec::new(),
                    };
                    if !historical_set.insert(rel) {
                        duplicate_edges_skipped += 1;
                    }
                } else {
                    let has_open = rel_periods.iter().any(|p| p.end_date.is_none());
                    let has_closed = rel_periods.iter().any(|p| p.end_date.is_some());
                    if has_open && has_closed {
                        diags.push(GroupDiagnostic {
                            row_number: Some(row_number),
                            file_role: "relationships".to_string(),
                            severity: "error".to_string(),
                            scope_lei: Some(child_lei.clone()),
                            relationship_type: Some(rtype.clone()),
                            code: "ambiguous_relationship_periods".to_string(),
                            message:
                                "INACTIVE row mixes open and closed RELATIONSHIP_PERIOD entries"
                                    .to_string(),
                        });
                        let rel = GleifRelationship {
                            child_lei,
                            parent_lei,
                            relationship_type: rtype,
                            relationship_status: rel_status,
                            registration_status: reg_status_norm,
                            start_date: None,
                            end_date: None,
                            source_name: SOURCE_ID.to_string(),
                            typed_periods: all_typed_periods,
                            freshness,
                            review_reasons: Vec::new(),
                        };
                        disputed_seed
                            .entry(rel)
                            .or_default()
                            .insert("ambiguous_relationship_periods".to_string());
                    } else if rel_periods.len() > 1 && has_open {
                        diags.push(GroupDiagnostic {
                            row_number: Some(row_number),
                            file_role: "relationships".to_string(),
                            severity: "error".to_string(),
                            scope_lei: Some(child_lei.clone()),
                            relationship_type: Some(rtype.clone()),
                            code: "ambiguous_relationship_periods".to_string(),
                            message:
                                "INACTIVE row contains multiple incompatible open RELATIONSHIP_PERIOD entries"
                                    .to_string(),
                        });
                        let rel = GleifRelationship {
                            child_lei,
                            parent_lei,
                            relationship_type: rtype,
                            relationship_status: rel_status,
                            registration_status: reg_status_norm,
                            start_date: None,
                            end_date: None,
                            source_name: SOURCE_ID.to_string(),
                            typed_periods: all_typed_periods,
                            freshness,
                            review_reasons: Vec::new(),
                        };
                        disputed_seed
                            .entry(rel)
                            .or_default()
                            .insert("ambiguous_relationship_periods".to_string());
                    } else {
                        for p in rel_periods {
                            let rel = GleifRelationship {
                                child_lei: child_lei.clone(),
                                parent_lei: parent_lei.clone(),
                                relationship_type: rtype.clone(),
                                relationship_status: rel_status.clone(),
                                registration_status: reg_status_norm.clone(),
                                start_date: p.start_date,
                                end_date: p.end_date,
                                source_name: SOURCE_ID.to_string(),
                                typed_periods: all_typed_periods.clone(),
                                freshness: freshness.clone(),
                                review_reasons: Vec::new(),
                            };
                            if !historical_set.insert(rel) {
                                duplicate_edges_skipped += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    let (rr_sha256, rr_bytes) = rdr.into_inner().finish()?;

    // Parse optional exceptions CSV (strict headers, BOM-safe, dotted + compact aliases).
    let mut exc_set: BTreeSet<GleifException> = BTreeSet::new();
    let mut duplicate_exceptions_skipped = 0usize;
    let mut exceptions_supplied = false;
    let mut exceptions_header_only = false;
    let mut exceptions_coverage_incomplete = false;
    let mut exc_sha256: Option<String> = None;
    let mut exc_bytes: Option<u64> = None;

    if let Some(er) = exceptions_reader {
        exceptions_supplied = true;
        let mut erdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(HashingReader::new(er));
        let mut eiter = erdr.records();
        let eheader_rec = eiter
            .next()
            .ok_or_else(|| {
                IntelError::InvalidInput(
                    "GLEIF Exceptions CSV: file is empty (missing header row)".to_string(),
                )
            })?
            .map_err(|e| {
                IntelError::InvalidInput(format!("GLEIF Exceptions CSV: invalid header row: {e}"))
            })?;
        let eheaders = validate_and_normalize_headers(&eheader_rec, "GLEIF Exceptions CSV")?;
        let emap = build_exc_header_map(&eheaders)?;
        let mut exc_rows_seen = 0usize;

        for (idx_zero, res) in eiter.enumerate() {
            let row_number = (idx_zero as u64) + 2;
            let rec = match res {
                Ok(r) => r,
                Err(e) => {
                    exceptions_coverage_incomplete = true;
                    diags.push(GroupDiagnostic {
                        row_number: Some(row_number),
                        file_role: "exceptions".to_string(),
                        severity: "error".to_string(),
                        scope_lei: None,
                        relationship_type: None,
                        code: "exception_csv_parse_error".to_string(),
                        message: format!("exceptions CSV parse error: {e}"),
                    });
                    continue;
                }
            };
            if is_all_blank_row(&rec) {
                continue;
            }
            if is_repeated_header(&rec, &emap.raw_headers_lower) {
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "warning".to_string(),
                    scope_lei: None,
                    relationship_type: None,
                    code: "repeated_header".to_string(),
                    message: "repeated exceptions CSV header row skipped".to_string(),
                });
                continue;
            }
            exc_rows_seen += 1;
            if rec.len() != emap.expected_len {
                exceptions_coverage_incomplete = true;
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "error".to_string(),
                    scope_lei: None,
                    relationship_type: None,
                    code: "exception_column_count_mismatch".to_string(),
                    message: format!(
                        "expected {} columns from exceptions header, found {}",
                        emap.expected_len,
                        rec.len()
                    ),
                });
                continue;
            }
            let raw_lei = get_opt(&rec, emap.lei_i);
            let raw_cat = get_opt(&rec, emap.cat_i);
            let row_reasons: Vec<String> = emap
                .reason_cols
                .iter()
                .filter_map(|&idx| get_opt(&rec, idx))
                .collect();
            let Some(lei) = raw_lei.as_deref().and_then(normalize_lei) else {
                exceptions_coverage_incomplete = true;
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "error".to_string(),
                    scope_lei: None,
                    relationship_type: None,
                    code: "invalid_exception_lei".to_string(),
                    message: format!("invalid or missing LEI in exceptions row: {raw_lei:?}"),
                });
                continue;
            };
            let Some(cat_raw) = raw_cat else {
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "error".to_string(),
                    scope_lei: Some(lei),
                    relationship_type: None,
                    code: "missing_exception_fields".to_string(),
                    message: "Exception.Category and Exception.Reason must both be non-empty"
                        .to_string(),
                });
                continue;
            };
            if row_reasons.is_empty() {
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "error".to_string(),
                    scope_lei: Some(lei),
                    relationship_type: None,
                    code: "missing_exception_fields".to_string(),
                    message: "Exception.Category and Exception.Reason must both be non-empty"
                        .to_string(),
                });
                continue;
            }
            let category = cat_raw.to_ascii_uppercase();
            if category != EXC_CAT_DIRECT && category != EXC_CAT_ULTIMATE {
                diags.push(GroupDiagnostic {
                    row_number: Some(row_number),
                    file_role: "exceptions".to_string(),
                    severity: "error".to_string(),
                    scope_lei: Some(lei.clone()),
                    relationship_type: None,
                    code: "unknown_exception_category".to_string(),
                    message: format!(
                        "unrecognized exception category '{category}'; retained verbatim and flagged for review"
                    ),
                });
            }
            for reason_raw in row_reasons {
                let reason = reason_raw.to_ascii_uppercase();
                let ex = GleifException {
                    lei: lei.clone(),
                    exception_category: category.clone(),
                    exception_reason: reason,
                };
                if !exc_set.insert(ex) {
                    duplicate_exceptions_skipped += 1;
                }
            }
        }
        exceptions_header_only = exc_rows_seen == 0;
        let (es, eb) = erdr.into_inner().finish()?;
        exc_sha256 = Some(es);
        exc_bytes = Some(eb);
    }

    // Index historical edges by (child, parent, role) and exceptions by (lei, category).
    let mut hist_by_triple: BTreeMap<(&str, &str, &str), Vec<&GleifRelationship>> = BTreeMap::new();
    let mut hist_out = Vec::new();
    for rel in &historical_set {
        if rel.child_lei == rel.parent_lei {
            disputed_seed
                .entry(rel.clone())
                .or_default()
                .insert("self_loop".to_string());
            continue;
        }
        hist_out.push(rel.clone());
    }
    for rel in &hist_out {
        hist_by_triple
            .entry((
                rel.child_lei.as_str(),
                rel.parent_lei.as_str(),
                rel.relationship_type.as_str(),
            ))
            .or_default()
            .push(rel);
    }

    let mut exc_by_lei_cat: BTreeSet<(&str, &str)> = BTreeSet::new();
    for e in &exc_set {
        exc_by_lei_cat.insert((e.lei.as_str(), e.exception_category.as_str()));
    }

    // Build cross-type global checks over ALL eligible active edges before filtering anything.
    let active_edges: Vec<GleifRelationship> = active_set.into_iter().collect();
    let cyclic_sccs = find_cyclic_scc_nodes_iterative(&active_edges);

    let mut parents_by_child_role: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    let mut active_starts_by_triple: BTreeMap<TripleKey<'_>, BTreeSet<Option<TemporalKey>>> =
        BTreeMap::new();
    let mut active_count_by_triple: BTreeMap<TripleKey<'_>, usize> = BTreeMap::new();
    for rel in &active_edges {
        parents_by_child_role
            .entry((rel.child_lei.as_str(), rel.relationship_type.as_str()))
            .or_default()
            .insert(rel.parent_lei.as_str());
        let triple = (
            rel.child_lei.as_str(),
            rel.parent_lei.as_str(),
            rel.relationship_type.as_str(),
        );
        active_starts_by_triple
            .entry(triple)
            .or_default()
            .insert(rel.start_date.as_deref().map(temporal_semantic_key));
        *active_count_by_triple.entry(triple).or_insert(0) += 1;
    }

    let mut annulled_by_triple: BTreeMap<TripleKey<'_>, Vec<IntervalRef<'_>>> = BTreeMap::new();
    for (c, p, r, s, e) in &annulled_claims {
        annulled_by_triple
            .entry((c.as_str(), p.as_str(), r.as_str()))
            .or_default()
            .push((s, e));
    }
    let mut dup_by_triple: BTreeMap<TripleKey<'_>, Vec<IntervalRef<'_>>> = BTreeMap::new();
    for (c, p, r, s, e) in &duplicate_claims {
        dup_by_triple
            .entry((c.as_str(), p.as_str(), r.as_str()))
            .or_default()
            .push((s, e));
    }

    let mut relationships = Vec::new();
    let mut cycle_edges_flagged = Vec::new();

    for rel in &active_edges {
        let mut reasons: BTreeSet<String> = BTreeSet::new();
        let triple = (
            rel.child_lei.as_str(),
            rel.parent_lei.as_str(),
            rel.relationship_type.as_str(),
        );
        if rel.child_lei == rel.parent_lei {
            reasons.insert("self_loop".to_string());
        } else if cyclic_sccs.same_component(&rel.child_lei, &rel.parent_lei) {
            reasons.insert("cycle".to_string());
        }
        if parents_by_child_role
            .get(&(rel.child_lei.as_str(), rel.relationship_type.as_str()))
            .is_some_and(|ps| ps.len() >= 2)
        {
            reasons.insert("competing_parents".to_string());
        }
        if active_starts_by_triple
            .get(&triple)
            .is_some_and(|starts| starts.len() >= 2)
        {
            reasons.insert("ambiguous_active_start".to_string());
        } else if active_count_by_triple
            .get(&triple)
            .is_some_and(|cnt| *cnt >= 2)
        {
            reasons.insert("conflicting_active_records".to_string());
        }
        if let Some(exc_cat) = role_exception_category(&rel.relationship_type)
            && exc_by_lei_cat.contains(&(rel.child_lei.as_str(), exc_cat))
        {
            reasons.insert("contradictory_reporting_exception".to_string());
        }
        if let Some(hists) = hist_by_triple.get(&triple)
            && hists.iter().any(|h| {
                intervals_overlap(
                    rel.start_date.as_deref(),
                    rel.end_date.as_deref(),
                    h.start_date.as_deref(),
                    h.end_date.as_deref(),
                )
            })
        {
            reasons.insert("active_vs_inactive_overlap".to_string());
        }
        if let Some(anns) = annulled_by_triple.get(&triple)
            && anns.iter().any(|(s, e)| {
                intervals_overlap(
                    rel.start_date.as_deref(),
                    rel.end_date.as_deref(),
                    s.as_deref(),
                    e.as_deref(),
                )
            })
        {
            reasons.insert("active_vs_annulled_overlap".to_string());
        }
        if let Some(dups) = dup_by_triple.get(&triple)
            && dups.iter().any(|(s, e)| {
                intervals_overlap(
                    rel.start_date.as_deref(),
                    rel.end_date.as_deref(),
                    s.as_deref(),
                    e.as_deref(),
                )
            })
        {
            diags.push(GroupDiagnostic {
                row_number: None,
                file_role: "relationships".to_string(),
                severity: "warning".to_string(),
                scope_lei: Some(rel.child_lei.clone()),
                relationship_type: Some(rel.relationship_type.clone()),
                code: "duplicate_record_alongside_active".to_string(),
                message: format!(
                    "a NULL/DUPLICATE record overlaps active relationship {} -> {} ({})",
                    rel.child_lei, rel.parent_lei, rel.relationship_type
                ),
            });
        }

        if reasons.is_empty() {
            relationships.push(rel.clone());
        } else {
            if reasons.contains("cycle") || reasons.contains("self_loop") {
                cycle_edges_flagged.push(format_cycle_flag(rel));
            }
            let entry = disputed_seed.entry(rel.clone()).or_default();
            entry.extend(reasons);
        }
    }

    let mut disputed_relationships: Vec<GleifRelationship> = disputed_seed
        .into_iter()
        .map(|(mut rel, reasons)| {
            rel.review_reasons = reasons.into_iter().collect();
            rel
        })
        .collect();

    relationships.sort();
    hist_out.sort();
    disputed_relationships.sort();
    cycle_edges_flagged.sort();
    cycle_edges_flagged.dedup();
    excluded.items.sort();
    diags.items.sort();

    let header_only = total_data_rows == 0;
    let fp = GroupInputFingerprint {
        role: role.to_string(),
        filename: None,
        sha256: rr_sha256,
        bytes: rr_bytes,
        exceptions_supplied,
        exceptions_filename: None,
        exceptions_sha256: exc_sha256,
        exceptions_bytes: exc_bytes,
        coverage_incomplete: coverage_incomplete || exceptions_coverage_incomplete,
        header_only,
        period_format: hmap.period_format.as_str().to_string(),
    };

    let graph = CorporateGroupGraph {
        relationships,
        historical_relationships: hist_out,
        disputed_relationships,
        excluded_relationships: excluded.items,
        excluded_count: excluded.count,
        excluded_truncated: excluded.truncated,
        exceptions: exc_set.into_iter().collect(),
        duplicate_edges_skipped,
        cycle_edges_flagged,
        diagnostics: diags.items,
        diagnostics_total: diags.total,
        diagnostics_truncated: diags.truncated,
        coverage_incomplete,
        header_only,
        total_data_rows,
        accounting_rows_seen,
        unsupported_relationship_types,
        unknown_relationship_types,
        duplicate_exceptions_skipped,
        exceptions_supplied,
        exceptions_header_only,
        exceptions_coverage_incomplete,
        period_format: hmap.period_format.as_str().to_string(),
        registration_column_present: has_reg_col,
        freshness_policy: FRESHNESS_POLICY.to_string(),
        input_fingerprint: None,
        entity_role_errors: diags.entity_role_errors,
        entity_role_excluded: excluded.entity_role_excluded,
    };

    Ok((graph, fp))
}

fn validate_period_pair(start: Option<&str>, end: Option<&str>) -> Option<(&'static str, String)> {
    let sp = match start {
        Some(raw) => match parse_temporal(raw) {
            Some(t) => Some(t),
            None => {
                return Some((
                    "invalid_date",
                    format!("invalid calendar date or ISO/RFC timestamp '{raw}'"),
                ));
            }
        },
        None => None,
    };
    let ep = match end {
        Some(raw) => match parse_temporal(raw) {
            Some(t) => Some(t),
            None => {
                return Some((
                    "invalid_date",
                    format!("invalid calendar date or ISO/RFC timestamp '{raw}'"),
                ));
            }
        },
        None => None,
    };
    if let (Some(s), Some(e)) = (sp, ep)
        && start_after_end(s, e)
    {
        return Some((
            "reversed_period",
            format!(
                "period start ({}) is after end ({})",
                start.unwrap_or(""),
                end.unwrap_or("")
            ),
        ));
    }
    None
}

struct CyclicSccs {
    node_to_scc: BTreeMap<String, usize>,
}

impl CyclicSccs {
    fn same_component(&self, a: &str, b: &str) -> bool {
        match (self.node_to_scc.get(a), self.node_to_scc.get(b)) {
            (Some(sa), Some(sb)) => sa == sb,
            _ => false,
        }
    }
}

/// Iterative (heap-stack, overflow-safe) Tarjan strongly connected components over combined
/// accounting edges. Returns ONLY nodes belonging to SCCs of size >= 2.
fn find_cyclic_scc_nodes_iterative(edges: &[GleifRelationship]) -> CyclicSccs {
    let mut node_names: Vec<&str> = Vec::with_capacity(edges.len().saturating_mul(2));
    for e in edges {
        node_names.push(e.child_lei.as_str());
        node_names.push(e.parent_lei.as_str());
    }
    node_names.sort_unstable();
    node_names.dedup();
    let n = node_names.len();
    if n == 0 {
        return CyclicSccs {
            node_to_scc: BTreeMap::new(),
        };
    }

    let id_of = |name: &str| node_names.binary_search(&name).unwrap();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in edges {
        let u = id_of(e.child_lei.as_str());
        let v = id_of(e.parent_lei.as_str());
        if u != v {
            adj[u].push(v);
        }
    }
    for list in &mut adj {
        list.sort_unstable();
        list.dedup();
    }

    let mut index = 0usize;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut next_scc = 0usize;
    let mut node_to_scc: BTreeMap<String, usize> = BTreeMap::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(index);
        lowlink[start] = index;
        index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, ni)) = call_stack.last_mut() {
            let v_val = *v;
            if *ni < adj[v_val].len() {
                let w = adj[v_val][*ni];
                *ni += 1;
                if indices[w].is_none() {
                    indices[w] = Some(index);
                    lowlink[w] = index;
                    index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    let iw = indices[w].unwrap();
                    if iw < lowlink[v_val] {
                        lowlink[v_val] = iw;
                    }
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last()
                    && lowlink[v_val] < lowlink[parent]
                {
                    lowlink[parent] = lowlink[v_val];
                }
                if lowlink[v_val] == indices[v_val].unwrap() {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v_val {
                            break;
                        }
                    }
                    if comp.len() >= 2 {
                        let scc_id = next_scc;
                        next_scc += 1;
                        for node_idx in comp {
                            node_to_scc.insert(node_names[node_idx].to_string(), scc_id);
                        }
                    }
                }
            }
        }
    }

    CyclicSccs { node_to_scc }
}

fn rel_ref(kind: &str, rel: &GleifRelationship) -> GroupEvidenceRef {
    GroupEvidenceRef {
        kind: kind.to_string(),
        child_lei: Some(rel.child_lei.clone()),
        parent_lei: Some(rel.parent_lei.clone()),
        relationship_type: Some(rel.relationship_type.clone()),
        status: Some(rel.relationship_status.clone()),
        registration_status: rel.registration_status.clone(),
        start_date: rel.start_date.clone(),
        end_date: rel.end_date.clone(),
        reason: if rel.review_reasons.is_empty() {
            rel.freshness.clone()
        } else {
            Some(rel.review_reasons.join(","))
        },
        row_number: None,
    }
}

fn excl_ref(ex: &ExcludedRelationship) -> GroupEvidenceRef {
    GroupEvidenceRef {
        kind: "excluded".to_string(),
        child_lei: ex.child_lei.clone(),
        parent_lei: ex.parent_lei.clone(),
        relationship_type: ex.relationship_type.clone(),
        status: ex.relationship_status.clone(),
        registration_status: ex.registration_status.clone(),
        start_date: ex.start_date.clone(),
        end_date: ex.end_date.clone(),
        reason: Some(ex.reason_code.clone()),
        row_number: ex.row_number,
    }
}

fn exc_ref(ex: &GleifException) -> GroupEvidenceRef {
    GroupEvidenceRef {
        kind: "exception".to_string(),
        child_lei: Some(ex.lei.clone()),
        parent_lei: None,
        relationship_type: Some(ex.exception_category.clone()),
        status: None,
        registration_status: None,
        start_date: None,
        end_date: None,
        reason: Some(ex.exception_reason.clone()),
        row_number: None,
    }
}

struct RoleSlice<'a> {
    confirmed: Vec<&'a GleifRelationship>,
    disputed: Vec<&'a GleifRelationship>,
    historical: Vec<&'a GleifRelationship>,
    excluded: Vec<&'a ExcludedRelationship>,
    exceptions: Vec<&'a GleifException>,
    error_codes: Vec<String>,
    excluded_codes: Vec<String>,
    coverage_incomplete: bool,
    exceptions_supplied: bool,
}

fn extract_role_slice<'a>(graph: &'a CorporateGroupGraph, lei: &str, role: &str) -> RoleSlice<'a> {
    let exc_cat = role_exception_category(role);
    let confirmed: Vec<_> = graph
        .relationships
        .iter()
        .filter(|r| r.child_lei == lei && r.relationship_type == role)
        .collect();
    let disputed: Vec<_> = graph
        .disputed_relationships
        .iter()
        .filter(|r| r.child_lei == lei && r.relationship_type == role)
        .collect();
    let historical: Vec<_> = graph
        .historical_relationships
        .iter()
        .filter(|r| r.child_lei == lei && r.relationship_type == role)
        .collect();
    let excluded: Vec<_> = graph
        .excluded_relationships
        .iter()
        .filter(|r| {
            r.child_lei.as_deref() == Some(lei)
                && (r.relationship_type.as_deref() == Some(role) || r.relationship_type.is_none())
        })
        .collect();
    let exceptions: Vec<_> = graph
        .exceptions
        .iter()
        .filter(|e| e.lei == lei && exc_cat == Some(e.exception_category.as_str()))
        .collect();

    let mut error_codes = BTreeSet::new();
    for key in [
        (lei.to_string(), Some(role.to_string())),
        (lei.to_string(), None),
    ] {
        if let Some(codes) = graph.entity_role_errors.get(&key) {
            error_codes.extend(codes.iter().cloned());
        }
    }
    let mut excluded_codes = BTreeSet::new();
    for key in [
        (lei.to_string(), Some(role.to_string())),
        (lei.to_string(), None),
    ] {
        if let Some(codes) = graph.entity_role_excluded.get(&key) {
            excluded_codes.extend(codes.iter().cloned());
        }
    }

    RoleSlice {
        confirmed,
        disputed,
        historical,
        excluded,
        exceptions,
        error_codes: error_codes.into_iter().collect(),
        excluded_codes: excluded_codes.into_iter().collect(),
        coverage_incomplete: graph.has_any_material_incompleteness(),
        exceptions_supplied: graph.exceptions_supplied,
    }
}

fn collect_refs(slice: &RoleSlice<'_>) -> Vec<GroupEvidenceRef> {
    let mut out = Vec::new();
    for r in &slice.confirmed {
        out.push(rel_ref("active", r));
    }
    for r in &slice.disputed {
        out.push(rel_ref("disputed", r));
    }
    for r in &slice.historical {
        out.push(rel_ref("historical", r));
    }
    for ex in &slice.excluded {
        out.push(excl_ref(ex));
    }
    for exc in &slice.exceptions {
        out.push(exc_ref(exc));
    }
    out
}

fn compare_role(
    lei: &str,
    role: &str,
    before_g: &CorporateGroupGraph,
    after_g: &CorporateGroupGraph,
) -> RoleComparison {
    let b = extract_role_slice(before_g, lei, role);
    let a = extract_role_slice(after_g, lei, role);
    let before_refs = collect_refs(&b);
    let after_refs = collect_refs(&a);
    let mut caveats = Vec::new();
    if b.confirmed
        .iter()
        .any(|r| r.freshness.as_deref() == Some("lapsed"))
    {
        caveats.push("before:lapsed_registration".to_string());
    }
    if a.confirmed
        .iter()
        .any(|r| r.freshness.as_deref() == Some("lapsed"))
    {
        caveats.push("after:lapsed_registration".to_string());
    }
    if !a.exceptions_supplied {
        caveats.push("after:no_exceptions_file_supplied".to_string());
    }
    if !b.exceptions_supplied {
        caveats.push("before:no_exceptions_file_supplied".to_string());
    }

    // 1. Conservative review always takes priority over clean transition labels.
    let mut review_reasons = Vec::new();
    if b.coverage_incomplete {
        review_reasons.push("before snapshot has unscoped material corruption".to_string());
    }
    if a.coverage_incomplete {
        review_reasons.push("after snapshot has unscoped material corruption".to_string());
    }
    if !b.disputed.is_empty() {
        review_reasons.push(format!(
            "before snapshot has {} disputed record(s)",
            b.disputed.len()
        ));
    }
    if !a.disputed.is_empty() {
        review_reasons.push(format!(
            "after snapshot has {} disputed record(s)",
            a.disputed.len()
        ));
    }
    if b.confirmed.len() > 1 {
        review_reasons
            .push("before snapshot has multiple confirmed parents for this role".to_string());
    }
    if a.confirmed.len() > 1 {
        review_reasons
            .push("after snapshot has multiple confirmed parents for this role".to_string());
    }
    if !b.excluded_codes.is_empty() {
        review_reasons.push(format!(
            "before snapshot has excluded record(s): {}",
            b.excluded_codes.join(", ")
        ));
    }
    if !a.excluded_codes.is_empty() {
        review_reasons.push(format!(
            "after snapshot has excluded record(s): {}",
            a.excluded_codes.join(", ")
        ));
    }
    if !b.error_codes.is_empty() {
        review_reasons.push(format!(
            "before snapshot has entity-scoped error(s): {}",
            b.error_codes.join(", ")
        ));
    }
    if !a.error_codes.is_empty() {
        review_reasons.push(format!(
            "after snapshot has entity-scoped error(s): {}",
            a.error_codes.join(", ")
        ));
    }
    if !review_reasons.is_empty() {
        let bp = if b.confirmed.len() == 1 {
            Some(b.confirmed[0].parent_lei.clone())
        } else {
            None
        };
        let ap = if a.confirmed.len() == 1 {
            Some(a.confirmed[0].parent_lei.clone())
        } else {
            None
        };
        return RoleComparison {
            relationship_type: role.to_string(),
            state: "review".to_string(),
            before_parent_lei: bp,
            after_parent_lei: ap,
            reason: review_reasons.join("; "),
            caveats,
            before_refs,
            after_refs,
        };
    }

    let b_cur = b.confirmed.first().copied();
    let a_cur = a.confirmed.first().copied();

    match (b_cur, a_cur) {
        (Some(br), Some(ar)) if br.parent_lei == ar.parent_lei => {
            let mut reason = format!(
                "both snapshots unambiguously report parent {}",
                ar.parent_lei
            );
            let bk = br.start_date.as_deref().map(temporal_semantic_key);
            let ak = ar.start_date.as_deref().map(temporal_semantic_key);
            if bk != ak {
                reason.push_str(&format!(
                    " (relationship start date differs: {:?} vs {:?})",
                    br.start_date.as_deref(),
                    ar.start_date.as_deref()
                ));
            }
            if !caveats.is_empty() && caveats.iter().any(|c| c.ends_with("lapsed_registration")) {
                reason.push_str(" — registration is lapsed (stale freshness caveat)");
            }
            RoleComparison {
                relationship_type: role.to_string(),
                state: "unchanged".to_string(),
                before_parent_lei: Some(br.parent_lei.clone()),
                after_parent_lei: Some(ar.parent_lei.clone()),
                reason,
                caveats,
                before_refs,
                after_refs,
            }
        }
        (Some(br), Some(ar)) => {
            let mut reason = format!(
                "reported accounting parent changed from {} to {} in supplied snapshots",
                br.parent_lei, ar.parent_lei
            );
            if caveats.iter().any(|c| c.ends_with("lapsed_registration")) {
                reason.push_str(" (includes lapsed registration caveat)");
            }
            RoleComparison {
                relationship_type: role.to_string(),
                state: "changed".to_string(),
                before_parent_lei: Some(br.parent_lei.clone()),
                after_parent_lei: Some(ar.parent_lei.clone()),
                reason,
                caveats,
                before_refs,
                after_refs,
            }
        }
        (None, Some(ar)) => RoleComparison {
            relationship_type: role.to_string(),
            state: "newly_observed".to_string(),
            before_parent_lei: None,
            after_parent_lei: Some(ar.parent_lei.clone()),
            reason: format!(
                "parent {} is reported in after snapshot only (does not by itself prove an acquisition)",
                ar.parent_lei
            ),
            caveats,
            before_refs,
            after_refs,
        },
        (Some(br), None) => {
            // Explicit inactive observation matching BOTH former parent AND compatible period takes priority.
            let matched_hist = a.historical.iter().find(|h| {
                h.parent_lei == br.parent_lei
                    && intervals_overlap(
                        br.start_date.as_deref(),
                        br.end_date.as_deref(),
                        h.start_date.as_deref(),
                        h.end_date.as_deref(),
                    )
            });
            if let Some(h) = matched_hist {
                let end_note = h
                    .end_date
                    .as_deref()
                    .map(|e| format!(" ending {e}"))
                    .unwrap_or_default();
                RoleComparison {
                    relationship_type: role.to_string(),
                    state: "reported_inactive".to_string(),
                    before_parent_lei: Some(br.parent_lei.clone()),
                    after_parent_lei: None,
                    reason: format!(
                        "after snapshot explicitly reports prior relationship to {} as {}{} with no replacement confirmed",
                        br.parent_lei, h.relationship_status, end_note
                    ),
                    caveats,
                    before_refs,
                    after_refs,
                }
            } else if !a.exceptions.is_empty() {
                let exc_reasons: Vec<&str> = a
                    .exceptions
                    .iter()
                    .map(|e| e.exception_reason.as_str())
                    .collect();
                RoleComparison {
                    relationship_type: role.to_string(),
                    state: "exception".to_string(),
                    before_parent_lei: Some(br.parent_lei.clone()),
                    after_parent_lei: None,
                    reason: format!(
                        "prior parent {} absent in after snapshot; after snapshot reports applicable exception reason(s): {}",
                        br.parent_lei,
                        exc_reasons.join(", ")
                    ),
                    caveats,
                    before_refs,
                    after_refs,
                }
            } else {
                let exc_note = if a.exceptions_supplied {
                    "no applicable exception found in supplied exceptions file"
                } else {
                    "no exceptions file supplied for after snapshot"
                };
                RoleComparison {
                    relationship_type: role.to_string(),
                    state: "no_longer_observed".to_string(),
                    before_parent_lei: Some(br.parent_lei.clone()),
                    after_parent_lei: None,
                    reason: format!(
                        "prior parent {} is absent in after snapshot ({exc_note}); absence does not prove a sale or independence",
                        br.parent_lei
                    ),
                    caveats,
                    before_refs,
                    after_refs,
                }
            }
        }
        (None, None) => {
            if !a.exceptions.is_empty() {
                let exc_reasons: Vec<&str> = a
                    .exceptions
                    .iter()
                    .map(|e| e.exception_reason.as_str())
                    .collect();
                RoleComparison {
                    relationship_type: role.to_string(),
                    state: "exception".to_string(),
                    before_parent_lei: None,
                    after_parent_lei: None,
                    reason: format!(
                        "no current parent reported; after snapshot explains missing reporting with exception reason(s): {}",
                        exc_reasons.join(", ")
                    ),
                    caveats,
                    before_refs,
                    after_refs,
                }
            } else {
                let hist_note = if !a.historical.is_empty() {
                    " (historical inactive record(s) only)"
                } else {
                    ""
                };
                RoleComparison {
                    relationship_type: role.to_string(),
                    state: "unknown".to_string(),
                    before_parent_lei: None,
                    after_parent_lei: None,
                    reason: format!(
                        "neither snapshot reports an active parent for this role{hist_note}; absence does not prove independence"
                    ),
                    caveats,
                    before_refs,
                    after_refs,
                }
            }
        }
    }
}

/// Compare two independently parsed local snapshots for a single normalized LEI.
pub fn compare_gleif_level2_snapshots(
    lei_raw: &str,
    before_graph: &CorporateGroupGraph,
    before_fp: &GroupInputFingerprint,
    after_graph: &CorporateGroupGraph,
    after_fp: &GroupInputFingerprint,
) -> Result<GroupComparison> {
    let lei = normalize_lei(lei_raw)
        .ok_or_else(|| IntelError::InvalidInput(format!("invalid LEI '{lei_raw}'")))?;
    let mut before_clean = before_fp.clone();
    before_clean.role = "before".to_string();
    let mut after_clean = after_fp.clone();
    after_clean.role = "after".to_string();

    Ok(GroupComparison {
        direct: compare_role(&lei, ROLE_DIRECT, before_graph, after_graph),
        ultimate: compare_role(&lei, ROLE_ULTIMATE, before_graph, after_graph),
        inputs: GroupComparisonInputs {
            before: before_clean,
            after: after_clean,
        },
        lei,
        ordering_note:
            "before and after reflect caller-supplied file ordering; no publication dates are inferred."
                .to_string(),
        policy_note:
            "Confirmed means supported by the supplied local snapshots under conservative review rules, not beneficial ownership. Newly observed links do not prove acquisitions; missing links do not prove sales or independence."
                .to_string(),
    })
}

/// Build the shared scoped view model used across human, JSON, and JSONL output paths.
pub fn build_group_view(
    graph: &CorporateGroupGraph,
    lei: &str,
    comparison: Option<GroupComparison>,
) -> GroupView {
    GroupView {
        lei: lei.to_string(),
        direct_parents: graph.direct_parents(lei).into_iter().cloned().collect(),
        ultimate_parents: graph.ultimate_parents(lei).into_iter().cloned().collect(),
        reported_children: graph.reported_children(lei).into_iter().cloned().collect(),
        disputed_relationships: graph.disputed_for(lei).into_iter().cloned().collect(),
        historical_relationships: graph.historical_for(lei).into_iter().cloned().collect(),
        excluded_relationships: graph.excluded_for(lei).into_iter().cloned().collect(),
        exceptions: graph.exceptions_for(lei).into_iter().cloned().collect(),
        duplicate_edges_skipped: graph.duplicate_edges_skipped,
        cycle_edges_flagged: graph.cycle_flags_for(lei),
        diagnostics: graph.diagnostics_for(lei).into_iter().cloned().collect(),
        global_summary: graph.global_summary(),
        input_fingerprint: graph.input_fingerprint.clone(),
        comparison,
    }
}

fn short_hash(h: &str) -> &str {
    if h.len() > 12 { &h[..12] } else { h }
}

fn fmt_dates(start: Option<&str>, end: Option<&str>) -> String {
    match (start, end) {
        (Some(s), Some(e)) => format!("{s} .. {e}"),
        (Some(s), None) => format!("from {s} (open)"),
        (None, Some(e)) => format!("until {e}"),
        (None, None) => "no relationship dates".to_string(),
    }
}

/// Plain-English human rendering backed by the exact same `GroupView` model as JSON/JSONL.
pub fn render_group_view_human(view: &GroupView) -> String {
    let mut out = format!(
        "GLEIF Level 2 accounting consolidation view for {}\n",
        view.lei
    );
    if view.global_summary.coverage_incomplete {
        out.push_str(
            "  WARNING: input contains unscoped material corruption; absence-based conclusions are unreliable.\n",
        );
    }

    out.push_str("\nDirect accounting parent:\n");
    if view.direct_parents.is_empty() {
        out.push_str("  unknown (no confirmed active direct accounting parent in supplied file)\n");
    } else {
        for r in &view.direct_parents {
            let freshness = r
                .freshness
                .as_deref()
                .map(|f| format!(" [freshness caveat: {f}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {} ({}; status={}{freshness})\n",
                r.parent_lei,
                fmt_dates(r.start_date.as_deref(), r.end_date.as_deref()),
                r.relationship_status
            ));
        }
    }

    out.push_str("\nUltimate accounting parent:\n");
    if view.ultimate_parents.is_empty() {
        out.push_str(
            "  unknown (no confirmed active ultimate accounting parent in supplied file)\n",
        );
    } else {
        for r in &view.ultimate_parents {
            let freshness = r
                .freshness
                .as_deref()
                .map(|f| format!(" [freshness caveat: {f}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {} ({}; status={}{freshness})\n",
                r.parent_lei,
                fmt_dates(r.start_date.as_deref(), r.end_date.as_deref()),
                r.relationship_status
            ));
        }
    }

    if !view.reported_children.is_empty() {
        out.push_str(&format!(
            "\nReported children ({}):\n",
            view.reported_children.len()
        ));
        for r in &view.reported_children {
            out.push_str(&format!(
                "  {} [{}] ({})\n",
                r.child_lei,
                r.relationship_type,
                fmt_dates(r.start_date.as_deref(), r.end_date.as_deref())
            ));
        }
    }

    if !view.historical_relationships.is_empty() {
        out.push_str(&format!(
            "\nHistorical relationships ({}):\n",
            view.historical_relationships.len()
        ));
        for r in &view.historical_relationships {
            out.push_str(&format!(
                "  {} -> {} [{}] status={} ({})\n",
                r.child_lei,
                r.parent_lei,
                r.relationship_type,
                r.relationship_status,
                fmt_dates(r.start_date.as_deref(), r.end_date.as_deref())
            ));
        }
    }

    if !view.disputed_relationships.is_empty() {
        out.push_str(&format!(
            "\nDisputed / review relationships ({}):\n",
            view.disputed_relationships.len()
        ));
        for r in &view.disputed_relationships {
            out.push_str(&format!(
                "  {} -> {} [{}] reasons=[{}]\n",
                r.child_lei,
                r.parent_lei,
                r.relationship_type,
                r.review_reasons.join(", ")
            ));
        }
    }

    if !view.excluded_relationships.is_empty() {
        out.push_str(&format!(
            "\nExcluded records ({}):\n",
            view.excluded_relationships.len()
        ));
        for ex in &view.excluded_relationships {
            out.push_str(&format!(
                "  row={} category={} reason={}: {}\n",
                ex.row_number
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ex.category,
                ex.reason_code,
                ex.message
            ));
        }
    }

    if !view.exceptions.is_empty() {
        out.push_str(&format!(
            "\nReporting exceptions ({}):\n",
            view.exceptions.len()
        ));
        for ex in &view.exceptions {
            out.push_str(&format!(
                "  {} — {} (explains missing reporting; does not prove ownership or independence)\n",
                ex.exception_category, ex.exception_reason
            ));
        }
    }

    if let Some(ref cmp) = view.comparison {
        out.push_str("\nComparison (caller-supplied before -> after):\n");
        out.push_str(&format!(
            "  Before file: {} (sha256={}..., bytes={}, exceptions_supplied={})\n",
            cmp.inputs.before.filename.as_deref().unwrap_or("-"),
            short_hash(&cmp.inputs.before.sha256),
            cmp.inputs.before.bytes,
            cmp.inputs.before.exceptions_supplied
        ));
        out.push_str(&format!(
            "  After file : {} (sha256={}..., bytes={}, exceptions_supplied={})\n",
            cmp.inputs.after.filename.as_deref().unwrap_or("-"),
            short_hash(&cmp.inputs.after.sha256),
            cmp.inputs.after.bytes,
            cmp.inputs.after.exceptions_supplied
        ));
        for (label, rc) in [("Direct  ", &cmp.direct), ("Ultimate", &cmp.ultimate)] {
            out.push_str(&format!(
                "  {label}: {} ({} -> {}) — {}\n",
                rc.state,
                rc.before_parent_lei.as_deref().unwrap_or("none"),
                rc.after_parent_lei.as_deref().unwrap_or("none"),
                rc.reason
            ));
        }
        out.push_str(&format!("  Note: {}\n", cmp.policy_note));
    }

    out.push_str(&format!(
        "\nGlobal summary: confirmed={} historical={} disputed={} excluded={} exceptions={} cycle_flags={} dups_skipped={} period_format={} coverage_incomplete={}\n",
        view.global_summary.total_confirmed,
        view.global_summary.total_historical,
        view.global_summary.total_disputed,
        view.global_summary.total_excluded,
        view.global_summary.total_exceptions,
        view.global_summary.total_cycle_edges_flagged,
        view.global_summary.duplicate_edges_skipped,
        view.global_summary.period_format,
        view.global_summary.coverage_incomplete
    ));
    out
}

/// Plain-English human rendering for an unscoped `CorporateGroupGraph`.
pub fn render_group_graph_human(graph: &CorporateGroupGraph) -> String {
    let mut out = format!(
        "GLEIF L2 graph: confirmed={} historical={} disputed={} excluded={} exceptions={} dups_skipped={} cycles_flagged={} period_format={} header_only={} coverage_incomplete={}\n",
        graph.relationships.len(),
        graph.historical_relationships.len(),
        graph.disputed_relationships.len(),
        graph.excluded_count,
        graph.exceptions.len(),
        graph.duplicate_edges_skipped,
        graph.cycle_edges_flagged.len(),
        graph.period_format,
        graph.header_only,
        graph.has_any_material_incompleteness()
    );
    if !graph.unsupported_relationship_types.is_empty() {
        out.push_str(&format!(
            "  Non-accounting GLEIF types excluded: {:?}\n",
            graph.unsupported_relationship_types
        ));
    }
    if !graph.unknown_relationship_types.is_empty() {
        out.push_str(&format!(
            "  Unknown relationship types excluded: {:?}\n",
            graph.unknown_relationship_types
        ));
    }
    if graph.diagnostics_total > 0 {
        out.push_str(&format!(
            "  Diagnostics: {} total (showing {}{})\n",
            graph.diagnostics_total,
            graph.diagnostics.len(),
            if graph.diagnostics_truncated {
                ", truncated"
            } else {
                ""
            }
        ));
    }
    out
}
