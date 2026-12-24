use crate::config::{RECORD_SCHEMA_VERSION, RESOLVER_VERSION};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Identity state — strictly separated from retrieval state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityState {
    Verified,
    Review,
    Conflict,
    Unresolved,
    UserSelected,
}

impl IdentityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Review => "review",
            Self::Conflict => "conflict",
            Self::Unresolved => "unresolved",
            Self::UserSelected => "user_selected",
        }
    }

    pub fn is_accepted(self) -> bool {
        matches!(self, Self::Verified | Self::UserSelected)
    }
}

/// Retrieval state — never infer absence merely because a provider did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalState {
    Complete,
    Partial,
    Unavailable,
    Deferred,
}

impl RetrievalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalMode {
    Live,
    CacheFresh,
    CacheStale,
    LocalDataset,
    OfflineReplay,
    FixtureSynthetic,
    UserDecision,
    Derived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Fresh,
    Stale,
    Snapshot,
    Unknown,
}

/// Raw + normalized query input. Original input is always preserved verbatim.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LookupInput {
    pub row_id: Option<String>,
    pub raw_query: Option<String>,
    pub name: Option<String>,
    pub domain: Option<String>,
    pub country: Option<String>,
    pub registry: Option<String>,
    pub number: Option<String>,
    pub lei: Option<String>,
    pub cik: Option<String>,
    pub ticker: Option<String>,
    /// Optional explicit user-provided board links (never guessed!).
    pub job_board_urls: Vec<String>,
    /// Preserved arbitrary CSV columns when enriching a spreadsheet.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Separate entity/subject kinds so parent/subsidiary/brand/site/board never conflate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    InputRow,
    Website,
    Brand,
    LegalEntity,
    SecuritiesFiler,
    JobBoard,
}

/// Evidence record attached to every populated enrichment field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_id: String,
    pub subject_id: String,
    pub subject_kind: SubjectKind,
    pub field_name: String,
    pub value: serde_json::Value,
    pub source_name: String,
    /// Stable record ID (e.g., LEI, CIK, GB:00445790) or sanitized URL.
    pub record_ref: String,
    /// Exact locator such as JSON path or dataset row key.
    pub locator: String,
    pub observed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_or_digest: Option<String>,
    pub retrieval_mode: RetrievalMode,
    pub freshness: Freshness,
    pub selection_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_evidence_ids: Vec<String>,
    /// Whether the original remote content is still retained locally.
    #[serde(default)]
    pub content_retained: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreContribution {
    pub rule: String,
    pub points: i32,
    pub reason: String,
    /// Dedup key so repeated upstream facts are only counted once.
    pub fact_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictDetail {
    pub field: String,
    pub left_source: String,
    pub left_value: String,
    pub right_source: String,
    pub right_value: String,
    pub reason: String,
}

/// Candidate entity produced by local indexes, exact IDs, legal notices, or registry search.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// Stable deterministic candidate ID within a resolution run.
    pub candidate_id: String,
    pub subject_kind: SubjectKind,
    pub source_name: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lei: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cik: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lei_registration_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_or_digest: Option<String>,
    pub retrieval_mode: RetrievalMode,
    pub freshness: Freshness,
    /// Evidence-strength score in `0..=100` (NOT a probability!).
    pub score: i32,
    pub contributions: Vec<ScoreContribution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disqualifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Evidence>,
    /// Member candidate IDs when multiple source records are grouped into one legal entity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_candidate_ids: Vec<String>,
    /// Distinct provider source IDs contributing to this entity group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sources: Vec<String>,
    /// Original source-record references retained for full provenance across merges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_records: Vec<CandidateMemberRef>,
    /// Scoped authoritative identifier(s) proving why member records describe the same entity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_basis: Vec<String>,
}

/// Retained source-record provenance for a member inside a grouped entity candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateMemberRef {
    pub candidate_id: String,
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_date: Option<String>,
    pub retrieval_mode: RetrievalMode,
    pub freshness: Freshness,
}

/// Website observations kept strictly distinct from verified legal identity.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebsiteObservation {
    pub requested_domain: String,
    pub final_url: Option<String>,
    pub is_shared_platform: bool,
    pub pages_fetched: Vec<String>,
    pub title: Option<String>,
    pub meta_description: Option<String>,
    pub json_ld_names: Vec<String>,
    pub extracted_legal_ids: Vec<ExtractedLegalId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stated_operators: Vec<StatedSiteOperator>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_notes: Vec<String>,
    #[serde(default)]
    pub skipped_non_visible_count: u32,
    #[serde(default)]
    pub truncated_id_candidates: bool,
    pub discovered_job_boards: Vec<DiscoveredJobBoard>,
    pub client_rendered_warning: bool,
    pub robots_note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech_observations: Vec<crate::tech::TechObservation>,
    pub observed_at: Option<DateTime<Utc>>,
    pub retrieval_mode: Option<RetrievalMode>,
    pub freshness: Option<Freshness>,
}

/// Relationship between a website statement mentioning an entity/identifier and the site operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteEntityRelation {
    /// Explicit operator clause ("This website is operated by X", "Publisher: X").
    Operator,
    /// Concise legal imprint pairing one company legal name with labeled ID(s) and no third-party role cues.
    LegalImprint,
    /// Vendor, supplier, processor, payment provider, partner, customer, directory, etc.
    ThirdParty,
    /// Parent, subsidiary, affiliate, group company, or ambiguous multi-entity block.
    GroupAmbiguous,
    /// Legacy record or unclear statement — never sufficient to auto-verify site ownership.
    #[default]
    Unknown,
}

impl SiteEntityRelation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::LegalImprint => "legal_imprint",
            Self::ThirdParty => "third_party",
            Self::GroupAmbiguous => "group_ambiguous",
            Self::Unknown => "unknown",
        }
    }

    pub fn can_support_ownership(self) -> bool {
        matches!(self, Self::Operator | Self::LegalImprint)
    }
}

/// Polarity of a website statement (prevents negative sentences from asserting ownership).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteClaimPolarity {
    #[default]
    Affirmative,
    Negative,
    Unknown,
}

/// Explicit visible operator statement found on a website even when no register ID is stated for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatedSiteOperator {
    pub entity_name: String,
    pub source_url: String,
    pub block_ref: String,
    pub excerpt: String,
    #[serde(default)]
    pub polarity: SiteClaimPolarity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedLegalId {
    pub registry: String,
    pub number: String,
    pub source_url: String,
    pub excerpt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_name: Option<String>,
    #[serde(default)]
    pub relation: SiteEntityRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub polarity: SiteClaimPolarity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_url: Option<String>,
    /// True only when extracted by block-aware visible DOM inspection with context evaluation.
    /// Defaults to false for legacy serialized records lacking context provenance.
    #[serde(default)]
    pub context_evaluated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobBoardProvider {
    Greenhouse,
    LeverGlobal,
    LeverEu,
    Ashby,
}

impl JobBoardProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Greenhouse => "greenhouse",
            Self::LeverGlobal => "lever",
            Self::LeverEu => "lever-eu",
            Self::Ashby => "ashby",
        }
    }
}

/// Provenance of a job board link — a user-supplied URL proves where to look, not ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobBoardLinkSource {
    FirstPartySite,
    #[default]
    UserSupplied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredJobBoard {
    pub provider: JobBoardProvider,
    pub board_token: String,
    pub source_url: String,
    pub discovered_on: String,
    #[serde(default)]
    pub link_source: JobBoardLinkSource,
    /// All discovery origins observed for this normalized board (preserves both manual and site links).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_sources: Vec<JobBoardLinkSource>,
    /// Context evaluation of the link occurrence (third-party/partner/group links cannot confer ownership).
    #[serde(default)]
    pub attribution: SiteEntityRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_entity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_page_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobBoardOutcome {
    /// Complete query of this board succeeded with 0 listings.
    ZeroObserved,
    /// Complete query succeeded with listings.
    ListingsObserved,
    /// Partial/truncated query; count is a lower bound only.
    LowerBound,
    /// Definitive 404 / board does not exist at this token.
    NotFound,
    /// Provider failed, blocked, timed out, or throttled — unknown coverage!
    Unavailable,
    /// No board link was supplied or discovered — unknown coverage!
    NoBoardLinked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobPosting {
    pub provider: JobBoardProvider,
    pub board_token: String,
    pub posting_id: String,
    pub title: String,
    pub location: Option<String>,
    pub public_url: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBoardDiagnostics {
    pub raw_count: usize,
    pub excluded_unlisted_count: usize,
    pub eligible_count: usize,
    pub valid_unique_count: usize,
    pub rejected_count: usize,
    pub duplicate_count: usize,
    pub conflicting_id_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobBoardSummary {
    pub provider: JobBoardProvider,
    pub board_token: String,
    pub outcome: JobBoardOutcome,
    pub observed_count: Option<u64>,
    pub is_shared_board: bool,
    #[serde(default)]
    pub link_source: JobBoardLinkSource,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub link_sources: Vec<JobBoardLinkSource>,
    /// True ONLY when relationship evidence links this board to the accepted legal entity.
    #[serde(default)]
    pub ownership_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_scope_note: Option<String>,
    #[serde(default)]
    pub attribution: SiteEntityRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_entity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_excerpt: Option<String>,
    pub partial_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<JobBoardDiagnostics>,
    pub observed_at: DateTime<Utc>,
    pub freshness: Freshness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub postings: Vec<JobPosting>,
}

/// Typed reason why a fetch or row had to pause and remain resumable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    BudgetExhausted,
    DiskBudgetExhausted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceReport {
    pub source_name: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<Freshness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_mode: Option<RetrievalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<PauseReason>,
}

impl SourceReport {
    pub fn ok(
        source_name: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
        freshness: Option<Freshness>,
        retrieval_mode: Option<RetrievalMode>,
    ) -> Self {
        Self {
            source_name: source_name.into(),
            status: status.into(),
            detail: detail.into(),
            freshness,
            retrieval_mode,
            pause_reason: None,
        }
    }

    pub fn from_error(source_name: impl Into<String>, err: &crate::error::IntelError) -> Self {
        let pause_reason = match err {
            crate::error::IntelError::BudgetExhausted { .. } => Some(PauseReason::BudgetExhausted),
            crate::error::IntelError::DiskBudgetExhausted { .. } => {
                Some(PauseReason::DiskBudgetExhausted)
            }
            _ => None,
        };
        let status = match pause_reason {
            Some(PauseReason::BudgetExhausted) => "budget_exhausted",
            Some(PauseReason::DiskBudgetExhausted) => "disk_budget_exhausted",
            None => "unavailable",
        };
        Self {
            source_name: source_name.into(),
            status: status.to_string(),
            detail: err.to_string(),
            freshness: None,
            retrieval_mode: None,
            pause_reason,
        }
    }
}

/// Compact, deterministic cross-source explanation keeping identity, completeness,
/// manual selection, website ownership, and job-board exclusions distinct.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceComparison {
    pub headline: String,
    pub identity_status: String,
    pub retrieval_status: String,
    pub manual_choice: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_id_source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_link_basis: Vec<String>,
    pub website_verdict: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub website_reason_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributed_job_boards: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_job_boards: Vec<String>,
}

/// Canonical versioned Company Intel record (JSON schema v1.0.0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelRecord {
    pub schema_version: String,
    pub resolver_version: String,
    pub synthetic_demo: bool,
    pub generated_at: DateTime<Utc>,
    pub input: LookupInput,
    pub identity_state: IdentityState,
    pub retrieval_state: RetrievalState,
    pub summary: String,
    pub acceptance_rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_information: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_candidate_id: Option<String>,
    pub candidate_set_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_up_margin: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<Candidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ConflictDetail>,
    /// Populated ONLY for accepted identities (or clearly labeled first-party fields).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Evidence>,
    /// Competing claims preserved side by side when sources disagree.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub competing_fields: BTreeMap<String, Vec<Evidence>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<WebsiteObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub job_boards: Vec<JobBoardSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_calls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<PauseReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_comparison: Option<SourceComparison>,
}

impl IntelRecord {
    pub fn empty(input: LookupInput, now: DateTime<Utc>, synthetic_demo: bool) -> Self {
        Self {
            schema_version: RECORD_SCHEMA_VERSION.to_string(),
            resolver_version: RESOLVER_VERSION.to_string(),
            synthetic_demo,
            generated_at: now,
            input,
            identity_state: IdentityState::Unresolved,
            retrieval_state: RetrievalState::Unavailable,
            summary: String::new(),
            acceptance_rule: "unresolved".to_string(),
            missing_information: None,
            selected_candidate_id: None,
            candidate_set_fingerprint: compute_candidate_set_fingerprint(&[]),
            runner_up_margin: None,
            withheld_fields: Vec::new(),
            candidates: Vec::new(),
            conflicts: Vec::new(),
            fields: BTreeMap::new(),
            competing_fields: BTreeMap::new(),
            website: None,
            job_boards: Vec::new(),
            sources: Vec::new(),
            skipped_calls: Vec::new(),
            stale_warnings: Vec::new(),
            review_note: None,
            pause_reason: None,
            source_comparison: None,
        }
    }
}

/// Deterministic SHA-256 fingerprint of the sorted candidate IDs so stale review decisions are rejected.
pub fn compute_candidate_set_fingerprint(candidates: &[Candidate]) -> String {
    let mut ids: Vec<&str> = candidates.iter().map(|c| c.candidate_id.as_str()).collect();
    ids.sort_unstable();
    let mut hasher = Sha256::new();
    for id in ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())[..16].to_string()
}

/// Human review decision imported from `decisions.csv`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewDecision {
    pub run_id: String,
    pub row_id: String,
    pub candidate_set_fingerprint: String,
    /// Candidate ID to select, or `REJECT` / `REVERT`.
    pub action: String,
    pub note: Option<String>,
}

/// Separate diagnostics preserved for a `deferred` (paused mid-row) envelope.
/// Keeps pause reason and partial retrieval metadata strictly separated from final selected fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeferredDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub retrieval_state: String,
    /// Independent completed website title observation (`SubjectKind::Website`), if safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_title_evidence: Option<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_calls: Vec<String>,
    #[serde(default)]
    pub synthetic_demo: bool,
    pub next_step: String,
}

/// Versioned JSONL envelope (v2.0.0) emitted once per CSV row in identical logical order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleEnvelope {
    pub envelope_version: String,
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    pub status: String,
    /// Full canonical `IntelRecord` for `status == "done"`; explicitly `null` for `pending`/`deferred`.
    pub record: Option<IntelRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_diagnostics: Option<DeferredDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Additive alignment provenance (`explicit_unique`, `duplicate`, `blank`, or `generated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_id_source: Option<String>,
}
