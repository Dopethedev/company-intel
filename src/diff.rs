use crate::bundle::{effective_archive_limit, open_verified_bundle_with_remaining};
use crate::config::DEFAULT_MAX_DISK_BYTES;
use crate::error::{IntelError, Result};
use crate::model::{ConflictDetail, IdentityState, IntelRecord, LookupInput, RetrievalState};
use crate::normalize::{
    RegisterComparison, compare_register_ids, normalize_cik, normalize_lei, normalize_registry,
    normalize_registry_number,
};
use crate::security::encode_row_key;
use crate::store::Store;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use tempfile::{NamedTempFile, TempDir};

const MAX_SAMPLE_DIFFS: usize = 50;
const MAX_CANDIDATE_DELTA_ITEMS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldDiff {
    pub field: String,
    pub old_value: Option<Value>,
    pub new_value: Option<Value>,
    pub old_ref: Option<String>,
    pub new_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CandidateSummary {
    pub candidate_id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legal_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lei: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cik: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_basis: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CandidateDelta {
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RowDiffEntry {
    pub row_id: String,
    pub row_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_row_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_row_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_row_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_row_status: Option<String>,
    pub category: String,
    pub severity: &'static str,
    pub needs_attention: bool,
    pub old_state: Option<String>,
    pub new_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_retrieval_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_retrieval_state: Option<String>,
    pub old_scoped_id: Option<String>,
    pub new_scoped_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_relation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secondary_signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_delta: Option<CandidateDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_changes: Vec<FieldDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunDiffCounts {
    pub needs_attention: u64,
    pub unchanged: u64,
    pub incomplete: u64,
    pub alignment_uncertain: u64,
    pub identity_changed: u64,
    pub identity_unlinked: u64,
    pub newly_conflicting: u64,
    pub now_ambiguous: u64,
    pub newly_resolved: u64,
    pub corrected_by_reviewer: u64,
    pub candidate_set_changed: u64,
    pub retrieval_changed: u64,
    pub conflict_details_changed: u64,
    pub field_updated: u64,
    pub unavailable_due_to_retrieval_failure: u64,
    pub added: u64,
    pub removed: u64,
    pub other_state_changed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunDiffReport {
    pub old_run_id: String,
    pub new_run_id: String,
    pub old_source_kind: &'static str,
    pub new_source_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_output_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_output_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_run_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_run_status: Option<String>,
    pub complete: bool,
    pub counts: RunDiffCounts,
    pub warnings: Vec<String>,
    pub sample_changes: Vec<RowDiffEntry>,
    pub changes_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignmentKind {
    ExplicitUnique,
    Duplicate,
    Blank,
    Generated,
    LegacyUnknown,
}

impl AlignmentKind {
    pub fn from_label(label: Option<&str>) -> Self {
        match label {
            Some("explicit_unique") => Self::ExplicitUnique,
            Some("duplicate") => Self::Duplicate,
            Some("blank") => Self::Blank,
            Some("generated") => Self::Generated,
            _ => Self::LegacyUnknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitUnique => "explicit_unique",
            Self::Duplicate => "duplicate",
            Self::Blank => "blank",
            Self::Generated => "generated",
            Self::LegacyUnknown => "legacy_unknown",
        }
    }

    pub fn is_stable(self) -> bool {
        self == Self::ExplicitUnique
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedIds {
    pub leis: BTreeSet<String>,
    pub ciks: BTreeSet<String>,
    pub reg_ids: BTreeSet<(String, String)>,
}

impl AcceptedIds {
    pub fn is_empty(&self) -> bool {
        self.leis.is_empty() && self.ciks.is_empty() && self.reg_ids.is_empty()
    }

    pub fn primary_display(&self) -> Option<String> {
        self.leis
            .iter()
            .next()
            .map(|v| format!("LEI:{v}"))
            .or_else(|| self.reg_ids.iter().next().map(|(r, n)| format!("{r}:{n}")))
            .or_else(|| self.ciks.iter().next().map(|v| format!("CIK:{v}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompactField {
    value: Value,
    record_ref: String,
}

/// Minimal semantic record projection stored during comparisons (avoids keeping 10KB raw records).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompactRecord {
    identity_state: IdentityState,
    retrieval_state: RetrievalState,
    accepted_ids: AcceptedIds,
    primary_scoped_id: Option<String>,
    fields: BTreeMap<String, CompactField>,
    candidates: BTreeMap<String, CandidateSummary>,
    conflicts: BTreeSet<(String, String, String, String, String, String)>,
    synthetic_demo: bool,
    resolver_version: String,
}

impl CompactRecord {
    fn from_record(rec: &IntelRecord) -> Self {
        let accepted = rec.identity_state.is_accepted();
        let accepted_ids = if accepted {
            extract_accepted_ids(rec)
        } else {
            AcceptedIds::default()
        };
        let primary_scoped_id = if accepted {
            scoped_id_of(rec).or_else(|| accepted_ids.primary_display())
        } else {
            None
        };
        let fields = rec
            .fields
            .iter()
            .map(|(k, ev)| {
                (
                    k.clone(),
                    CompactField {
                        value: ev.value.clone(),
                        record_ref: ev.record_ref.clone(),
                    },
                )
            })
            .collect();
        let mut candidates = BTreeMap::new();
        for c in &rec.candidates {
            let mut member_sources = c.member_sources.clone();
            member_sources.sort();
            member_sources.dedup();
            let mut merge_basis = c.merge_basis.clone();
            merge_basis.sort();
            merge_basis.dedup();
            candidates.insert(
                c.candidate_id.clone(),
                CandidateSummary {
                    candidate_id: c.candidate_id.clone(),
                    display_name: c.display_name.clone(),
                    legal_name: c.legal_name.clone(),
                    lei: c.lei.clone(),
                    cik: c.cik.clone(),
                    registry: c.registry.clone(),
                    registry_number: c.registry_number.clone(),
                    country: c.country.clone(),
                    company_status: c.company_status.clone(),
                    member_sources,
                    merge_basis,
                },
            );
        }
        let conflicts = rec
            .conflicts
            .iter()
            .map(conflict_tuple)
            .collect::<BTreeSet<_>>();
        Self {
            identity_state: rec.identity_state,
            retrieval_state: rec.retrieval_state,
            accepted_ids,
            primary_scoped_id,
            fields,
            candidates,
            conflicts,
            synthetic_demo: rec.synthetic_demo,
            resolver_version: rec.resolver_version.clone(),
        }
    }
}

fn conflict_tuple(c: &ConflictDetail) -> (String, String, String, String, String, String) {
    (
        c.field.clone(),
        c.left_source.clone(),
        c.left_value.clone(),
        c.right_source.clone(),
        c.right_value.clone(),
        c.reason.clone(),
    )
}

fn parse_scoped_token(raw: &str, ids: &mut AcceptedIds) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("LEI:")
        .or_else(|| trimmed.strip_prefix("lei:"))
    {
        if let Some(l) = normalize_lei(rest) {
            ids.leis.insert(l);
        }
        return;
    }
    if let Some(rest) = trimmed
        .strip_prefix("CIK:")
        .or_else(|| trimmed.strip_prefix("cik:"))
    {
        if let Some(c) = normalize_cik(rest) {
            ids.ciks.insert(c);
        }
        return;
    }
    if let Some((reg, num)) = trimmed.split_once(':') {
        let nr = normalize_registry(reg);
        let nn = normalize_registry_number(num);
        if !nr.is_empty() && !nn.is_empty() {
            ids.reg_ids.insert((nr, nn));
        }
    }
}

pub fn extract_accepted_ids(rec: &IntelRecord) -> AcceptedIds {
    let mut ids = AcceptedIds::default();
    if let Some(ev) = rec.fields.get("lei") {
        if let Some(s) = ev.value.as_str().and_then(normalize_lei) {
            ids.leis.insert(s);
        }
    }
    if let Some(ev) = rec.fields.get("cik") {
        if let Some(s) = ev.value.as_str().and_then(normalize_cik) {
            ids.ciks.insert(s);
        }
    }
    if let Some(ev) = rec.fields.get("registry_id") {
        if let Some(s) = ev.value.as_str() {
            parse_scoped_token(s, &mut ids);
        }
    }
    if let Some(sel_id) = rec.selected_candidate_id.as_deref() {
        if let Some(cand) = rec.candidates.iter().find(|c| c.candidate_id == sel_id) {
            if let Some(l) = cand.lei.as_deref().and_then(normalize_lei) {
                ids.leis.insert(l);
            }
            if let Some(c) = cand.cik.as_deref().and_then(normalize_cik) {
                ids.ciks.insert(c);
            }
            if let (Some(r), Some(n)) = (cand.registry.as_deref(), cand.registry_number.as_deref())
            {
                let nr = normalize_registry(r);
                let nn = normalize_registry_number(n);
                if !nr.is_empty() && !nn.is_empty() {
                    ids.reg_ids.insert((nr, nn));
                }
            }
            for basis in &cand.merge_basis {
                parse_scoped_token(basis, &mut ids);
            }
        }
    }
    ids
}

pub fn scoped_id_of(rec: &IntelRecord) -> Option<String> {
    if !rec.identity_state.is_accepted() {
        return None;
    }
    rec.fields
        .get("lei")
        .and_then(|e| e.value.as_str())
        .map(|v| format!("LEI:{v}"))
        .or_else(|| {
            rec.fields
                .get("registry_id")
                .and_then(|e| e.value.as_str())
                .map(str::to_string)
        })
        .or_else(|| {
            rec.fields
                .get("cik")
                .and_then(|e| e.value.as_str())
                .map(|v| format!("CIK:{v}"))
        })
}

pub fn compare_accepted_ids(
    old_ids: &AcceptedIds,
    new_ids: &AcceptedIds,
) -> (&'static str, Vec<String>) {
    let mut has_match = false;
    let mut has_conflict = false;
    let mut reasons = Vec::new();

    if !old_ids.leis.is_empty() && !new_ids.leis.is_empty() {
        if old_ids.leis.iter().any(|l| new_ids.leis.contains(l)) {
            has_match = true;
        }
        if old_ids.leis != new_ids.leis {
            has_conflict = true;
            reasons.push("conflicting_lei".to_string());
        }
    }

    if !old_ids.ciks.is_empty() && !new_ids.ciks.is_empty() {
        if old_ids.ciks.iter().any(|c| new_ids.ciks.contains(c)) {
            has_match = true;
        }
        if old_ids.ciks != new_ids.ciks {
            has_conflict = true;
            reasons.push("conflicting_cik".to_string());
        }
    }

    if !old_ids.reg_ids.is_empty() && !new_ids.reg_ids.is_empty() {
        let mut saw_reg_match = false;
        let mut saw_reg_num_mismatch = false;
        let mut saw_reg_scope_conflict = false;
        for (ra, na) in &old_ids.reg_ids {
            for (rb, nb) in &new_ids.reg_ids {
                match compare_register_ids(ra, na, rb, nb) {
                    RegisterComparison::ExactMatch => saw_reg_match = true,
                    RegisterComparison::NumberMismatch => saw_reg_num_mismatch = true,
                    RegisterComparison::ScopeConflict { .. } => saw_reg_scope_conflict = true,
                    RegisterComparison::DifferentFamily => {}
                }
            }
        }
        if saw_reg_match {
            has_match = true;
        }
        if saw_reg_num_mismatch {
            has_conflict = true;
            reasons.push("conflicting_register_number".to_string());
        }
        if saw_reg_scope_conflict {
            has_conflict = true;
            reasons.push("conflicting_register_scope".to_string());
        }
    }

    if has_conflict {
        if has_match {
            reasons.push("shared_id_with_conflicting_id".to_string());
            ("conflict", reasons)
        } else {
            ("different", reasons)
        }
    } else if has_match {
        reasons.push("authoritative_id_match".to_string());
        ("same", reasons)
    } else if !old_ids.is_empty() && !new_ids.is_empty() {
        reasons.push("disjoint_authoritative_id_types".to_string());
        ("unlinked", reasons)
    } else if old_ids.is_empty() && !new_ids.is_empty() {
        reasons.push("accepted_id_added".to_string());
        ("gained", reasons)
    } else if !old_ids.is_empty() && new_ids.is_empty() {
        reasons.push("accepted_id_removed".to_string());
        ("lost", reasons)
    } else {
        ("unknown", reasons)
    }
}

fn category_priority(category: &str) -> u8 {
    match category {
        "identity_changed" | "newly_conflicting" => 0,
        "identity_unlinked" | "alignment_uncertain" | "unavailable_due_to_retrieval_failure" => 1,
        "incomplete" | "now_ambiguous" | "removed" => 2,
        "conflict_details_changed" | "retrieval_changed" | "candidate_set_changed" => 3,
        "corrected_by_reviewer" | "other_state_changed" => 4,
        _ => 5,
    }
}

struct PrioritizedEntry {
    priority: u8,
    seq: u64,
    entry: RowDiffEntry,
}

impl PartialEq for PrioritizedEntry {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}
impl Eq for PrioritizedEntry {}
impl PartialOrd for PrioritizedEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PrioritizedEntry {
    // Max-heap pops the WORST item (highest priority number, then latest sequence).
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct ChangesSink {
    writer: BufWriter<HashingWriter<File>>,
    tmp: NamedTempFile,
    dest: std::path::PathBuf,
    written_rows: u64,
    written_bytes: u64,
    max_bytes: u64,
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }
    fn finish(mut self) -> Result<String> {
        self.inner.flush()?;
        Ok(hex::encode(self.hasher.finalize()))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl ChangesSink {
    fn create(dest: &Path, max_bytes: u64) -> Result<Self> {
        if dest.as_os_str().is_empty() {
            return Err(IntelError::InvalidInput(
                "--changes-out path is empty".to_string(),
            ));
        }
        if std::fs::symlink_metadata(dest).is_ok() {
            return Err(IntelError::InvalidInput(format!(
                "changes output path '{}' already exists; refusing to overwrite",
                dest.display()
            )));
        }
        let parent_raw = dest.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent_raw.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent_raw
        };
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = NamedTempFile::new_in(parent)?;
        let f = tmp.as_file().try_clone()?;
        Ok(Self {
            writer: BufWriter::with_capacity(64 * 1024, HashingWriter::new(f)),
            tmp,
            dest: dest.to_path_buf(),
            written_rows: 0,
            written_bytes: 0,
            max_bytes,
        })
    }

    fn write_entry(&mut self, entry: &RowDiffEntry) -> Result<()> {
        let line = crate::render::to_compact_jsonl_line(entry)?;
        let needed = (line.len() as u64).saturating_add(1);
        if self.written_bytes.saturating_add(needed) > self.max_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: self.written_bytes.saturating_add(needed),
                limit_bytes: self.max_bytes,
                reason: "changes JSONL export exceeds configured --max-disk budget".to_string(),
            });
        }
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.written_rows += 1;
        self.written_bytes = self.written_bytes.saturating_add(needed);
        Ok(())
    }

    fn finish(self) -> Result<(u64, String)> {
        let hw = self
            .writer
            .into_inner()
            .map_err(|e| IntelError::Io(e.into_error()))?;
        let sha = hw.finish()?;
        self.tmp.persist_noclobber(&self.dest).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                IntelError::InvalidInput(format!(
                    "changes output path '{}' already exists; refusing to overwrite",
                    self.dest.display()
                ))
            } else {
                IntelError::Io(e.error)
            }
        })?;
        Ok((self.written_rows, sha))
    }
}

pub struct DiffMeta {
    pub run_id: String,
    pub source_kind: &'static str,
    pub output_version: Option<u64>,
    pub run_status: Option<String>,
    pub input_sha256: Option<String>,
    pub dataset_namespace: Option<String>,
    pub resolver_version: Option<String>,
    pub dataset_pins_json: Option<String>,
    pub replay_configured: Option<bool>,
    pub sample_configured: Option<bool>,
    pub mapping_col: Option<String>,
    pub mapping_known: bool,
    pub has_legacy_alignment: bool,
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn append_metadata_warnings(old_m: &DiffMeta, new_m: &DiffMeta, warnings: &mut Vec<String>) {
    if old_m.run_id == new_m.run_id {
        warnings.push(
            "comparing the same run_id to itself reflects current state (and saved output_version); to inspect pre-review vs post-review state, compare two saved portable exports."
                .to_string(),
        );
    }
    if old_m.dataset_namespace != new_m.dataset_namespace {
        warnings.push(format!(
            "runs used different dataset namespaces ({} vs {})",
            old_m.dataset_namespace.as_deref().unwrap_or("unknown"),
            new_m.dataset_namespace.as_deref().unwrap_or("unknown")
        ));
    }
    if old_m.resolver_version != new_m.resolver_version {
        warnings.push(format!(
            "runs used different resolver versions ({} vs {})",
            old_m.resolver_version.as_deref().unwrap_or("unknown"),
            new_m.resolver_version.as_deref().unwrap_or("unknown")
        ));
    }
    if old_m.replay_configured != new_m.replay_configured {
        warnings.push(format!(
            "replay mode configuration differs ({:?} vs {:?})",
            old_m.replay_configured, new_m.replay_configured
        ));
    }
    if old_m.sample_configured != new_m.sample_configured {
        warnings.push(format!(
            "sample dataset configuration differs ({:?} vs {:?})",
            old_m.sample_configured, new_m.sample_configured
        ));
    }
    if old_m.dataset_pins_json != new_m.dataset_pins_json
        && (old_m.dataset_pins_json.is_some() || new_m.dataset_pins_json.is_some())
    {
        warnings.push(
            "pinned local dataset snapshots differ between runs; verify whether changes reflect refreshed bulk data."
                .to_string(),
        );
    }
    if old_m.replay_configured == Some(true)
        || new_m.replay_configured == Some(true)
        || old_m.sample_configured == Some(true)
        || new_m.sample_configured == Some(true)
    {
        warnings.push(
            "comparison involves synthetic/replay/sample fixture data or mode — not live production data."
                .to_string(),
        );
    }
    if old_m.has_legacy_alignment || new_m.has_legacy_alignment {
        warnings.push(
            "one or both inputs lack full row-ID alignment provenance (legacy run or export); matching across changed inputs is handled conservatively."
                .to_string(),
        );
    }
}

struct DiffAccumulator {
    counts: RunDiffCounts,
    heap: BinaryHeap<PrioritizedEntry>,
    total_changes: u64,
    seq: u64,
    sink: Option<ChangesSink>,
}

impl DiffAccumulator {
    fn new(sink: Option<ChangesSink>) -> Self {
        Self {
            counts: RunDiffCounts::default(),
            heap: BinaryHeap::new(),
            total_changes: 0,
            seq: 0,
            sink,
        }
    }

    fn record_change(&mut self, entry: RowDiffEntry) -> Result<()> {
        if entry.needs_attention {
            self.counts.needs_attention += 1;
        }
        self.total_changes += 1;
        if let Some(ref mut sink) = self.sink {
            sink.write_entry(&entry)?;
        }
        let prio = category_priority(&entry.category);
        let seq = self.seq;
        self.seq += 1;
        self.heap.push(PrioritizedEntry {
            priority: prio,
            seq,
            entry,
        });
        if self.heap.len() > MAX_SAMPLE_DIFFS {
            self.heap.pop();
        }
        Ok(())
    }

    fn finalize(
        self,
        old_m: &DiffMeta,
        new_m: &DiffMeta,
        warnings: Vec<String>,
    ) -> Result<RunDiffReport> {
        let mut items: Vec<PrioritizedEntry> = self.heap.into_vec();
        items.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.seq.cmp(&b.seq)));
        let sample_changes: Vec<RowDiffEntry> = items.into_iter().map(|p| p.entry).collect();
        let complete = self.counts.incomplete == 0
            && !matches!(old_m.run_status.as_deref(), Some("paused" | "running"))
            && !matches!(new_m.run_status.as_deref(), Some("paused" | "running"));

        let (changes_out, changes_written, changes_sha256) = match self.sink {
            Some(sink) => {
                let path = sink.dest.display().to_string();
                let (written, sha) = sink.finish()?;
                (Some(path), Some(written), Some(sha))
            }
            None => (None, None, None),
        };

        Ok(RunDiffReport {
            old_run_id: old_m.run_id.clone(),
            new_run_id: new_m.run_id.clone(),
            old_source_kind: old_m.source_kind,
            new_source_kind: new_m.source_kind,
            old_output_version: old_m.output_version,
            new_output_version: new_m.output_version,
            old_run_status: old_m.run_status.clone(),
            new_run_status: new_m.new_run_status_str(),
            complete,
            counts: self.counts,
            warnings,
            sample_changes,
            changes_truncated: self.total_changes as usize > MAX_SAMPLE_DIFFS,
            changes_out,
            changes_written,
            changes_sha256,
        })
    }
}

impl DiffMeta {
    fn new_run_status_str(&self) -> Option<String> {
        self.run_status.clone()
    }
}

pub fn same_input_proven(
    old_m: &DiffMeta,
    new_m: &DiffMeta,
    old_idx: Option<u64>,
    new_idx: Option<u64>,
    old_id: &str,
    new_id: &str,
) -> bool {
    let Some(oh) = old_m.input_sha256.as_deref().filter(|s| is_valid_hex64(s)) else {
        return false;
    };
    let Some(nh) = new_m.input_sha256.as_deref().filter(|s| is_valid_hex64(s)) else {
        return false;
    };
    if !oh.eq_ignore_ascii_case(nh) {
        return false;
    }
    if old_m.mapping_known != new_m.mapping_known
        || (old_m.mapping_known && old_m.mapping_col != new_m.mapping_col)
    {
        return false;
    }
    old_idx.is_some() && old_idx == new_idx && old_id == new_id
}

#[allow(clippy::too_many_arguments)]
fn compare_aligned_pair(
    row_id: &str,
    old_idx: Option<u64>,
    new_idx: Option<u64>,
    old_status: Option<&str>,
    old_rec: Option<&CompactRecord>,
    old_align: AlignmentKind,
    new_status: Option<&str>,
    new_rec: Option<&CompactRecord>,
    new_align: AlignmentKind,
    same_input: bool,
    counts: &mut RunDiffCounts,
) -> Option<RowDiffEntry> {
    let row_key = encode_row_key(row_id);

    // 1. INCOMPLETE takes strict priority! Never expose provisional IDs or business fields.
    let old_unfinished = old_status.is_some_and(|s| s != "done");
    let new_unfinished = new_status.is_some_and(|s| s != "done");
    if old_unfinished || new_unfinished {
        counts.incomplete += 1;
        let mut reasons = Vec::new();
        if old_unfinished {
            reasons.push(format!("old_row_{}", old_status.unwrap_or("unfinished")));
        }
        if new_unfinished {
            reasons.push(format!("new_row_{}", new_status.unwrap_or("unfinished")));
        }
        return Some(RowDiffEntry {
            row_id: row_id.to_string(),
            row_key,
            old_row_index: old_idx,
            new_row_index: new_idx,
            old_row_status: old_status.map(str::to_string),
            new_row_status: new_status.map(str::to_string),
            category: "incomplete".to_string(),
            severity: "medium",
            needs_attention: true,
            old_state: None,
            new_state: None,
            old_retrieval_state: None,
            new_retrieval_state: None,
            old_scoped_id: None,
            new_scoped_id: None,
            identity_relation: None,
            secondary_signals: Vec::new(),
            reason_codes: reasons,
            candidate_delta: None,
            field_changes: Vec::new(),
            warning: Some(
                "one or both sides are unfinished (deferred/pending); provisional identities and fields are withheld until the originating run completes."
                    .to_string(),
            ),
            next_step: Some(
                "Resume the paused run on the originating SQLite state before comparing business changes."
                    .to_string(),
            ),
        });
    }

    // 2. Check alignment proof across changed inputs (applies to one-sided rows too!).
    let alignment_unsafe = match (old_status, new_status) {
        (Some(_), Some(_)) => !same_input && (!old_align.is_stable() || !new_align.is_stable()),
        (Some(_), None) => !same_input && !old_align.is_stable(),
        (None, Some(_)) => !same_input && !new_align.is_stable(),
        (None, None) => false,
    };
    if alignment_unsafe {
        counts.alignment_uncertain += 1;
        let mut reasons = Vec::new();
        if old_status.is_some() && !old_align.is_stable() {
            reasons.push(format!("old_id_{}", old_align.as_str()));
        }
        if new_status.is_some() && !new_align.is_stable() {
            reasons.push(format!("new_id_{}", new_align.as_str()));
        }
        return Some(RowDiffEntry {
            row_id: row_id.to_string(),
            row_key,
            old_row_index: old_idx,
            new_row_index: new_idx,
            old_row_status: old_status.map(str::to_string),
            new_row_status: new_status.map(str::to_string),
            category: "alignment_uncertain".to_string(),
            severity: "high",
            needs_attention: true,
            old_state: None,
            new_state: None,
            old_retrieval_state: None,
            new_retrieval_state: None,
            old_scoped_id: None,
            new_scoped_id: None,
            identity_relation: None,
            secondary_signals: Vec::new(),
            reason_codes: reasons,
            candidate_delta: None,
            field_changes: Vec::new(),
            warning: Some(
                "row alignment is uncertain across changed inputs (generated, blank, duplicate, or unproven ID); refusing to guess legal identity changes."
                    .to_string(),
            ),
            next_step: Some(
                "Add a unique persistent row_id column to both input files and re-run enrichment."
                    .to_string(),
            ),
        });
    }

    // 3. One-sided completed rows (removed / added).
    match (old_status, new_status) {
        (Some(_), None) => {
            counts.removed += 1;
            return Some(RowDiffEntry {
                row_id: row_id.to_string(),
                row_key,
                old_row_index: old_idx,
                new_row_index: None,
                old_row_status: old_status.map(str::to_string),
                new_row_status: None,
                category: "removed".to_string(),
                severity: "medium",
                needs_attention: true,
                old_state: old_rec.map(|r| r.identity_state.as_str().to_string()),
                new_state: None,
                old_retrieval_state: old_rec.map(|r| r.retrieval_state.as_str().to_string()),
                new_retrieval_state: None,
                old_scoped_id: old_rec.and_then(|r| r.primary_scoped_id.clone()),
                new_scoped_id: None,
                identity_relation: None,
                secondary_signals: Vec::new(),
                reason_codes: vec!["row_removed".to_string()],
                candidate_delta: None,
                field_changes: Vec::new(),
                warning: None,
                next_step: Some("Confirm whether the account was intentionally removed from the new input file.".to_string()),
            });
        }
        (None, Some(_)) => {
            counts.added += 1;
            return Some(RowDiffEntry {
                row_id: row_id.to_string(),
                row_key,
                old_row_index: None,
                new_row_index: new_idx,
                old_row_status: None,
                new_row_status: new_status.map(str::to_string),
                category: "added".to_string(),
                severity: "info",
                needs_attention: false,
                old_state: None,
                new_state: new_rec.map(|r| r.identity_state.as_str().to_string()),
                old_retrieval_state: None,
                new_retrieval_state: new_rec.map(|r| r.retrieval_state.as_str().to_string()),
                old_scoped_id: None,
                new_scoped_id: new_rec.and_then(|r| r.primary_scoped_id.clone()),
                identity_relation: None,
                secondary_signals: Vec::new(),
                reason_codes: vec!["row_added".to_string()],
                candidate_delta: None,
                field_changes: Vec::new(),
                warning: None,
                next_step: None,
            });
        }
        (None, None) => return None,
        (Some(_), Some(_)) => {}
    }

    // 4. Both sides marked 'done' — guard against corrupt missing records.
    let (Some(old_r), Some(new_r)) = (old_rec, new_rec) else {
        counts.other_state_changed += 1;
        return Some(RowDiffEntry {
            row_id: row_id.to_string(),
            row_key,
            old_row_index: old_idx,
            new_row_index: new_idx,
            old_row_status: old_status.map(str::to_string),
            new_row_status: new_status.map(str::to_string),
            category: "other_state_changed".to_string(),
            severity: "high",
            needs_attention: true,
            old_state: None,
            new_state: None,
            old_retrieval_state: None,
            new_retrieval_state: None,
            old_scoped_id: None,
            new_scoped_id: None,
            identity_relation: None,
            secondary_signals: Vec::new(),
            reason_codes: vec!["missing_completed_record".to_string()],
            candidate_delta: None,
            field_changes: Vec::new(),
            warning: Some("completed row is missing its stored evidence record".to_string()),
            next_step: Some("Re-run or re-export the affected run.".to_string()),
        });
    };

    let old_sid = old_r.primary_scoped_id.clone();
    let new_sid = new_r.primary_scoped_id.clone();
    let old_accepted = old_r.identity_state.is_accepted();
    let new_accepted = new_r.identity_state.is_accepted();

    // Compute field diffs ignoring timestamps & evidence ordering.
    let mut field_changes = Vec::new();
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for k in old_r.fields.keys() {
        keys.insert(k.as_str());
    }
    for k in new_r.fields.keys() {
        keys.insert(k.as_str());
    }
    for k in keys {
        let oe = old_r.fields.get(k);
        let ne = new_r.fields.get(k);
        let ov = oe.map(|e| &e.value);
        let nv = ne.map(|e| &e.value);
        if ov != nv {
            field_changes.push(FieldDiff {
                field: k.to_string(),
                old_value: ov.cloned(),
                new_value: nv.cloned(),
                old_ref: oe.map(|e| e.record_ref.clone()),
                new_ref: ne.map(|e| e.record_ref.clone()),
            });
        }
    }

    let (identity_relation_opt, mut reason_codes) = if old_accepted && new_accepted {
        let (rel, rc) = compare_accepted_ids(&old_r.accepted_ids, &new_r.accepted_ids);
        (Some(rel.to_string()), rc)
    } else {
        (None, Vec::new())
    };

    let mut secondary_signals = Vec::new();
    if old_r.identity_state != IdentityState::UserSelected
        && new_r.identity_state == IdentityState::UserSelected
    {
        secondary_signals.push("reviewer_selected".to_string());
    } else if old_r.identity_state == IdentityState::UserSelected
        && new_r.identity_state != IdentityState::UserSelected
    {
        secondary_signals.push("user_selected_to_auto".to_string());
    }
    let retrieval_changed = old_r.retrieval_state != new_r.retrieval_state;
    let retrieval_degraded = matches!(
        (old_r.retrieval_state, new_r.retrieval_state),
        (
            RetrievalState::Complete,
            RetrievalState::Partial | RetrievalState::Unavailable | RetrievalState::Deferred
        ) | (
            RetrievalState::Partial,
            RetrievalState::Unavailable | RetrievalState::Deferred
        )
    );
    let retrieval_recovered = matches!(
        (old_r.retrieval_state, new_r.retrieval_state),
        (
            RetrievalState::Unavailable,
            RetrievalState::Partial | RetrievalState::Complete
        ) | (RetrievalState::Partial, RetrievalState::Complete)
    );
    if retrieval_degraded {
        secondary_signals.push("retrieval_degraded".to_string());
    } else if retrieval_recovered {
        secondary_signals.push("retrieval_recovered".to_string());
    }

    let cand_delta = diff_candidates(&old_r.candidates, &new_r.candidates);
    let candidates_changed = cand_delta.is_some();
    let conflicts_changed = old_r.conflicts != new_r.conflicts;

    if candidates_changed {
        secondary_signals.push("candidate_set_changed".to_string());
    }
    if conflicts_changed {
        secondary_signals.push("conflict_details_changed".to_string());
    }

    let make_entry = |cat: &str,
                      sev: &'static str,
                      attn: bool,
                      warning: Option<String>,
                      next_step: Option<String>,
                      rel: Option<String>,
                      mut rc: Vec<String>,
                      sec: Vec<String>,
                      cd: Option<CandidateDelta>,
                      fc: Vec<FieldDiff>| {
        if rc.is_empty() {
            rc.push(cat.to_string());
        }
        RowDiffEntry {
            row_id: row_id.to_string(),
            row_key: row_key.clone(),
            old_row_index: old_idx,
            new_row_index: new_idx,
            old_row_status: old_status.map(str::to_string),
            new_row_status: new_status.map(str::to_string),
            category: cat.to_string(),
            severity: sev,
            needs_attention: attn,
            old_state: Some(old_r.identity_state.as_str().to_string()),
            new_state: Some(new_r.identity_state.as_str().to_string()),
            old_retrieval_state: Some(old_r.retrieval_state.as_str().to_string()),
            new_retrieval_state: Some(new_r.retrieval_state.as_str().to_string()),
            old_scoped_id: old_sid.clone(),
            new_scoped_id: new_sid.clone(),
            identity_relation: rel,
            secondary_signals: sec,
            reason_codes: rc,
            candidate_delta: cd,
            field_changes: fc,
            warning,
            next_step,
        }
    };

    // Priority 1: accepted identity contradiction or switch (beats reviewer label!).
    if matches!(
        identity_relation_opt.as_deref(),
        Some("different" | "conflict")
    ) {
        counts.identity_changed += 1;
        let warn = if identity_relation_opt.as_deref() == Some("conflict") {
            "accepted records share an authoritative identifier but contradict on another comparable identifier; verify both sources before updating downstream systems."
        } else {
            "legal entity identity changed between runs; verify before updating downstream systems."
        };
        return Some(make_entry(
            "identity_changed",
            "critical",
            true,
            Some(warn.to_string()),
            Some("Inspect both accepted identifiers via `intel explain` or `intel bundle explain` before acting.".to_string()),
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 2: disjoint accepted authoritative identifier types (no bridge proving same or different).
    if identity_relation_opt.as_deref() == Some("unlinked") {
        counts.identity_unlinked += 1;
        return Some(make_entry(
            "identity_unlinked",
            "high",
            true,
            Some("accepted records carry disjoint identifier types with no authoritative bridge; a changed record is not proof of a different legal entity.".to_string()),
            Some("Verify whether the old and new identifiers belong to the same legal entity using an official register cross-reference.".to_string()),
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 3: ordinary human review selection (no conflicting accepted identity switch).
    if old_r.identity_state != IdentityState::UserSelected
        && new_r.identity_state == IdentityState::UserSelected
    {
        counts.corrected_by_reviewer += 1;
        reason_codes.push("reviewer_selected".to_string());
        return Some(make_entry(
            "corrected_by_reviewer",
            "low",
            false,
            None,
            None,
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 4: established fields lost due to retrieval outage/degradation.
    let new_degraded = matches!(
        new_r.retrieval_state,
        RetrievalState::Unavailable | RetrievalState::Partial | RetrievalState::Deferred
    );
    let lost_field_on_outage = new_degraded
        && field_changes
            .iter()
            .any(|fc| fc.old_value.is_some() && fc.new_value.is_none());
    if (old_r.retrieval_state == RetrievalState::Complete
        && new_r.retrieval_state == RetrievalState::Unavailable)
        || lost_field_on_outage
    {
        counts.unavailable_due_to_retrieval_failure += 1;
        reason_codes.push("retrieval_outage_field_loss".to_string());
        return Some(make_entry(
            "unavailable_due_to_retrieval_failure",
            "high",
            true,
            Some(
                "missing or degraded retrieval in new run; do not interpret absent fields as zero."
                    .to_string(),
            ),
            Some(
                "Re-run when the provider recovers before updating downstream counts.".to_string(),
            ),
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 5: identity state transitions.
    if old_r.identity_state != new_r.identity_state {
        let (cat, sev, attn, warn) = match new_r.identity_state {
            IdentityState::Conflict => {
                counts.newly_conflicting += 1;
                (
                    "newly_conflicting",
                    "critical",
                    true,
                    Some(
                        "new authoritative identifier or legal-notice conflict appeared."
                            .to_string(),
                    ),
                )
            }
            IdentityState::Review => {
                counts.now_ambiguous += 1;
                ("now_ambiguous", "medium", true, None)
            }
            IdentityState::Verified if !old_accepted => {
                counts.newly_resolved += 1;
                ("newly_resolved", "info", false, None)
            }
            _ => {
                counts.other_state_changed += 1;
                let lost_acc = old_accepted && !new_accepted;
                (
                    "other_state_changed",
                    if lost_acc { "high" } else { "low" },
                    lost_acc,
                    None,
                )
            }
        };
        return Some(make_entry(
            cat,
            sev,
            attn,
            warn,
            None,
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 6: retrieval completeness transitions even with zero legal fields!
    if retrieval_changed {
        counts.retrieval_changed += 1;
        let (sev, attn, warn) = if retrieval_degraded {
            reason_codes.push("retrieval_degraded".to_string());
            (
                "medium",
                true,
                Some(format!(
                    "retrieval degraded from {} to {}; coverage may be incomplete.",
                    old_r.retrieval_state.as_str(),
                    new_r.retrieval_state.as_str()
                )),
            )
        } else {
            reason_codes.push("retrieval_recovered".to_string());
            ("info", false, None)
        };
        if !field_changes.is_empty() {
            secondary_signals.push("field_updated".to_string());
        }
        return Some(make_entry(
            "retrieval_changed",
            sev,
            attn,
            warn,
            None,
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 7: accepted field updates (including corroborated same entity gaining/losing an LEI, or jobs 2 -> 0!).
    if !field_changes.is_empty() {
        counts.field_updated += 1;
        return Some(make_entry(
            "field_updated",
            "low",
            false,
            None,
            None,
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            field_changes,
        ));
    }

    // Priority 8: material candidate set or candidate fact changes on unresolved/review rows.
    if candidates_changed {
        counts.candidate_set_changed += 1;
        reason_codes.push("candidate_set_changed".to_string());
        return Some(make_entry(
            "candidate_set_changed",
            "medium",
            true,
            Some(
                "candidate membership or material legal/register facts changed between runs."
                    .to_string(),
            ),
            Some("Review updated candidates before selecting or rejecting an entity.".to_string()),
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            cand_delta,
            Vec::new(),
        ));
    }

    // Priority 9: conflict details changed (lossless 6-tuple set comparison!).
    if conflicts_changed {
        counts.conflict_details_changed += 1;
        reason_codes.push("conflict_details_changed".to_string());
        return Some(make_entry(
            "conflict_details_changed",
            "medium",
            true,
            Some("underlying conflict details changed between runs.".to_string()),
            None,
            identity_relation_opt,
            reason_codes,
            secondary_signals,
            None,
            Vec::new(),
        ));
    }

    counts.unchanged += 1;
    None
}

fn diff_candidates(
    old_cands: &BTreeMap<String, CandidateSummary>,
    new_cands: &BTreeMap<String, CandidateSummary>,
) -> Option<CandidateDelta> {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut changed_count = 0usize;

    for (id, oc) in old_cands {
        match new_cands.get(id) {
            None => {
                removed_count += 1;
                if removed.len() < MAX_CANDIDATE_DELTA_ITEMS {
                    removed.push(format!("{} ({id})", oc.display_name));
                }
            }
            Some(nc) if nc != oc => {
                changed_count += 1;
                if changed.len() < MAX_CANDIDATE_DELTA_ITEMS {
                    changed.push(format!("{} -> {} ({id})", oc.display_name, nc.display_name));
                }
            }
            Some(_) => {}
        }
    }
    for (id, nc) in new_cands {
        if !old_cands.contains_key(id) {
            added_count += 1;
            if added.len() < MAX_CANDIDATE_DELTA_ITEMS {
                added.push(format!("{} ({id})", nc.display_name));
            }
        }
    }

    if added_count == 0 && removed_count == 0 && changed_count == 0 {
        None
    } else {
        Some(CandidateDelta {
            added_count,
            removed_count,
            changed_count,
            added,
            removed,
            changed,
        })
    }
}

/// Public helper for focused unit/integration tests comparing two completed `IntelRecord`s directly.
pub fn compare_records_for_test(
    row_id: &str,
    old_rec: &IntelRecord,
    new_rec: &IntelRecord,
) -> Option<RowDiffEntry> {
    let oc = CompactRecord::from_record(old_rec);
    let nc = CompactRecord::from_record(new_rec);
    let mut counts = RunDiffCounts::default();
    compare_aligned_pair(
        row_id,
        Some(1),
        Some(1),
        Some("done"),
        Some(&oc),
        AlignmentKind::ExplicitUnique,
        Some("done"),
        Some(&nc),
        AlignmentKind::ExplicitUnique,
        true,
        &mut counts,
    )
}

/// Stream-compare two runs inside SQLite from one coherent read transaction.
pub fn diff_runs(store: &Store, old_run_id: &str, new_run_id: &str) -> Result<RunDiffReport> {
    diff_runs_with_options(store, old_run_id, new_run_id, None, DEFAULT_MAX_DISK_BYTES)
}

/// Stream-compare two runs inside SQLite with optional atomic full JSONL `--changes-out`.
pub fn diff_runs_with_options(
    store: &Store,
    old_run_id: &str,
    new_run_id: &str,
    changes_out: Option<&Path>,
    max_disk_bytes: u64,
) -> Result<RunDiffReport> {
    let limit = effective_archive_limit(max_disk_bytes);
    // Validate destination upfront before reading large runs.
    let sink = match changes_out {
        Some(p) => Some(ChangesSink::create(p, limit)?),
        None => None,
    };

    let mut acc = DiffAccumulator::new(sink);
    let mut warnings = Vec::new();
    let mut old_meta_out: Option<DiffMeta> = None;
    let mut new_meta_out: Option<DiffMeta> = None;

    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let old_run = load_run_meta_tx(&tx, old_run_id)?;
        let new_run = load_run_meta_tx(&tx, new_run_id)?;

        let old_id_info = compute_sqlite_alignment(
            &tx,
            old_run_id,
            old_run.mapping_known,
            old_run.mapping_col.as_deref(),
        )?;
        let new_id_info = compute_sqlite_alignment(
            &tx,
            new_run_id,
            new_run.mapping_known,
            new_run.mapping_col.as_deref(),
        )?;

        append_metadata_warnings(&old_run, &new_run, &mut warnings);

        let table_kind = crate::store::compaction::inspect_compacted_table(&tx)?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(old_run_id),
        )?;
        crate::store::row_validator::ensure_no_orphan_compacted_rows_conn(
            &tx,
            table_kind,
            Some(new_run_id),
        )?;
        // 1. OLD rows joined to NEW (handles matched, incomplete, alignment_uncertain, removed).
        {
            let mut stmt = tx.prepare(
                "SELECT a.row_index, a.row_id, a.input_json, a.status, a.identity_state,
                        a.retrieval_state, a.record_json, a.error_detail,
                        b.row_index, b.input_json, b.status, b.identity_state,
                        b.retrieval_state, b.record_json, b.error_detail
                 FROM run_rows a
                 LEFT JOIN run_rows b ON b.run_id = ?2 AND b.row_id = a.row_id
                 WHERE a.run_id = ?1
                 ORDER BY a.row_index ASC",
            )?;
            let mut rows = stmt.query(params![old_run_id, new_run_id])?;
            while let Some(r) = rows.next()? {
                let old_idx_i: i64 = r.get(0)?;
                let old_idx: u64 = old_idx_i.max(0) as u64;
                let row_id: String = r.get(1)?;
                let old_raw = crate::store::row_validator::RawLedgerRow {
                    run_id: old_run_id.to_string(),
                    row_index: old_idx,
                    row_id: row_id.clone(),
                    input_json: r.get(2)?,
                    status: r.get(3)?,
                    identity_state: r.get(4)?,
                    retrieval_state: r.get(5)?,
                    inline_record_json: r.get(6)?,
                    error_detail: r.get(7)?,
                };
                let old_val = crate::store::row_validator::validate_stored_row_conn(
                    &tx, table_kind, old_raw,
                )?;
                let old_status = old_val.row.status;
                let old_rec = if old_status == "done" {
                    old_val.row.record.as_ref().map(CompactRecord::from_record)
                } else {
                    None
                };

                let new_idx: Option<u64> = r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64);
                let (new_status, new_rec) = if let Some(ni) = new_idx {
                    let new_raw = crate::store::row_validator::RawLedgerRow {
                        run_id: new_run_id.to_string(),
                        row_index: ni,
                        row_id: row_id.clone(),
                        input_json: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
                        status: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                        identity_state: r.get(11)?,
                        retrieval_state: r.get(12)?,
                        inline_record_json: r.get(13)?,
                        error_detail: r.get(14)?,
                    };
                    let new_val = crate::store::row_validator::validate_stored_row_conn(
                        &tx, table_kind, new_raw,
                    )?;
                    let st = new_val.row.status;
                    let rec = if st == "done" {
                        new_val.row.record.as_ref().map(CompactRecord::from_record)
                    } else {
                        None
                    };
                    (Some(st), rec)
                } else {
                    (None, None)
                };

                let old_align = old_id_info.kind_for(&row_id);
                let new_align = new_id_info.kind_for(&row_id);
                let same_inp =
                    same_input_proven(&old_run, &new_run, Some(old_idx), new_idx, &row_id, &row_id);

                if let Some(entry) = compare_aligned_pair(
                    &row_id,
                    Some(old_idx),
                    new_idx,
                    Some(&old_status),
                    old_rec.as_ref(),
                    old_align,
                    new_status.as_deref(),
                    new_rec.as_ref(),
                    new_align,
                    same_inp,
                    &mut acc.counts,
                ) {
                    acc.record_change(entry)?;
                }
            }
        }

        // 2. Rows added in NEW (not present in OLD), ordered by NEW row_index.
        {
            let mut stmt = tx.prepare(
                "SELECT b.row_index, b.row_id, b.input_json, b.status, b.identity_state,
                        b.retrieval_state, b.record_json, b.error_detail
                 FROM run_rows b
                 LEFT JOIN run_rows a ON a.run_id = ?1 AND a.row_id = b.row_id
                 WHERE b.run_id = ?2 AND a.row_id IS NULL
                 ORDER BY b.row_index ASC",
            )?;
            let mut rows = stmt.query(params![old_run_id, new_run_id])?;
            while let Some(r) = rows.next()? {
                let new_idx: u64 = r.get::<_, i64>(0)?.max(0) as u64;
                let row_id: String = r.get(1)?;
                let new_raw = crate::store::row_validator::RawLedgerRow {
                    run_id: new_run_id.to_string(),
                    row_index: new_idx,
                    row_id: row_id.clone(),
                    input_json: r.get(2)?,
                    status: r.get(3)?,
                    identity_state: r.get(4)?,
                    retrieval_state: r.get(5)?,
                    inline_record_json: r.get(6)?,
                    error_detail: r.get(7)?,
                };
                let new_val = crate::store::row_validator::validate_stored_row_conn(
                    &tx, table_kind, new_raw,
                )?;
                let new_status = new_val.row.status;
                let new_rec = if new_status == "done" {
                    new_val.row.record.as_ref().map(CompactRecord::from_record)
                } else {
                    None
                };
                let new_align = new_id_info.kind_for(&row_id);
                if let Some(entry) = compare_aligned_pair(
                    &row_id,
                    None,
                    Some(new_idx),
                    None,
                    None,
                    AlignmentKind::ExplicitUnique,
                    Some(&new_status),
                    new_rec.as_ref(),
                    new_align,
                    false,
                    &mut acc.counts,
                ) {
                    acc.record_change(entry)?;
                }
            }
        }

        old_meta_out = Some(old_run);
        new_meta_out = Some(new_run);
        tx.commit()?;
        Ok(())
    })?;

    acc.finalize(
        old_meta_out.as_ref().unwrap(),
        new_meta_out.as_ref().unwrap(),
        warnings,
    )
}

pub struct SqliteAlignment {
    default_kind: AlignmentKind,
    per_row: HashMap<String, AlignmentKind>,
}

impl SqliteAlignment {
    pub fn kind_for(&self, row_id: &str) -> AlignmentKind {
        self.per_row
            .get(row_id)
            .copied()
            .unwrap_or(self.default_kind)
    }
}

pub fn compute_sqlite_alignment(
    conn: &Connection,
    run_id: &str,
    mapping_known: bool,
    mapping_col: Option<&str>,
) -> Result<SqliteAlignment> {
    if !mapping_known {
        return Ok(SqliteAlignment {
            default_kind: AlignmentKind::LegacyUnknown,
            per_row: HashMap::new(),
        });
    }
    let Some(hdr) = mapping_col else {
        return Ok(SqliteAlignment {
            default_kind: AlignmentKind::Generated,
            per_row: HashMap::new(),
        });
    };

    // Pass 1: count raw trimmed values of the mapped ID header across the run.
    let mut raw_counts: HashMap<String, u32> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT row_index, input_json FROM run_rows WHERE run_id = ?1")?;
        let mut rows = stmt.query(params![run_id])?;
        while let Some(r) = rows.next()? {
            let ridx: i64 = r.get(0)?;
            let s: String = r.get(1)?;
            let inp: LookupInput = serde_json::from_str(&s).map_err(|_| {
                IntelError::Fatal(format!(
                    "stored row integrity error [malformed_input_json] (run={run_id}, row_index={ridx}): run_rows.input_json is not valid JSON"
                ))
            })?;
            if let Some(raw) = inp
                .extra
                .get(hdr)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
            {
                let e = raw_counts.entry(raw.to_string()).or_insert(0);
                *e = e.saturating_add(1);
            }
        }
    }

    // Pass 2: assign alignment classification per canonical row_id.
    let mut per_row = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT row_index, row_id, input_json FROM run_rows WHERE run_id = ?1")?;
        let mut rows = stmt.query(params![run_id])?;
        while let Some(r) = rows.next()? {
            let ridx: i64 = r.get(0)?;
            let row_id: String = r.get(1)?;
            let s: String = r.get(2)?;
            let inp: LookupInput = serde_json::from_str(&s).map_err(|_| {
                IntelError::Fatal(format!(
                    "stored row integrity error [malformed_input_json] (run={run_id}, row_index={ridx}): run_rows.input_json is not valid JSON"
                ))
            })?;
            let kind = match inp
                .extra
                .get(hdr)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
            {
                None => AlignmentKind::Blank,
                Some(raw) => match raw_counts.get(raw).copied().unwrap_or(0) {
                    1 => AlignmentKind::ExplicitUnique,
                    _ => AlignmentKind::Duplicate,
                },
            };
            per_row.insert(row_id, kind);
        }
    }
    Ok(SqliteAlignment {
        default_kind: AlignmentKind::LegacyUnknown,
        per_row,
    })
}

pub fn load_run_meta_tx(conn: &Connection, run_id: &str) -> Result<DiffMeta> {
    let row = conn
        .query_row(
            "SELECT run_id, input_sha256, options_json, resolver_version, dataset_versions_json,
                    status, output_version, dataset_namespace, dataset_pins_json
             FROM runs WHERE run_id = ?1",
            params![run_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)? as u64,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .ok()
        .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;

    let (rid, input_sha, options_json, resolver_ver, _ds_vers, status, out_ver, ds_ns, pins_json) =
        row;
    let snap: Option<crate::enrich::RunOptionsSnapshot> = serde_json::from_str(&options_json).ok();
    let mapping_known = snap.is_some();
    let mapping_col = snap.as_ref().and_then(|s| s.mapping.row_id.clone());
    let replay_cfg = snap
        .as_ref()
        .map(|s| s.is_synthetic || s.cache_namespace.starts_with("replay:"));
    let sample_cfg = ds_ns.as_deref().map(|n| n == "sample");

    Ok(DiffMeta {
        run_id: rid,
        source_kind: "sqlite",
        output_version: Some(out_ver),
        run_status: Some(status),
        input_sha256: Some(input_sha),
        dataset_namespace: ds_ns,
        resolver_version: Some(resolver_ver),
        dataset_pins_json: pins_json,
        replay_configured: replay_cfg,
        sample_configured: sample_cfg,
        mapping_col,
        mapping_known,
        has_legacy_alignment: !mapping_known,
    })
}

/// DB-free, zero-network comparison of two verified portable bundles (`.manifest.json` or `.zip`).
/// Fully verifies BOTH snapshots before emitting any findings or publishing `--changes-out`.
/// Uses an ephemeral private SQLite join database dropped automatically on exit.
pub fn diff_bundles(
    old_path: &Path,
    new_path: &Path,
    changes_out: Option<&Path>,
    max_disk_bytes: u64,
) -> Result<RunDiffReport> {
    let total_limit = effective_archive_limit(max_disk_bytes);
    let mut used_budget = 0u64;

    // 1. Validate destination upfront before verifying/unpacking large archives.
    let mut sink_opt = None;
    if let Some(out) = changes_out {
        sink_opt = Some(ChangesSink::create(out, total_limit)?);
    }

    // 2. Verify BOTH bundles completely (and enforce aggregate staging disk budget!).
    let (old_stage_guard, old_rep, old_vf_opt, old_bytes) =
        open_verified_bundle_with_remaining(old_path, total_limit.saturating_sub(used_budget))?;
    used_budget = used_budget.saturating_add(old_bytes);
    if !old_rep.ok {
        return Err(IntelError::UnsafeArchive(format!(
            "old bundle '{}' failed verification: {}",
            old_path.display(),
            old_rep.errors.join("; ")
        )));
    }
    let old_vf = old_vf_opt.ok_or_else(|| {
        IntelError::InvalidInput("old bundle verification returned no file metadata".into())
    })?;

    let (new_stage_guard, new_rep, new_vf_opt, new_bytes) =
        open_verified_bundle_with_remaining(new_path, total_limit.saturating_sub(used_budget))?;
    used_budget = used_budget.saturating_add(new_bytes);
    if !new_rep.ok {
        return Err(IntelError::UnsafeArchive(format!(
            "new bundle '{}' failed verification: {}",
            new_path.display(),
            new_rep.errors.join("; ")
        )));
    }
    let new_vf = new_vf_opt.ok_or_else(|| {
        IntelError::InvalidInput("new bundle verification returned no file metadata".into())
    })?;

    let old_meta = manifest_to_diff_meta(&old_vf.manifest_bytes, &old_rep)?;
    let new_meta = manifest_to_diff_meta(&new_vf.manifest_bytes, &new_rep)?;

    let mut warnings = Vec::new();
    append_metadata_warnings(&old_meta, &new_meta, &mut warnings);

    // 3. Ephemeral private SQLite join DB in TempDir (NEVER touches recipient directory!).
    let temp_dir: TempDir = tempfile::Builder::new()
        .prefix("intel-bundle-diff-")
        .tempdir()?;
    let db_path = temp_dir.path().join("join.db");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch(
        "PRAGMA synchronous = OFF;
         PRAGMA journal_mode = OFF;
         CREATE TABLE b_rows (
             side INTEGER NOT NULL,
             row_index INTEGER NOT NULL,
             row_id TEXT NOT NULL,
             status TEXT NOT NULL,
             align TEXT NOT NULL,
             compact_json TEXT,
             PRIMARY KEY (side, row_id)
         );
         CREATE INDEX idx_b_rows_side_idx ON b_rows(side, row_index);",
    )?;

    let remaining_for_db = total_limit.saturating_sub(used_budget);
    load_bundle_into_temp_db(&conn, 0, &old_vf.ev_path, remaining_for_db)?;
    let db_used_1 = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    if db_used_1 > remaining_for_db {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: used_budget.saturating_add(db_used_1),
            limit_bytes: total_limit,
            reason: "ephemeral diff index exceeds configured --max-disk budget".to_string(),
        });
    }
    load_bundle_into_temp_db(
        &conn,
        1,
        &new_vf.ev_path,
        remaining_for_db.saturating_sub(db_used_1),
    )?;
    let db_used_2 = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    if db_used_2 > remaining_for_db {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: used_budget.saturating_add(db_used_2),
            limit_bytes: total_limit,
            reason: "ephemeral diff index exceeds configured --max-disk budget".to_string(),
        });
    }
    used_budget = used_budget.saturating_add(db_used_2);
    if let Some(ref mut s) = sink_opt {
        s.max_bytes = total_limit.saturating_sub(used_budget);
    }

    let mut acc = DiffAccumulator::new(sink_opt);

    // Join OLD LEFT JOIN NEW ordered by old row_index.
    {
        let mut stmt = conn.prepare(
            "SELECT a.row_index, a.row_id, a.status, a.align, a.compact_json,
                    b.row_index, b.status, b.align, b.compact_json
             FROM b_rows a
             LEFT JOIN b_rows b ON b.side = 1 AND b.row_id = a.row_id
             WHERE a.side = 0
             ORDER BY a.row_index ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let old_idx: u64 = r.get::<_, i64>(0)? as u64;
            let row_id: String = r.get(1)?;
            let old_status: String = r.get(2)?;
            let old_align_s: String = r.get(3)?;
            let old_cj: Option<String> = r.get(4)?;
            let new_idx: Option<u64> = r.get::<_, Option<i64>>(5)?.map(|v| v as u64);
            let new_status: Option<String> = r.get(6)?;
            let new_align_s: Option<String> = r.get(7)?;
            let new_cj: Option<String> = r.get(8)?;

            let old_rec = old_cj
                .as_deref()
                .map(serde_json::from_str::<CompactRecord>)
                .transpose()?;
            let new_rec = new_cj
                .as_deref()
                .map(serde_json::from_str::<CompactRecord>)
                .transpose()?;
            let same_inp = same_input_proven(
                &old_meta,
                &new_meta,
                Some(old_idx),
                new_idx,
                &row_id,
                &row_id,
            );

            if let Some(entry) = compare_aligned_pair(
                &row_id,
                Some(old_idx),
                new_idx,
                Some(&old_status),
                old_rec.as_ref(),
                AlignmentKind::from_label(Some(&old_align_s)),
                new_status.as_deref(),
                new_rec.as_ref(),
                AlignmentKind::from_label(new_align_s.as_deref()),
                same_inp,
                &mut acc.counts,
            ) {
                acc.record_change(entry)?;
            }
        }
    }

    // Added rows in NEW.
    {
        let mut stmt = conn.prepare(
            "SELECT b.row_index, b.row_id, b.status, b.align, b.compact_json
             FROM b_rows b
             LEFT JOIN b_rows a ON a.side = 0 AND a.row_id = b.row_id
             WHERE b.side = 1 AND a.row_id IS NULL
             ORDER BY b.row_index ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let new_idx: u64 = r.get::<_, i64>(0)? as u64;
            let row_id: String = r.get(1)?;
            let new_status: String = r.get(2)?;
            let new_align_s: String = r.get(3)?;
            let new_cj: Option<String> = r.get(4)?;
            let new_rec = new_cj
                .as_deref()
                .map(serde_json::from_str::<CompactRecord>)
                .transpose()?;
            if let Some(entry) = compare_aligned_pair(
                &row_id,
                None,
                Some(new_idx),
                None,
                None,
                AlignmentKind::ExplicitUnique,
                Some(&new_status),
                new_rec.as_ref(),
                AlignmentKind::from_label(Some(&new_align_s)),
                false,
                &mut acc.counts,
            ) {
                acc.record_change(entry)?;
            }
        }
    }

    drop(old_stage_guard);
    drop(new_stage_guard);
    drop(conn);
    drop(temp_dir);

    acc.finalize(&old_meta, &new_meta, warnings)
}

fn manifest_to_diff_meta(
    manifest_bytes: &[u8],
    rep: &crate::verify::VerifyReport,
) -> Result<DiffMeta> {
    let val: Value = serde_json::from_slice(manifest_bytes)?;
    let input_sha = val
        .get("input_sha256")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let resolver_ver = val
        .get("resolver_version")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let pins_json = val
        .get("dataset_pins")
        .filter(|v| !v.is_null())
        .map(|v| serde_json::to_string(v).unwrap_or_default());
    let align_ver = val
        .get("alignment_provenance_version")
        .and_then(|v| v.as_str());
    let mapping_known = align_ver == Some("1");
    let mapping_col = if mapping_known {
        val.get("row_id_mapping_column")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    } else {
        None
    };

    Ok(DiffMeta {
        run_id: rep.run_id.clone().unwrap_or_else(|| "portable".to_string()),
        source_kind: rep.source_kind,
        output_version: rep.output_version,
        run_status: rep.run_status.clone(),
        input_sha256: input_sha,
        dataset_namespace: rep.dataset_namespace.clone(),
        resolver_version: resolver_ver,
        dataset_pins_json: pins_json,
        replay_configured: match (rep.replay_configured, rep.replay_data_present) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        },
        sample_configured: match (rep.sample_dataset_configured, rep.sample_data_present) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        },
        mapping_col,
        mapping_known,
        has_legacy_alignment: !mapping_known,
    })
}

fn load_bundle_into_temp_db(
    conn: &Connection,
    side: i64,
    ev_path: &Path,
    max_compact_bytes: u64,
) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    let mut approx_bytes = 0u64;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO b_rows (side, row_index, row_id, status, align, compact_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        let reader = BufReader::with_capacity(64 * 1024, File::open(ev_path)?);
        let mut line_no = 0u64;
        for line_res in reader.lines() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            line_no += 1;
            let val: Value = serde_json::from_str(&line)?;
            let row_idx = val
                .get("row_index")
                .and_then(|v| v.as_u64())
                .unwrap_or(line_no);
            let row_id = val.get("row_id").and_then(|v| v.as_str()).unwrap_or("");
            let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("done");
            let align = val
                .get("row_id_source")
                .and_then(|v| v.as_str())
                .unwrap_or("legacy_unknown");
            // Never deserialize provisional record for non-done rows!
            let compact_json = if status == "done" {
                match val.get("record").filter(|v| v.is_object()) {
                    Some(rv) => {
                        let rec: IntelRecord = serde_json::from_value(rv.clone())?;
                        let compact = CompactRecord::from_record(&rec);
                        let s = serde_json::to_string(&compact)?;
                        approx_bytes = approx_bytes.saturating_add(s.len() as u64);
                        Some(s)
                    }
                    None => None,
                }
            } else {
                None
            };
            approx_bytes = approx_bytes.saturating_add(row_id.len() as u64 + 32);
            if approx_bytes > max_compact_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: approx_bytes,
                    limit_bytes: max_compact_bytes,
                    reason: "ephemeral diff index exceeds configured --max-disk budget".to_string(),
                });
            }
            stmt.execute(params![
                side,
                row_idx as i64,
                row_id,
                status,
                align,
                compact_json
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}
