use crate::config::DEFAULT_JOBS_TTL_SECS;
use crate::model::{
    DiscoveredJobBoard, Freshness, JobBoardDiagnostics, JobBoardOutcome, JobBoardProvider,
    JobBoardSummary, JobPosting, SourceReport,
};
use crate::scheduler::{FetchSpec, Scheduler};
use crate::sources::SourceDescriptor;
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const SOURCE_ID: &str = "job-boards";

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "Public Job Boards (Greenhouse, Lever global/EU, Ashby)",
        docs_url: "https://developers.greenhouse.io/job-board.html",
        verified_date: "2026-12-22",
        auth_required: false,
        prerequisites: "Explicit board link from user input or company's own careers page. Never probes guessed board tokens.",
        supported_identifiers: &["job_board_url"],
        supported_fields: &["open_postings", "job_board_scope"],
        quota_scope: "Standard public read-only board APIs; paced conservatively at 1 req/s per provider",
        reuse_note: "Observed listings only; never converted into employee count, growth, or company-wide totals",
        default_ttl_secs: DEFAULT_JOBS_TTL_SECS,
    }
}

pub async fn fetch_board(
    scheduler: &Scheduler,
    board: &DiscoveredJobBoard,
) -> (JobBoardSummary, SourceReport) {
    let now = scheduler.clock.now();
    let token = board.board_token.trim();
    let token_lower = token.to_ascii_lowercase();
    let token_valid = !token.is_empty()
        && token.len() <= 128
        && token != "."
        && token != ".."
        && !token_lower.contains("%2f")
        && !token_lower.contains("%5c")
        && !token_lower.contains("%2e")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !token_valid {
        return (
            JobBoardSummary {
                provider: board.provider.clone(),
                board_token: board.board_token.clone(),
                outcome: JobBoardOutcome::Unavailable,
                observed_count: None,
                is_shared_board: false,
                link_source: board.link_source,
                link_sources: board.link_sources.clone(),
                ownership_verified: false,
                board_scope_note: Some("rejected invalid job board token".to_string()),
                attribution: board.attribution,
                attribution_reason: board.attribution_reason.clone(),
                attribution_entity_name: board.attribution_entity_name.clone(),
                anchor_text: board.anchor_text.clone(),
                block_ref: board.block_ref.clone(),
                discovered_on: Some(board.discovered_on.clone()),
                context_excerpt: board.context_excerpt.clone(),
                partial_reason: Some("rejected unsafe or malformed job board token".to_string()),
                diagnostics: None,
                observed_at: now,
                freshness: Freshness::Unknown,
                postings: Vec::new(),
            },
            SourceReport::ok(
                format!("jobs-{}", board.provider.as_str()),
                "invalid_token",
                "rejected unsafe or malformed job board token",
                None,
                None,
            ),
        );
    }
    let api_url = match board.provider {
        JobBoardProvider::Greenhouse => {
            format!("https://boards-api.greenhouse.io/v1/boards/{token}/jobs")
        }
        JobBoardProvider::LeverGlobal => {
            format!("https://api.lever.co/v0/postings/{token}?mode=json")
        }
        JobBoardProvider::LeverEu => {
            format!("https://api.eu.lever.co/v0/postings/{token}?mode=json")
        }
        JobBoardProvider::Ashby => {
            format!("https://api.ashbyhq.com/posting-api/job-board/{token}")
        }
    };

    let spec = FetchSpec {
        provider: format!("jobs-{}", board.provider.as_str()),
        url: api_url.clone(),
        accept: "application/json".to_string(),
        scope: board.board_token.clone(),
        user_agent: scheduler.config.user_agent.clone(),
        ttl_secs: scheduler.config.jobs_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes,
        default_rps: 1.0,
        max_rps: 2.0,
        allow_negative_cache: true,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 404 || res.status_code == 410 => (
            JobBoardSummary {
                provider: board.provider.clone(),
                board_token: board.board_token.clone(),
                outcome: JobBoardOutcome::NotFound,
                observed_count: None,
                is_shared_board: false,
                link_source: board.link_source,
                link_sources: board.link_sources.clone(),
                ownership_verified: false,
                board_scope_note: None,
                attribution: board.attribution,
                attribution_reason: board.attribution_reason.clone(),
                attribution_entity_name: board.attribution_entity_name.clone(),
                anchor_text: board.anchor_text.clone(),
                block_ref: board.block_ref.clone(),
                discovered_on: Some(board.discovered_on.clone()),
                context_excerpt: board.context_excerpt.clone(),
                partial_reason: Some("board endpoint returned definitive 404/410".to_string()),
                diagnostics: None,
                observed_at: res.fetched_at,
                freshness: res.freshness,
                postings: Vec::new(),
            },
            SourceReport::ok(
                format!("jobs-{}", board.provider.as_str()),
                "not_found",
                format!(
                    "board '{}' not found on {} (does not prove company absence)",
                    board.board_token,
                    board.provider.as_str()
                ),
                Some(res.freshness),
                Some(res.retrieval_mode),
            ),
        ),
        Ok(res) if res.status_code == 200 => {
            let parsed = parse_board_json(&board.provider, &board.board_token, &res.body);
            match parsed {
                Ok((postings, diag, partial_reason)) => {
                    let count = postings.len() as u64;
                    let all_bad = postings.is_empty()
                        && (diag.rejected_count > 0 || diag.conflicting_id_count > 0);
                    let (outcome, observed_count, status) = if all_bad {
                        (JobBoardOutcome::Unavailable, None, "malformed")
                    } else if partial_reason.is_some() {
                        (JobBoardOutcome::LowerBound, Some(count), "partial")
                    } else if count == 0 {
                        (JobBoardOutcome::ZeroObserved, Some(0), "ok")
                    } else {
                        (JobBoardOutcome::ListingsObserved, Some(count), "ok")
                    };
                    let detail = if all_bad {
                        format!(
                            "{}:{} -> unavailable due to malformed/conflicting postings ({})",
                            board.provider.as_str(),
                            board.board_token,
                            partial_reason.as_deref().unwrap_or("invalid items")
                        )
                    } else {
                        format!(
                            "{}:{} -> {count} observed listing(s){}",
                            board.provider.as_str(),
                            board.board_token,
                            partial_reason
                                .as_deref()
                                .map(|r| format!(" ({r})"))
                                .unwrap_or_default()
                        )
                    };
                    (
                        JobBoardSummary {
                            provider: board.provider.clone(),
                            board_token: board.board_token.clone(),
                            outcome,
                            observed_count,
                            is_shared_board: false,
                            link_source: board.link_source,
                            link_sources: board.link_sources.clone(),
                            ownership_verified: false,
                            board_scope_note: None,
                            attribution: board.attribution,
                            attribution_reason: board.attribution_reason.clone(),
                            attribution_entity_name: board.attribution_entity_name.clone(),
                            anchor_text: board.anchor_text.clone(),
                            block_ref: board.block_ref.clone(),
                            discovered_on: Some(board.discovered_on.clone()),
                            context_excerpt: board.context_excerpt.clone(),
                            partial_reason,
                            diagnostics: Some(diag),
                            observed_at: res.fetched_at,
                            freshness: res.freshness,
                            postings,
                        },
                        SourceReport::ok(
                            format!("jobs-{}", board.provider.as_str()),
                            status,
                            detail,
                            if all_bad { None } else { Some(res.freshness) },
                            Some(res.retrieval_mode),
                        ),
                    )
                }
                Err(e) => (
                    unavailable_summary(board, now, format!("malformed board payload: {e}")),
                    SourceReport::ok(
                        format!("jobs-{}", board.provider.as_str()),
                        "malformed",
                        e,
                        None,
                        Some(res.retrieval_mode),
                    ),
                ),
            }
        }
        Ok(res) => (
            unavailable_summary(
                board,
                res.fetched_at,
                format!("unexpected HTTP {}", res.status_code),
            ),
            SourceReport::ok(
                format!("jobs-{}", board.provider.as_str()),
                "unavailable",
                format!("HTTP {}", res.status_code),
                None,
                Some(res.retrieval_mode),
            ),
        ),
        Err(e) => (
            unavailable_summary(board, now, e.to_string()),
            SourceReport::from_error(format!("jobs-{}", board.provider.as_str()), &e),
        ),
    }
}

fn unavailable_summary(
    board: &DiscoveredJobBoard,
    now: chrono::DateTime<Utc>,
    reason: String,
) -> JobBoardSummary {
    JobBoardSummary {
        provider: board.provider.clone(),
        board_token: board.board_token.clone(),
        outcome: JobBoardOutcome::Unavailable,
        observed_count: None,
        is_shared_board: false,
        link_source: board.link_source,
        link_sources: board.link_sources.clone(),
        ownership_verified: false,
        board_scope_note: None,
        attribution: board.attribution,
        attribution_reason: board.attribution_reason.clone(),
        attribution_entity_name: board.attribution_entity_name.clone(),
        anchor_text: board.anchor_text.clone(),
        block_ref: board.block_ref.clone(),
        discovered_on: Some(board.discovered_on.clone()),
        context_excerpt: board.context_excerpt.clone(),
        partial_reason: Some(reason),
        diagnostics: None,
        observed_at: now,
        freshness: Freshness::Unknown,
        postings: Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PostingFingerprint {
    title: String,
    location: Option<String>,
    public_url: String,
    updated_at: Option<String>,
}

fn push_reason(reasons: &mut Vec<String>, msg: String) {
    if !reasons.contains(&msg) {
        reasons.push(msg);
    }
}

fn insert_posting_checked(
    by_id: &mut BTreeMap<String, (PostingFingerprint, JobPosting)>,
    conflicting: &mut BTreeSet<String>,
    diag: &mut JobBoardDiagnostics,
    posting: JobPosting,
) {
    let id = posting.posting_id.clone();
    if conflicting.contains(&id) {
        diag.conflicting_id_count += 1;
        return;
    }
    let fp = PostingFingerprint {
        title: posting.title.clone(),
        location: posting.location.clone(),
        public_url: posting.public_url.clone(),
        updated_at: posting.updated_at.clone(),
    };
    match by_id.get(&id) {
        None => {
            by_id.insert(id, (fp, posting));
        }
        Some((existing_fp, _)) if existing_fp == &fp => {
            diag.duplicate_count += 1;
        }
        Some(_) => {
            // Two DIFFERENT listings share one posting ID: never pick whichever arrived first!
            by_id.remove(&id);
            conflicting.insert(id);
            diag.conflicting_id_count += 1;
        }
    }
}

pub fn parse_board_json(
    provider: &JobBoardProvider,
    token: &str,
    body: &[u8],
) -> Result<(Vec<JobPosting>, JobBoardDiagnostics, Option<String>), String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let mut by_id: BTreeMap<String, (PostingFingerprint, JobPosting)> = BTreeMap::new();
    let mut conflicting: BTreeSet<String> = BTreeSet::new();
    let mut diag = JobBoardDiagnostics::default();

    match provider {
        JobBoardProvider::Greenhouse => {
            let jobs = val
                .get("jobs")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Greenhouse JSON missing 'jobs' array".to_string())?;
            diag.raw_count = jobs.len();
            diag.eligible_count = jobs.len();

            if let Some(meta_total) = val.pointer("/meta/total") {
                match meta_total.as_u64() {
                    Some(t) => {
                        diag.declared_total = Some(t);
                        if t == 0 && !jobs.is_empty() {
                            push_reason(
                                &mut diag.reasons,
                                format!(
                                    "meta.total declares 0 but response contains {} job object(s)",
                                    jobs.len()
                                ),
                            );
                        } else if t > jobs.len() as u64 {
                            push_reason(
                                &mut diag.reasons,
                                format!("returned {} of {} listed in meta.total", jobs.len(), t),
                            );
                        }
                    }
                    None => {
                        push_reason(
                            &mut diag.reasons,
                            "meta.total is present but not a non-negative integer".to_string(),
                        );
                    }
                }
            }

            for j in jobs {
                let Some(obj) = j.as_object() else {
                    diag.rejected_count += 1;
                    continue;
                };
                let id = match obj.get("id") {
                    Some(Value::Number(n)) => match n.as_u64() {
                        Some(u) => u.to_string(),
                        None => {
                            diag.rejected_count += 1;
                            continue;
                        }
                    },
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            diag.rejected_count += 1;
                            continue;
                        }
                        trimmed.to_string()
                    }
                    _ => {
                        diag.rejected_count += 1;
                        continue;
                    }
                };
                let title = obj
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Untitled")
                    .to_string();
                let location = j
                    .pointer("/location/name")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let public_url = obj
                    .get("absolute_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let updated_at = obj
                    .get("updated_at")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                insert_posting_checked(
                    &mut by_id,
                    &mut conflicting,
                    &mut diag,
                    JobPosting {
                        provider: provider.clone(),
                        board_token: token.to_string(),
                        posting_id: id,
                        title,
                        location,
                        public_url,
                        updated_at,
                    },
                );
            }
        }
        JobBoardProvider::LeverGlobal | JobBoardProvider::LeverEu => {
            let arr = val
                .as_array()
                .ok_or_else(|| "Lever JSON must be an array".to_string())?;
            diag.raw_count = arr.len();
            diag.eligible_count = arr.len();
            for j in arr {
                let Some(obj) = j.as_object() else {
                    diag.rejected_count += 1;
                    continue;
                };
                let Some(id_raw) = obj.get("id").and_then(|v| v.as_str()) else {
                    diag.rejected_count += 1;
                    continue;
                };
                let id = id_raw.trim();
                if id.is_empty() {
                    diag.rejected_count += 1;
                    continue;
                }
                let title = obj
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Untitled")
                    .to_string();
                let location = j
                    .pointer("/categories/location")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let public_url = obj
                    .get("hostedUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let updated_at = obj
                    .get("createdAt")
                    .and_then(|v| v.as_i64())
                    .map(|ms| ms.to_string());
                insert_posting_checked(
                    &mut by_id,
                    &mut conflicting,
                    &mut diag,
                    JobPosting {
                        provider: provider.clone(),
                        board_token: token.to_string(),
                        posting_id: id.to_string(),
                        title,
                        location,
                        public_url,
                        updated_at,
                    },
                );
            }
        }
        JobBoardProvider::Ashby => {
            let jobs = val
                .get("jobs")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Ashby JSON missing 'jobs' array".to_string())?;
            diag.raw_count = jobs.len();
            for j in jobs {
                let Some(obj) = j.as_object() else {
                    diag.eligible_count += 1;
                    diag.rejected_count += 1;
                    continue;
                };
                // Respect legitimately unlisted Ashby records separately from malformed items.
                if obj.get("isListed").and_then(|v| v.as_bool()) == Some(false) {
                    diag.excluded_unlisted_count += 1;
                    continue;
                }
                diag.eligible_count += 1;
                let id = match obj.get("id") {
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            diag.rejected_count += 1;
                            continue;
                        }
                        trimmed.to_string()
                    }
                    Some(Value::Null) | None => match obj.get("jobUrl").and_then(|v| v.as_str()) {
                        Some(u) if !u.trim().is_empty() => u.trim().to_string(),
                        _ => {
                            diag.rejected_count += 1;
                            continue;
                        }
                    },
                    Some(_) => {
                        diag.rejected_count += 1;
                        continue;
                    }
                };
                let title = obj
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Untitled")
                    .to_string();
                let location = obj
                    .get("location")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let public_url = obj
                    .get("jobUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let updated_at = obj
                    .get("publishedAt")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                insert_posting_checked(
                    &mut by_id,
                    &mut conflicting,
                    &mut diag,
                    JobPosting {
                        provider: provider.clone(),
                        board_token: token.to_string(),
                        posting_id: id,
                        title,
                        location,
                        public_url,
                        updated_at,
                    },
                );
            }
        }
    }

    let postings: Vec<JobPosting> = by_id.into_values().map(|(_, p)| p).collect();
    diag.valid_unique_count = postings.len();

    if diag.rejected_count > 0 {
        push_reason(
            &mut diag.reasons,
            format!(
                "{} of {} eligible listing object(s) rejected for missing/blank/invalid posting id",
                diag.rejected_count, diag.eligible_count
            ),
        );
    }
    if diag.conflicting_id_count > 0 {
        push_reason(
            &mut diag.reasons,
            format!(
                "{} listing id(s) appeared with conflicting payloads ({} conflicting duplicate row(s)); withheld rather than picking first",
                conflicting.len(),
                diag.conflicting_id_count
            ),
        );
    }
    if let Some(total) = diag.declared_total {
        if total > diag.valid_unique_count as u64 && diag.duplicate_count > 0 {
            push_reason(
                &mut diag.reasons,
                format!(
                    "meta.total declares {total} but only {} unique posting(s) remained after collapsing {} exact duplicate(s)",
                    diag.valid_unique_count, diag.duplicate_count
                ),
            );
        }
    }

    let partial_reason = if diag.reasons.is_empty() {
        None
    } else {
        Some(diag.reasons.join("; "))
    };
    Ok((postings, diag, partial_reason))
}
