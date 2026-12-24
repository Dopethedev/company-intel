use crate::config::RESOLVER_VERSION;
use crate::model::{
    Candidate, CandidateMemberRef, ConflictDetail, Evidence, Freshness, IdentityState, IntelRecord,
    JobBoardLinkSource, JobBoardOutcome, JobBoardSummary, LookupInput, RetrievalMode,
    RetrievalState, ScoreContribution, SiteClaimPolarity, SiteEntityRelation, SourceComparison,
    SourceReport, SubjectKind, WebsiteObservation, compute_candidate_set_fingerprint,
};
use crate::normalize::{
    RegisterComparison, compare_register_ids, is_uk_register_code, normalize_cik,
    normalize_country, normalize_lei, normalize_name_exact, normalize_name_for_retrieval,
    normalize_registry_number, scoped_registry_key, token_similarity,
    validate_supplied_identifiers,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Minimum evidence-strength score (0..=100) for non-exact corroborated matches.
pub const NON_EXACT_MIN_SCORE: i32 = 80;
/// Minimum score lead over runner-up candidate for non-exact matches.
pub const NON_EXACT_MIN_LEAD: i32 = 15;

/// Structured local `sec-tickers` crosswalk outcome supplied by `pipeline.rs` into `resolve_with_ticker`.
#[derive(Debug, Clone)]
pub enum TickerCrosswalkContext {
    UniqueMatch {
        input_ticker: String,
        normalized_ticker: String,
        mapped_cik: String,
        dataset_version: String,
        dataset_sha256: String,
        dataset_namespace: String,
        origin_kind: String,
        exchanges: Vec<String>,
    },
    AgreeWithCik {
        input_ticker: String,
        normalized_ticker: String,
        cik: String,
        dataset_version: String,
        dataset_sha256: String,
        dataset_namespace: String,
        origin_kind: String,
        exchanges: Vec<String>,
    },
    ConflictWithCik {
        input_ticker: String,
        normalized_ticker: String,
        mapped_cik: String,
        supplied_cik: String,
        dataset_version: String,
        dataset_sha256: String,
        dataset_namespace: String,
        origin_kind: String,
        exchanges: Vec<String>,
    },
    Ambiguous {
        input_ticker: String,
        normalized_ticker: String,
        competing_ciks: Vec<String>,
        dataset_version: String,
        dataset_sha256: String,
        dataset_namespace: String,
        origin_kind: String,
        exchanges: Vec<String>,
    },
    Unavailable {
        input_ticker: String,
        normalized_ticker: Option<String>,
        status: String,
        detail: String,
    },
}

/// Resolve a set of candidates against an input row using the deterministic versioned scoring policy.
#[allow(clippy::too_many_arguments)]
pub fn resolve(
    input: LookupInput,
    candidates: Vec<Candidate>,
    website: Option<WebsiteObservation>,
    sources: Vec<SourceReport>,
    skipped_calls: Vec<String>,
    requested_fields: &[String],
    now: DateTime<Utc>,
    synthetic_demo: bool,
) -> IntelRecord {
    resolve_with_ticker(
        input,
        candidates,
        website,
        sources,
        skipped_calls,
        requested_fields,
        now,
        synthetic_demo,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_with_ticker(
    input: LookupInput,
    mut candidates: Vec<Candidate>,
    website: Option<WebsiteObservation>,
    sources: Vec<SourceReport>,
    skipped_calls: Vec<String>,
    requested_fields: &[String],
    now: DateTime<Utc>,
    synthetic_demo: bool,
    ticker_ctx: Option<&TickerCrosswalkContext>,
) -> IntelRecord {
    let mut rec = IntelRecord::empty(input.clone(), now, synthetic_demo);
    rec.resolver_version = RESOLVER_VERSION.to_string();
    rec.sources = sources;
    rec.skipped_calls = skipped_calls;
    rec.website = website.clone();

    // Record any stale evidence warnings explicitly.
    for sr in &rec.sources {
        if sr.freshness == Some(Freshness::Stale) {
            rec.stale_warnings.push(format!(
                "{}: served stale cached evidence (offline mode or expired TTL)",
                sr.source_name
            ));
        }
    }

    // Determine retrieval state honestly from source reports.
    rec.retrieval_state = compute_retrieval_state(&rec.sources);
    rec.pause_reason = rec.sources.iter().find_map(|s| s.pause_reason);

    // Deduplicate identical source records AND group demonstrably same legal entities
    // (never blind transitive merges; conflicting components stay unmerged!).
    let mut conflicts: Vec<ConflictDetail> = Vec::new();
    let deduped = dedup_candidates(candidates);
    candidates = group_compatible_candidates(deduped, &mut conflicts);

    let input_country = input.country.as_deref().and_then(normalize_country);
    let mut input_issues = validate_supplied_identifiers(
        input.lei.as_deref(),
        input.cik.as_deref(),
        input.registry.as_deref(),
        input.number.as_deref(),
        input.country.as_deref(),
    );
    if let Some(tk_issue) = crate::normalize::validate_supplied_ticker(input.ticker.as_deref()) {
        input_issues.push(tk_issue);
    }
    let input_lei = input.lei.as_deref().and_then(normalize_lei);
    let input_cik = input.cik.as_deref().and_then(normalize_cik);
    let input_scoped_reg = match (input.registry.as_deref(), input.number.as_deref()) {
        (Some(r), Some(n)) if !r.trim().is_empty() && !n.trim().is_empty() => {
            Some(scoped_registry_key(r, n))
        }
        _ => None,
    };

    // Score each candidate/entity-group deterministically with deduplicated fact keys.
    for cand in &mut candidates {
        let mut seen_facts = HashSet::new();
        let mut contribs: Vec<ScoreContribution> = Vec::new();
        let mut disqualifiers: Vec<String> = Vec::new();

        let mut add = |rule: &str, pts: i32, reason: String, fact_key: String| {
            if seen_facts.insert(fact_key.clone()) {
                contribs.push(ScoreContribution {
                    rule: rule.to_string(),
                    points: pts,
                    reason,
                    fact_key,
                });
            }
        };

        // 1. Authoritative exact LEI match.
        if let (Some(q_lei), Some(c_lei)) = (&input_lei, &cand.lei) {
            if q_lei == c_lei {
                add(
                    "exact_lei",
                    95,
                    format!("exact authoritative LEI match ({c_lei})"),
                    format!("lei:{c_lei}"),
                );
            } else {
                add(
                    "lei_mismatch",
                    -60,
                    format!("input LEI {q_lei} contradicts candidate LEI {c_lei}"),
                    format!("lei_conflict:{q_lei}:{c_lei}"),
                );
                disqualifiers.push(format!(
                    "contradictory LEI: input={q_lei}, candidate={c_lei}"
                ));
                conflicts.push(ConflictDetail {
                    field: "lei".to_string(),
                    left_source: "input".to_string(),
                    left_value: q_lei.clone(),
                    right_source: cand.source_name.clone(),
                    right_value: c_lei.clone(),
                    reason: "input LEI disagrees with candidate record".to_string(),
                });
            }
        }

        // 2. Authoritative exact CIK match.
        if let (Some(q_cik), Some(c_cik)) = (&input_cik, &cand.cik) {
            if q_cik == c_cik {
                add(
                    "exact_cik",
                    95,
                    format!("exact authoritative SEC CIK match ({c_cik})"),
                    format!("cik:{c_cik}"),
                );
            } else {
                add(
                    "cik_mismatch",
                    -60,
                    format!("input CIK {q_cik} contradicts candidate CIK {c_cik}"),
                    format!("cik_conflict:{q_cik}:{c_cik}"),
                );
                disqualifiers.push(format!(
                    "contradictory CIK: input={q_cik}, candidate={c_cik}"
                ));
                conflicts.push(ConflictDetail {
                    field: "cik".to_string(),
                    left_source: "input".to_string(),
                    left_value: q_cik.clone(),
                    right_source: cand.source_name.clone(),
                    right_value: c_cik.clone(),
                    reason: "input CIK disagrees with candidate record".to_string(),
                });
            }
        }

        // 3. Authoritative scoped registry + number match (centralized scope rules + leading zeroes).
        if let (Some(q_reg_key), Some(cr), Some(cn)) =
            (&input_scoped_reg, &cand.registry, &cand.registry_number)
        {
            let q_reg_raw = input.registry.as_deref().unwrap_or("");
            let q_num_raw = input.number.as_deref().unwrap_or("");
            let c_reg_key = scoped_registry_key(cr, cn);
            match compare_register_ids(q_reg_raw, q_num_raw, cr, cn) {
                RegisterComparison::ExactMatch => {
                    let fact_key = canonical_register_fact_key(cr, cn);
                    add(
                        "exact_registry_id",
                        95,
                        format!("exact scoped register match ({c_reg_key})"),
                        fact_key,
                    );
                }
                RegisterComparison::ScopeConflict {
                    left_scope,
                    right_scope,
                } => {
                    add(
                        "registry_scope_mismatch",
                        -60,
                        format!(
                            "input register scope '{}' ({}) disagrees with candidate '{}' ({})",
                            left_scope.canonical_code(),
                            left_scope.label(),
                            c_reg_key,
                            right_scope.label(),
                        ),
                        format!(
                            "reg_scope_conflict:{}:{c_reg_key}",
                            left_scope.canonical_code()
                        ),
                    );
                    disqualifiers.push(format!(
                        "incompatible UK register scope: input={q_reg_key} ({}), candidate={c_reg_key} ({})",
                        left_scope.canonical_code(),
                        right_scope.canonical_code(),
                    ));
                    conflicts.push(ConflictDetail {
                        field: "registry_scope".to_string(),
                        left_source: "input".to_string(),
                        left_value: format!("{q_reg_key} ({})", left_scope.canonical_code()),
                        right_source: cand.source_name.clone(),
                        right_value: format!("{c_reg_key} ({})", right_scope.canonical_code()),
                        reason: "company number prefix belongs to a different UK Companies House jurisdiction".to_string(),
                    });
                }
                RegisterComparison::NumberMismatch => {
                    add(
                        "registry_number_mismatch",
                        -60,
                        format!("input register ID {q_reg_key} contradicts candidate {c_reg_key}"),
                        format!("reg_conflict:{q_reg_key}:{c_reg_key}"),
                    );
                    disqualifiers.push(format!(
                        "contradictory official number: input={q_reg_key}, candidate={c_reg_key}"
                    ));
                    conflicts.push(ConflictDetail {
                        field: "registry_id".to_string(),
                        left_source: "input".to_string(),
                        left_value: q_reg_key.clone(),
                        right_source: cand.source_name.clone(),
                        right_value: c_reg_key,
                        reason: "same register namespace has a different official number"
                            .to_string(),
                    });
                }
                RegisterComparison::DifferentFamily => {}
            }
        }

        // 4. First-party legal notice corroboration (shared context-aware decision!).
        let site_eval = website.as_ref().map(|w| evaluate_site_support(w, cand));
        if let Some(ref eval) = site_eval {
            for (kind, id_desc, source_url) in &eval.supporting_ids {
                match *kind {
                    "lei" => add(
                        "site_legal_notice_lei",
                        60,
                        format!(
                            "first-party visible legal notice ({source_url}) confirms LEI {id_desc}"
                        ),
                        format!("site_lei:{id_desc}"),
                    ),
                    "cik" => add(
                        "site_legal_notice_cik",
                        60,
                        format!(
                            "first-party visible legal notice ({source_url}) confirms CIK {id_desc}"
                        ),
                        format!("site_cik:{id_desc}"),
                    ),
                    _ => add(
                        "site_legal_notice_reg",
                        60,
                        format!(
                            "first-party visible legal notice ({source_url}) confirms register ID {id_desc}"
                        ),
                        canonical_site_reg_fact_key(id_desc),
                    ),
                }
            }
            for (reason, left, right, src_url) in &eval.contradictions {
                add(
                    "site_notice_id_contradiction",
                    -60,
                    format!(
                        "site legal notice ({src_url}) asserts {left} which contradicts record {right} ({reason})"
                    ),
                    format!("site_conflict:{left}:{right}"),
                );
                disqualifiers.push(format!(
                    "site legal notice contradiction: {left} vs record {right} ({reason})"
                ));
                conflicts.push(ConflictDetail {
                    field: "site_legal_notice".to_string(),
                    left_source: src_url.clone(),
                    left_value: left.clone(),
                    right_source: cand.source_name.clone(),
                    right_value: right.clone(),
                    reason: reason.clone(),
                });
            }
        }

        // 5. Name matching (explicit user input name ALWAYS takes precedence!).
        // When user gave no name, a co-located visible operator/imprint statement name bound to
        // a matching authoritative ID may supply name evidence (deduped by fact_key).
        let co_located_operator_name = site_eval.as_ref().and_then(|e| e.operator_name.as_deref());
        let query_name = input
            .name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(co_located_operator_name)
            .or_else(|| {
                website
                    .as_ref()
                    .and_then(|w| w.json_ld_names.first().map(|s| s.as_str()))
            });
        if let (Some(q_name), Some(c_name)) = (query_name, &cand.legal_name) {
            if normalize_name_exact(q_name) == normalize_name_exact(c_name) {
                add(
                    "exact_legal_name",
                    48,
                    format!("exact legal name match (including suffix): '{c_name}'"),
                    format!("name_exact:{}", normalize_name_exact(c_name)),
                );
            } else {
                let sim = token_similarity(q_name, c_name);
                if sim >= 0.99 {
                    add(
                        "core_name_match",
                        40,
                        format!(
                            "core name matches after suffix normalization ('{q_name}' ~ '{c_name}')"
                        ),
                        format!("name_core:{}", normalize_name_exact(c_name)),
                    );
                } else if sim >= 0.5 {
                    let pts = (sim * 30.0).round() as i32;
                    add(
                        "partial_name_match",
                        pts,
                        format!(
                            "partial token overlap ({:.0}%) between '{q_name}' and '{c_name}'",
                            sim * 100.0
                        ),
                        format!("name_partial:{}", normalize_name_exact(c_name)),
                    );
                } else {
                    add(
                        "name_mismatch",
                        -15,
                        format!(
                            "low name similarity ({:.0}%) between '{q_name}' and '{c_name}'",
                            sim * 100.0
                        ),
                        format!("name_mismatch:{}", normalize_name_exact(c_name)),
                    );
                }
            }
        }

        // 6. Country hint check (weak corroboration, never proof alone).
        if let (Some(q_cc), Some(c_cc)) = (&input_country, &cand.country) {
            let c_cc_u = c_cc.to_ascii_uppercase();
            if q_cc == &c_cc_u {
                add(
                    "country_match",
                    18,
                    format!("country matches hint ({q_cc})"),
                    format!("country:{q_cc}"),
                );
            } else {
                add(
                    "country_mismatch",
                    -25,
                    format!("country {c_cc_u} differs from input hint {q_cc}"),
                    format!("country_mismatch:{q_cc}:{c_cc_u}"),
                );
            }
        }

        // 7. Weak warning if LEI is inactive/lapsed or company dissolved — informative, not disqualifying alone.
        if let Some(st) = &cand.company_status {
            let su = st.to_ascii_uppercase();
            if su == "ACTIVE" || su == "LIVE" {
                add(
                    "active_status",
                    2,
                    "entity status is active".to_string(),
                    "status:active".to_string(),
                );
            }
        }

        if let Some(TickerCrosswalkContext::ConflictWithCik {
            normalized_ticker,
            mapped_cik,
            supplied_cik,
            dataset_version,
            dataset_sha256,
            dataset_namespace,
            origin_kind,
            exchanges,
            ..
        }) = ticker_ctx
        {
            if cand.source_name == "sec-edgar" || cand.cik.as_deref() == Some(supplied_cik.as_str())
            {
                let sha_short: String = dataset_sha256.chars().take(12).collect();
                let exch = if exchanges.is_empty() {
                    String::new()
                } else {
                    format!(", exch={}", exchanges.join("/"))
                };
                add(
                    "ticker_cik_conflict",
                    -60,
                    format!(
                        "supplied ticker '{normalized_ticker}' maps to CIK {mapped_cik} in sec-tickers@{dataset_version} (ns={dataset_namespace}, origin={origin_kind}, sha256={sha_short}{exch}), contradicting supplied CIK {supplied_cik}"
                    ),
                    format!("ticker_conflict:{normalized_ticker}:{supplied_cik}:{mapped_cik}"),
                );
                disqualifiers.push(format!(
                    "ticker crosswalk conflict: '{normalized_ticker}' -> CIK {mapped_cik} vs supplied CIK {supplied_cik} (sec-tickers@{dataset_version})"
                ));
                conflicts.push(ConflictDetail {
                    field: "ticker".to_string(),
                    left_source: format!("sec-tickers@{dataset_version}"),
                    left_value: format!("{normalized_ticker} -> CIK:{mapped_cik}"),
                    right_source: "sec-edgar".to_string(),
                    right_value: format!("CIK:{supplied_cik}"),
                    reason: format!(
                        "ticker symbol contradicts explicit CIK in local sec-tickers@{dataset_version} (ns={dataset_namespace}, sha256={sha_short})"
                    ),
                });
            }
        }

        // Preserve any group-level disqualifiers emitted before scoring!
        cand.disqualifiers.extend(disqualifiers);
        let total: i32 = contribs.iter().map(|c| c.points).sum();
        cand.score = total.clamp(0, 100);
        cand.contributions = contribs;
    }

    // Sort deterministically: highest score, then fewer disqualifiers, then candidate_id.
    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.disqualifiers.len().cmp(&b.disqualifiers.len()))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });

    // Cross-candidate reconciliation across ALL supplied authoritative IDs and ALL candidate pairs.
    let pair_outcome = reconcile_supplied_authoritative_ids(
        &input_lei,
        &input_cik,
        &input_scoped_reg,
        &candidates,
        website.as_ref(),
        &mut conflicts,
    );
    let all_pair_conflict = matches!(pair_outcome, AuthoritativePairOutcome::Conflict);

    rec.candidate_set_fingerprint = compute_candidate_set_fingerprint(&candidates);
    rec.candidates = candidates;
    rec.conflicts = conflicts;

    // Decision rules (conservative by design!).
    let no_exact_winner = !rec.candidates.first().is_some_and(|c| {
        c.disqualifiers.is_empty()
            && c.contributions.iter().any(|k| {
                matches!(
                    k.rule.as_str(),
                    "exact_lei" | "exact_cik" | "exact_registry_id"
                )
            })
    });
    let has_conflict = all_pair_conflict
        || matches!(
            ticker_ctx,
            Some(TickerCrosswalkContext::ConflictWithCik { .. })
        )
        || (no_exact_winner
            && rec.conflicts.iter().any(|c| {
                matches!(
                    c.field.as_str(),
                    "lei" | "cik" | "registry_id" | "registry_scope" | "ticker"
                )
            }));

    // Strip spurious sibling-only input-vs-candidate mismatch entries when an exact winner exists,
    // while preserving explicit ticker-vs-CIK conflicts.
    if !all_pair_conflict && !no_exact_winner {
        if matches!(
            ticker_ctx,
            Some(TickerCrosswalkContext::ConflictWithCik { .. })
        ) {
            rec.conflicts.retain(|c| c.field == "ticker");
        } else {
            rec.conflicts.clear();
        }
    }

    if rec.candidates.is_empty() {
        rec.identity_state = IdentityState::Unresolved;
        if let Some(first_issue) = input_issues.first() {
            let joined = input_issues
                .iter()
                .map(|i| i.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            rec.acceptance_rule = match first_issue.status {
                "malformed" => "malformed_supplied_identifier".to_string(),
                "ambiguous" => "ambiguous_register_scope".to_string(),
                "unsupported" => "unsupported_register_scope".to_string(),
                "scope_mismatch" => "register_scope_mismatch".to_string(),
                _ => "invalid_supplied_identifier".to_string(),
            };
            rec.summary = joined;
            rec.missing_information = Some(match first_issue.status {
                "malformed" => {
                    "Fix or remove the malformed supplied identifier and re-run.".to_string()
                }
                "ambiguous" | "unsupported" => {
                    "Use an unambiguous supported register code ('GB', 'GB-CH', 'RA000585', 'RA000586', or 'RA000587' for UK Companies House) or supply a valid LEI / CIK.".to_string()
                }
                _ => {
                    "Correct the declared register scope so it matches the registration number prefix."
                        .to_string()
                }
            });
        } else if let Some(tctx) = ticker_ctx {
            match tctx {
                TickerCrosswalkContext::Ambiguous {
                    normalized_ticker,
                    competing_ciks,
                    dataset_version,
                    dataset_namespace,
                    ..
                } => {
                    rec.acceptance_rule = "ambiguous_ticker_crosswalk".to_string();
                    rec.summary = format!(
                        "Ticker symbol '{normalized_ticker}' matches {} distinct issuers ({}) in local sec-tickers@{dataset_version} (ns={dataset_namespace}); refusing to auto-pick an issuer.",
                        competing_ciks.len(),
                        competing_ciks.join(", ")
                    );
                    rec.missing_information = Some(
                        "Supply the exact 10-digit SEC CIK, LEI, or official registration number to disambiguate."
                            .to_string(),
                    );
                }
                TickerCrosswalkContext::Unavailable {
                    normalized_ticker,
                    status,
                    detail,
                    ..
                } => {
                    rec.acceptance_rule = format!("ticker_crosswalk_{status}");
                    let tk_lbl = normalized_ticker.as_deref().unwrap_or("supplied ticker");
                    rec.summary = format!("No candidate resolved for ticker '{tk_lbl}': {detail}");
                    rec.missing_information = Some(
                        "Import the matching sec-tickers snapshot or supply an exact CIK / LEI / registration number."
                            .to_string(),
                    );
                }
                _ => {
                    rec.acceptance_rule = "no_candidates".to_string();
                    rec.summary =
                        "No matching legal entity candidate was found from enabled sources."
                            .to_string();
                    rec.missing_information = Some(
                        "Supply an official registration number, LEI, SEC CIK, or import the relevant local registry snapshot."
                            .to_string(),
                    );
                }
            }
        } else {
            rec.acceptance_rule = "no_candidates".to_string();
            rec.summary = if website.is_some() {
                "Website observations collected, but no matching legal entity candidate was found."
                    .to_string()
            } else {
                "No matching legal entity candidate was found from enabled sources.".to_string()
            };
            rec.missing_information = Some(
                "Supply an official registration number, LEI, SEC CIK, or import the relevant local registry snapshot."
                    .to_string(),
            );
        }
        rec.withheld_fields = withheld_list(requested_fields);
        return rec;
    }

    let top = &rec.candidates[0];
    let runner_up_score = rec.candidates.get(1).map(|c| c.score);
    let margin = runner_up_score.map(|rs| top.score - rs);
    rec.runner_up_margin = margin;

    if has_conflict || !top.disqualifiers.is_empty() {
        let is_site_conflict = rec.conflicts.iter().any(|c| c.field == "site_legal_notice");
        let is_scope_conflict = rec.conflicts.iter().any(|c| c.field == "registry_scope");
        let ticker_conflict_info = match ticker_ctx {
            Some(TickerCrosswalkContext::ConflictWithCik {
                normalized_ticker,
                mapped_cik,
                supplied_cik,
                dataset_version,
                dataset_sha256,
                ..
            }) => Some((
                normalized_ticker.as_str(),
                mapped_cik.as_str(),
                supplied_cik.as_str(),
                dataset_version.as_str(),
                dataset_sha256.as_str(),
            )),
            _ => None,
        };
        rec.identity_state = IdentityState::Conflict;
        rec.acceptance_rule = if ticker_conflict_info.is_some() {
            "ticker_conflicts_with_cik".to_string()
        } else if is_site_conflict && !all_pair_conflict {
            "site_notice_id_contradicts_record".to_string()
        } else if is_scope_conflict && !all_pair_conflict {
            "register_scope_mismatch".to_string()
        } else {
            "disqualifying_identifier_conflict".to_string()
        };
        rec.summary = if let Some((ntk, mcik, scik, ver, sha)) = ticker_conflict_info {
            let sha_short: String = sha.chars().take(12).collect();
            format!(
                "Supplied ticker '{ntk}' maps to CIK {mcik} in local sec-tickers@{ver} (sha256={sha_short}), conflicting with supplied CIK {scik}. Withholding merged issuer fields until confirmed (could be a wrong symbol or historical ticker reuse)."
            )
        } else if is_site_conflict {
            "Website legal notice contains contradictory identifiers relative to the returned authoritative record. Withholding identity and job counts.".to_string()
        } else if is_scope_conflict {
            "Declared UK register scope disagrees with the matched company number jurisdiction. Withholding automatic acceptance.".to_string()
        } else {
            "Conflicting authoritative identifiers prevent automatic selection. Review both sides."
                .to_string()
        };
        rec.missing_information = Some(if ticker_conflict_info.is_some() {
            "Confirm whether the ticker symbol was reassigned historically or belongs to a different issuer, then supply the verified CIK or remove the conflicting ticker.".to_string()
        } else if is_site_conflict {
            "Verify which company number and LEI belong to the actual website operator.".to_string()
        } else if is_scope_conflict {
            "Use the matching GLEIF authority code ('RA000585' for England & Wales, 'RA000586' for Northern Ireland, 'RA000587' for Scotland) or broad 'GB' / 'GB-CH'.".to_string()
        } else {
            "Confirm which official identifier belongs to the intended legal entity.".to_string()
        });
        rec.withheld_fields = withheld_list(requested_fields);
        return rec;
    }

    // Surface malformed, ambiguous, unsupported, or scope-mismatched supplied IDs BEFORE accepting any candidate!
    if !input_issues.is_empty() {
        let primary = &input_issues[0];
        let joined = input_issues
            .iter()
            .map(|i| i.message.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        rec.identity_state = IdentityState::Review;
        rec.acceptance_rule = match primary.status {
            "malformed" => "malformed_supplied_identifier".to_string(),
            "ambiguous" => "ambiguous_register_scope".to_string(),
            "unsupported" => "unsupported_register_scope".to_string(),
            _ => "register_scope_mismatch".to_string(),
        };
        rec.summary = format!(
            "{joined}. Withholding automatic acceptance for '{}' until the input identifier issue is resolved.",
            top.display_name
        );
        rec.missing_information = Some(
            "Fix or remove the invalid/ambiguous supplied identifier before accepting this candidate."
                .to_string(),
        );
        rec.withheld_fields = withheld_list(requested_fields);
        return rec;
    }

    match pair_outcome {
        AuthoritativePairOutcome::UnlinkedRecords(left_desc, right_desc) => {
            rec.identity_state = IdentityState::Review;
            rec.acceptance_rule = "unlinked_authoritative_identifiers".to_string();
            rec.summary = format!(
                "Supplied authoritative identifiers resolve to distinct records ({left_desc} vs {right_desc}) with no verified cross-identifier linkage. Review both records."
            );
            rec.missing_information = Some(
                "Verify whether these two records represent the same legal entity, or remove the unrelated identifier."
                    .to_string(),
            );
            rec.withheld_fields = withheld_list(requested_fields);
            return rec;
        }
        AuthoritativePairOutcome::UnverifiedSecondary {
            matched,
            unverified,
        } => {
            rec.identity_state = IdentityState::Review;
            rec.acceptance_rule = "unlinked_authoritative_identifiers".to_string();
            rec.summary = format!(
                "Matched '{matched}', but supplied {unverified} could not be verified or linked by the enabled sources (it is not a resolved second record). Withholding automatic acceptance."
            );
            rec.missing_information = Some(format!(
                "Enable or consult the authoritative source for {unverified} to confirm linkage with {matched}, or remove the unverified identifier."
            ));
            rec.withheld_fields = withheld_list(requested_fields);
            return rec;
        }
        AuthoritativePairOutcome::None | AuthoritativePairOutcome::Conflict => {}
    }

    let is_exact_id_rule = top.contributions.iter().any(|c| {
        matches!(
            c.rule.as_str(),
            "exact_lei" | "exact_cik" | "exact_registry_id"
        )
    });
    let has_site_legal_link = top.contributions.iter().any(|c| {
        matches!(
            c.rule.as_str(),
            "site_legal_notice_lei" | "site_legal_notice_cik" | "site_legal_notice_reg"
        )
    });
    let lead_ok = match margin {
        None => true,
        Some(m) => m >= NON_EXACT_MIN_LEAD,
    };

    let exact_id_ready = is_exact_id_rule && (rec.candidates.len() == 1 || lead_ok);
    let site_corrob_ready = has_site_legal_link && top.score >= NON_EXACT_MIN_SCORE && lead_ok;
    let generic_score_ready =
        top.score >= NON_EXACT_MIN_SCORE && lead_ok && rec.candidates.len() > 1;

    // Check whether a supplied ticker contradicts the returned SEC submissions ticker list
    // (distinguishes possible historical reuse/staleness from confirmed crosswalk CIK conflict).
    if let Some(norm_tk) = input
        .ticker
        .as_deref()
        .and_then(crate::normalize::normalize_ticker)
    {
        if let Some(sec_ev) = top.fields.iter().find(|ev| ev.field_name == "tickers") {
            if let Some(arr) = sec_ev.value.as_array() {
                let returned_tks: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_uppercase()))
                    .filter(|s| !s.is_empty())
                    .collect();
                if !returned_tks.is_empty() && !returned_tks.contains(&norm_tk) {
                    let cik_str = top.cik.as_deref().unwrap_or("unknown");
                    let disp = top.display_name.clone();
                    let returned_desc = returned_tks.join(", ");
                    let crosswalk_note = match ticker_ctx {
                        Some(TickerCrosswalkContext::AgreeWithCik {
                            dataset_version, ..
                        }) => {
                            format!(
                                " (local sec-tickers@{dataset_version} still maps '{norm_tk}' to CIK {cik_str}, suggesting possible stale snapshot or ticker change)"
                            )
                        }
                        Some(TickerCrosswalkContext::UniqueMatch {
                            dataset_version, ..
                        }) => {
                            format!(
                                " (local sec-tickers@{dataset_version} mapped '{norm_tk}' to CIK {cik_str}, suggesting possible historical ticker reuse or stale snapshot)"
                            )
                        }
                        _ => " (possible historical ticker reuse or mismatched symbol)".to_string(),
                    };
                    rec.identity_state = IdentityState::Review;
                    rec.acceptance_rule = "ticker_not_in_sec_submissions".to_string();
                    rec.summary = format!(
                        "Supplied ticker '{norm_tk}' does not appear in SEC submissions ticker list [{returned_desc}] for '{disp}' (CIK {cik_str}){crosswalk_note}. Withholding automatic acceptance until confirmed."
                    );
                    rec.missing_information = Some(
                        "Confirm whether the ticker symbol changed or was reassigned historically before accepting this issuer."
                            .to_string(),
                    );
                    rec.withheld_fields = withheld_list(requested_fields);
                    rec.source_comparison = Some(build_source_comparison(&rec));
                    return rec;
                }
            }
        }
    }

    // Enforce supplied-name coherence BEFORE EVERY automatic acceptance path!
    if exact_id_ready || site_corrob_ready || generic_score_ready {
        if let Some(coherence_outcome) =
            check_input_name_coherence(&input, top, &rec.candidates, requested_fields)
        {
            rec.identity_state = coherence_outcome.state;
            rec.acceptance_rule = coherence_outcome.rule;
            rec.summary = coherence_outcome.summary;
            rec.missing_information = Some(coherence_outcome.missing_info);
            if let Some(cf) = coherence_outcome.conflict {
                rec.conflicts.push(cf);
            }
            rec.withheld_fields = withheld_list(requested_fields);
            return rec;
        }
    }

    if exact_id_ready {
        let cid = top.candidate_id.clone();
        let display = top.display_name.clone();
        let member_count = top.member_candidate_ids.len();
        let merge_basis = top.merge_basis.clone();
        let fields_to_attach = top.fields.clone();
        rec.identity_state = IdentityState::Verified;
        rec.selected_candidate_id = Some(cid);
        rec.acceptance_rule = "exact_authoritative_id".to_string();
        rec.summary = if member_count > 1 {
            format!(
                "Verified '{display}' from {member_count} agreeing records ({}) via uncontested authoritative exact identifier match ({}/100).",
                merge_basis.join(", "),
                top.score
            )
        } else {
            format!(
                "Verified '{display}' via uncontested authoritative exact identifier match ({}/100).",
                top.score
            )
        };
        attach_candidate_fields(&mut rec, fields_to_attach);
    } else if site_corrob_ready {
        let cid = top.candidate_id.clone();
        let display = top.display_name.clone();
        let member_count = top.member_candidate_ids.len();
        let merge_basis = top.merge_basis.clone();
        let fields_to_attach = top.fields.clone();
        rec.identity_state = IdentityState::Verified;
        rec.selected_candidate_id = Some(cid);
        rec.acceptance_rule = "site_legal_notice_corroborated".to_string();
        rec.summary = if member_count > 1 {
            format!(
                "Verified '{display}' from {member_count} agreeing records ({}) via first-party legal notice corroborated by registry records ({}/100).",
                merge_basis.join(", "),
                top.score
            )
        } else {
            format!(
                "Verified '{display}' via first-party legal notice corroborated by registry record ({}/100).",
                top.score
            )
        };
        attach_candidate_fields(&mut rec, fields_to_attach);
    } else if generic_score_ready {
        // Strong corroboration across multiple factors with clear lead.
        let cid = top.candidate_id.clone();
        let display = top.display_name.clone();
        let member_count = top.member_candidate_ids.len();
        let fields_to_attach = top.fields.clone();
        rec.identity_state = IdentityState::Verified;
        rec.selected_candidate_id = Some(cid);
        rec.acceptance_rule = "corroborated_score_with_lead".to_string();
        rec.summary = if member_count > 1 {
            format!(
                "Verified '{display}' from {member_count} agreeing records with strong corroboration ({}/100, lead +{}).",
                top.score,
                margin.unwrap_or(0)
            )
        } else {
            format!(
                "Verified '{display}' with strong corroboration ({}/100, lead +{}).",
                top.score,
                margin.unwrap_or(0)
            )
        };
        attach_candidate_fields(&mut rec, fields_to_attach);
    } else {
        // Conservative abstention: build concrete operator/rejection/ticker explanation!
        rec.identity_state = IdentityState::Review;
        let unique_ticker = match ticker_ctx {
            Some(TickerCrosswalkContext::UniqueMatch {
                normalized_ticker,
                mapped_cik,
                dataset_version,
                dataset_sha256,
                dataset_namespace,
                origin_kind,
                exchanges,
                ..
            }) if rec.candidates.len() == 1 => Some((
                normalized_ticker.as_str(),
                mapped_cik.as_str(),
                dataset_version.as_str(),
                dataset_sha256.as_str(),
                dataset_namespace.as_str(),
                origin_kind.as_str(),
                exchanges.as_slice(),
            )),
            _ => None,
        };
        rec.acceptance_rule = if unique_ticker.is_some() {
            "ticker_crosswalk_needs_confirmation".to_string()
        } else if rec.candidates.len() == 1 {
            "insufficient_corroboration_single_candidate".to_string()
        } else {
            "ambiguous_candidates_need_review".to_string()
        };
        let mut detail_parts: Vec<String> = Vec::new();
        if let Some(w) = &website {
            if let Some(op) = w.stated_operators.first() {
                detail_parts.push(format!(
                    "'{}' is named as site operator ({})",
                    op.entity_name, op.block_ref
                ));
            }
            if let Some(rn) = w.rejected_notes.first() {
                detail_parts.push(rn.clone());
            }
        }
        let base_summary = if let Some((ntk, mcik, ver, sha, ns, origin, exchs)) = unique_ticker {
            let sha_short: String = sha.chars().take(12).collect();
            let exch = if exchs.is_empty() {
                String::new()
            } else {
                format!(", exchange={}", exchs.join("/"))
            };
            format!(
                "One candidate ('{}', CIK {mcik}) was found via local ticker symbol crosswalk '{ntk}' (sec-tickers@{ver}, ns={ns}, origin={origin}, sha256={sha_short}{exch}); ticker symbols are mutable clues, not permanent company IDs. Confirm an official CIK, LEI, or registration number before accepting.",
                rec.candidates[0].display_name
            )
        } else if rec.candidates.len() > 1 {
            format!(
                "{} candidates match this query without sufficient distinguishing evidence.",
                rec.candidates.len()
            )
        } else {
            "One candidate matched on name/hint only; no authoritative ID or valid operator legal notice confirms it."
                .to_string()
        };
        rec.summary = if detail_parts.is_empty() {
            base_summary
        } else {
            format!("{base_summary} Context: {}", detail_parts.join("; "))
        };
        rec.missing_information = Some(if unique_ticker.is_some() {
            "Confirm the official SEC CIK, LEI, or registration number before accepting this ticker-derived candidate."
                .to_string()
        } else {
            "Supply the registration number, LEI, CIK, or a domain containing an explicit operator legal notice — or select a candidate in review."
                .to_string()
        });
        rec.withheld_fields = withheld_list(requested_fields);
    }

    rec.source_comparison = Some(build_source_comparison(&rec));
    rec
}

struct NameCoherenceFailure {
    state: IdentityState,
    rule: String,
    summary: String,
    missing_info: String,
    conflict: Option<ConflictDetail>,
}

fn check_input_name_coherence(
    input: &LookupInput,
    top: &Candidate,
    candidates: &[Candidate],
    _requested_fields: &[String],
) -> Option<NameCoherenceFailure> {
    let q_name = input.name.as_deref().filter(|s| !s.trim().is_empty())?;
    let q_exact = normalize_name_exact(q_name);
    let q_core = crate::normalize::normalize_name_for_retrieval(q_name);
    let top_legal = top.legal_name.as_deref().unwrap_or("");
    let top_exact = normalize_name_exact(top_legal);
    let top_core = crate::normalize::normalize_name_for_retrieval(top_legal);

    if let Some(other) = candidates.iter().skip(1).find(|other| {
        other
            .legal_name
            .as_deref()
            .is_some_and(|on| normalize_name_exact(on) == q_exact)
    }) {
        let top_id = top
            .lei
            .clone()
            .or_else(|| {
                top.registry
                    .as_deref()
                    .zip(top.registry_number.as_deref())
                    .map(|(r, n)| format!("{r}:{n}"))
            })
            .unwrap_or_else(|| top.candidate_id.clone());
        let other_id = other
            .lei
            .clone()
            .or_else(|| {
                other
                    .registry
                    .as_deref()
                    .zip(other.registry_number.as_deref())
                    .map(|(r, n)| format!("{r}:{n}"))
            })
            .unwrap_or_else(|| other.candidate_id.clone());
        let top_name = top.display_name.clone();
        let other_name = other.display_name.clone();
        return Some(NameCoherenceFailure {
            state: IdentityState::Conflict,
            rule: "name_matches_different_entity_than_id".to_string(),
            summary: format!(
                "Input row names '{other_name}' ({other_id}) while the matched identifier belongs to '{top_name}' ({top_id}). Both candidates preserved; withholding merged identity."
            ),
            missing_info: "Confirm which company this row represents and fix either the name or the identifier/domain.".to_string(),
            conflict: Some(ConflictDetail {
                field: "name_vs_registry_id".to_string(),
                left_source: top.source_name.clone(),
                left_value: format!("{top_name} ({top_id})"),
                right_source: other.source_name.clone(),
                right_value: format!("{other_name} ({other_id})"),
                reason: "supplied full legal name matches a different entity than the matched identifier".to_string(),
            }),
        });
    }

    let exact_benign = q_exact == top_exact;
    let core_benign = !q_core.is_empty() && q_core == top_core;
    let q_tokens: HashSet<&str> = q_core.split_whitespace().collect();
    let top_tokens: HashSet<&str> = top_core.split_whitespace().collect();
    let brand_subset_benign = !q_tokens.is_empty() && q_tokens.is_subset(&top_tokens);
    let sim = token_similarity(q_name, top_legal);

    if !exact_benign && !core_benign && !brand_subset_benign && sim < 0.5 {
        let top_name = top.display_name.clone();
        let top_id = top
            .registry
            .as_deref()
            .zip(top.registry_number.as_deref())
            .map(|(r, n)| format!("{r}:{n}"))
            .or_else(|| top.lei.clone())
            .unwrap_or_else(|| top.candidate_id.clone());
        return Some(NameCoherenceFailure {
            state: IdentityState::Review,
            rule: "name_materially_differs_from_id_owner".to_string(),
            summary: format!(
                "Supplied name '{q_name}' differs materially from '{top_name}' ({top_id}). Withholding automatic acceptance and job attribution until confirmed."
            ),
            missing_info:
                "Verify whether this is a trading brand/alias or a mismatched company name/domain."
                    .to_string(),
            conflict: None,
        });
    }
    None
}

/// Shared structured verdict of whether a website's visible, block-evaluated evidence supports `cand`.
#[derive(Debug, Clone, Default)]
pub struct SiteSupportEvaluation {
    pub supporting_ids: Vec<(&'static str, String, String)>,
    pub contradictions: Vec<(String, String, String, String)>,
    pub operator_name: Option<String>,
    pub rejected_reasons: Vec<String>,
}

impl SiteSupportEvaluation {
    pub fn supports(&self) -> bool {
        !self.supporting_ids.is_empty() && self.contradictions.is_empty()
    }
}

/// Single authoritative context-aware evaluation used by scoring, linkage, review, and job ownership.
pub fn evaluate_site_support(
    website: &WebsiteObservation,
    cand: &Candidate,
) -> SiteSupportEvaluation {
    let mut out = SiteSupportEvaluation::default();
    for hit in &website.extracted_legal_ids {
        // Legacy records without context_evaluated=true, negative polarity, or non-operator/imprint roles NEVER corroborate!
        if !hit.context_evaluated
            || hit.polarity == SiteClaimPolarity::Negative
            || !hit.relation.can_support_ownership()
        {
            if let Some(rc) = &hit.reason_code {
                out.rejected_reasons
                    .push(format!("{}:{} skipped ({})", hit.registry, hit.number, rc));
            }
            continue;
        }
        let matches_cand = if hit.registry == "LEI" {
            cand.lei.as_deref() == Some(hit.number.as_str())
        } else if hit.registry == "US-SEC" {
            cand.cik.as_deref() == Some(hit.number.as_str())
        } else if let (Some(cr), Some(cn)) = (&cand.registry, &cand.registry_number) {
            compare_register_ids(&hit.registry, &hit.number, cr, cn)
                == RegisterComparison::ExactMatch
        } else {
            false
        };
        if matches_cand {
            let kind = if hit.registry == "LEI" {
                "lei"
            } else if hit.registry == "US-SEC" {
                "cik"
            } else {
                "reg"
            };
            let id_desc = if kind == "reg" {
                scoped_registry_key(&hit.registry, &hit.number)
            } else {
                hit.number.clone()
            };
            if !out
                .supporting_ids
                .iter()
                .any(|(k, d, _)| *k == kind && *d == id_desc)
            {
                out.supporting_ids
                    .push((kind, id_desc, hit.source_url.clone()));
            }
            if out.operator_name.is_none() {
                if let Some(ref en) = hit.entity_name {
                    out.operator_name = Some(en.clone());
                }
            }
            // Check stated legal name in EVERY supporting operator/imprint block BEFORE score clamping!
            if let (Some(stated_name), Some(cand_legal)) = (&hit.entity_name, &cand.legal_name) {
                if !site_entity_name_compatible(stated_name, cand_legal) {
                    out.contradictions.push((
                        format!(
                            "supporting imprint names '{stated_name}', which disagrees with authoritative entity '{cand_legal}'"
                        ),
                        stated_name.clone(),
                        cand_legal.clone(),
                        hit.source_url.clone(),
                    ));
                }
            }
        }
    }

    // Check co-located IDs inside supporting operator/imprint blocks for direct contradictions
    // against `cand`'s authoritative returned fields (even with NO local UK snapshot!).
    if !out.supporting_ids.is_empty() {
        let supporting_blocks: HashSet<(&str, &str)> = website
            .extracted_legal_ids
            .iter()
            .filter(|hit| {
                hit.context_evaluated
                    && hit.relation.can_support_ownership()
                    && hit.block_ref.is_some()
                    && ((hit.registry == "LEI" && cand.lei.as_deref() == Some(hit.number.as_str()))
                        || (hit.registry == "US-SEC"
                            && cand.cik.as_deref() == Some(hit.number.as_str()))
                        || (cand.registry.as_deref().is_some()
                            && cand.registry_number.as_deref().is_some()
                            && compare_register_ids(
                                &hit.registry,
                                &hit.number,
                                cand.registry.as_deref().unwrap_or(""),
                                cand.registry_number.as_deref().unwrap_or(""),
                            ) == RegisterComparison::ExactMatch))
            })
            .map(|hit| {
                (
                    hit.source_url.as_str(),
                    hit.block_ref.as_deref().unwrap_or(""),
                )
            })
            .collect();

        for hit in &website.extracted_legal_ids {
            let key = (
                hit.source_url.as_str(),
                hit.block_ref.as_deref().unwrap_or(""),
            );
            if !supporting_blocks.contains(&key) {
                continue;
            }
            if hit.registry == "LEI" {
                if let Some(c_lei) = &cand.lei {
                    if c_lei != &hit.number {
                        out.contradictions.push((
                            "co-located LEI disagrees with authoritative record".to_string(),
                            format!("LEI:{}", hit.number),
                            format!("LEI:{c_lei}"),
                            hit.source_url.clone(),
                        ));
                    }
                }
            } else if hit.registry == "US-SEC" {
                if let Some(c_cik) = &cand.cik {
                    if c_cik != &hit.number {
                        out.contradictions.push((
                            "co-located CIK disagrees with authoritative record".to_string(),
                            format!("CIK:{}", hit.number),
                            format!("CIK:{c_cik}"),
                            hit.source_url.clone(),
                        ));
                    }
                }
            } else if let (Some(cr), Some(cn)) = (&cand.registry, &cand.registry_number) {
                match compare_register_ids(&hit.registry, &hit.number, cr, cn) {
                    RegisterComparison::NumberMismatch => {
                        out.contradictions.push((
                            "co-located registration number disagrees with authoritative record"
                                .to_string(),
                            scoped_registry_key(&hit.registry, &hit.number),
                            scoped_registry_key(cr, cn),
                            hit.source_url.clone(),
                        ));
                    }
                    RegisterComparison::ScopeConflict {
                        left_scope,
                        right_scope,
                    } => {
                        out.contradictions.push((
                            format!(
                                "co-located UK register scope {} disagrees with {}",
                                left_scope.canonical_code(),
                                right_scope.canonical_code()
                            ),
                            scoped_registry_key(&hit.registry, &hit.number),
                            scoped_registry_key(cr, cn),
                            hit.source_url.clone(),
                        ));
                    }
                    RegisterComparison::ExactMatch | RegisterComparison::DifferentFamily => {}
                }
            }
        }
    }

    // Check ALL positive explicit operator statements on the site:
    // 1. Two mutually incompatible stated operators (in ANY document order!) invalidate exclusive control.
    // 2. A coherent stated operator naming a DIFFERENT company contradicts support for `cand`.
    let active_ops: Vec<&crate::model::StatedSiteOperator> = website
        .stated_operators
        .iter()
        .filter(|op| op.polarity != SiteClaimPolarity::Negative)
        .collect();
    if !active_ops.is_empty() && !out.supporting_ids.is_empty() {
        let mut op_conflict: Option<(
            &crate::model::StatedSiteOperator,
            &crate::model::StatedSiteOperator,
        )> = None;
        for i in 0..active_ops.len() {
            for j in (i + 1)..active_ops.len() {
                if !site_entity_name_compatible(
                    &active_ops[i].entity_name,
                    &active_ops[j].entity_name,
                ) {
                    op_conflict = Some((active_ops[i], active_ops[j]));
                    break;
                }
            }
            if op_conflict.is_some() {
                break;
            }
        }
        if let Some((op_a, op_b)) = op_conflict {
            let (left, right) = if op_a.entity_name <= op_b.entity_name {
                (op_a, op_b)
            } else {
                (op_b, op_a)
            };
            out.contradictions.push((
                format!(
                    "website names incompatible operators ('{}' vs '{}'); exclusive control withheld",
                    left.entity_name, right.entity_name
                ),
                left.entity_name.clone(),
                right.entity_name.clone(),
                left.source_url.clone(),
            ));
        } else {
            let cand_legal = cand.legal_name.as_deref().unwrap_or("");
            let matches_all_operators = active_ops
                .iter()
                .all(|op| site_entity_name_compatible(&op.entity_name, cand_legal));
            if !matches_all_operators {
                let op_name = &active_ops[0].entity_name;
                out.contradictions.push((
                    format!(
                        "website explicitly names '{op_name}' as operator, not '{}'",
                        cand.display_name
                    ),
                    op_name.clone(),
                    cand.display_name.clone(),
                    active_ops[0].source_url.clone(),
                ));
            }
        }
    }

    out
}

/// True when two company names represent the same legal entity modulo harmless suffix/case normalization.
pub fn site_entity_name_compatible(a: &str, b: &str) -> bool {
    let ea = normalize_name_exact(a);
    let eb = normalize_name_exact(b);
    if !ea.is_empty() && ea == eb {
        return true;
    }
    let ca = normalize_name_for_retrieval(a);
    let cb = normalize_name_for_retrieval(b);
    if !ca.is_empty() && ca == cb {
        return true;
    }
    token_similarity(a, b) >= 0.5
}

/// Single shared job-board ownership verdict reused across pipeline lookup, manual SELECT, and render.
pub fn evaluate_board_ownership(
    jb: &JobBoardSummary,
    website: Option<&WebsiteObservation>,
    cand: &Candidate,
    identity_accepted: bool,
) -> (bool, String) {
    let has_site_origin = jb.link_source == JobBoardLinkSource::FirstPartySite
        || jb
            .link_sources
            .contains(&JobBoardLinkSource::FirstPartySite);
    if jb.is_shared_board {
        return (
            false,
            "shared multi-company job board; withheld from company-level open_postings".to_string(),
        );
    }
    if !has_site_origin {
        return (
            false,
            "user-supplied board URL without verified entity ownership; withheld from company-level open_postings".to_string(),
        );
    }
    if matches!(jb.attribution, SiteEntityRelation::ThirdParty) {
        let who = jb
            .attribution_entity_name
            .as_deref()
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        return (
            false,
            format!(
                "excluded ({}): careers link describes a partner/third-party employer{who}, not '{}'",
                jb.attribution_reason
                    .as_deref()
                    .unwrap_or("third_party_board_link"),
                cand.display_name
            ),
        );
    }
    if matches!(jb.attribution, SiteEntityRelation::GroupAmbiguous) {
        return (
            false,
            format!(
                "excluded ({}): careers link covers a group or mixed employers; withheld from single-entity open_postings",
                jb.attribution_reason
                    .as_deref()
                    .unwrap_or("group_or_mixed_board_link")
            ),
        );
    }
    if let (Some(named_emp), Some(cand_legal)) = (&jb.attribution_entity_name, &cand.legal_name) {
        if !site_entity_name_compatible(named_emp, cand_legal) {
            return (
                false,
                format!(
                    "excluded (board_named_different_employer): link context names '{named_emp}', not '{cand_legal}'"
                ),
            );
        }
    }
    if !identity_accepted {
        return (
            false,
            "discovered on website whose legal identity is not yet verified; withheld from company-level open_postings".to_string(),
        );
    }
    let site_linked = website.is_some_and(|w| website_supports_candidate(w, cand));
    if !site_linked {
        return (
            false,
            "discovered on website that does not corroborate this accepted legal entity; withheld from company-level open_postings".to_string(),
        );
    }
    (
        true,
        "discovered on corroborated first-party website; scoped to this board only".to_string(),
    )
}

pub fn website_supports_candidate(website: &WebsiteObservation, cand: &Candidate) -> bool {
    evaluate_site_support(website, cand).supports()
}

pub fn recompute_retrieval_state(sources: &[SourceReport]) -> RetrievalState {
    compute_retrieval_state(sources)
}

pub fn compute_retrieval_state(sources: &[SourceReport]) -> RetrievalState {
    if sources.is_empty() {
        return RetrievalState::Deferred;
    }
    let ok_count = sources
        .iter()
        .filter(|s| matches!(s.status.as_str(), "ok" | "not_found"))
        .count();
    let partial_count = sources.iter().filter(|s| s.status == "partial").count();
    let bad_count = sources
        .iter()
        .filter(|s| {
            matches!(
                s.status.as_str(),
                "unavailable"
                    | "malformed"
                    | "issuer_mismatch"
                    | "invalid_input"
                    | "budget_exhausted"
                    | "disk_budget_exhausted"
            )
        })
        .count();
    let prereq_missing = sources
        .iter()
        .filter(|s| s.status == "prerequisite_missing")
        .count();

    if ok_count == sources.len() {
        RetrievalState::Complete
    } else if partial_count > 0 || (ok_count > 0 && (bad_count > 0 || prereq_missing > 0)) {
        // A usable truncated page (status="partial") IS partial data, NEVER unavailable!
        RetrievalState::Partial
    } else if prereq_missing == sources.len() {
        RetrievalState::Deferred
    } else {
        RetrievalState::Unavailable
    }
}

fn canonical_register_fact_key(reg: &str, num: &str) -> String {
    if is_uk_register_code(reg) {
        format!("reg:GB:{}", normalize_registry_number(num))
    } else {
        format!("reg:{}", scoped_registry_key(reg, num))
    }
}

fn canonical_site_reg_fact_key(scoped_desc: &str) -> String {
    if let Some((reg, num)) = scoped_desc.split_once(':') {
        if is_uk_register_code(reg) {
            return format!("site_reg:GB:{}", normalize_registry_number(num));
        }
    }
    format!("site_reg:{scoped_desc}")
}

fn dedup_candidates(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut by_id: BTreeMap<String, Candidate> = BTreeMap::new();
    for c in candidates {
        by_id
            .entry(c.candidate_id.clone())
            .and_modify(|existing| {
                if c.fields.len() > existing.fields.len() {
                    *existing = c.clone();
                }
            })
            .or_insert(c);
    }
    by_id.into_values().collect()
}

/// Deterministic, conflict-safe entity-level grouping across compatible authoritative records.
/// - Links ONLY via exact shared LEI, CIK, or compatible scoped register ID (`GB` + `RA000585/6/7`).
/// - Checks EVERY pair inside a connected component before merging (no blind transitive merges!).
/// - Any incompatible LEI, CIK, register number, UK sub-scope, or legal name keeps the entire
///   component unmerged with explicit conflict records, regardless of input order.
fn group_compatible_candidates(
    mut candidates: Vec<Candidate>,
    conflicts: &mut Vec<ConflictDetail>,
) -> Vec<Candidate> {
    candidates.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
    let n = candidates.len();
    if n <= 1 {
        return candidates;
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        for j in (i + 1)..n {
            if !shared_authoritative_link_reasons(&candidates[i], &candidates[j]).is_empty() {
                adj[i].push(j);
                adj[j].push(i);
            }
        }
    }

    let mut visited = vec![false; n];
    let mut out: Vec<Candidate> = Vec::new();
    let mut seen_conflicts: HashSet<(String, String, String)> = HashSet::new();

    for start in 0..n {
        if visited[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::new();
        visited[start] = true;
        q.push_back(start);
        while let Some(u) = q.pop_front() {
            comp.push(u);
            for &v in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    q.push_back(v);
                }
            }
        }
        comp.sort_unstable();

        if comp.len() == 1 {
            out.push(candidates[comp[0]].clone());
            continue;
        }

        // Validate ALL pairs inside the proposed component before merging!
        let mut comp_conflicts: Vec<(String, String, String, String, String, String)> = Vec::new();
        for a_i in 0..comp.len() {
            for b_i in (a_i + 1)..comp.len() {
                let a = &candidates[comp[a_i]];
                let b = &candidates[comp[b_i]];
                if let (Some(al), Some(bl)) = (&a.lei, &b.lei) {
                    if normalize_registry_number(al) != normalize_registry_number(bl) {
                        comp_conflicts.push((
                            "lei".to_string(),
                            a.source_name.clone(),
                            al.clone(),
                            b.source_name.clone(),
                            bl.clone(),
                            "records linked transitively disagree on LEI; refusing blind merge"
                                .to_string(),
                        ));
                    }
                }
                if let (Some(ac), Some(bc)) = (&a.cik, &b.cik) {
                    if ac != bc {
                        comp_conflicts.push((
                            "cik".to_string(),
                            a.source_name.clone(),
                            ac.clone(),
                            b.source_name.clone(),
                            bc.clone(),
                            "records linked transitively disagree on SEC CIK; refusing blind merge"
                                .to_string(),
                        ));
                    }
                }
                if let (Some(ar), Some(an), Some(br), Some(bn)) = (
                    &a.registry,
                    &a.registry_number,
                    &b.registry,
                    &b.registry_number,
                ) {
                    match compare_register_ids(ar, an, br, bn) {
                        RegisterComparison::NumberMismatch => {
                            comp_conflicts.push((
                                "registry_id".to_string(),
                                a.source_name.clone(),
                                format!("{ar}:{an}"),
                                b.source_name.clone(),
                                format!("{br}:{bn}"),
                                "records linked transitively disagree on official registration number; refusing blind merge".to_string(),
                            ));
                        }
                        RegisterComparison::ScopeConflict {
                            left_scope,
                            right_scope,
                        } => {
                            comp_conflicts.push((
                                "registry_scope".to_string(),
                                a.source_name.clone(),
                                format!("{ar}:{an} ({})", left_scope.canonical_code()),
                                b.source_name.clone(),
                                format!("{br}:{bn} ({})", right_scope.canonical_code()),
                                "records linked transitively have incompatible UK register scopes; refusing blind merge".to_string(),
                            ));
                        }
                        RegisterComparison::ExactMatch | RegisterComparison::DifferentFamily => {}
                    }
                }
                if let (Some(an), Some(bn)) = (&a.legal_name, &b.legal_name) {
                    if !site_entity_name_compatible(an, bn) {
                        comp_conflicts.push((
                            "legal_name".to_string(),
                            a.source_name.clone(),
                            an.clone(),
                            b.source_name.clone(),
                            bn.clone(),
                            "records sharing an identifier carry materially incompatible legal names; refusing automatic merge".to_string(),
                        ));
                    }
                }
            }
        }

        if !comp_conflicts.is_empty() {
            for (field, ls, lv, rs, rv, reason) in comp_conflicts {
                let mut vals = [lv.clone(), rv.clone()];
                vals.sort();
                if seen_conflicts.insert((field.clone(), vals[0].clone(), vals[1].clone())) {
                    conflicts.push(ConflictDetail {
                        field,
                        left_source: ls,
                        left_value: lv,
                        right_source: rs,
                        right_value: rv,
                        reason,
                    });
                }
            }
            for idx in comp {
                let mut c = candidates[idx].clone();
                c.disqualifiers.push(
                    "group conflict: compatible link could not be merged cleanly across all records"
                        .to_string(),
                );
                out.push(c);
            }
        } else {
            let members: Vec<Candidate> = comp
                .into_iter()
                .map(|idx| candidates[idx].clone())
                .collect();
            out.push(merge_candidate_group(members));
        }
    }

    out.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
    out
}

fn shared_authoritative_link_reasons(a: &Candidate, b: &Candidate) -> Vec<String> {
    let mut reasons = Vec::new();
    if let (Some(al), Some(bl)) = (&a.lei, &b.lei) {
        if !al.is_empty() && normalize_registry_number(al) == normalize_registry_number(bl) {
            reasons.push(format!("shared_lei:{al}"));
        }
    }
    if let (Some(ac), Some(bc)) = (&a.cik, &b.cik) {
        if !ac.is_empty() && ac == bc {
            reasons.push(format!("shared_cik:{ac}"));
        }
    }
    if let (Some(ar), Some(an), Some(br), Some(bn)) = (
        &a.registry,
        &a.registry_number,
        &b.registry,
        &b.registry_number,
    ) {
        if compare_register_ids(ar, an, br, bn) == RegisterComparison::ExactMatch {
            let canonical = if is_uk_register_code(ar) {
                format!("shared_register:GB:{}", normalize_registry_number(an))
            } else {
                format!("shared_register:{}", scoped_registry_key(ar, an))
            };
            reasons.push(canonical);
        }
    }
    reasons
}

fn source_priority(source_name: &str, field_name: &str) -> u8 {
    match field_name {
        "lei" | "lei_registration_status" | "bic" => match source_name {
            "gleif" => 0,
            _ => 5,
        },
        "cik" | "latest_filing" | "tickers" | "exchanges" => match source_name {
            "sec-edgar" => 0,
            _ => 5,
        },
        "incorporation_date" | "company_category" | "sic" => match source_name {
            "companies-house-basic" => 0,
            _ => 5,
        },
        _ => match source_name {
            "gleif" => 1,
            "companies-house-basic" => 2,
            "sec-edgar" => 3,
            _ => 5,
        },
    }
}

fn iso_date_prefix(opt: &Option<String>) -> Option<&str> {
    let s = opt.as_deref()?;
    let b = s.as_bytes();
    if b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        Some(&s[..10])
    } else {
        None
    }
}

fn reg_specificity(reg: &str) -> u8 {
    if reg.starts_with("RA") {
        0 // Specific GLEIF Registration Authority code (e.g. RA000585/RA000586/RA000587)
    } else if reg.eq_ignore_ascii_case("GB-CH") {
        1
    } else {
        2 // Broad alias e.g. GB
    }
}

fn conservative_retrieval_mode(modes: impl Iterator<Item = RetrievalMode>) -> RetrievalMode {
    let rank = |m: RetrievalMode| match m {
        RetrievalMode::FixtureSynthetic => 0,
        RetrievalMode::OfflineReplay => 1,
        RetrievalMode::LocalDataset => 2,
        RetrievalMode::CacheStale => 3,
        RetrievalMode::CacheFresh => 4,
        RetrievalMode::UserDecision => 5,
        RetrievalMode::Derived => 6,
        RetrievalMode::Live => 7,
    };
    modes
        .min_by_key(|m| rank(*m))
        .unwrap_or(RetrievalMode::Live)
}

fn conservative_freshness(items: impl Iterator<Item = Freshness>) -> Freshness {
    let rank = |f: Freshness| match f {
        Freshness::Stale => 0,
        Freshness::Snapshot => 1,
        Freshness::Unknown => 2,
        Freshness::Fresh => 3,
    };
    items.min_by_key(|f| rank(*f)).unwrap_or(Freshness::Unknown)
}

fn equivalent_evidence_value(field: &str, a: &serde_json::Value, b: &serde_json::Value) -> bool {
    if a == b {
        return true;
    }
    if field == "registry_id" {
        if let (Some(sa), Some(sb)) = (a.as_str(), b.as_str()) {
            if let (Some((ra, na)), Some((rb, nb))) = (sa.split_once(':'), sb.split_once(':')) {
                return compare_register_ids(ra, na, rb, nb) == RegisterComparison::ExactMatch;
            }
        }
    }
    if field == "legal_name" {
        if let (Some(sa), Some(sb)) = (a.as_str(), b.as_str()) {
            return normalize_name_exact(sa) == normalize_name_exact(sb);
        }
    }
    false
}

fn merge_candidate_group(mut members: Vec<Candidate>) -> Candidate {
    members.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
    let mut hasher = Sha256::new();
    for m in &members {
        hasher.update(m.candidate_id.as_bytes());
        hasher.update(b"\n");
    }
    let group_id = format!("grp:{}", &hex::encode(hasher.finalize())[..16]);

    let mut basis_set: BTreeSet<String> = BTreeSet::new();
    for i in 0..members.len() {
        for j in (i + 1)..members.len() {
            for r in shared_authoritative_link_reasons(&members[i], &members[j]) {
                basis_set.insert(r);
            }
        }
    }
    let mut source_set: BTreeSet<String> = BTreeSet::new();
    let mut member_ids = Vec::with_capacity(members.len());
    let mut member_refs = Vec::with_capacity(members.len());
    for m in &members {
        source_set.insert(m.source_name.clone());
        member_ids.push(m.candidate_id.clone());
        member_refs.push(CandidateMemberRef {
            candidate_id: m.candidate_id.clone(),
            source_name: m.source_name.clone(),
            record_ref: m.record_ref.clone(),
            effective_date: m.effective_date.clone(),
            retrieval_mode: m.retrieval_mode,
            freshness: m.freshness,
        });
    }
    let member_sources: Vec<String> = source_set.into_iter().collect();
    let combined_source_name = member_sources.join("+");

    // Choose representative scalar attributes deterministically (never drop LEI or specific RA scope!).
    let mut best_for_name: Vec<&Candidate> = members.iter().collect();
    best_for_name.sort_by(|a, b| {
        iso_date_prefix(&b.effective_date)
            .cmp(&iso_date_prefix(&a.effective_date))
            .then_with(|| {
                source_priority(&a.source_name, "legal_name")
                    .cmp(&source_priority(&b.source_name, "legal_name"))
            })
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });
    let primary = best_for_name[0];

    let lei = members
        .iter()
        .filter(|m| m.lei.is_some())
        .min_by_key(|m| source_priority(&m.source_name, "lei"))
        .and_then(|m| m.lei.clone());
    let cik = members
        .iter()
        .filter(|m| m.cik.is_some())
        .min_by_key(|m| source_priority(&m.source_name, "cik"))
        .and_then(|m| m.cik.clone());
    let best_reg = members
        .iter()
        .filter(|m| m.registry.is_some() && m.registry_number.is_some())
        .min_by_key(|m| reg_specificity(m.registry.as_deref().unwrap_or("")));
    let registry = best_reg.and_then(|m| m.registry.clone());
    let registry_number = best_reg.and_then(|m| m.registry_number.clone());
    let lei_registration_status = members
        .iter()
        .find_map(|m| m.lei_registration_status.clone());
    let company_status = best_for_name.iter().find_map(|m| m.company_status.clone());
    let jurisdiction = best_for_name.iter().find_map(|m| m.jurisdiction.clone());
    let country = best_for_name.iter().find_map(|m| m.country.clone());
    let city = best_for_name.iter().find_map(|m| m.city.clone());
    let effective_date = members
        .iter()
        .filter_map(|m| m.effective_date.clone())
        .max();
    let retrieval_mode = conservative_retrieval_mode(members.iter().map(|m| m.retrieval_mode));
    let freshness = conservative_freshness(members.iter().map(|m| m.freshness));

    // Merge field-level Evidence deterministically while keeping ORIGINAL provenance on every field!
    let mut by_field: BTreeMap<String, Vec<Evidence>> = BTreeMap::new();
    for m in &members {
        for ev in &m.fields {
            by_field
                .entry(ev.field_name.clone())
                .or_default()
                .push(ev.clone());
        }
    }
    let mut merged_fields: Vec<Evidence> = Vec::new();
    for (fname, mut evs) in by_field {
        evs.sort_by(|a, b| {
            if fname == "registry_id" {
                let ra = a
                    .value
                    .as_str()
                    .and_then(|s| s.split_once(':').map(|(r, _)| reg_specificity(r)))
                    .unwrap_or(9);
                let rb = b
                    .value
                    .as_str()
                    .and_then(|s| s.split_once(':').map(|(r, _)| reg_specificity(r)))
                    .unwrap_or(9);
                ra.cmp(&rb).then_with(|| {
                    source_priority(&a.source_name, &fname)
                        .cmp(&source_priority(&b.source_name, &fname))
                })
            } else {
                iso_date_prefix(&b.effective_date)
                    .cmp(&iso_date_prefix(&a.effective_date))
                    .then_with(|| {
                        source_priority(&a.source_name, &fname)
                            .cmp(&source_priority(&b.source_name, &fname))
                    })
                    .then_with(|| a.source_name.cmp(&b.source_name))
            }
        });
        let winner = evs[0].clone();
        merged_fields.push(winner.clone());
        // Preserve GENUINELY conflicting field values (never treat equivalent GB vs RA as conflicts!).
        for other in evs.into_iter().skip(1) {
            if !equivalent_evidence_value(&fname, &winner.value, &other.value) {
                merged_fields.push(other);
            }
        }
    }

    Candidate {
        candidate_id: group_id,
        subject_kind: primary.subject_kind,
        source_name: combined_source_name,
        display_name: primary.display_name.clone(),
        legal_name: primary.legal_name.clone(),
        jurisdiction,
        country,
        city,
        lei,
        cik,
        registry,
        registry_number,
        company_status,
        lei_registration_status,
        record_ref: primary.record_ref.clone(),
        effective_date,
        dataset_or_digest: primary.dataset_or_digest.clone(),
        retrieval_mode,
        freshness,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields: merged_fields,
        member_candidate_ids: member_ids,
        member_sources,
        member_records: member_refs,
        merge_basis: basis_set.into_iter().collect(),
    }
}

enum AuthoritativePairOutcome {
    None,
    Conflict,
    UnlinkedRecords(String, String),
    UnverifiedSecondary { matched: String, unverified: String },
}

/// Reconcile EVERY supplied authoritative identifier against ALL candidates (order-independent, no score cutoff!).
///
/// - Shared identifier namespace contradiction (same register family with different number or incompatible UK
///   jurisdiction scope, different LEIs, or different CIKs) -> `Conflict`.
/// - Distinct identifier namespaces matching two different records with NO verified linkage -> `UnlinkedRecords`.
/// - One matched candidate plus a second valid-shape ID that was not verified/matched -> `UnverifiedSecondary`.
fn reconcile_supplied_authoritative_ids(
    input_lei: &Option<String>,
    input_cik: &Option<String>,
    input_scoped_reg: &Option<String>,
    candidates: &[Candidate],
    website: Option<&WebsiteObservation>,
    conflicts: &mut Vec<ConflictDetail>,
) -> AuthoritativePairOutcome {
    // 1. Collect all candidates matched by EACH supplied authoritative identifier.
    let mut matched_indices: Vec<(String, usize)> = Vec::new();
    for (idx, c) in candidates.iter().enumerate() {
        if let Some(q_lei) = input_lei {
            if c.lei.as_deref() == Some(q_lei.as_str()) {
                matched_indices.push((format!("LEI:{q_lei}"), idx));
            }
        }
        if let Some(q_cik) = input_cik {
            if c.cik.as_deref() == Some(q_cik.as_str()) {
                matched_indices.push((format!("CIK:{q_cik}"), idx));
            }
        }
        if let Some(q_reg) = input_scoped_reg {
            if let (Some(cr), Some(cn)) = (&c.registry, &c.registry_number) {
                let exact_match = q_reg.split_once(':').is_some_and(|(qr, qn)| {
                    compare_register_ids(qr, qn, cr, cn) == RegisterComparison::ExactMatch
                });
                if exact_match {
                    matched_indices.push((q_reg.clone(), idx));
                }
            }
        }
    }

    // 2. Check ALL pairs of matched authoritative candidates — independent of score cutoff or source order!
    let mut has_conflict = false;
    let mut unlinked_records: Option<(String, String)> = None;

    for i in 0..matched_indices.len() {
        for j in (i + 1)..matched_indices.len() {
            let (ref id_a, idx_a) = matched_indices[i];
            let (ref id_b, idx_b) = matched_indices[j];
            if idx_a == idx_b {
                // Same candidate satisfies both supplied IDs -> explicitly linked!
                continue;
            }
            let a = &candidates[idx_a];
            let b = &candidates[idx_b];

            // Contradiction in shared register family (number or UK sub-scope)?
            if let (Some(ar), Some(an), Some(br), Some(bn)) = (
                &a.registry,
                &a.registry_number,
                &b.registry,
                &b.registry_number,
            ) {
                match compare_register_ids(ar, an, br, bn) {
                    RegisterComparison::NumberMismatch => {
                        conflicts.push(ConflictDetail {
                            field: "registry_id".to_string(),
                            left_source: a.source_name.clone(),
                            left_value: format!("{ar}:{an}"),
                            right_source: b.source_name.clone(),
                            right_value: format!("{br}:{bn}"),
                            reason: "supplied authoritative identifiers resolve to records with contradictory official registration numbers".to_string(),
                        });
                        has_conflict = true;
                        continue;
                    }
                    RegisterComparison::ScopeConflict {
                        left_scope,
                        right_scope,
                    } => {
                        conflicts.push(ConflictDetail {
                            field: "registry_scope".to_string(),
                            left_source: a.source_name.clone(),
                            left_value: format!("{ar}:{an} ({})", left_scope.canonical_code()),
                            right_source: b.source_name.clone(),
                            right_value: format!("{br}:{bn} ({})", right_scope.canonical_code()),
                            reason: "supplied authoritative identifiers resolve to incompatible UK Companies House jurisdictions".to_string(),
                        });
                        has_conflict = true;
                        continue;
                    }
                    RegisterComparison::ExactMatch | RegisterComparison::DifferentFamily => {}
                }
            }

            // Contradiction on LEI?
            if let (Some(al), Some(bl)) = (&a.lei, &b.lei) {
                if normalize_registry_number(al) != normalize_registry_number(bl) {
                    conflicts.push(ConflictDetail {
                        field: "lei".to_string(),
                        left_source: a.source_name.clone(),
                        left_value: al.clone(),
                        right_source: b.source_name.clone(),
                        right_value: bl.clone(),
                        reason: "supplied authoritative identifiers resolve to records with contradictory LEIs".to_string(),
                    });
                    has_conflict = true;
                    continue;
                }
            }

            // Contradiction on CIK?
            if let (Some(ac), Some(bc)) = (&a.cik, &b.cik) {
                if ac != bc {
                    conflicts.push(ConflictDetail {
                        field: "cik".to_string(),
                        left_source: a.source_name.clone(),
                        left_value: ac.clone(),
                        right_source: b.source_name.clone(),
                        right_value: bc.clone(),
                        reason: "supplied authoritative identifiers resolve to records with contradictory SEC CIKs".to_string(),
                    });
                    has_conflict = true;
                    continue;
                }
            }

            // Distinct namespaces: check if there is supported cross-identifier linkage.
            let linked = records_are_explicitly_linked(a, b, website);
            if !linked && unlinked_records.is_none() {
                let mut pair = [
                    format!("{} ({id_a})", a.display_name),
                    format!("{} ({id_b})", b.display_name),
                ];
                pair.sort();
                unlinked_records = Some((pair[0].clone(), pair[1].clone()));
            }
        }
    }

    if has_conflict {
        return AuthoritativePairOutcome::Conflict;
    }
    if let Some((l, r)) = unlinked_records {
        return AuthoritativePairOutcome::UnlinkedRecords(l, r);
    }

    // 3. Do NOT silently ignore a second supplied authoritative identifier that matched zero
    //    candidates — and never describe it as a second resolved record!
    if !matched_indices.is_empty() {
        let matched_kinds: HashSet<&str> = matched_indices
            .iter()
            .map(|(label, _)| {
                if label.starts_with("LEI:") {
                    "lei"
                } else if label.starts_with("CIK:") {
                    "cik"
                } else {
                    "reg"
                }
            })
            .collect();
        let (first_label, first_idx) = &matched_indices[0];
        let matched_desc = format!("{} ({first_label})", candidates[*first_idx].display_name);

        if let Some(q_lei) = input_lei {
            if !matched_kinds.contains("lei") {
                return AuthoritativePairOutcome::UnverifiedSecondary {
                    matched: matched_desc,
                    unverified: format!("LEI:{q_lei}"),
                };
            }
        }
        if let Some(q_cik) = input_cik {
            if !matched_kinds.contains("cik") {
                return AuthoritativePairOutcome::UnverifiedSecondary {
                    matched: matched_desc,
                    unverified: format!("CIK:{q_cik}"),
                };
            }
        }
        if let Some(q_reg) = input_scoped_reg {
            if !matched_kinds.contains("reg") {
                return AuthoritativePairOutcome::UnverifiedSecondary {
                    matched: matched_desc,
                    unverified: q_reg.clone(),
                };
            }
        }
    }

    AuthoritativePairOutcome::None
}

/// True ONLY when two records share an authoritative identifier or a first-party legal notice explicitly links both.
fn records_are_explicitly_linked(
    a: &Candidate,
    b: &Candidate,
    website: Option<&WebsiteObservation>,
) -> bool {
    // Shared LEI
    if let (Some(al), Some(bl)) = (&a.lei, &b.lei) {
        if al == bl {
            return true;
        }
    }
    // Shared CIK
    if let (Some(ac), Some(bc)) = (&a.cik, &b.cik) {
        if ac == bc {
            return true;
        }
    }
    // Shared scoped register number
    if let (Some(ar), Some(an), Some(br), Some(bn)) = (
        &a.registry,
        &a.registry_number,
        &b.registry,
        &b.registry_number,
    ) {
        if compare_register_ids(ar, an, br, bn) == RegisterComparison::ExactMatch {
            return true;
        }
    }
    // First-party legal notice links `a` and `b` ONLY when the SAME coherent visible operator/imprint
    // block contains matching IDs for BOTH candidates (never across separate pages or blocks!).
    if let Some(site) = website {
        let eval_a = evaluate_site_support(site, a);
        let eval_b = evaluate_site_support(site, b);
        if eval_a.supports() && eval_b.supports() {
            let blocks_for = |c: &Candidate| -> HashSet<(&str, &str)> {
                site.extracted_legal_ids
                    .iter()
                    .filter(|hit| {
                        hit.context_evaluated
                            && hit.relation.can_support_ownership()
                            && hit.block_ref.is_some()
                            && ((hit.registry == "LEI"
                                && c.lei.as_deref() == Some(hit.number.as_str()))
                                || (hit.registry == "US-SEC"
                                    && c.cik.as_deref() == Some(hit.number.as_str()))
                                || (c.registry.as_deref().is_some()
                                    && c.registry_number.as_deref().is_some()
                                    && compare_register_ids(
                                        &hit.registry,
                                        &hit.number,
                                        c.registry.as_deref().unwrap_or(""),
                                        c.registry_number.as_deref().unwrap_or(""),
                                    ) == RegisterComparison::ExactMatch))
                    })
                    .map(|hit| {
                        (
                            hit.source_url.as_str(),
                            hit.block_ref.as_deref().unwrap_or(""),
                        )
                    })
                    .collect()
            };
            let ba = blocks_for(a);
            let bb = blocks_for(b);
            if ba.intersection(&bb).next().is_some() {
                return true;
            }
        }
    }
    false
}

pub fn attach_candidate_fields(rec: &mut IntelRecord, fields: Vec<Evidence>) {
    for ev in fields {
        let key = ev.field_name.clone();
        if let Some(existing) = rec.fields.get(&key) {
            if existing.value != ev.value {
                rec.competing_fields
                    .entry(key)
                    .or_insert_with(|| vec![existing.clone()])
                    .push(ev);
            }
        } else {
            rec.fields.insert(key, ev);
        }
    }
}

/// Apply a user decision onto an existing record without losing original evidence
/// or independent website-scoped observations (e.g. `website_title`).
pub fn apply_candidate_selection(
    prev: &IntelRecord,
    candidate_id: &str,
    note: Option<String>,
    now: DateTime<Utc>,
) -> Option<IntelRecord> {
    let cand = prev
        .candidates
        .iter()
        .find(|c| c.candidate_id == candidate_id)?
        .clone();
    // Preserve independent website-scoped evidence with its original provenance!
    let preserved_website_fields: Vec<Evidence> = prev
        .fields
        .values()
        .filter(|e| e.subject_kind == SubjectKind::Website)
        .cloned()
        .collect();
    let mut updated = prev.clone();
    updated.generated_at = now;
    updated.identity_state = IdentityState::UserSelected;
    updated.selected_candidate_id = Some(cand.candidate_id.clone());
    updated.acceptance_rule = "user_selected_candidate".to_string();
    updated.summary = format!(
        "User selected '{}' ({}) — labeled user_selected; not applied globally to other rows.",
        cand.display_name, cand.candidate_id
    );
    updated.review_note = note;
    updated.withheld_fields.clear();
    updated.fields.clear();
    updated.competing_fields.clear();
    let mut labeled_fields = cand.fields.clone();
    for f in &mut labeled_fields {
        f.selection_reason = format!("{} [user-selected identity]", f.selection_reason);
        if f.retrieval_mode == RetrievalMode::Live {
            f.retrieval_mode = RetrievalMode::UserDecision;
        }
    }
    attach_candidate_fields(&mut updated, labeled_fields);
    // Restore preserved website-scoped fields verbatim (keeping original source/mode/freshness!).
    for wf in preserved_website_fields {
        updated.fields.entry(wf.field_name.clone()).or_insert(wf);
    }
    // Recompute verified job-board summary using the SAME shared board-ownership logic.
    // A manual choice CANNOT confer control over a website or attribute a partner board!
    let site_obs = updated.website.clone();
    for jb in &mut updated.job_boards {
        let (owned, note) = evaluate_board_ownership(jb, site_obs.as_ref(), &cand, true);
        jb.ownership_verified = owned;
        jb.board_scope_note = Some(note);
    }
    recompute_company_open_postings(&mut updated);
    updated.source_comparison = Some(build_source_comparison(&updated));
    Some(updated)
}

/// Build a compact, deterministic plain-language + machine-readable source comparison.
pub fn build_source_comparison(rec: &IntelRecord) -> SourceComparison {
    let sel_cand = rec
        .selected_candidate_id
        .as_deref()
        .and_then(|sid| rec.candidates.iter().find(|c| c.candidate_id == sid));
    let winning_id_source = sel_cand.map(|c| {
        if let Some(ev) = rec.fields.get("lei") {
            ev.source_name.clone()
        } else if let Some(ev) = rec.fields.get("registry_id") {
            ev.source_name.clone()
        } else if let Some(ev) = rec.fields.get("cik") {
            ev.source_name.clone()
        } else {
            c.source_name.clone()
        }
    });
    let member_sources = sel_cand
        .map(|c| {
            if c.member_sources.is_empty() {
                vec![c.source_name.clone()]
            } else {
                c.member_sources.clone()
            }
        })
        .unwrap_or_default();
    let entity_link_basis = sel_cand.map(|c| c.merge_basis.clone()).unwrap_or_default();

    let (website_verdict, website_reason_codes) = match &rec.website {
        None => ("not_supplied".to_string(), Vec::new()),
        Some(w) => {
            let mut codes: Vec<String> = Vec::new();
            let has_ext_redirect = w
                .extracted_legal_ids
                .iter()
                .any(|h| h.reason_code.as_deref() == Some("external_redirect_target"))
                || w.rejected_notes
                    .iter()
                    .any(|n| n.contains("redirected off-site"));
            for h in &w.extracted_legal_ids {
                if let Some(rc) = &h.reason_code {
                    if !codes.contains(rc) {
                        codes.push(rc.clone());
                    }
                }
            }
            if let Some(cand) = sel_cand {
                let eval = evaluate_site_support(w, cand);
                if !eval.contradictions.is_empty() {
                    ("contradicted".to_string(), codes)
                } else if eval.supports() {
                    ("confirmed_operator".to_string(), codes)
                } else if has_ext_redirect {
                    ("external_redirect".to_string(), codes)
                } else {
                    ("unverified".to_string(), codes)
                }
            } else if rec.conflicts.iter().any(|c| c.field == "site_legal_notice") {
                ("contradicted".to_string(), codes)
            } else if has_ext_redirect {
                ("external_redirect".to_string(), codes)
            } else {
                ("unverified".to_string(), codes)
            }
        }
    };

    let mut attributed_job_boards = Vec::new();
    let mut excluded_job_boards = Vec::new();
    for jb in &rec.job_boards {
        if jb.outcome == JobBoardOutcome::NoBoardLinked {
            continue;
        }
        let label = format!("{}:{}", jb.provider.as_str(), jb.board_token);
        if jb.ownership_verified {
            attributed_job_boards.push(label);
        } else {
            let reason = jb
                .attribution_reason
                .as_deref()
                .or(jb.board_scope_note.as_deref())
                .unwrap_or("unverified");
            excluded_job_boards.push(format!("{label} ({reason})"));
        }
    }

    let mut sentences: Vec<String> = Vec::new();
    if let Some(cand) = sel_cand {
        let name = cand.display_name.as_str();
        let verb = if rec.identity_state == IdentityState::UserSelected {
            "was manually selected"
        } else {
            "was verified"
        };
        if member_sources.len() > 1 {
            sentences.push(format!(
                "{name} {verb} from {} agreeing records ({}).",
                member_sources.len(),
                member_sources.join(" + ")
            ));
            if !entity_link_basis.is_empty() {
                sentences.push(format!("Shared link: {}.", entity_link_basis.join(", ")));
            }
        } else if let Some(src) = winning_id_source.as_deref() {
            sentences.push(format!("{name} {verb} from {src}."));
        }
    } else {
        sentences.push(rec.summary.clone());
    }
    match website_verdict.as_str() {
        "confirmed_operator" => {
            sentences.push("The website corroborates this entity as operator.".to_string());
        }
        "contradicted" => {
            sentences
                .push("Website claims contradict this entity; ownership withheld.".to_string());
        }
        "external_redirect" => {
            sentences.push("A linked site page redirected off-site and was excluded from first-party attribution.".to_string());
        }
        _ => {}
    }
    if let Some(ev) = rec.fields.get("open_postings") {
        let n = ev.value.as_u64().unwrap_or(0);
        sentences.push(format!("Linked owned board(s) list {n} opening(s)."));
    } else if !excluded_job_boards.is_empty() {
        if let Some(partner_jb) = rec.job_boards.iter().find(|jb| {
            jb.outcome != JobBoardOutcome::NoBoardLinked
                && !jb.ownership_verified
                && matches!(jb.attribution, SiteEntityRelation::ThirdParty)
        }) {
            let who = partner_jb
                .attribution_entity_name
                .as_deref()
                .unwrap_or("a third party");
            sentences.push(format!(
                "The careers page links to {who}'s vacancies ({}:{}); no openings were attributed.",
                partner_jb.provider.as_str(),
                partner_jb.board_token
            ));
        } else {
            sentences.push(format!(
                "Job board(s) withheld from company openings: {}.",
                excluded_job_boards.join("; ")
            ));
        }
    }

    SourceComparison {
        headline: sentences.join(" "),
        identity_status: rec.identity_state.as_str().to_string(),
        retrieval_status: rec.retrieval_state.as_str().to_string(),
        manual_choice: rec.identity_state == IdentityState::UserSelected,
        winning_id_source,
        member_sources,
        entity_link_basis,
        website_verdict,
        website_reason_codes,
        attributed_job_boards,
        excluded_job_boards,
    }
}

/// Derive company-level `open_postings` ONLY from verified, linked, complete, unshared boards.
/// Unlinked user-supplied boards and partial/ambiguous multi-board mixes are NEVER promoted to `fields`.
pub fn recompute_company_open_postings(rec: &mut IntelRecord) {
    rec.fields.remove("open_postings");
    if !rec.identity_state.is_accepted() {
        return;
    }
    let linked: Vec<&crate::model::JobBoardSummary> = rec
        .job_boards
        .iter()
        .filter(|jb| {
            jb.ownership_verified
                && !jb.is_shared_board
                && jb.partial_reason.is_none()
                && jb
                    .diagnostics
                    .as_ref()
                    .is_none_or(|d| d.rejected_count == 0 && d.conflicting_id_count == 0)
                && matches!(
                    jb.outcome,
                    crate::model::JobBoardOutcome::ZeroObserved
                        | crate::model::JobBoardOutcome::ListingsObserved
                )
        })
        .collect();
    if linked.is_empty() {
        return;
    }
    // If ANY linked board is incomplete/unavailable/shared/not-found/has diagnostics issues,
    // withhold a flat company-level total (never sum only the successful subset!).
    let has_incomplete_linked = rec.job_boards.iter().any(|jb| {
        jb.ownership_verified
            && (jb.is_shared_board
                || jb.partial_reason.is_some()
                || jb
                    .diagnostics
                    .as_ref()
                    .is_some_and(|d| d.rejected_count > 0 || d.conflicting_id_count > 0)
                || matches!(
                    jb.outcome,
                    crate::model::JobBoardOutcome::LowerBound
                        | crate::model::JobBoardOutcome::Unavailable
                        | crate::model::JobBoardOutcome::NotFound
                ))
    });
    if has_incomplete_linked {
        return;
    }
    // Deduplicate unique postings across all verified linked boards (order-independent!).
    let mut seen = HashSet::new();
    let mut ref_ids: Vec<String> = Vec::new();
    let mut observed_at = linked[0].observed_at;
    let mut freshness = linked[0].freshness;
    for jb in &linked {
        ref_ids.push(format!("{}:{}", jb.provider.as_str(), jb.board_token));
        if jb.observed_at > observed_at {
            observed_at = jb.observed_at;
        }
        if jb.freshness == Freshness::Stale {
            freshness = Freshness::Stale;
        }
        for p in &jb.postings {
            seen.insert((
                jb.provider.as_str(),
                jb.board_token.as_str(),
                p.posting_id.as_str(),
            ));
        }
    }
    ref_ids.sort();
    let total = if linked.iter().all(|jb| {
        !jb.postings.is_empty() || jb.outcome == crate::model::JobBoardOutcome::ZeroObserved
    }) {
        seen.len() as u64
    } else {
        linked.iter().filter_map(|jb| jb.observed_count).sum()
    };
    let ref_url = ref_ids.join("+");
    let source_name = if linked.len() == 1 {
        format!("jobs-{}", linked[0].provider.as_str())
    } else {
        "job-boards".to_string()
    };
    let ev = Evidence {
        evidence_id: crate::sources::make_evidence_id(
            &ref_url,
            "open_postings",
            "job-boards",
            &ref_url,
        ),
        subject_id: ref_url.clone(),
        subject_kind: crate::model::SubjectKind::JobBoard,
        field_name: "open_postings".to_string(),
        value: serde_json::json!(total),
        source_name,
        record_ref: ref_url,
        locator: "unique_postings(verified_linked_boards)".to_string(),
        observed_at,
        effective_date: None,
        dataset_or_digest: None,
        retrieval_mode: if rec.synthetic_demo {
            RetrievalMode::OfflineReplay
        } else {
            RetrievalMode::Live
        },
        freshness,
        selection_reason: "observed unique public listings across verified first-party linked board(s) (not employee count or company-wide total)".to_string(),
        excerpt: None,
        rule_version: Some(RESOLVER_VERSION.to_string()),
        input_evidence_ids: Vec::new(),
        content_retained: true,
    };
    rec.fields.insert("open_postings".to_string(), ev);
}

fn withheld_list(requested_fields: &[String]) -> Vec<String> {
    if requested_fields.is_empty() {
        vec![
            "legal_status".to_string(),
            "filings".to_string(),
            "company-wide job count".to_string(),
        ]
    } else {
        requested_fields
            .iter()
            .filter(|f| *f != "website")
            .cloned()
            .collect()
    }
}
