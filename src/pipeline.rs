use crate::model::{
    DiscoveredJobBoard, Evidence, Freshness, IntelRecord, JobBoardLinkSource, JobBoardOutcome,
    LookupInput, RetrievalMode, SubjectKind,
};
use crate::normalize::{
    RegisterScope, classify_register_scope, is_uk_register_code, looks_like_domain,
    looks_like_swiss_uid, normalize_cik, normalize_country, normalize_registry, normalize_ticker,
};
use crate::resolver::{
    TickerCrosswalkContext, build_source_comparison, evaluate_board_ownership,
    recompute_company_open_postings, recompute_retrieval_state, resolve_with_ticker,
};
use crate::scheduler::Scheduler;
use crate::sources::{companies_house, gleif, jobs, make_evidence_id, sec, site};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct LookupOptions {
    pub requested_fields: Vec<String>,
    pub enabled_sources: Option<HashSet<String>>,
    pub explain: bool,
    /// When `Some(map)`, strictly read local datasets from the pinned versions only.
    /// An empty map means NO local datasets were enabled when the run started.
    pub pinned_datasets: Option<BTreeMap<String, String>>,
    /// Optional expected SHA-256 digests paired with `pinned_datasets` to reject mutated snapshots.
    pub pinned_dataset_shas: Option<BTreeMap<String, String>>,
}

impl LookupOptions {
    pub fn source_enabled(&self, id: &str) -> bool {
        match &self.enabled_sources {
            None => true,
            Some(set) => set.contains(id),
        }
    }

    pub fn wants_jobs(&self) -> bool {
        self.requested_fields.is_empty()
            || self
                .requested_fields
                .iter()
                .any(|f| f == "open_postings" || f == "jobs" || f == "job_board_scope")
    }

    pub fn wants_legal_only(&self) -> bool {
        !self.requested_fields.is_empty()
            && self.requested_fields.iter().all(|f| {
                matches!(
                    f.as_str(),
                    "legal_name" | "lei" | "jurisdiction" | "registry_id" | "company_status"
                )
            })
    }
}

/// Orchestrate a single company lookup using the cheapest sufficient sources in order.
pub async fn run_lookup(
    scheduler: &Scheduler,
    mut input: LookupInput,
    opts: &LookupOptions,
) -> IntelRecord {
    let now = scheduler.clock.now();
    // If raw_query was provided without structured domain/name, classify cleanly.
    if let Some(raw) = input.raw_query.clone() {
        let trimmed = raw.trim();
        if input.domain.is_none() && looks_like_domain(trimmed) {
            input.domain = Some(trimmed.to_string());
        } else if input.name.is_none()
            && input.lei.is_none()
            && input.cik.is_none()
            && input.number.is_none()
            && !trimmed.is_empty()
        {
            input.name = Some(trimmed.to_string());
        }
    }

    let country_hint = input.country.as_deref().and_then(normalize_country);
    let mut candidates = Vec::new();
    let mut reports = Vec::new();
    let mut skipped_calls = Vec::new();
    let mut website_obs = None;

    let ds_ns = if scheduler.config.sample_dataset {
        "sample"
    } else {
        "normal"
    };
    let is_demo_mode = scheduler.is_synthetic() || scheduler.config.sample_dataset;

    // 1. Exact authoritative identifiers FIRST (avoid unrelated providers!).
    let has_exact_id = input.lei.is_some()
        || input.cik.is_some()
        || (input.registry.is_some() && input.number.is_some());

    if let Some(lei) = &input.lei {
        if opts.source_enabled(gleif::SOURCE_ID) {
            let (cand, rep) = gleif::lookup_by_lei(scheduler, lei).await;
            if let Some(c) = cand {
                candidates.push(c);
            }
            reports.push(rep);
        }
    }

    if let Some(cik) = &input.cik {
        if !reports.iter().any(|r| r.pause_reason.is_some()) && opts.source_enabled(sec::SOURCE_ID)
        {
            let (cand, rep) = sec::lookup_by_cik(scheduler, cik).await;
            if let Some(c) = cand {
                candidates.push(c);
            }
            reports.push(rep);
        }
    }

    // Optional local SEC ticker -> CIK crosswalk (used both to resolve ticker-only rows AND
    // to detect material ticker-vs-CIK disagreement when both are supplied!).
    let mut ticker_ctx: Option<TickerCrosswalkContext> = None;
    if !reports.iter().any(|r| r.pause_reason.is_some()) {
        if let Some(ticker_raw) = input.ticker.as_deref().filter(|s| !s.trim().is_empty()) {
            match normalize_ticker(ticker_raw) {
                None => {
                    reports.push(crate::model::SourceReport::ok(
                        "sec-tickers",
                        "invalid_input",
                        format!(
                            "supplied ticker '{ticker_raw}' is malformed; refusing local crosswalk lookup"
                        ),
                        None,
                        None,
                    ));
                    ticker_ctx = Some(TickerCrosswalkContext::Unavailable {
                        input_ticker: ticker_raw.to_string(),
                        normalized_ticker: None,
                        status: "invalid_input".to_string(),
                        detail: format!("supplied ticker '{ticker_raw}' is malformed"),
                    });
                }
                Some(norm_ticker) => {
                    let sec_tickers_allowed = match &opts.pinned_datasets {
                        None => true,
                        Some(m) => m.contains_key("sec-tickers"),
                    };
                    if !sec_tickers_allowed {
                        let msg = "no sec-tickers dataset was pinned when this run started; refusing to mix newly imported data on resume".to_string();
                        reports.push(crate::model::SourceReport::ok(
                            "sec-tickers",
                            "prerequisite_missing",
                            msg.clone(),
                            None,
                            None,
                        ));
                        ticker_ctx = Some(TickerCrosswalkContext::Unavailable {
                            input_ticker: ticker_raw.to_string(),
                            normalized_ticker: Some(norm_ticker),
                            status: "prerequisite_missing".to_string(),
                            detail: msg,
                        });
                    } else if !opts.source_enabled(sec::SOURCE_ID) {
                        skipped_calls.push(format!(
                        "SEC EDGAR disabled by --sources; skipping local ticker crosswalk for '{norm_ticker}'"
                    ));
                    } else {
                        let pinned_ver = opts
                            .pinned_datasets
                            .as_ref()
                            .and_then(|m| m.get("sec-tickers").map(String::as_str));
                        let pinned_sha = opts
                            .pinned_dataset_shas
                            .as_ref()
                            .and_then(|m| m.get("sec-tickers").map(String::as_str));
                        match scheduler.store.lookup_sec_ticker_ns_pinned(
                            &norm_ticker,
                            ds_ns,
                            pinned_ver,
                            pinned_sha,
                        ) {
                            Err(e) => {
                                let msg = format!("local sec-tickers database error: {e}");
                                reports.push(crate::model::SourceReport::ok(
                                    "sec-tickers",
                                    "unavailable",
                                    msg.clone(),
                                    None,
                                    None,
                                ));
                                ticker_ctx = Some(TickerCrosswalkContext::Unavailable {
                                    input_ticker: ticker_raw.to_string(),
                                    normalized_ticker: Some(norm_ticker),
                                    status: "unavailable".to_string(),
                                    detail: msg,
                                });
                            }
                            Ok(res) if res.status != "ok" => {
                                let (fresh, mode) = if let Some(ref ds) = res.dataset {
                                    let m = if ds.origin_kind == "known_sample_fixture"
                                        || ds.dataset_namespace == "sample"
                                    {
                                        RetrievalMode::FixtureSynthetic
                                    } else {
                                        RetrievalMode::LocalDataset
                                    };
                                    (
                                        if res.status == "not_found" {
                                            Some(Freshness::Snapshot)
                                        } else {
                                            None
                                        },
                                        Some(m),
                                    )
                                } else {
                                    (None, None)
                                };
                                reports.push(crate::model::SourceReport::ok(
                                    "sec-tickers",
                                    res.status,
                                    res.detail.clone(),
                                    fresh,
                                    mode,
                                ));
                                ticker_ctx = Some(TickerCrosswalkContext::Unavailable {
                                    input_ticker: ticker_raw.to_string(),
                                    normalized_ticker: Some(norm_ticker),
                                    status: res.status.to_string(),
                                    detail: res.detail,
                                });
                            }
                            Ok(res) => {
                                let ds = res.dataset.expect("status=ok guarantees dataset info");
                                let ds_mode = if ds.origin_kind == "known_sample_fixture"
                                    || ds.dataset_namespace == "sample"
                                {
                                    RetrievalMode::FixtureSynthetic
                                } else {
                                    RetrievalMode::LocalDataset
                                };
                                let sha_full =
                                    ds.sha256.clone().unwrap_or_else(|| "unknown".into());
                                let exchanges: Vec<String> = res
                                    .rows
                                    .iter()
                                    .filter_map(|r| r.exchange.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(String::from)
                                    .collect::<std::collections::BTreeSet<_>>()
                                    .into_iter()
                                    .collect();
                                let distinct_ciks: Vec<String> = res
                                    .rows
                                    .iter()
                                    .map(|r| r.cik.clone())
                                    .collect::<std::collections::BTreeSet<_>>()
                                    .into_iter()
                                    .collect();
                                let record_ref = format!(
                                    "dataset:sec-tickers@{}:ticker:{norm_ticker}",
                                    ds.version
                                );
                                let exch_note = if exchanges.is_empty() {
                                    String::new()
                                } else {
                                    format!(", exchanges=[{}]", exchanges.join(", "))
                                };

                                if distinct_ciks.len() == 1 {
                                    let resolved_cik = distinct_ciks[0].clone();
                                    let detail = format!(
                                        "local crosswalk sec-tickers@{} (namespace={}, origin={}, sha256={sha_full}) mapped ticker '{norm_ticker}' (input '{ticker_raw}') -> CIK {resolved_cik}{exch_note}",
                                        ds.version, ds.dataset_namespace, ds.origin_kind
                                    );
                                    reports.push(crate::model::SourceReport::ok(
                                        "sec-tickers",
                                        "ok",
                                        detail,
                                        Some(Freshness::Snapshot),
                                        Some(ds_mode),
                                    ));

                                    let input_cik_norm =
                                        input.cik.as_deref().and_then(normalize_cik);
                                    if let Some(ref supplied_cik) = input_cik_norm {
                                        if supplied_cik != &resolved_cik {
                                            ticker_ctx =
                                                Some(TickerCrosswalkContext::ConflictWithCik {
                                                    input_ticker: ticker_raw.to_string(),
                                                    normalized_ticker: norm_ticker.clone(),
                                                    mapped_cik: resolved_cik.clone(),
                                                    supplied_cik: supplied_cik.clone(),
                                                    dataset_version: ds.version.clone(),
                                                    dataset_sha256: sha_full.clone(),
                                                    dataset_namespace: ds.dataset_namespace.clone(),
                                                    origin_kind: ds.origin_kind.clone(),
                                                    exchanges: exchanges.clone(),
                                                });
                                        } else {
                                            // Agreeing ticker + CIK: zero redundant fetch, zero penalty.
                                            ticker_ctx =
                                                Some(TickerCrosswalkContext::AgreeWithCik {
                                                    input_ticker: ticker_raw.to_string(),
                                                    normalized_ticker: norm_ticker.clone(),
                                                    cik: resolved_cik.clone(),
                                                    dataset_version: ds.version.clone(),
                                                    dataset_sha256: sha_full.clone(),
                                                    dataset_namespace: ds.dataset_namespace.clone(),
                                                    origin_kind: ds.origin_kind.clone(),
                                                    exchanges: exchanges.clone(),
                                                });
                                        }
                                        // Attach crosswalk evidence to matching candidate(s) if present.
                                        for cand in &mut candidates {
                                            if cand.source_name == sec::SOURCE_ID {
                                                cand.fields.push(Evidence {
                                                evidence_id: make_evidence_id(
                                                    &cand.candidate_id,
                                                    "ticker_crosswalk",
                                                    "sec-tickers",
                                                    &record_ref,
                                                ),
                                                subject_id: cand.candidate_id.clone(),
                                                subject_kind: SubjectKind::SecuritiesFiler,
                                                field_name: "ticker_crosswalk".to_string(),
                                                value: serde_json::json!({
                                                    "dataset_id": "sec-tickers",
                                                    "version": ds.version,
                                                    "sha256": sha_full,
                                                    "namespace": ds.dataset_namespace,
                                                    "origin_kind": ds.origin_kind,
                                                    "input_ticker": ticker_raw,
                                                    "normalized_ticker": norm_ticker,
                                                    "mapped_cik": resolved_cik,
                                                    "supplied_cik": supplied_cik,
                                                    "agrees_with_supplied_cik": supplied_cik == &resolved_cik,
                                                    "exchanges": exchanges,
                                                }),
                                                source_name: "sec-tickers".to_string(),
                                                record_ref: record_ref.clone(),
                                                locator: format!(
                                                    "sec_tickers[ticker={norm_ticker}]"
                                                ),
                                                observed_at: now,
                                                effective_date: ds.effective_date.clone(),
                                                dataset_or_digest: Some(format!(
                                                    "sha256:{sha_full}"
                                                )),
                                                retrieval_mode: ds_mode,
                                                freshness: Freshness::Snapshot,
                                                selection_reason:
                                                    "local ticker crosswalk comparison against explicit CIK (symbols are mutable clues, not permanent IDs)".to_string(),
                                                excerpt: None,
                                                rule_version: None,
                                                input_evidence_ids: Vec::new(),
                                                content_retained: true,
                                            });
                                            }
                                        }
                                    } else {
                                        // Ticker-only lookup: fetch mapped CIK under normal SEC controls,
                                        // keeping provenance distinct from an explicit user-supplied CIK.
                                        let (cand, rep) =
                                            sec::lookup_by_cik(scheduler, &resolved_cik).await;
                                        if let Some(mut c) = cand {
                                            c.fields.push(Evidence {
                                            evidence_id: make_evidence_id(
                                                &c.candidate_id,
                                                "ticker_crosswalk",
                                                "sec-tickers",
                                                &record_ref,
                                            ),
                                            subject_id: c.candidate_id.clone(),
                                            subject_kind: SubjectKind::SecuritiesFiler,
                                            field_name: "ticker_crosswalk".to_string(),
                                            value: serde_json::json!({
                                                "dataset_id": "sec-tickers",
                                                "version": ds.version,
                                                "sha256": sha_full,
                                                "namespace": ds.dataset_namespace,
                                                "origin_kind": ds.origin_kind,
                                                "input_ticker": ticker_raw,
                                                "normalized_ticker": norm_ticker,
                                                "mapped_cik": resolved_cik,
                                                "exchanges": exchanges,
                                            }),
                                            source_name: "sec-tickers".to_string(),
                                            record_ref: record_ref.clone(),
                                            locator: format!("sec_tickers[ticker={norm_ticker}]"),
                                            observed_at: now,
                                            effective_date: ds.effective_date.clone(),
                                            dataset_or_digest: Some(format!("sha256:{sha_full}")),
                                            retrieval_mode: ds_mode,
                                            freshness: Freshness::Snapshot,
                                            selection_reason:
                                                "local ticker crosswalk clue (not an authoritative permanent company ID); confirm official CIK/LEI independently".to_string(),
                                            excerpt: None,
                                            rule_version: None,
                                            input_evidence_ids: Vec::new(),
                                            content_retained: true,
                                        });
                                            candidates.push(c);
                                        }
                                        reports.push(rep);
                                        ticker_ctx = Some(TickerCrosswalkContext::UniqueMatch {
                                            input_ticker: ticker_raw.to_string(),
                                            normalized_ticker: norm_ticker,
                                            mapped_cik: resolved_cik,
                                            dataset_version: ds.version,
                                            dataset_sha256: sha_full,
                                            dataset_namespace: ds.dataset_namespace,
                                            origin_kind: ds.origin_kind,
                                            exchanges,
                                        });
                                    }
                                } else {
                                    let msg = format!(
                                        "ticker '{norm_ticker}' maps to {} distinct CIKs ({}) in local sec-tickers@{} (namespace={}, sha256={sha_full}){exch_note}; refusing to auto-pick",
                                        distinct_ciks.len(),
                                        distinct_ciks.join(", "),
                                        ds.version,
                                        ds.dataset_namespace
                                    );
                                    reports.push(crate::model::SourceReport::ok(
                                        "sec-tickers",
                                        "ambiguous",
                                        msg.clone(),
                                        Some(Freshness::Snapshot),
                                        Some(ds_mode),
                                    ));
                                    skipped_calls.push(msg);
                                    ticker_ctx = Some(TickerCrosswalkContext::Ambiguous {
                                        input_ticker: ticker_raw.to_string(),
                                        normalized_ticker: norm_ticker,
                                        competing_ciks: distinct_ciks,
                                        dataset_version: ds.version,
                                        dataset_sha256: sha_full,
                                        dataset_namespace: ds.dataset_namespace,
                                        origin_kind: ds.origin_kind,
                                        exchanges,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let pinned_ch = opts
        .pinned_datasets
        .as_ref()
        .and_then(|m| m.get(companies_house::SOURCE_ID).map(|s| s.as_str()));
    let pinned_ch_sha = opts
        .pinned_dataset_shas
        .as_ref()
        .and_then(|m| m.get(companies_house::SOURCE_ID).map(|s| s.as_str()));
    let ch_allowed_by_pin = match &opts.pinned_datasets {
        None => true,
        Some(m) => m.contains_key(companies_house::SOURCE_ID),
    };
    let ch_pin_sha_ok = match (pinned_ch, pinned_ch_sha) {
        (Some(ver), Some(exp_sha)) => scheduler
            .store
            .get_dataset(companies_house::SOURCE_ID, ver)
            .ok()
            .flatten()
            .is_some_and(|ds| {
                ds.dataset_namespace == ds_ns
                    && !ds.quarantined
                    && ds.sha256.as_deref() == Some(exp_sha)
            }),
        _ => true,
    };

    if let (Some(reg), Some(num)) = (&input.registry, &input.number) {
        if !reports.iter().any(|r| r.pause_reason.is_some()) {
            let norm_reg = normalize_registry(reg);
            match classify_register_scope(reg) {
                RegisterScope::Uk(_) => {
                    if opts.source_enabled(companies_house::SOURCE_ID) {
                        if ch_allowed_by_pin && ch_pin_sha_ok {
                            let (cand, rep) = companies_house::lookup_by_number_ns_pinned(
                                &scheduler.store,
                                num,
                                ds_ns,
                                pinned_ch,
                                now,
                            );
                            if let Some(c) = cand {
                                candidates.push(c);
                            }
                            reports.push(rep);
                        } else if !ch_pin_sha_ok {
                            reports.push(crate::model::SourceReport::ok(
                                companies_house::SOURCE_ID,
                                "unavailable",
                                format!(
                                    "pinned UK Companies House dataset {} failed SHA-256 verification; refusing to use rows",
                                    pinned_ch.unwrap_or("unknown")
                                ),
                                None,
                                None,
                            ));
                        } else {
                            reports.push(crate::model::SourceReport::ok(
                                companies_house::SOURCE_ID,
                                "prerequisite_missing",
                                "no UK Companies House dataset was pinned when this run started; refusing to mix newly imported data on resume",
                                None,
                                None,
                            ));
                        }
                    }
                }
                RegisterScope::AmbiguousCh => {
                    let (status, msg) = if looks_like_swiss_uid(num) {
                        (
                            "unsupported_scope",
                            format!(
                                "registry scope 'CH' with Swiss-format number '{num}' is unsupported (no Swiss commercial register adapter is currently installed); refusing to route to UK Companies House"
                            ),
                        )
                    } else {
                        (
                            "ambiguous_scope",
                            format!(
                                "legacy registry code 'CH' is ambiguous (ISO country code for Switzerland vs legacy Companies House alias); refusing to silently route '{norm_reg}:{num}' to UK Companies House. Use 'GB', 'GB-CH', 'RA000585' (England & Wales), 'RA000586' (Northern Ireland), or 'RA000587' (Scotland) instead."
                            ),
                        )
                    };
                    reports.push(crate::model::SourceReport::ok(
                        "register-router",
                        status,
                        msg.clone(),
                        None,
                        None,
                    ));
                    skipped_calls.push(msg);
                }
                RegisterScope::Other(_) => {
                    skipped_calls.push(format!(
                        "no local adapter enabled for registry namespace '{norm_reg}'"
                    ));
                }
            }
        }
    }

    // 2. First-party website inspection (when a public domain is supplied and not paused).
    if !reports.iter().any(|r| r.pause_reason.is_some()) {
        if let Some(domain) = input.domain.clone() {
            if opts.source_enabled(site::SOURCE_ID) {
                let (obs, rep) = site::inspect_domain(scheduler, &domain).await;
                let site_paused = rep.pause_reason.is_some();
                if let Some(ref o) = obs {
                    if !site_paused {
                        // Follow ONLY context-evaluated Operator / LegalImprint IDs (bounded)!
                        let mut followed_count = 0usize;
                        for id_hit in &o.extracted_legal_ids {
                            if reports.iter().any(|r| r.pause_reason.is_some()) {
                                break;
                            }
                            if !id_hit.context_evaluated || !id_hit.relation.can_support_ownership()
                            {
                                continue;
                            }
                            if followed_count >= site::MAX_SITE_ID_LOOKUPS {
                                skipped_calls.push(format!(
                                    "site legal ID lookup cap ({}) reached; remaining IDs not fetched",
                                    site::MAX_SITE_ID_LOOKUPS
                                ));
                                break;
                            }
                            match id_hit.registry.as_str() {
                                "LEI" if opts.source_enabled(gleif::SOURCE_ID) => {
                                    if !candidates
                                        .iter()
                                        .any(|c| c.lei.as_deref() == Some(&id_hit.number))
                                    {
                                        followed_count += 1;
                                        let (c, r) =
                                            gleif::lookup_by_lei(scheduler, &id_hit.number).await;
                                        if let Some(cand) = c {
                                            candidates.push(cand);
                                        }
                                        reports.push(r);
                                    }
                                }
                                "US-SEC" if opts.source_enabled(sec::SOURCE_ID) => {
                                    if !candidates
                                        .iter()
                                        .any(|c| c.cik.as_deref() == Some(&id_hit.number))
                                    {
                                        followed_count += 1;
                                        let (c, r) =
                                            sec::lookup_by_cik(scheduler, &id_hit.number).await;
                                        if let Some(cand) = c {
                                            candidates.push(cand);
                                        }
                                        reports.push(r);
                                    }
                                }
                                reg if crate::normalize::is_uk_register_code(reg)
                                    && opts.source_enabled(companies_house::SOURCE_ID)
                                    && ch_allowed_by_pin
                                    && ch_pin_sha_ok =>
                                {
                                    let norm_uk = crate::normalize::normalize_uk_company_number(
                                        &id_hit.number,
                                    );
                                    if !candidates.iter().any(|c| {
                                        c.registry
                                            .as_deref()
                                            .is_some_and(crate::normalize::is_uk_register_code)
                                            && c.registry_number.as_deref().is_some_and(|rn| {
                                                crate::normalize::normalize_uk_company_number(rn)
                                                    == norm_uk
                                            })
                                    }) {
                                        followed_count += 1;
                                        let (c, r) = companies_house::lookup_by_number_ns_pinned(
                                            &scheduler.store,
                                            &id_hit.number,
                                            ds_ns,
                                            pinned_ch,
                                            now,
                                        );
                                        if let Some(cand) = c {
                                            candidates.push(cand);
                                        }
                                        reports.push(r);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                website_obs = obs;
                reports.push(rep);
            }
        }
    }

    // 3. Candidate search by name (local UK index first, then GLEIF bounded search).
    // Skip name search if paused or an authoritative exact ID already resolved cleanly.
    if !reports.iter().any(|r| r.pause_reason.is_some()) {
        let search_name = input.name.clone().or_else(|| {
            website_obs
                .as_ref()
                .and_then(|w| w.json_ld_names.first().cloned())
        });

        if let Some(name) = search_name {
            // Check local UK index when searching by name OR when BOTH a GB number AND a full name
            // were supplied (zero network cost!) so mismatched name+number rows (e.g. X01-X06) are caught.
            // Simple number-only queries keep the fast exact-ID path with zero extra lookups.
            let has_gb_number = input.registry.as_deref().is_some_and(is_uk_register_code)
                && input.number.is_some();
            let should_search_uk = opts.source_enabled(companies_house::SOURCE_ID)
                && ((!has_exact_id && matches!(country_hint.as_deref(), None | Some("GB")))
                    || (has_gb_number && input.name.is_some()));
            let has_ch_available = if ch_allowed_by_pin && ch_pin_sha_ok {
                match pinned_ch {
                    Some(v) => scheduler
                        .store
                        .get_dataset(companies_house::SOURCE_ID, v)
                        .ok()
                        .flatten()
                        .is_some_and(|ds| ds.dataset_namespace == ds_ns && !ds.quarantined),
                    None => scheduler
                        .store
                        .active_dataset_ns(companies_house::SOURCE_ID, ds_ns)
                        .ok()
                        .flatten()
                        .is_some(),
                }
            } else {
                false
            };
            if should_search_uk && has_ch_available {
                let (ch_cands, rep) = companies_house::search_by_name_ns_pinned(
                    &scheduler.store,
                    &name,
                    10,
                    ds_ns,
                    pinned_ch,
                    now,
                );
                candidates.extend(ch_cands);
                reports.push(rep);
            }

            let should_search_gleif = opts.source_enabled(gleif::SOURCE_ID) && !has_exact_id;
            if should_search_gleif {
                let (g_cands, rep) =
                    gleif::search_by_name(scheduler, &name, country_hint.as_deref(), 10).await;
                candidates.extend(g_cands);
                reports.push(rep);
            } else if has_exact_id && input.gleif_not_needed(&opts.requested_fields) {
                skipped_calls.push(
                    "skipped GLEIF name search because authoritative exact ID was supplied"
                        .to_string(),
                );
            }
        }
    }

    // 4. Resolve identity conservatively before attaching entity-specific job board summaries.
    let mut record = resolve_with_ticker(
        input.clone(),
        candidates,
        website_obs.clone(),
        reports,
        skipped_calls,
        &opts.requested_fields,
        now,
        is_demo_mode,
        ticker_ctx.as_ref(),
    );

    // 5. Public job boards: only when NOT paused, requested AND explicitly linked (NEVER probe guessed slugs!).
    if record.pause_reason.is_some() {
        record
            .skipped_calls
            .push("deferred job board checks because run paused on budget/disk limit".to_string());
    } else if opts.wants_legal_only() {
        record
            .skipped_calls
            .push("skipped job board checks (not in requested --fields)".to_string());
    } else if opts.wants_jobs() && opts.source_enabled(jobs::SOURCE_ID) {
        let mut boards: Vec<DiscoveredJobBoard> = Vec::new();
        for raw_url in &input.job_board_urls {
            if let Some(b) = site::parse_ats_url(raw_url, "input") {
                site::merge_discovered_board(&mut boards, b);
            }
        }
        if let Some(obs) = &website_obs {
            for b in &obs.discovered_job_boards {
                site::merge_discovered_board(&mut boards, b.clone());
            }
        }

        if boards.is_empty() {
            record.job_boards.push(crate::model::JobBoardSummary {
                provider: crate::model::JobBoardProvider::Greenhouse,
                board_token: "none".to_string(),
                outcome: JobBoardOutcome::NoBoardLinked,
                observed_count: None,
                is_shared_board: false,
                link_source: JobBoardLinkSource::UserSupplied,
                link_sources: Vec::new(),
                ownership_verified: false,
                board_scope_note: None,
                attribution: crate::model::SiteEntityRelation::Unknown,
                attribution_reason: None,
                attribution_entity_name: None,
                anchor_text: None,
                block_ref: None,
                discovered_on: None,
                context_excerpt: None,
                partial_reason: Some(
                    "no explicit board link supplied or found on site".to_string(),
                ),
                diagnostics: None,
                observed_at: now,
                freshness: Freshness::Unknown,
                postings: Vec::new(),
            });
        } else {
            // Use the single shared board-ownership evaluator across pipeline, SELECT, and render.
            let accepted_cand = record
                .selected_candidate_id
                .as_deref()
                .and_then(|sel_id| record.candidates.iter().find(|c| c.candidate_id == sel_id))
                .cloned();
            let is_accepted = record.identity_state.is_accepted();

            for board in boards {
                if record.pause_reason.is_some() {
                    break;
                }
                let (mut summary, rep) = jobs::fetch_board(scheduler, &board).await;
                if let Some(pr) = rep.pause_reason {
                    record.pause_reason = Some(pr);
                }
                record.sources.push(rep);

                // Preserve ALL discovery origins (e.g. both user_supplied AND first_party_site!).
                summary.link_source = board.link_source;
                summary.link_sources = if board.link_sources.is_empty() {
                    vec![board.link_source]
                } else {
                    board.link_sources.clone()
                };
                if let Some(ref cand) = accepted_cand {
                    let (owned, note) =
                        evaluate_board_ownership(&summary, website_obs.as_ref(), cand, is_accepted);
                    summary.ownership_verified = owned;
                    summary.board_scope_note = Some(note);
                } else {
                    let has_site_origin = summary.link_source == JobBoardLinkSource::FirstPartySite
                        || summary
                            .link_sources
                            .contains(&JobBoardLinkSource::FirstPartySite);
                    summary.ownership_verified = false;
                    summary.board_scope_note = Some(if !has_site_origin {
                        "user-supplied board URL without verified entity ownership; withheld from company-level open_postings".to_string()
                    } else if matches!(
                        summary.attribution,
                        crate::model::SiteEntityRelation::ThirdParty
                    ) {
                        format!(
                            "excluded ({}): careers link describes a partner/third-party employer",
                            summary
                                .attribution_reason
                                .as_deref()
                                .unwrap_or("third_party_board_link")
                        )
                    } else {
                        "discovered on website whose legal identity is not yet verified; withheld from company-level open_postings".to_string()
                    });
                }
                record.job_boards.push(summary);
            }
            // Compute company-level open_postings deterministically across verified linked boards only.
            recompute_company_open_postings(&mut record);
        }
        // Recompute retrieval_state after late job-board reports without undoing verified legal identity!
        record.retrieval_state = recompute_retrieval_state(&record.sources);
    }

    // Add first-party website title separately if present (never mixed with legal_name!).
    if let Some(obs) = &website_obs {
        if let Some(title) = &obs.title {
            record
                .fields
                .entry("website_title".to_string())
                .or_insert_with(|| Evidence {
                    evidence_id: make_evidence_id(
                        &obs.requested_domain,
                        "website_title",
                        site::SOURCE_ID,
                        obs.final_url.as_deref().unwrap_or(&obs.requested_domain),
                    ),
                    subject_id: obs.requested_domain.clone(),
                    subject_kind: SubjectKind::Website,
                    field_name: "website_title".to_string(),
                    value: serde_json::Value::String(title.clone()),
                    source_name: site::SOURCE_ID.to_string(),
                    record_ref: obs
                        .final_url
                        .clone()
                        .unwrap_or_else(|| obs.requested_domain.clone()),
                    locator: "html/head/title".to_string(),
                    observed_at: obs.observed_at.unwrap_or(now),
                    effective_date: None,
                    dataset_or_digest: None,
                    retrieval_mode: obs.retrieval_mode.unwrap_or(RetrievalMode::Live),
                    freshness: obs.freshness.unwrap_or(Freshness::Fresh),
                    selection_reason:
                        "first-party website observation (kept distinct from legal entity name)"
                            .to_string(),
                    excerpt: Some(title.chars().take(120).collect()),
                    rule_version: None,
                    input_evidence_ids: Vec::new(),
                    content_retained: true,
                });
        }
    }

    record.source_comparison = Some(build_source_comparison(&record));
    record
}

trait InputExt {
    fn gleif_not_needed(&self, requested_fields: &[String]) -> bool;
}

impl InputExt for LookupInput {
    fn gleif_not_needed(&self, requested_fields: &[String]) -> bool {
        self.lei.is_none() && !requested_fields.iter().any(|f| f == "lei")
    }
}
