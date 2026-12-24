use crate::config::DEFAULT_LEGAL_TTL_SECS;
use crate::error::Result;
use crate::model::{Candidate, Evidence, Freshness, RetrievalMode, SourceReport, SubjectKind};
use crate::normalize::normalize_lei;
use crate::scheduler::{FetchSpec, Scheduler};
use crate::sources::{SourceDescriptor, make_candidate_id, make_evidence_id, url_encode};
use serde_json::Value;

pub const SOURCE_ID: &str = "gleif";
pub const DEFAULT_BASE: &str = "https://api.gleif.org/api/v1";

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "GLEIF LEI Registry API v1",
        docs_url: "https://www.gleif.org/en/lei-data/gleif-api",
        verified_date: "2026-12-22",
        auth_required: false,
        prerequisites: "None (keyless public read-only API)",
        supported_identifiers: &["lei", "name", "country"],
        supported_fields: &[
            "lei",
            "legal_name",
            "jurisdiction",
            "registry_id",
            "company_status",
            "lei_registration_status",
            "registered_address",
            "headquarters_address",
            "bic",
        ],
        quota_scope: "Per-IP public API (undocumented cap; paced conservatively at 2 req/s)",
        reuse_note: "LEI data is CC0 1.0 Public Domain (attribution appreciated)",
        default_ttl_secs: DEFAULT_LEGAL_TTL_SECS,
    }
}

pub async fn lookup_by_lei(
    scheduler: &Scheduler,
    lei_raw: &str,
) -> (Option<Candidate>, SourceReport) {
    let Some(lei) = normalize_lei(lei_raw) else {
        return (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "invalid_input",
                format!("'{lei_raw}' is not a valid 20-character LEI"),
                None,
                None,
            ),
        );
    };

    let url = format!("{DEFAULT_BASE}/lei-records/{lei}");
    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: url.clone(),
        accept: "application/vnd.api+json".to_string(),
        scope: "public".to_string(),
        user_agent: scheduler.config.user_agent.clone(),
        ttl_secs: scheduler.config.legal_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes,
        default_rps: 2.0,
        max_rps: 4.0,
        allow_negative_cache: true,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 404 || res.status_code == 410 => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "not_found",
                format!("LEI {lei} not found in GLEIF"),
                Some(res.freshness),
                Some(res.retrieval_mode),
            ),
        ),
        Ok(res) if res.status_code == 200 => {
            let parsed: Result<Value> = serde_json::from_slice(&res.body).map_err(Into::into);
            match parsed {
                Ok(val) => {
                    let publish_date = val
                        .pointer("/meta/goldenCopy/publishDate")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(data) = val.get("data").filter(|v| v.is_object()) {
                        match parse_lei_record(
                            data,
                            Some(&lei),
                            &url,
                            "/data",
                            publish_date.as_deref(),
                            &res.body_sha256,
                            res.fetched_at,
                            res.retrieval_mode,
                            res.freshness,
                            res.content_retained,
                        ) {
                            Ok(cand) => (
                                Some(cand),
                                SourceReport::ok(
                                    SOURCE_ID,
                                    "ok",
                                    format!("fetched exact LEI {lei}"),
                                    Some(res.freshness),
                                    Some(res.retrieval_mode),
                                ),
                            ),
                            Err((status, detail)) => (
                                None,
                                SourceReport::ok(
                                    SOURCE_ID,
                                    status,
                                    format!("{detail} (at {url})"),
                                    None,
                                    Some(res.retrieval_mode),
                                ),
                            ),
                        }
                    } else {
                        (
                            None,
                            SourceReport::ok(
                                SOURCE_ID,
                                "malformed",
                                "GLEIF response missing valid data object",
                                None,
                                Some(res.retrieval_mode),
                            ),
                        )
                    }
                }
                Err(e) => (
                    None,
                    SourceReport::ok(
                        SOURCE_ID,
                        "malformed",
                        format!("invalid GLEIF JSON: {e}"),
                        None,
                        Some(res.retrieval_mode),
                    ),
                ),
            }
        }
        Ok(res) => (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "unavailable",
                format!("unexpected HTTP {} from GLEIF exact LEI", res.status_code),
                None,
                Some(res.retrieval_mode),
            ),
        ),
        Err(e) => (None, SourceReport::from_error(SOURCE_ID, &e)),
    }
}

/// Bounded candidate search by legal name (and optional country). Fuzzy hits NEVER auto-verify alone.
pub async fn search_by_name(
    scheduler: &Scheduler,
    name: &str,
    country: Option<&str>,
    page_size: usize,
) -> (Vec<Candidate>, SourceReport) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return (
            Vec::new(),
            SourceReport::ok(SOURCE_ID, "skipped", "empty name query", None, None),
        );
    }

    let size = page_size.clamp(1, 20);
    let mut url = format!(
        "{DEFAULT_BASE}/lei-records?filter[entity.legalName]={}&page[size]={size}&page[number]=1",
        url_encode(trimmed)
    );
    if let Some(cc) = country {
        url.push_str(&format!(
            "&filter[entity.legalAddress.country]={}",
            url_encode(cc)
        ));
    }

    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: url.clone(),
        accept: "application/vnd.api+json".to_string(),
        scope: "public".to_string(),
        user_agent: scheduler.config.user_agent.clone(),
        ttl_secs: scheduler.config.legal_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: scheduler.config.max_response_bytes,
        default_rps: 2.0,
        max_rps: 4.0,
        allow_negative_cache: false,
    };

    match scheduler.fetch(spec).await {
        Ok(res) if res.status_code == 200 => {
            let parsed: Result<Value> = serde_json::from_slice(&res.body).map_err(Into::into);
            match parsed {
                Ok(val) => {
                    let publish_date = val
                        .pointer("/meta/goldenCopy/publishDate")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let total = val
                        .pointer("/meta/pagination/total")
                        .and_then(|v| v.as_u64());
                    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
                        return (
                            Vec::new(),
                            SourceReport::ok(
                                SOURCE_ID,
                                "malformed",
                                "GLEIF search response missing 'data' array",
                                None,
                                Some(res.retrieval_mode),
                            ),
                        );
                    };
                    let mut cands = Vec::with_capacity(arr.len());
                    let mut quarantined = 0usize;
                    let mut first_err: Option<String> = None;
                    for (idx, item) in arr.iter().enumerate() {
                        match parse_lei_record(
                            item,
                            None,
                            &url,
                            &format!("/data/{idx}"),
                            publish_date.as_deref(),
                            &res.body_sha256,
                            res.fetched_at,
                            res.retrieval_mode,
                            res.freshness,
                            res.content_retained,
                        ) {
                            Ok(c) => cands.push(c),
                            Err((_, msg)) => {
                                quarantined += 1;
                                if first_err.is_none() {
                                    first_err = Some(msg);
                                }
                            }
                        }
                    }
                    let truncated = total.is_some_and(|t| t > arr.len() as u64);
                    let status = if quarantined > 0 && cands.is_empty() {
                        "malformed"
                    } else if truncated || quarantined > 0 {
                        "partial"
                    } else {
                        "ok"
                    };
                    let mut detail = if truncated {
                        format!(
                            "returned {} valid of {} matching LEI records (partial page)",
                            cands.len(),
                            total.unwrap_or(0)
                        )
                    } else {
                        format!("returned {} matching LEI records", cands.len())
                    };
                    if quarantined > 0 {
                        detail.push_str(&format!(
                            "; quarantined {quarantined} malformed/conflicting member(s): {}",
                            first_err.as_deref().unwrap_or("invalid record")
                        ));
                    }
                    (
                        cands,
                        SourceReport::ok(
                            SOURCE_ID,
                            status,
                            detail,
                            if status == "malformed" {
                                None
                            } else {
                                Some(res.freshness)
                            },
                            Some(res.retrieval_mode),
                        ),
                    )
                }
                Err(e) => (
                    Vec::new(),
                    SourceReport::ok(
                        SOURCE_ID,
                        "malformed",
                        format!("invalid GLEIF JSON: {e}"),
                        None,
                        Some(res.retrieval_mode),
                    ),
                ),
            }
        }
        Ok(res) => (
            Vec::new(),
            SourceReport::ok(
                SOURCE_ID,
                "unavailable",
                format!("unexpected HTTP {} from GLEIF search", res.status_code),
                None,
                Some(res.retrieval_mode),
            ),
        ),
        Err(e) => (Vec::new(), SourceReport::from_error(SOURCE_ID, &e)),
    }
}

/// Validate one GLEIF `lei-records` JSON resource independently of query input.
/// Checks `data` object shape, optional `data.type`, `data.id`, `attributes.lei`,
/// internal agreement between `data.id` and `attributes.lei`, and exact match against `expected_lei`.
pub fn validate_gleif_record_id(
    data: &Value,
    expected_lei: Option<&str>,
) -> std::result::Result<String, (&'static str, String)> {
    let Some(obj) = data.as_object() else {
        return Err((
            "malformed",
            "GLEIF record entry is not a JSON object".to_string(),
        ));
    };
    if let Some(t) = obj.get("type") {
        if t.as_str() != Some("lei-records") {
            return Err((
                "malformed",
                "GLEIF record has unexpected type field (expected 'lei-records')".to_string(),
            ));
        }
    }
    let attrs = match obj.get("attributes") {
        Some(Value::Object(m)) => Some(m),
        Some(_) => {
            return Err((
                "malformed",
                "GLEIF record 'attributes' is not a JSON object".to_string(),
            ));
        }
        None => None,
    };

    let id_lei = match obj.get("id") {
        None => None,
        Some(Value::String(s)) => match normalize_lei(s) {
            Some(l) => Some(l),
            None => {
                let b: String = s.chars().take(40).collect();
                return Err((
                    "malformed",
                    format!("GLEIF record has invalid data.id '{b}'"),
                ));
            }
        },
        Some(_) => {
            return Err((
                "malformed",
                "GLEIF record data.id is not a string".to_string(),
            ));
        }
    };

    let attr_lei = match attrs.and_then(|m| m.get("lei")) {
        None => None,
        Some(Value::String(s)) => match normalize_lei(s) {
            Some(l) => Some(l),
            None => {
                let b: String = s.chars().take(40).collect();
                return Err((
                    "malformed",
                    format!("GLEIF record has invalid attributes.lei '{b}'"),
                ));
            }
        },
        Some(_) => {
            return Err((
                "malformed",
                "GLEIF record attributes.lei is not a string".to_string(),
            ));
        }
    };

    let canonical = match (id_lei, attr_lei) {
        (Some(i), Some(a)) if i != a => {
            return Err((
                "issuer_mismatch",
                format!(
                    "GLEIF record data.id '{i}' contradicts attributes.lei '{a}' (quarantined)"
                ),
            ));
        }
        (Some(i), Some(_)) => i,
        (Some(i), None) => i,
        (None, Some(a)) => a,
        (None, None) => {
            return Err((
                "malformed",
                "GLEIF record missing both data.id and attributes.lei".to_string(),
            ));
        }
    };

    if let Some(exp) = expected_lei {
        if canonical != exp {
            return Err((
                "issuer_mismatch",
                format!(
                    "GLEIF issuer mismatch: requested LEI {exp}, response contains LEI {canonical} (quarantined)"
                ),
            ));
        }
    }
    Ok(canonical)
}

#[allow(clippy::too_many_arguments)]
pub fn parse_lei_record(
    data: &Value,
    expected_lei: Option<&str>,
    record_url: &str,
    base_ptr: &str,
    publish_date: Option<&str>,
    body_sha256: &str,
    observed_at: chrono::DateTime<chrono::Utc>,
    retrieval_mode: RetrievalMode,
    freshness: Freshness,
    content_retained: bool,
) -> std::result::Result<Candidate, (&'static str, String)> {
    let canonical_lei = validate_gleif_record_id(data, expected_lei)?;
    let attrs = data.get("attributes").unwrap_or(&Value::Null);
    let entity = attrs.get("entity").unwrap_or(&Value::Null);
    let reg = attrs.get("registration").unwrap_or(&Value::Null);

    let non_blank = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    let lei = Some(canonical_lei.clone());
    let legal_name = entity
        .pointer("/legalName/name")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let jurisdiction = entity
        .get("jurisdiction")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let legal_country = entity
        .pointer("/legalAddress/country")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let legal_city = entity
        .pointer("/legalAddress/city")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let hq_city = entity
        .pointer("/headquartersAddress/city")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let hq_country = entity
        .pointer("/headquartersAddress/country")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let registered_at = entity
        .pointer("/registeredAt/id")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let registered_as = entity
        .get("registeredAs")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let company_status = entity
        .get("status")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let lei_reg_status = reg
        .get("status")
        .and_then(|v| v.as_str())
        .and_then(non_blank);
    let last_update = reg
        .get("lastUpdateDate")
        .and_then(|v| v.as_str())
        .and_then(non_blank)
        .or_else(|| publish_date.and_then(non_blank));

    let lei_ref = canonical_lei.clone();
    let candidate_id = make_candidate_id(SOURCE_ID, "LEI", &lei_ref);
    let record_ref = format!("{DEFAULT_BASE}/lei-records/{lei_ref}");
    let digest_short = &body_sha256[..body_sha256.len().min(12)];

    let mut fields = Vec::new();
    let mut add_ev = |field: &str, val: Value, locator: String, reason: &str| {
        fields.push(Evidence {
            evidence_id: make_evidence_id(&candidate_id, field, SOURCE_ID, &record_ref),
            subject_id: candidate_id.clone(),
            subject_kind: SubjectKind::LegalEntity,
            field_name: field.to_string(),
            value: val,
            source_name: SOURCE_ID.to_string(),
            record_ref: if record_url.contains("filter[") {
                record_ref.clone()
            } else {
                record_url.to_string()
            },
            locator,
            observed_at,
            effective_date: last_update.clone(),
            dataset_or_digest: Some(format!("sha256:{digest_short}")),
            retrieval_mode,
            freshness,
            selection_reason: reason.to_string(),
            excerpt: None,
            rule_version: None,
            input_evidence_ids: Vec::new(),
            content_retained,
        });
    };

    if let Some(v) = &lei {
        add_ev(
            "lei",
            Value::String(v.clone()),
            format!("{base_ptr}/attributes/lei"),
            "authoritative GLEIF LEI identifier",
        );
    }
    if let Some(v) = &legal_name {
        add_ev(
            "legal_name",
            Value::String(v.clone()),
            format!("{base_ptr}/attributes/entity/legalName/name"),
            "authoritative GLEIF legal name",
        );
    }
    if let Some(v) = &jurisdiction {
        add_ev(
            "jurisdiction",
            Value::String(v.clone()),
            format!("{base_ptr}/attributes/entity/jurisdiction"),
            "GLEIF legal jurisdiction",
        );
    }
    if let (Some(ra), Some(rn)) = (&registered_at, &registered_as) {
        add_ev(
            "registry_id",
            Value::String(format!("{ra}:{rn}")),
            format!("{base_ptr}/attributes/entity/registeredAs"),
            "GLEIF registration authority and register number",
        );
    }
    if let Some(v) = &company_status {
        add_ev(
            "company_status",
            Value::String(v.clone()),
            format!("{base_ptr}/attributes/entity/status"),
            "GLEIF entity status (distinct from LEI registration status)",
        );
    }
    if let Some(v) = &lei_reg_status {
        add_ev(
            "lei_registration_status",
            Value::String(v.clone()),
            format!("{base_ptr}/attributes/registration/status"),
            "GLEIF LEI registration status (distinct from company status)",
        );
    }
    if legal_city.is_some() || legal_country.is_some() {
        let addr = [legal_city.as_deref(), legal_country.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
        add_ev(
            "registered_address",
            Value::String(addr),
            format!("{base_ptr}/attributes/entity/legalAddress"),
            "GLEIF registered legal address",
        );
    }
    if hq_city.is_some() || hq_country.is_some() {
        let addr = [hq_city.as_deref(), hq_country.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
        add_ev(
            "headquarters_address",
            Value::String(addr),
            format!("{base_ptr}/attributes/entity/headquartersAddress"),
            "GLEIF headquarters address (distinct from registered office)",
        );
    }
    if let Some(bics) = attrs.get("bic").and_then(|v| v.as_array()) {
        let list: Vec<String> = bics
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        if !list.is_empty() {
            add_ev(
                "bic",
                serde_json::json!(list),
                format!("{base_ptr}/attributes/bic"),
                "GLEIF BIC linkage",
            );
        }
    }

    // Retain the raw GLEIF registration authority code (e.g. RA000585, RA000586, RA000587, RA000304)
    // instead of collapsing England & Wales to broad GB. Scope compatibility is handled centrally in normalize.rs.
    let reg_scope = registered_at.clone();

    Ok(Candidate {
        candidate_id,
        subject_kind: SubjectKind::LegalEntity,
        source_name: SOURCE_ID.to_string(),
        display_name: legal_name.clone().unwrap_or_else(|| lei_ref.clone()),
        legal_name,
        jurisdiction,
        country: legal_country.or(hq_country),
        city: legal_city.or(hq_city),
        lei,
        cik: None,
        registry: reg_scope,
        registry_number: registered_as,
        company_status,
        lei_registration_status: lei_reg_status,
        record_ref: Some(record_ref),
        effective_date: last_update,
        dataset_or_digest: Some(format!("sha256:{digest_short}")),
        retrieval_mode,
        freshness,
        score: 0,
        contributions: Vec::new(),
        disqualifiers: Vec::new(),
        fields,
        member_candidate_ids: Vec::new(),
        member_sources: Vec::new(),
        member_records: Vec::new(),
        merge_basis: Vec::new(),
    })
}
