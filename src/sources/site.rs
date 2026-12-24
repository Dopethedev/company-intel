use crate::config::{DEFAULT_MAX_HTML_BYTES, DEFAULT_SITE_TTL_SECS};
use crate::model::{
    DiscoveredJobBoard, ExtractedLegalId, JobBoardLinkSource, JobBoardProvider, SiteClaimPolarity,
    SiteEntityRelation, SourceReport, StatedSiteOperator, WebsiteObservation,
};
use crate::normalize::{normalize_domain_or_url, normalize_uk_company_number};
use crate::scheduler::{FetchSpec, Scheduler};
use crate::sources::SourceDescriptor;
use regex::Regex;
use scraper::{ElementRef, Html, Node, Selector};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::LazyLock;
use url::Url;

pub const SOURCE_ID: &str = "first-party-site";
const MAX_BLOCKS_PER_PAGE: usize = 200;
const MAX_EXCERPT_CHARS: usize = 200;
pub const MAX_SITE_ID_LOOKUPS: usize = 6;

static UK_REG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:company\s+(?:no\.?|number|reg(?:istration)?(?:\s+no\.?)?)|registered\s+in\s+(england(?:\s+and\s+wales)?|scotland|northern\s+ireland|wales)[^0-9]{0,25}(?:no\.?|number)?)[\s:]*([A-Z]{0,2}\d{6,8})\b").unwrap()
});
static LEI_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bLEI[\s:#]*([0-9A-Z]{20})\b").unwrap());
static CIK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCIK[\s:#]*(\d{5,10})\b").unwrap());
static ANY_ID_HINT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:LEI|CIK|company\s+(?:no\.?|number))\b").unwrap());

// CSS comment stripper for inline style declarations.
static CSS_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());

// Explicit negation before operator/ownership verbs (prevents negative statements from asserting ownership).
static NEGATED_OPERATOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:not|never|no\s+longer|isn['’]t|aren['’]t|doesn['’]t|cannot|can['’]t|neither|nor)\s+(?:be\s+)?(?:owned\s+and\s+)?(?:operated|owned|published|managed|run|controlled)\s+by\b|\bdoes\s+not\s+belong\s+to\b|\bnot\s+operated\b",
    )
    .unwrap()
});

// Explicit operator label headers (always site-bound).
static OPERATOR_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[.;|]\s*)(?:publisher|legal\s+operator|website\s+operator|site\s+operator|domain\s+operator)\s*:\s*([^.;|]{2,100})",
    )
    .unwrap()
});

// Subject-bound operator clauses (tracks the grammatical subject before "operated by"!).
static OPERATOR_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|([A-Za-z0-9'’\- ,]{2,60}?)\s+(?:is|are|was|were)?\s*)(?:owned\s+and\s+)?(?:operated|published|managed|run)\s+by\s+([^.;|]{2,100})|([A-Za-z0-9'’\- ,]{2,60}?)\s+belongs\s+to\s+([^.;|]{2,100})",
    )
    .unwrap()
});

// Valid site-referring subjects for "operated by" / "belongs to".
static SITE_SUBJECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:this|our|the)\s+(?:web\s*)?(?:site|website|page|portal|platform|domain|online\s+store|online\s+shop|store|shop|app|service)$|^(?:this|our|the)\s+[a-z0-9\.\-]+\s+(?:web\s*)?(?:site|website|domain|portal)$",
    )
    .unwrap()
});

// Explicit third-party / vendor / processor / directory wording (overrides tempting matching names!).
static THIRD_PARTY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:vendor|supplier|cloud\s+(?:vendor|provider|partner|host)|hosting\s+provider|infrastructure\s+(?:supplier|provider)|service\s+provider|technology\s+(?:supplier|provider|partner)|software\s+(?:vendor|provider)|sub-?processor|data\s+processor|processor|payment\s+(?:provider|processor)|powered\s+by|hosted\s+by|built\s+by|designed\s+by|developed\s+by|our\s+customer|customer\s+story|client\s+list|reseller|distributor|directory\s+listing|listed\s+on|reviewed\s+by|audited\s+by|separate\s+(?:us|uk|eu|foreign)?\s*company|other\s+company)\b",
    )
    .unwrap()
});

// Section heading cues (plural forms included) that mark adjacent short imprints as third-party.
static SECTION_THIRD_PARTY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:suppliers?|vendors?|partners?|sub-?processors?|processors?|service\s+providers?|hosting\s+providers?|payment\s+providers?|customers?|clients?|resellers?|distributors?|third[- ]part(?:y|ies)|external\s+(?:links?|providers?|employers?)|featured\s+companies)\b",
    )
    .unwrap()
});

// Additional partner/external-employer cues specifically for job-board links.
static JOB_THIRD_PARTY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:partner(?:'s|’s|s)?|other\s+employer|external\s+(?:employer|roles?|jobs?|vacancies|openings)|their\s+(?:jobs?|roles?|vacancies|openings|careers?)|client(?:'s|’s|s)?|customer(?:'s|’s|s)?|portfolio\s+compan(?:y|ies)|network\s+compan(?:y|ies))\b",
    )
    .unwrap()
});

static JOB_GROUP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:group\s+careers?|across\s+(?:all|our)\s+(?:brands|companies|subsidiaries|entities)|all\s+group\s+(?:jobs?|roles?|vacancies)|affiliated\s+companies|multiple\s+employers?)\b",
    )
    .unwrap()
});

// Parent / subsidiary / affiliate / group relationship cues (distinct entity risk!).
static GROUP_AMBIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:parent\s+company|holding\s+company|subsidiary\s+of|subsidiaries|affiliate(?:d\s+with|s)?|sister\s+company|group\s+compan(?:y|ies)|member\s+of\s+the\s+[\w\s]{1,40}\s+group|part\s+of\s+the\s+[\w\s]{1,40}\s+group|portfolio\s+compan(?:y|ies))\b",
    )
    .unwrap()
});

// General legal entity name ending in a recognized corporate legal suffix.
static LEGAL_ENTITY_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b([A-Z0-9][A-Za-z0-9&.,'’\- ]{1,80}\b(?:p\.?l\.?c\.?|limited|ltd\.?|inc\.?|incorporated|corp\.?|corporation|llc|llp|l\.p\.?|gmbh|ag|se|s\.a\.?|sa|n\.v\.?|b\.v\.?|oy|ab|aps|s\.r\.l\.?|srl|s\.p\.a\.?|spa|pte\.?\s*ltd\.?))(?:\.|\b)",
    )
    .unwrap()
});

pub fn descriptor() -> SourceDescriptor {
    SourceDescriptor {
        id: SOURCE_ID,
        display_name: "First-party Website Inspector (max 3 pages)",
        docs_url: "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        verified_date: "2026-12-22",
        auth_required: false,
        prerequisites: "Supplied public domain (respects robots rules, SSRF policy, no JS execution)",
        supported_identifiers: &["domain"],
        supported_fields: &[
            "website_title",
            "json_ld_names",
            "extracted_legal_ids",
            "discovered_job_boards",
        ],
        quota_scope: "Max 3 allowed pages per domain (homepage + linked legal + careers), 1 req/s per origin",
        reuse_note: "Stores structured observations and short excerpts only; kept distinct from legal identity",
        default_ttl_secs: DEFAULT_SITE_TTL_SECS,
    }
}

/// Inspect up to 3 allowed pages on the supplied public domain (homepage, legal notice, careers).
pub async fn inspect_domain(
    scheduler: &Scheduler,
    raw_domain: &str,
) -> (Option<WebsiteObservation>, SourceReport) {
    let Some(norm) = normalize_domain_or_url(raw_domain) else {
        return (
            None,
            SourceReport::ok(
                SOURCE_ID,
                "invalid_input",
                format!("'{raw_domain}' is not a valid public domain or URL"),
                None,
                None,
            ),
        );
    };

    let home_url = norm.canonical_url.clone();
    let spec = FetchSpec {
        provider: SOURCE_ID.to_string(),
        url: home_url.clone(),
        accept: "text/html,application/xhtml+xml".to_string(),
        scope: norm.registrable_domain.clone(),
        user_agent: scheduler.config.user_agent.clone(),
        ttl_secs: scheduler.config.site_ttl_secs,
        negative_ttl_secs: scheduler.config.negative_ttl_secs,
        max_bytes: DEFAULT_MAX_HTML_BYTES.min(scheduler.config.max_response_bytes),
        default_rps: 1.0,
        max_rps: 2.0,
        allow_negative_cache: false,
    };

    let home_res = match scheduler.fetch(spec).await {
        Ok(r) => r,
        Err(e) => {
            return (None, SourceReport::from_error(SOURCE_ID, &e));
        }
    };
    if !(200..300).contains(&home_res.status_code) {
        let status = if home_res.status_code == 404 || home_res.status_code == 410 {
            "not_found"
        } else {
            "unavailable"
        };
        return (
            None,
            SourceReport::ok(
                SOURCE_ID,
                status,
                format!("homepage returned HTTP {}", home_res.status_code),
                Some(home_res.freshness),
                Some(home_res.retrieval_mode),
            ),
        );
    }

    let mut obs = WebsiteObservation {
        requested_domain: raw_domain.to_string(),
        final_url: Some(home_res.final_url.clone()),
        is_shared_platform: norm.is_shared_platform,
        pages_fetched: vec![home_res.final_url.clone()],
        title: None,
        meta_description: None,
        json_ld_names: Vec::new(),
        extracted_legal_ids: Vec::new(),
        stated_operators: Vec::new(),
        rejected_notes: Vec::new(),
        skipped_non_visible_count: 0,
        truncated_id_candidates: false,
        discovered_job_boards: Vec::new(),
        client_rendered_warning: false,
        robots_note: None,
        tech_observations: Vec::new(),
        observed_at: Some(home_res.fetched_at),
        retrieval_mode: Some(home_res.retrieval_mode),
        freshness: Some(home_res.freshness),
    };

    let home_html = String::from_utf8_lossy(&home_res.body);
    let (legal_link, careers_link) = parse_html_into_obs(
        &home_html,
        &home_res.final_url,
        Some(&home_url),
        false,
        &mut obs,
    );
    // Passive technology detection on already-fetched HTML (ZERO extra requests, Website subject only).
    for t in crate::tech::detect_passive_tech(&home_html, &home_res.final_url, home_res.fetched_at)
    {
        if obs.tech_observations.len() < 32 && !obs.tech_observations.contains(&t) {
            obs.tech_observations.push(t);
        }
    }

    // Fetch up to 2 additional same-host linked pages (legal + careers) -> total cap 3 pages.
    let mut extra_links = Vec::new();
    if let Some(l) = legal_link {
        if !extra_links.contains(&l) && l != home_res.final_url {
            extra_links.push(l);
        }
    }
    if let Some(c) = careers_link {
        if !extra_links.contains(&c) && c != home_res.final_url {
            extra_links.push(c);
        }
    }

    for link in extra_links.into_iter().take(2) {
        let sub_spec = FetchSpec {
            provider: SOURCE_ID.to_string(),
            url: link.clone(),
            accept: "text/html,application/xhtml+xml".to_string(),
            scope: norm.registrable_domain.clone(),
            user_agent: scheduler.config.user_agent.clone(),
            ttl_secs: scheduler.config.site_ttl_secs,
            negative_ttl_secs: scheduler.config.negative_ttl_secs,
            max_bytes: DEFAULT_MAX_HTML_BYTES.min(scheduler.config.max_response_bytes),
            default_rps: 1.0,
            max_rps: 2.0,
            allow_negative_cache: false,
        };
        match scheduler.fetch(sub_spec).await {
            Ok(res) => {
                if res.status_code == 200 {
                    obs.pages_fetched.push(res.final_url.clone());
                    let external_redirect = !same_site_origin(&home_res.final_url, &res.final_url);
                    if external_redirect {
                        let note = format!(
                            "linked page {link} redirected off-site to {}; treated as external source and withheld from first-party attribution",
                            sanitize_excerpt(&res.final_url, 120)
                        );
                        if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
                            obs.rejected_notes.push(note);
                        }
                    }
                    let sub_html = String::from_utf8_lossy(&res.body);
                    let _ = parse_html_into_obs(
                        &sub_html,
                        &res.final_url,
                        Some(&link),
                        external_redirect,
                        &mut obs,
                    );
                    if !external_redirect {
                        for t in crate::tech::detect_passive_tech(
                            &sub_html,
                            &res.final_url,
                            res.fetched_at,
                        ) {
                            if obs.tech_observations.len() < 32
                                && !obs.tech_observations.contains(&t)
                            {
                                obs.tech_observations.push(t);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let rep = SourceReport::from_error(SOURCE_ID, &e);
                if rep.pause_reason.is_some() {
                    return (Some(obs), rep);
                }
            }
        }
    }

    let detail = format!(
        "inspected {} page(s); {} legal id hint(s); {} job board link(s)",
        obs.pages_fetched.len(),
        obs.extracted_legal_ids.len(),
        obs.discovered_job_boards.len()
    );
    (
        Some(obs),
        SourceReport::ok(
            SOURCE_ID,
            "ok",
            detail,
            Some(home_res.freshness),
            Some(home_res.retrieval_mode),
        ),
    )
}

struct VisibleBlock {
    block_ref: String,
    text: String,
    section_heading: Option<String>,
}

/// True when two URLs share the same site host (case-insensitive, allowing same-host path redirects).
fn same_site_origin(base_url: &str, final_url: &str) -> bool {
    let (Ok(b), Ok(f)) = (Url::parse(base_url), Url::parse(final_url)) else {
        return false;
    };
    let (Some(bh), Some(fh)) = (b.host_str(), f.host_str()) else {
        return false;
    };
    let strip_www = |h: &str| {
        let lower = h.to_ascii_lowercase();
        lower.strip_prefix("www.").unwrap_or(&lower).to_string()
    };
    strip_www(bh) == strip_www(fh)
}

fn parse_html_into_obs(
    html: &str,
    page_url: &str,
    requested_url: Option<&str>,
    external_redirect: bool,
    obs: &mut WebsiteObservation,
) -> (Option<String>, Option<String>) {
    let doc = Html::parse_document(html);
    let base = Url::parse(page_url).ok();
    let page_role = if external_redirect {
        "external_redirect"
    } else {
        classify_page_role(page_url)
    };

    if !external_redirect && obs.title.is_none() {
        if let Ok(sel) = Selector::parse("title") {
            obs.title = doc
                .select(&sel)
                .next()
                .map(|el| el.text().collect::<String>().trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }

    if !external_redirect && obs.meta_description.is_none() {
        if let Ok(sel) = Selector::parse(r#"meta[name="description"]"#) {
            obs.meta_description = doc
                .select(&sel)
                .next()
                .and_then(|el| el.value().attr("content"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }

    // Extract JSON-LD Organization / Corporation names separately (discovery hint only, NEVER ownership proof).
    if !external_redirect {
        if let Ok(sel) = Selector::parse(r#"script[type="application/ld+json"]"#) {
            for el in doc.select(&sel) {
                let txt = el.text().collect::<String>();
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    extract_json_ld_names(&val, &mut obs.json_ld_names);
                }
            }
        }
    }

    // Bounded, block-aware visible DOM traversal (excludes script/style/template/hidden subtrees).
    let mut blocks: Vec<VisibleBlock> = Vec::new();
    let mut skipped_non_visible = 0u32;
    let body_root = Selector::parse("body")
        .ok()
        .and_then(|sel| doc.select(&sel).next())
        .unwrap_or_else(|| doc.root_element());
    let mut current_inline = String::new();
    let mut block_idx = 0usize;
    let mut section_stack: Vec<Option<String>> = vec![None];
    collect_visible_blocks(
        body_root,
        &mut blocks,
        &mut current_inline,
        &mut block_idx,
        &mut skipped_non_visible,
        &mut section_stack,
    );
    let root_heading = section_stack.last().cloned().flatten();
    flush_block(
        &mut blocks,
        &mut current_inline,
        &mut block_idx,
        "body",
        root_heading.as_deref(),
    );
    obs.skipped_non_visible_count = obs
        .skipped_non_visible_count
        .saturating_add(skipped_non_visible);

    let total_visible_len: usize = blocks.iter().map(|b| b.text.len()).sum();
    if !external_redirect && total_visible_len < 40 && html.contains("<script") {
        obs.client_rendered_warning = true;
    }

    if skipped_non_visible > 0 {
        let note = format!(
            "{skipped_non_visible} non-visible/script block(s) containing ID-like text were excluded on {page_url}"
        );
        if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
            obs.rejected_notes.push(note);
        }
    }

    for vb in blocks.into_iter().take(MAX_BLOCKS_PER_PAGE) {
        let block_ref = vb.block_ref;
        let text = vb.text;
        let section_heading = vb.section_heading;
        let excerpt = sanitize_excerpt(&text, MAX_EXCERPT_CHARS);

        let (relation, polarity, entity_name, reason_code) = if external_redirect {
            (
                SiteEntityRelation::Unknown,
                SiteClaimPolarity::Unknown,
                extract_legal_entity_name(&text),
                "external_redirect_target",
            )
        } else {
            classify_block_context(&text, section_heading.as_deref())
        };

        // Track explicit positive stated operators (never from external redirects or negated clauses!).
        if !external_redirect
            && relation == SiteEntityRelation::Operator
            && polarity == SiteClaimPolarity::Affirmative
        {
            if let Some(ref op_name) = entity_name {
                if !obs.stated_operators.iter().any(|o| {
                    o.entity_name.eq_ignore_ascii_case(op_name) && o.source_url == page_url
                }) && obs.stated_operators.len() < 12
                {
                    obs.stated_operators.push(StatedSiteOperator {
                        entity_name: op_name.clone(),
                        source_url: page_url.to_string(),
                        block_ref: block_ref.clone(),
                        excerpt: excerpt.clone(),
                        polarity,
                        section_heading: section_heading.clone(),
                        reason_code: Some(reason_code.to_string()),
                    });
                }
            }
        } else if !external_redirect
            && matches!(
                reason_code,
                "negated_operator_statement" | "non_site_operator_subject"
            )
        {
            let note = format!(
                "non-attributable operator statement ({reason_code}) on {page_url} [{block_ref}]: {excerpt}"
            );
            if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
                obs.rejected_notes.push(note);
            }
        }

        let mut block_ids: Vec<(String, String, Option<String>)> = Vec::new();
        for cap in UK_REG_RE.captures_iter(&text) {
            let sub = cap.get(1).map(|m| m.as_str().to_ascii_lowercase());
            let raw_auth = match sub.as_deref() {
                Some(s) if s.contains("scotland") => "RA000587",
                Some(s) if s.contains("northern ireland") => "RA000586",
                Some(s) if s.contains("england") || s.contains("wales") => "RA000585",
                _ => "GB",
            };
            let num = normalize_uk_company_number(&cap[2]);
            if !block_ids.iter().any(|(r, n, _)| r == raw_auth && n == &num) {
                block_ids.push((
                    if raw_auth == "GB" {
                        "GB".to_string()
                    } else {
                        raw_auth.to_string()
                    },
                    num,
                    Some(raw_auth.to_string()),
                ));
            }
        }
        for cap in LEI_RE.captures_iter(&text) {
            let lei = cap[1].to_ascii_uppercase();
            if !block_ids.iter().any(|(r, n, _)| r == "LEI" && n == &lei) {
                block_ids.push(("LEI".to_string(), lei, Some("LEI".to_string())));
            }
        }
        for cap in CIK_RE.captures_iter(&text) {
            let cik = format!("{:0>10}", &cap[1]);
            if !block_ids.iter().any(|(r, n, _)| r == "US-SEC" && n == &cik) {
                block_ids.push(("US-SEC".to_string(), cik, Some("US-SEC".to_string())));
            }
        }

        if block_ids.is_empty() {
            continue;
        }

        // Reject incompatible duplicate same-namespace IDs within the same single block.
        let mut final_rel = relation;
        let mut final_reason = reason_code.to_string();
        if !external_redirect && has_same_namespace_conflict(&block_ids) {
            final_rel = SiteEntityRelation::GroupAmbiguous;
            final_reason = "conflicting_ids_in_same_block".to_string();
        }

        if final_rel == SiteEntityRelation::ThirdParty {
            let who = entity_name.as_deref().unwrap_or("mentioned third party");
            let note = format!(
                "{who} appears in a third-party role ({final_reason}) on {page_url} [{block_ref}]; excluded from operator proof"
            );
            if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
                obs.rejected_notes.push(note);
            }
        } else if final_rel == SiteEntityRelation::GroupAmbiguous {
            let note = format!(
                "ambiguous/group identifier block ({final_reason}) on {page_url} [{block_ref}]; insufficient to confirm site operator"
            );
            if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
                obs.rejected_notes.push(note);
            }
        }

        for (reg, num, raw_auth) in block_ids {
            // Keep occurrences across distinct blocks/contexts, dedup identical (url, block, reg, num).
            let dup_same_block = obs.extracted_legal_ids.iter().any(|e| {
                e.source_url == page_url
                    && e.block_ref.as_deref() == Some(block_ref.as_str())
                    && e.registry == reg
                    && e.number == num
            });
            if dup_same_block {
                continue;
            }
            if obs.extracted_legal_ids.len() >= 24 {
                obs.truncated_id_candidates = true;
                break;
            }
            obs.extracted_legal_ids.push(ExtractedLegalId {
                registry: reg,
                number: num,
                source_url: page_url.to_string(),
                excerpt: excerpt.clone(),
                raw_authority: raw_auth,
                page_role: Some(page_role.to_string()),
                block_ref: Some(block_ref.clone()),
                entity_name: entity_name.clone(),
                relation: final_rel,
                reason_code: Some(final_reason.clone()),
                polarity,
                section_heading: section_heading.clone(),
                requested_url: requested_url.map(|s| s.to_string()),
                context_evaluated: true,
            });
        }
    }

    // Discover linked legal page, careers page, and explicit public ATS board links.
    // On an externally redirected page, DO NOT trust links as first-party navigation or owned boards!
    let mut legal_link: Option<String> = None;
    let mut careers_link: Option<String> = None;
    if !external_redirect {
        if let Ok(sel) = Selector::parse("a[href]") {
            for (link_idx, el) in doc.select(&sel).enumerate() {
                // Walk ALL ancestors so hidden parents/containers never leak links!
                if is_effectively_hidden(el) {
                    continue;
                }
                let Some(href) = el.value().attr("href") else {
                    continue;
                };
                let resolved = match &base {
                    Some(b) => b.join(href).ok(),
                    None => Url::parse(href).ok(),
                };
                let Some(url) = resolved else { continue };
                let url_str = url.to_string();

                if let Some(mut board) = parse_ats_url(&url_str, page_url) {
                    let anchor_text = el
                        .text()
                        .collect::<String>()
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let (blk_tag, blk_text) = enclosing_block_context(el);
                    let sec_heading = enclosing_section_heading(el);
                    let (attr_rel, attr_reason, attr_entity) =
                        classify_job_link_context(&anchor_text, &blk_text, sec_heading.as_deref());
                    board.attribution = attr_rel;
                    board.attribution_reason = Some(attr_reason.to_string());
                    board.attribution_entity_name = attr_entity;
                    board.anchor_text =
                        (!anchor_text.is_empty()).then(|| sanitize_excerpt(&anchor_text, 120));
                    board.section_heading = sec_heading;
                    board.block_ref = Some(format!("{blk_tag}#a{}", link_idx + 1));
                    board.context_excerpt =
                        (!blk_text.is_empty()).then(|| sanitize_excerpt(&blk_text, 180));
                    board.requested_page_url = requested_url.map(|s| s.to_string());
                    if matches!(
                        attr_rel,
                        SiteEntityRelation::ThirdParty | SiteEntityRelation::GroupAmbiguous
                    ) {
                        let note = format!(
                            "job board link {}:{} on {page_url} [{}] excluded from operator attribution ({attr_reason}): {}",
                            board.provider.as_str(),
                            board.board_token,
                            board.block_ref.as_deref().unwrap_or("-"),
                            sanitize_excerpt(&blk_text, 140)
                        );
                        if obs.rejected_notes.len() < 16 && !obs.rejected_notes.contains(&note) {
                            obs.rejected_notes.push(note);
                        }
                    }
                    merge_discovered_board(&mut obs.discovered_job_boards, board);
                }

                let same_host = base
                    .as_ref()
                    .and_then(|b| b.host_str())
                    .zip(url.host_str())
                    .is_some_and(|(bh, uh)| bh.eq_ignore_ascii_case(uh));
                if !same_host {
                    continue;
                }
                let lower = format!(
                    "{} {}",
                    url.path().to_ascii_lowercase(),
                    el.text().collect::<String>().to_ascii_lowercase()
                );
                if legal_link.is_none()
                    && (lower.contains("legal")
                        || lower.contains("imprint")
                        || lower.contains("impressum")
                        || lower.contains("terms")
                        || lower.contains("company-info"))
                {
                    legal_link = Some(url_str.clone());
                }
                if careers_link.is_none()
                    && (lower.contains("career")
                        || lower.contains("jobs")
                        || lower.contains("hiring"))
                {
                    careers_link = Some(url_str);
                }
            }
        }
    }

    (legal_link, careers_link)
}

fn classify_page_role(url: &str) -> &'static str {
    let low = url.to_ascii_lowercase();
    if low.contains("legal")
        || low.contains("imprint")
        || low.contains("impressum")
        || low.contains("terms")
        || low.contains("company-info")
    {
        "legal"
    } else if low.contains("career") || low.contains("jobs") || low.contains("hiring") {
        "careers"
    } else if low.contains("privacy") || low.contains("cookie") {
        "privacy"
    } else {
        "homepage"
    }
}

fn is_non_rendered_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "template"
            | "noscript"
            | "svg"
            | "canvas"
            | "iframe"
            | "head"
            | "meta"
            | "link"
            | "title"
            | "textarea"
            | "option"
    )
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "div"
            | "li"
            | "tr"
            | "td"
            | "th"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "main"
            | "aside"
            | "address"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "pre"
            | "dd"
            | "dt"
            | "br"
            | "hr"
    )
}

fn is_section_scope_tag(tag: &str) -> bool {
    matches!(
        tag,
        "section" | "article" | "aside" | "main" | "footer" | "header" | "nav" | "div"
    )
}

fn is_heading_tag(tag: &str) -> bool {
    matches!(tag, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

fn is_effectively_hidden(el: ElementRef<'_>) -> bool {
    if is_non_rendered_tag(el.value().name()) || is_hidden_element(el) {
        return true;
    }
    for anc in el.ancestors() {
        if let Some(anc_el) = ElementRef::wrap(anc) {
            if is_non_rendered_tag(anc_el.value().name()) || is_hidden_element(anc_el) {
                return true;
            }
        }
    }
    false
}

fn is_hidden_element(el: ElementRef<'_>) -> bool {
    let val = el.value();
    if val.attr("hidden").is_some() || val.attr("inert").is_some() {
        return true;
    }
    if val
        .attr("aria-hidden")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        return true;
    }
    if val
        .attr("type")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("hidden"))
    {
        return true;
    }
    if let Some(style) = val.attr("style") {
        let stripped = CSS_COMMENT_RE.replace_all(style, "");
        // Resolve effective declaration per property respecting `!important` and source order.
        let mut effective: HashMap<String, (String, bool)> = HashMap::new();
        for decl in stripped.split(';') {
            let Some((raw_prop, raw_val)) = decl.split_once(':') else {
                continue;
            };
            let prop = raw_prop.trim().to_ascii_lowercase();
            let mut val_norm = raw_val.trim().to_ascii_lowercase();
            let mut important = false;
            if let Some(idx) = val_norm.rfind("!important") {
                if val_norm[idx + "!important".len()..].trim().is_empty() {
                    val_norm = val_norm[..idx].trim().to_string();
                    important = true;
                }
            }
            if val_norm.is_empty() {
                continue;
            }
            let replace = match effective.get(&prop) {
                None => true,
                Some((_, prev_imp)) => important || !*prev_imp,
            };
            if replace {
                effective.insert(prop, (val_norm, important));
            }
        }
        let get = |k: &str| effective.get(k).map(|(v, _)| v.as_str());
        if matches!(get("display"), Some("none")) {
            return true;
        }
        if matches!(get("visibility"), Some("hidden" | "collapse")) {
            return true;
        }
        if let Some(op) = get("opacity") {
            let compact = op.replace([' ', '\t'], "");
            if matches!(compact.as_str(), "0" | "0.0" | "0.00" | ".0") {
                return true;
            }
        }
        if let Some(fs) = get("font-size") {
            let compact = fs.replace([' ', '\t'], "");
            if matches!(compact.as_str(), "0" | "0px" | "0em" | "0rem" | "0%") {
                return true;
            }
        }
        if let Some(cl) = get("clip") {
            let compact = cl.replace([' ', '\t'], "");
            if compact.starts_with("rect(0,0") || compact.starts_with("rect(0px,0px") {
                return true;
            }
        }
        if let Some(cp) = get("clip-path") {
            let compact = cp.replace([' ', '\t'], "");
            if compact.starts_with("inset(50%") || compact.starts_with("inset(100%") {
                return true;
            }
        }
    }
    false
}

fn collect_visible_blocks(
    el: ElementRef<'_>,
    blocks: &mut Vec<VisibleBlock>,
    current_inline: &mut String,
    block_idx: &mut usize,
    skipped_non_visible: &mut u32,
    section_stack: &mut Vec<Option<String>>,
) {
    if blocks.len() >= MAX_BLOCKS_PER_PAGE {
        return;
    }
    let tag = el.value().name();
    if is_non_rendered_tag(tag) || is_hidden_element(el) {
        let raw_hidden = el.text().collect::<String>();
        if ANY_ID_HINT_RE.is_match(&raw_hidden) {
            *skipped_non_visible = skipped_non_visible.saturating_add(1);
        }
        return;
    }
    let is_block = is_block_tag(tag);
    let is_scope = is_section_scope_tag(tag);
    let is_heading = is_heading_tag(tag);
    let cur_heading = section_stack.last().cloned().flatten();

    if is_block {
        flush_block(
            blocks,
            current_inline,
            block_idx,
            tag,
            cur_heading.as_deref(),
        );
    }
    if is_scope {
        section_stack.push(None);
    }
    let prev_blocks_len = blocks.len();

    for child in el.children() {
        match child.value() {
            Node::Text(t) => {
                if !t.trim().is_empty() {
                    if !current_inline.is_empty()
                        && !current_inline.ends_with(char::is_whitespace)
                        && !t.starts_with(char::is_whitespace)
                    {
                        let prev = current_inline.chars().last().unwrap_or(' ');
                        let next = t.chars().next().unwrap_or(' ');
                        let both_alnum =
                            prev.is_ascii_alphanumeric() && next.is_ascii_alphanumeric();
                        if !both_alnum {
                            current_inline.push(' ');
                        }
                    }
                    current_inline.push_str(t);
                } else if !current_inline.is_empty()
                    && !current_inline.ends_with(char::is_whitespace)
                {
                    current_inline.push(' ');
                }
            }
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    collect_visible_blocks(
                        child_el,
                        blocks,
                        current_inline,
                        block_idx,
                        skipped_non_visible,
                        section_stack,
                    );
                }
            }
            _ => {}
        }
    }

    if is_block {
        let heading_for_flush = section_stack.last().cloned().flatten();
        flush_block(
            blocks,
            current_inline,
            block_idx,
            tag,
            heading_for_flush.as_deref(),
        );
    }
    if is_heading && blocks.len() > prev_blocks_len {
        let h_text = blocks.last().map(|b| b.text.clone());
        if let Some(top) = section_stack.last_mut() {
            *top = h_text;
        }
    }
    if is_scope {
        section_stack.pop();
    }
}

fn flush_block(
    blocks: &mut Vec<VisibleBlock>,
    current_inline: &mut String,
    block_idx: &mut usize,
    tag: &str,
    section_heading: Option<&str>,
) {
    let compact = current_inline
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    current_inline.clear();
    if !compact.is_empty() && blocks.len() < MAX_BLOCKS_PER_PAGE {
        *block_idx += 1;
        blocks.push(VisibleBlock {
            block_ref: format!("{tag}#{block_idx}"),
            text: compact,
            section_heading: section_heading.map(|s| s.to_string()),
        });
    }
}

fn enclosing_block_context(el: ElementRef<'_>) -> (String, String) {
    for anc in el.ancestors() {
        if let Some(anc_el) = ElementRef::wrap(anc) {
            let tag = anc_el.value().name();
            if matches!(
                tag,
                "p" | "li" | "td" | "th" | "tr" | "dd" | "dt" | "blockquote" | "address"
            ) {
                let txt = visible_text_of(anc_el);
                return (tag.to_string(), txt);
            }
            if tag == "div" {
                let txt = visible_text_of(anc_el);
                if txt.len() <= 300 {
                    return (tag.to_string(), txt);
                }
            }
        }
    }
    ("a".to_string(), visible_text_of(el))
}

fn enclosing_section_heading(el: ElementRef<'_>) -> Option<String> {
    for anc in el.ancestors() {
        let Some(anc_el) = ElementRef::wrap(anc) else {
            continue;
        };
        let mut sib = anc_el.prev_sibling();
        while let Some(prev) = sib {
            if let Some(prev_el) = ElementRef::wrap(prev) {
                if !is_effectively_hidden(prev_el) && is_heading_tag(prev_el.value().name()) {
                    let h = visible_text_of(prev_el);
                    if !h.is_empty() {
                        return Some(h);
                    }
                }
            }
            sib = prev.prev_sibling();
        }
        if is_section_scope_tag(anc_el.value().name()) {
            // Check direct heading child of enclosing scope container.
            for child in anc_el.children() {
                if let Some(c_el) = ElementRef::wrap(child) {
                    if !is_effectively_hidden(c_el) && is_heading_tag(c_el.value().name()) {
                        let h = visible_text_of(c_el);
                        if !h.is_empty() {
                            return Some(h);
                        }
                    }
                }
            }
        }
    }
    None
}

fn visible_text_of(el: ElementRef<'_>) -> String {
    let mut out = String::new();
    fn walk(node: ElementRef<'_>, out: &mut String) {
        if is_non_rendered_tag(node.value().name()) || is_hidden_element(node) {
            return;
        }
        for child in node.children() {
            match child.value() {
                Node::Text(t) => {
                    if !t.trim().is_empty() {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(t.trim());
                    }
                }
                Node::Element(_) => {
                    if let Some(ce) = ElementRef::wrap(child) {
                        walk(ce, out);
                    }
                }
                _ => {}
            }
        }
    }
    walk(el, &mut out);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn classify_job_link_context(
    anchor_text: &str,
    block_text: &str,
    section_heading: Option<&str>,
) -> (SiteEntityRelation, &'static str, Option<String>) {
    let combined = format!("{anchor_text} {block_text}");
    let entity =
        extract_legal_entity_name(block_text).or_else(|| extract_legal_entity_name(anchor_text));
    if THIRD_PARTY_RE.is_match(&combined) || JOB_THIRD_PARTY_RE.is_match(&combined) {
        return (
            SiteEntityRelation::ThirdParty,
            "third_party_board_link",
            entity,
        );
    }
    if GROUP_AMBIG_RE.is_match(&combined) || JOB_GROUP_RE.is_match(&combined) {
        return (
            SiteEntityRelation::GroupAmbiguous,
            "group_or_mixed_board_link",
            entity,
        );
    }
    if let Some(h) = section_heading {
        if SECTION_THIRD_PARTY_RE.is_match(h) || JOB_THIRD_PARTY_RE.is_match(h) {
            return (
                SiteEntityRelation::ThirdParty,
                "third_party_section_board_link",
                entity,
            );
        }
        if GROUP_AMBIG_RE.is_match(h) || JOB_GROUP_RE.is_match(h) {
            return (
                SiteEntityRelation::GroupAmbiguous,
                "group_section_board_link",
                entity,
            );
        }
    }
    if let Some(ent) = entity {
        return (
            SiteEntityRelation::LegalImprint,
            "named_employer_board_link",
            Some(ent),
        );
    }
    (
        SiteEntityRelation::Operator,
        "first_party_careers_link",
        None,
    )
}

fn classify_block_context(
    text: &str,
    section_heading: Option<&str>,
) -> (
    SiteEntityRelation,
    SiteClaimPolarity,
    Option<String>,
    &'static str,
) {
    // Third-party role cues ALWAYS override operator/name heuristics to avoid supplier false accepts.
    if THIRD_PARTY_RE.is_match(text) {
        let name = extract_legal_entity_name(text);
        return (
            SiteEntityRelation::ThirdParty,
            SiteClaimPolarity::Affirmative,
            name,
            "third_party_role_mention",
        );
    }
    // Group / parent / subsidiary / affiliate cues cannot prove single-entity operation.
    if GROUP_AMBIG_RE.is_match(text) {
        let name = extract_legal_entity_name(text);
        return (
            SiteEntityRelation::GroupAmbiguous,
            SiteClaimPolarity::Affirmative,
            name,
            "group_or_affiliate_mention",
        );
    }
    // Negated operator statements NEVER establish site ownership!
    if NEGATED_OPERATOR_RE.is_match(text) {
        let name = extract_legal_entity_name(text);
        return (
            SiteEntityRelation::Unknown,
            SiteClaimPolarity::Negative,
            name,
            "negated_operator_statement",
        );
    }
    // Explicit labeled operator header (always site-bound).
    if let Some(cap) = OPERATOR_HEADER_RE.captures(text) {
        let clause = cap[1].trim();
        let name = extract_legal_entity_name(clause).or_else(|| clean_operator_phrase(clause));
        return (
            SiteEntityRelation::Operator,
            SiteClaimPolarity::Affirmative,
            name,
            "explicit_operator_statement",
        );
    }
    // Subject-bound operator clauses: check the grammatical subject preceding "operated by" / "belongs to"!
    if let Some(cap) = OPERATOR_VERB_RE.captures(text) {
        let (subj_opt, rhs) = if let Some(rhs_m) = cap.get(2) {
            (cap.get(1).map(|m| m.as_str().trim()), rhs_m.as_str().trim())
        } else {
            (
                cap.get(3).map(|m| m.as_str().trim()),
                cap.get(4).map(|m| m.as_str().trim()).unwrap_or(""),
            )
        };
        let name = extract_legal_entity_name(rhs).or_else(|| clean_operator_phrase(rhs));
        let subj_ok = match subj_opt {
            None | Some("") => true, // Standalone clause e.g. "Operated by X" / "Published by X"
            Some(subj) => {
                // Trim trailing sentence/clause markers before checking subject.
                let last_clause = subj
                    .rsplit(['.', ';', '|', ':'])
                    .next()
                    .unwrap_or(subj)
                    .trim();
                SITE_SUBJECT_RE.is_match(last_clause)
            }
        };
        if subj_ok {
            return (
                SiteEntityRelation::Operator,
                SiteClaimPolarity::Affirmative,
                name,
                "explicit_operator_statement",
            );
        }
        return (
            SiteEntityRelation::Unknown,
            SiteClaimPolarity::Unknown,
            name,
            "non_site_operator_subject",
        );
    }
    // Section heading context applies to adjacent short company imprints within the section!
    if let Some(h) = section_heading {
        if SECTION_THIRD_PARTY_RE.is_match(h) {
            let name = extract_legal_entity_name(text);
            return (
                SiteEntityRelation::ThirdParty,
                SiteClaimPolarity::Affirmative,
                name,
                "third_party_section_context",
            );
        }
        if GROUP_AMBIG_RE.is_match(h) {
            let name = extract_legal_entity_name(text);
            return (
                SiteEntityRelation::GroupAmbiguous,
                SiteClaimPolarity::Affirmative,
                name,
                "group_section_context",
            );
        }
    }
    // Concise legal imprint: one legal name + labeled ID in a short block with no conflicting roles.
    let legal_names: Vec<String> = LEGAL_ENTITY_NAME_RE
        .captures_iter(text)
        .map(|c| clean_entity_name(&c[1]))
        .filter(|s| !s.is_empty())
        .collect();
    let distinct_lower: std::collections::HashSet<String> =
        legal_names.iter().map(|s| s.to_ascii_lowercase()).collect();
    if distinct_lower.len() == 1 && text.len() <= 260 {
        return (
            SiteEntityRelation::LegalImprint,
            SiteClaimPolarity::Affirmative,
            legal_names.into_iter().next(),
            "concise_legal_imprint",
        );
    }
    if distinct_lower.len() > 1 {
        return (
            SiteEntityRelation::GroupAmbiguous,
            SiteClaimPolarity::Affirmative,
            None,
            "multiple_entities_in_block",
        );
    }
    (
        SiteEntityRelation::Unknown,
        SiteClaimPolarity::Unknown,
        None,
        "unattributed_id_mention",
    )
}

fn extract_legal_entity_name(text: &str) -> Option<String> {
    LEGAL_ENTITY_NAME_RE
        .captures(text)
        .map(|c| clean_entity_name(&c[1]))
        .filter(|s| !s.is_empty())
}

fn clean_entity_name(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '"' | '\''))
        .to_string();
    // Strip leading role/sentence prefixes like "Infrastructure supplier: " or "Jobs at our partner "
    for prefix in [
        "infrastructure supplier:",
        "supplier:",
        "vendor:",
        "operated by",
        "published by",
        "jobs at our partner",
        "vacancies at our partner",
        "careers at our partner",
        "roles at our partner",
        "jobs at our vendor",
        "jobs at our client",
        "jobs at our",
        "jobs at",
        "vacancies at",
        "careers at",
        "roles at",
        "our partner",
        "partner",
    ] {
        if s.len() > prefix.len()
            && s.is_char_boundary(prefix.len())
            && s[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            s = s[prefix.len()..].trim().to_string();
        }
    }
    s
}

fn clean_operator_phrase(raw: &str) -> Option<String> {
    let trimmed = raw
        .split(['.', ';', '|'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches(',');
    if trimmed.len() >= 2 && trimmed.len() <= 80 && !trimmed.contains(':') {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn has_same_namespace_conflict(ids: &[(String, String, Option<String>)]) -> bool {
    let mut lei: Option<&str> = None;
    let mut cik: Option<&str> = None;
    let mut uk: Option<&str> = None;
    for (reg, num, _) in ids {
        if reg == "LEI" {
            if lei.is_some_and(|prev| prev != num.as_str()) {
                return true;
            }
            lei = Some(num.as_str());
        } else if reg == "US-SEC" {
            if cik.is_some_and(|prev| prev != num.as_str()) {
                return true;
            }
            cik = Some(num.as_str());
        } else if crate::normalize::is_uk_register_code(reg) {
            if uk.is_some_and(|prev| prev != num.as_str()) {
                return true;
            }
            uk = Some(num.as_str());
        }
    }
    false
}

/// Escape terminal control characters and bound excerpt length safely.
pub fn sanitize_excerpt(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Merge discovered job board preserving BOTH manual and first-party origins for duplicates.
pub fn merge_discovered_board(boards: &mut Vec<DiscoveredJobBoard>, incoming: DiscoveredJobBoard) {
    let in_tok = incoming.board_token.to_ascii_lowercase();
    if let Some(existing) = boards
        .iter_mut()
        .find(|b| b.provider == incoming.provider && b.board_token.to_ascii_lowercase() == in_tok)
    {
        if existing.link_sources.is_empty() {
            existing.link_sources.push(existing.link_source);
        }
        let in_sources = if incoming.link_sources.is_empty() {
            vec![incoming.link_source]
        } else {
            incoming.link_sources
        };
        for src in in_sources {
            if !existing.link_sources.contains(&src) {
                existing.link_sources.push(src);
            }
        }
        // First-party discovery upgrades link_source while keeping UserSupplied recorded in link_sources!
        if incoming.link_source == JobBoardLinkSource::FirstPartySite {
            existing.link_source = JobBoardLinkSource::FirstPartySite;
            if existing.discovered_on == "input" && incoming.discovered_on != "input" {
                existing.discovered_on = incoming.discovered_on;
                existing.source_url = incoming.source_url;
            }
            // Carry site context attribution onto the merged board; never weaken ThirdParty/GroupAmbiguous
            // if any occurrence of this board on the site carried a restrictive role!
            let incoming_restrictive = matches!(
                incoming.attribution,
                SiteEntityRelation::ThirdParty | SiteEntityRelation::GroupAmbiguous
            );
            let existing_restrictive = matches!(
                existing.attribution,
                SiteEntityRelation::ThirdParty | SiteEntityRelation::GroupAmbiguous
            );
            if !existing_restrictive
                && (incoming_restrictive
                    || existing.attribution == SiteEntityRelation::Unknown
                    || (existing.attribution == SiteEntityRelation::LegalImprint
                        && incoming.attribution == SiteEntityRelation::Operator))
            {
                let incoming_name = incoming.attribution_entity_name;
                existing.attribution = incoming.attribution;
                existing.attribution_reason = incoming.attribution_reason;
                if incoming_name.is_some() || incoming_restrictive {
                    existing.attribution_entity_name = incoming_name;
                }
                existing.anchor_text = incoming.anchor_text;
                existing.section_heading = incoming.section_heading;
                existing.block_ref = incoming.block_ref;
                existing.context_excerpt = incoming.context_excerpt;
                existing.requested_page_url = incoming.requested_page_url;
            } else if !existing_restrictive
                && existing.attribution_entity_name.is_none()
                && incoming.attribution_entity_name.is_some()
            {
                existing.attribution_entity_name = incoming.attribution_entity_name;
            }
        }
    } else {
        let mut entry = incoming;
        if entry.link_sources.is_empty() {
            entry.link_sources.push(entry.link_source);
        }
        boards.push(entry);
    }
}

fn extract_json_ld_names(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            let typ = map
                .get("@type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if typ.contains("organization")
                || typ.contains("corporation")
                || typ.contains("localbusiness")
            {
                for key in ["legalName", "name"] {
                    if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                        let t = s.trim();
                        if !t.is_empty() && !out.contains(&t.to_string()) {
                            out.push(t.to_string());
                        }
                    }
                }
            }
            if let Some(graph) = map.get("@graph") {
                extract_json_ld_names(graph, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_json_ld_names(item, out);
            }
        }
        _ => {}
    }
}

/// Parse an explicit Greenhouse, Lever (global/EU), or Ashby board URL. Never guesses tokens.
pub fn parse_ats_url(raw_url: &str, discovered_on: &str) -> Option<DiscoveredJobBoard> {
    let url = Url::parse(raw_url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let segs: Vec<&str> = url
        .path_segments()
        .map(|it| it.filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if segs.is_empty() {
        return None;
    }

    let is_safe_token = |t: &str| {
        let lower = t.to_ascii_lowercase();
        !t.is_empty()
            && t.len() <= 128
            && t != "."
            && t != ".."
            && !lower.contains("%2f")
            && !lower.contains("%5c")
            && !lower.contains("%2e")
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };

    let link_source = if discovered_on == "input" {
        JobBoardLinkSource::UserSupplied
    } else {
        JobBoardLinkSource::FirstPartySite
    };

    let build = |provider: JobBoardProvider, token: String| {
        Some(DiscoveredJobBoard {
            provider,
            board_token: token,
            source_url: raw_url.to_string(),
            discovered_on: discovered_on.to_string(),
            link_source,
            link_sources: vec![link_source],
            attribution: SiteEntityRelation::Unknown,
            attribution_reason: None,
            attribution_entity_name: None,
            anchor_text: None,
            section_heading: None,
            block_ref: None,
            context_excerpt: None,
            requested_page_url: None,
        })
    };

    if host == "boards.greenhouse.io" || host == "job-boards.greenhouse.io" {
        let token = if segs[0].eq_ignore_ascii_case("embed") {
            url.query_pairs()
                .find(|(k, _)| k == "for")
                .map(|(_, v)| v.into_owned())?
        } else {
            segs[0].to_string()
        };
        return is_safe_token(&token)
            .then_some(())
            .and_then(|_| build(JobBoardProvider::Greenhouse, token));
    }
    if host == "jobs.lever.co" {
        return is_safe_token(segs[0])
            .then_some(())
            .and_then(|_| build(JobBoardProvider::LeverGlobal, segs[0].to_string()));
    }
    if host == "jobs.eu.lever.co" {
        return is_safe_token(segs[0])
            .then_some(())
            .and_then(|_| build(JobBoardProvider::LeverEu, segs[0].to_string()));
    }
    if host == "jobs.ashbyhq.com" {
        return is_safe_token(segs[0])
            .then_some(())
            .and_then(|_| build(JobBoardProvider::Ashby, segs[0].to_string()));
    }
    None
}
