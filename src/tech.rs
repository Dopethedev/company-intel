use crate::model::SubjectKind;
use chrono::{DateTime, Utc};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use url::Url;

/// Passive public technology observation extracted from ALREADY-fetched website HTML.
/// Adds ZERO network requests and NEVER proves legal entity identity or ownership.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TechObservation {
    pub rule_id: String,
    pub technology: String,
    pub category: String,
    pub subject_kind: SubjectKind,
    pub observed_host: String,
    pub source_url: String,
    pub evidence_excerpt: String,
    pub observed_at: String,
}

impl TechObservation {
    #[allow(clippy::too_many_arguments)]
    fn new(
        rule_id: &str,
        technology: &str,
        category: &str,
        host: &str,
        source_url: &str,
        excerpt: &str,
        observed_at: &str,
    ) -> Self {
        Self {
            rule_id: rule_id.to_string(),
            technology: technology.to_string(),
            category: category.to_string(),
            subject_kind: SubjectKind::Website,
            observed_host: host.to_string(),
            source_url: source_url.to_string(),
            evidence_excerpt: excerpt.chars().take(140).collect(),
            observed_at: observed_at.to_string(),
        }
    }
}

/// Apply our small original local rule catalog to already-retrieved HTML.
/// Plain-text mentions (e.g. "We blogged about WordPress") produce ZERO signals.
pub fn detect_passive_tech(
    html: &str,
    source_url: &str,
    observed_at: DateTime<Utc>,
) -> Vec<TechObservation> {
    let host = Url::parse(source_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default();
    let ts = observed_at.to_rfc3339();
    let doc = Html::parse_document(html);
    let mut found: BTreeSet<(&'static str, TechObservation)> = BTreeSet::new();

    // Rule 1: WordPress meta generator tag (only structural <meta name="generator">).
    if let Ok(sel) = Selector::parse("meta[name='generator' i]") {
        for el in doc.select(&sel) {
            if let Some(content) = el.value().attr("content") {
                if content.to_ascii_lowercase().starts_with("wordpress") {
                    found.insert((
                        "WP-GENERATOR-META",
                        TechObservation::new(
                            "WP-GENERATOR-META",
                            "WordPress",
                            "cms",
                            &host,
                            source_url,
                            &format!("<meta name=\"generator\" content=\"{content}\">"),
                            &ts,
                        ),
                    ));
                }
            }
        }
    }

    // Rule 2: Asset/script path structural signals (`<script src>`, `<link href>`).
    if let Ok(sel) = Selector::parse("script[src], link[href]") {
        for el in doc.select(&sel) {
            let attr = el
                .value()
                .attr("src")
                .or_else(|| el.value().attr("href"))
                .unwrap_or("");
            let lower = attr.to_ascii_lowercase();
            if lower.contains("/_next/static/") {
                found.insert((
                    "NEXTJS-ASSET-PATH",
                    TechObservation::new(
                        "NEXTJS-ASSET-PATH",
                        "Next.js",
                        "frontend_framework",
                        &host,
                        source_url,
                        attr,
                        &ts,
                    ),
                ));
            }
            if lower.contains("cdn.shopify.com/") {
                found.insert((
                    "SHOPIFY-CDN-ASSET",
                    TechObservation::new(
                        "SHOPIFY-CDN-ASSET",
                        "Shopify",
                        "ecommerce",
                        &host,
                        source_url,
                        attr,
                        &ts,
                    ),
                ));
            }
            if lower.contains("boards.greenhouse.io/embed/") {
                found.insert((
                    "GREENHOUSE-EMBED-SCRIPT",
                    TechObservation::new(
                        "GREENHOUSE-EMBED-SCRIPT",
                        "Greenhouse Job Board Embed",
                        "hiring_platform",
                        &host,
                        source_url,
                        attr,
                        &ts,
                    ),
                ));
            }
            if lower.contains("static.cloudflareinsights.com/beacon") {
                found.insert((
                    "CLOUDFLARE-BEACON-SCRIPT",
                    TechObservation::new(
                        "CLOUDFLARE-BEACON-SCRIPT",
                        "Cloudflare Web Analytics",
                        "analytics",
                        &host,
                        source_url,
                        attr,
                        &ts,
                    ),
                ));
            }
        }
    }

    // Rule 3: Explicit Ashby embed container (`<div id="ashby_embed">`).
    if let Ok(sel) = Selector::parse("#ashby_embed") {
        if doc.select(&sel).next().is_some() {
            found.insert((
                "ASHBY-EMBED-CONTAINER",
                TechObservation::new(
                    "ASHBY-EMBED-CONTAINER",
                    "Ashby Job Board Embed",
                    "hiring_platform",
                    &host,
                    source_url,
                    "<div id=\"ashby_embed\">",
                    &ts,
                ),
            ));
        }
    }

    // Rule 4: Explicit Webflow generator meta tag.
    if let Ok(sel) = Selector::parse("meta[name='generator' i]") {
        for el in doc.select(&sel) {
            if let Some(content) = el.value().attr("content") {
                if content.to_ascii_lowercase().starts_with("webflow") {
                    found.insert((
                        "WEBFLOW-GENERATOR-META",
                        TechObservation::new(
                            "WEBFLOW-GENERATOR-META",
                            "Webflow",
                            "cms",
                            &host,
                            source_url,
                            &format!("<meta name=\"generator\" content=\"{content}\">"),
                            &ts,
                        ),
                    ));
                }
            }
        }
    }

    found.into_iter().map(|(_, obs)| obs).collect()
}
