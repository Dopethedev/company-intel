use crate::bundle::{effective_archive_limit, open_verified_bundle_with_remaining};
use crate::diff::extract_accepted_ids;
use crate::error::{IntelError, Result};
use crate::explain::RowSelector;
use crate::financials::{
    CompanyFinancialSummary, FinancialFact, PeriodGrowth, parse_sec_company_facts,
};
use crate::model::{BundleEnvelope, DeferredDiagnostics, IntelRecord, JobBoardOutcome};
use crate::normalize::{normalize_cik, normalize_lei};
use crate::render::{candidate_scope_label, val_to_plain};
use crate::security::{decode_row_key, encode_row_key};
use crate::sources::gleif_l2::{
    GleifPeriod, GleifRelationship, GroupView, RoleComparison, build_group_view,
    compare_gleif_level2_snapshots, parse_gleif_level2_files,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const MAX_COMPANYFACTS_BYTES: u64 = 256 * 1024 * 1024;
const MAX_HTML_CHILDREN: usize = 100;
const MAX_HTML_DIAGNOSTICS: usize = 50;
const SUPPLEMENT_SCOPE_NOTE: &str = "Separately supplied local file outside original bundle verification; SHA-256 identifies local bytes consumed and does not independently verify origin or external truth.";

#[derive(Debug, Clone, Serialize)]
pub struct SupplementMetadata {
    pub filename: String,
    pub sha256: String,
    pub bytes: u64,
    pub identifier: String,
    pub scope_note: &'static str,
}

#[derive(Debug, Clone, Default)]
pub struct ReportRunContext {
    /// Whether the overall originating run/snapshot is complete (`false` if paused/running/incomplete).
    pub run_complete: bool,
    /// Optional run status label (`"completed"`, `"paused"`, `"running"`).
    pub run_status: Option<String>,
    /// Verified/reconciled run totals where available.
    pub total_rows: Option<u64>,
    pub completed_rows: Option<u64>,
    pub deferred_rows: Option<u64>,
    pub pending_rows: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct ReportSupplementsRequest<'a> {
    pub companyfacts: Option<&'a Path>,
    pub relationships: Option<&'a Path>,
    pub exceptions: Option<&'a Path>,
    pub compare_relationships: Option<&'a Path>,
    pub compare_exceptions: Option<&'a Path>,
}

impl<'a> ReportSupplementsRequest<'a> {
    pub fn any_requested(&self) -> bool {
        self.companyfacts.is_some()
            || self.relationships.is_some()
            || self.exceptions.is_some()
            || self.compare_relationships.is_some()
            || self.compare_exceptions.is_some()
    }

    pub fn supplied_paths(&self) -> Vec<&'a Path> {
        let mut out = Vec::new();
        for p in [
            self.companyfacts,
            self.relationships,
            self.exceptions,
            self.compare_relationships,
            self.compare_exceptions,
        ]
        .into_iter()
        .flatten()
        {
            out.push(p);
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct FinancialSupplementData {
    pub summary: CompanyFinancialSummary,
    pub meta: SupplementMetadata,
}

#[derive(Debug, Clone)]
pub struct GroupSupplementData {
    pub view: GroupView,
    pub files: BTreeMap<String, SupplementMetadata>,
}

#[derive(Debug, Clone, Default)]
pub struct ReportSupplementsData {
    pub financials: Option<FinancialSupplementData>,
    pub groups: Option<GroupSupplementData>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportSummary {
    pub ok: bool,
    pub output_path: String,
    pub output_kind: &'static str,
    pub source_path: String,
    pub source_kind: &'static str,
    pub run_id: String,
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    pub row_status: String,
    pub identity_state: String,
    pub complete: bool,
    pub synthetic_demo: bool,
    pub bytes_written: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub supplements: BTreeMap<String, SupplementMetadata>,
}

/// Strictly escape untrusted text for HTML body and quoted attribute contexts.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Allow only user-initiated `http://` or `https://` links without control characters.
pub fn safe_http_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(trimmed)
    } else {
        None
    }
}

fn render_link_or_text(raw: &str) -> String {
    if let Some(u) = safe_http_url(raw) {
        let esc = html_escape(u);
        format!("<a href=\"{esc}\" target=\"_blank\" rel=\"noopener noreferrer\">{esc}</a>")
    } else {
        html_escape(raw)
    }
}

/// Render a standalone, print-ready, offline HTML company report with zero remote dependencies.
/// Preserves the existing public signature for backward-compatible callers.
#[allow(clippy::too_many_arguments)]
pub fn render_company_report_html(
    run_id: &str,
    row_index: u64,
    row_id: &str,
    row_key: &str,
    row_status: &str,
    record: Option<&IntelRecord>,
    deferred: Option<&DeferredDiagnostics>,
    synthetic_or_replay: bool,
    source_label: &str,
) -> String {
    let default_ctx = ReportRunContext {
        run_complete: row_status == "done" && record.is_some(),
        ..Default::default()
    };
    render_company_report_html_with_context(
        run_id,
        row_index,
        row_id,
        row_key,
        row_status,
        record,
        deferred,
        synthetic_or_replay,
        source_label,
        &default_ctx,
        None,
    )
}

fn format_run_counts(ctx: &ReportRunContext) -> Option<String> {
    let total = ctx.total_rows?;
    let mut parts = Vec::new();
    if let Some(done) = ctx.completed_rows {
        parts.push(format!("{done}/{total} rows completed"));
    } else {
        parts.push(format!("{total} total rows"));
    }
    if let Some(def) = ctx.deferred_rows {
        parts.push(format!("{def} deferred"));
    }
    if let Some(pend) = ctx.pending_rows {
        parts.push(format!("{pend} pending"));
    }
    Some(parts.join(" · "))
}

fn metric_display_label(metric: &str) -> &str {
    match metric {
        "annual_revenue" => "Annual revenue",
        "net_income" => "Net income",
        "total_assets" => "Total assets (as-of balance sheet)",
        other => other,
    }
}

fn withheld_reason_plain(reason: Option<&str>) -> &str {
    match reason {
        Some("overlapping_periods") => "withheld (overlapping periods)",
        Some("period_gap") => "withheld (gap between periods)",
        Some("ambiguous_period_boundaries") => "withheld (ambiguous period start dates)",
        Some("incompatible_concepts") => "withheld (different XBRL concepts)",
        Some("non_positive_prior_value") => "withheld (zero or negative prior base)",
        Some("intervening_disputed_period") => "withheld (intervening period disputed)",
        Some("missing_intervening_period") => "missing prior year",
        Some("non_standard_annual_duration") => "withheld (non-standard period duration)",
        Some("non_annual_end_date_interval") => "withheld (non-annual interval)",
        Some("non_annual_snapshot_interval") => "withheld (non-annual snapshot interval)",
        Some("missing_start_date") => "withheld (missing start date)",
        Some(other) => other,
        None => "withheld (incomparable)",
    }
}

fn render_financial_period_span(f: &FinancialFact) -> String {
    if f.period_type == "instant" {
        format!("As of {}", html_escape(&f.end_date))
    } else if !f.alternative_start_dates.is_empty() {
        let starts = f
            .alternative_start_dates
            .iter()
            .map(|s| html_escape(s))
            .collect::<Vec<_>>()
            .join(" or ");
        format!(
            "Ambiguous start ({starts}) &rarr; {}",
            html_escape(&f.end_date)
        )
    } else if let Some(ref s) = f.start_date {
        format!("{} &rarr; {}", html_escape(s), html_escape(&f.end_date))
    } else {
        format!("Ending {}", html_escape(&f.end_date))
    }
}

fn render_financial_ref_html(f: &FinancialFact, issuer_url: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(u) = safe_http_url(&f.filing_url) {
        let esc_u = html_escape(u);
        let label = if f.accession.is_empty() {
            "SEC filing".to_string()
        } else {
            html_escape(&f.accession)
        };
        out.push_str(&format!(
            "<a href=\"{esc_u}\" target=\"_blank\" rel=\"noopener noreferrer\"><code>{label}</code></a>"
        ));
    } else {
        if f.accession.is_empty() {
            out.push_str("<span class=\"muted\">No accession reference</span>");
        } else {
            out.push_str(&format!(
                "<code>{}</code> <span class=\"muted\">(nonstandard ref; direct link omitted)</span>",
                html_escape(&f.accession)
            ));
        }
        if let Some(iu) = issuer_url.and_then(safe_http_url) {
            let esc_iu = html_escape(iu);
            out.push_str(&format!(
                "<br><a href=\"{esc_iu}\" target=\"_blank\" rel=\"noopener noreferrer\">SEC issuer filings page</a>"
            ));
        }
    }
    if !f.corroborating_accessions.is_empty() {
        out.push_str(&format!(
            "<br><span class=\"muted\">Corroborated by {} equal-rank ref(s)</span>",
            f.corroborating_accessions.len()
        ));
    }
    if !f.superseded_accessions.is_empty() {
        out.push_str(&format!(
            "<br><span class=\"muted\">Supersedes {} prior ref(s)</span>",
            f.superseded_accessions.len()
        ));
    }
    out
}

fn render_financial_supplement_html(fin: &FinancialSupplementData) -> String {
    let s = &fin.summary;
    let m = &fin.meta;
    let mut out = String::new();
    out.push_str("<section class=\"card\">\n");
    out.push_str(
        "<div class=\"section-head\"><h2>Annual Financial Evidence (SEC EDGAR Company Facts)</h2>\
         <span class=\"badge badge-info\">SEPARATELY SUPPLIED LOCAL FILE</span></div>\n",
    );
    out.push_str(&format!(
        "<div class=\"suppl-meta\">\
         <strong>Local attachment:</strong> <code>{}</code> ({} bytes) · <strong>Matched accepted ID:</strong> <code>{}</code>",
        html_escape(&m.filename),
        m.bytes,
        html_escape(&m.identifier),
    ));
    if let Some(ref ename) = s.entity_name {
        out.push_str(&format!(
            " · <strong>Payload issuer name:</strong> {}",
            html_escape(ename)
        ));
    }
    out.push_str(&format!(
        "<br><strong>SHA-256 (consumed bytes):</strong> <code>{}</code>\
         <br><span class=\"muted\">{}</span>\
         </div>\n",
        html_escape(&m.sha256),
        html_escape(m.scope_note),
    ));
    out.push_str(&format!(
        "<p class=\"muted\">{} Calculations below are derived from reported provider facts using exact decimal arithmetic and do not constitute financial advice or estimates.</p>\n",
        html_escape(&s.coverage_note),
    ));

    // Disputed periods banner & references table — NEVER display disputed monetary amounts!
    if !s.disputed_facts.is_empty() {
        out.push_str(
            "<div class=\"callout callout-err\" role=\"status\">\
             <strong>Disputed financial period(s) withheld:</strong> Equal-rank SEC observations disagreed for the period(s) below. \
             Conflicting amounts are intentionally withheld from this company summary, tables, and year-over-year calculations.\
             </div>\n\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Metric</th><th>Period End</th><th>Unit</th><th>Form / Filed</th><th>Competing References</th><th>Status</th>\
             </tr></thead><tbody>",
        );
        for d in &s.disputed_facts {
            let refs = if d.accessions.is_empty() {
                d.accession.clone()
            } else {
                d.accessions.join(", ")
            };
            let form_lbl = d.form.as_deref().unwrap_or("10-K");
            out.push_str(&format!(
                "<tr><td>{}<br><span class=\"muted\"><code>{}</code></span></td>\
                 <td class=\"nowrap\">{}</td><td class=\"nowrap\"><code>{}</code></td>\
                 <td>{}<br><span class=\"muted\">filed {}</span></td>\
                 <td><code>{}</code></td>\
                 <td><span class=\"badge badge-err\">DISPUTED — WITHHELD</span><br><span class=\"muted\">{}</span></td></tr>",
                html_escape(metric_display_label(&d.metric)),
                html_escape(&d.concept),
                html_escape(&d.end_date),
                html_escape(&d.unit),
                html_escape(form_lbl),
                html_escape(&d.filed_date),
                html_escape(if refs.is_empty() { "-" } else { &refs }),
                html_escape(&d.reason),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    // Index growth comparisons by (metric, unit, to_end_date) for inline display.
    let mut flow_growth_by_to: BTreeMap<(&str, &str, &str), &PeriodGrowth> = BTreeMap::new();
    for g in &s.growth {
        flow_growth_by_to.insert((&g.metric, &g.unit, &g.to_end_date), g);
    }
    let mut snap_change_by_to: BTreeMap<(&str, &str, &str), &PeriodGrowth> = BTreeMap::new();
    for g in &s.snapshot_changes {
        snap_change_by_to.insert((&g.metric, &g.unit, &g.to_end_date), g);
    }

    let flow_facts: Vec<&FinancialFact> = s
        .facts
        .iter()
        .filter(|f| f.period_type != "instant")
        .collect();
    let instant_facts: Vec<&FinancialFact> = s
        .facts
        .iter()
        .filter(|f| f.period_type == "instant")
        .collect();

    if !flow_facts.is_empty() {
        out.push_str(
            "<h3>Annual Flow Results (Provider Facts &amp; Derived YoY Change)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Metric</th><th>Period Boundaries</th><th>Unit</th><th class=\"num-cell\">Exact Value</th>\
             <th class=\"num-cell\">Year-over-Year Change</th><th>Filing &amp; Date</th><th>Source Reference</th>\
             </tr></thead><tbody>",
        );
        for f in &flow_facts {
            let yoy_html = if let Some(g) =
                flow_growth_by_to.get(&(f.metric.as_str(), f.unit.as_str(), f.end_date.as_str()))
            {
                if let Some(ref pct) = g.growth_pct {
                    format!(
                        "<strong>{}%</strong><br><span class=\"muted\">vs {}</span>",
                        html_escape(pct),
                        html_escape(&g.from_end_date)
                    )
                } else {
                    format!(
                        "<span class=\"muted\">{}</span><br><span class=\"muted\">{}</span>",
                        html_escape(withheld_reason_plain(g.withheld_reason.as_deref())),
                        html_escape(&g.note)
                    )
                }
            } else {
                "<span class=\"muted\">No prior comparable year</span>".to_string()
            };
            let amend_tag = if f.is_amendment {
                " <span class=\"badge badge-warn\">AMENDED</span>"
            } else {
                ""
            };
            out.push_str(&format!(
                "<tr><td>{}<br><span class=\"muted\"><code>{}</code></span></td>\
                 <td>{}</td><td class=\"nowrap\"><code>{}</code></td>\
                 <td class=\"num-cell\"><strong>{}</strong></td>\
                 <td class=\"yoy-cell\">{yoy_html}</td>\
                 <td><code>{}</code>{amend_tag}<br><span class=\"muted\">filed {}</span></td>\
                 <td>{}</td></tr>",
                html_escape(metric_display_label(&f.metric)),
                html_escape(&f.concept),
                render_financial_period_span(f),
                html_escape(&f.unit),
                html_escape(&f.value),
                html_escape(&f.form),
                html_escape(&f.filed_date),
                render_financial_ref_html(f, s.issuer_filings_url.as_deref()),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !instant_facts.is_empty() {
        out.push_str(
            "<h3>Point-in-Time Balance Sheet (Separated from Annual Flows)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Metric</th><th>Balance-Sheet Date</th><th>Unit</th><th class=\"num-cell\">Exact Value</th>\
             <th class=\"num-cell\">Snapshot Change</th><th>Filing &amp; Date</th><th>Source Reference</th>\
             </tr></thead><tbody>",
        );
        for f in &instant_facts {
            let ch_html = if let Some(g) =
                snap_change_by_to.get(&(f.metric.as_str(), f.unit.as_str(), f.end_date.as_str()))
            {
                if let Some(ref pct) = g.growth_pct {
                    format!(
                        "<strong>{}%</strong><br><span class=\"muted\">vs {}</span>",
                        html_escape(pct),
                        html_escape(&g.from_end_date)
                    )
                } else {
                    format!(
                        "<span class=\"muted\">{}</span><br><span class=\"muted\">{}</span>",
                        html_escape(withheld_reason_plain(g.withheld_reason.as_deref())),
                        html_escape(&g.note)
                    )
                }
            } else {
                "<span class=\"muted\">No prior snapshot</span>".to_string()
            };
            let amend_tag = if f.is_amendment {
                " <span class=\"badge badge-warn\">AMENDED</span>"
            } else {
                ""
            };
            out.push_str(&format!(
                "<tr><td>{}<br><span class=\"muted\"><code>{}</code></span></td>\
                 <td>{}</td><td class=\"nowrap\"><code>{}</code></td>\
                 <td class=\"num-cell\"><strong>{}</strong></td>\
                 <td class=\"yoy-cell\">{ch_html}</td>\
                 <td><code>{}</code>{amend_tag}<br><span class=\"muted\">filed {}</span></td>\
                 <td>{}</td></tr>",
                html_escape(metric_display_label(&f.metric)),
                html_escape(&f.concept),
                render_financial_period_span(f),
                html_escape(&f.unit),
                html_escape(&f.value),
                html_escape(&f.form),
                html_escape(&f.filed_date),
                render_financial_ref_html(f, s.issuer_filings_url.as_deref()),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    if flow_facts.is_empty() && instant_facts.is_empty() && s.disputed_facts.is_empty() {
        out.push_str(
            "<p class=\"muted\">No qualifying annual Form 10-K / 10-K/A revenue, net income, or total assets facts were present in the supplied Company Facts file. Absence of reported facts does not imply zero revenue or assets.</p>\n",
        );
    }

    if !s.diagnostics.is_empty() {
        out.push_str("<h3>Financial Caveats &amp; Diagnostics</h3><ul>");
        for diag in s.diagnostics.iter().take(MAX_HTML_DIAGNOSTICS) {
            out.push_str(&format!(
                "<li><code>{}</code> — {}</li>",
                html_escape(&diag.code),
                html_escape(&diag.message),
            ));
        }
        if s.diagnostics.len() > MAX_HTML_DIAGNOSTICS {
            out.push_str(&format!(
                "<li class=\"muted\">… {} additional diagnostic(s) omitted for brevity</li>",
                s.diagnostics.len() - MAX_HTML_DIAGNOSTICS
            ));
        }
        out.push_str("</ul>\n");
    }

    if s.skipped_incompatible_count > 0 {
        let reasons_str = s
            .rejection_reasons
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "<p class=\"muted\">Skipped {} non-annual, non-10-K, or incompatible observation(s){}</p>\n",
            s.skipped_incompatible_count,
            if reasons_str.is_empty() {
                String::new()
            } else {
                format!(" ({})", html_escape(&reasons_str))
            }
        ));
    }

    out.push_str("</section>\n");
    out
}

fn format_gleif_dates_html(rel: &GleifRelationship) -> String {
    let mut lines = Vec::new();
    let base = match (rel.start_date.as_deref(), rel.end_date.as_deref()) {
        (Some(s), Some(e)) => format!(
            "Relationship period: {} &rarr; {}",
            html_escape(s),
            html_escape(e)
        ),
        (Some(s), None) => format!("Relationship period: from {} (open)", html_escape(s)),
        (None, Some(e)) => format!("Relationship period: until {}", html_escape(e)),
        (None, None) => "Relationship dates not reported".to_string(),
    };
    lines.push(base);
    for p in &rel.typed_periods {
        if let Some(ref pt) = p.period_type {
            if pt != "RELATIONSHIP_PERIOD" {
                lines.push(format!(
                    "<span class=\"muted\">{}: {}</span>",
                    html_escape(pt),
                    format_typed_period_span(p)
                ));
            }
        }
    }
    lines.join("<br>")
}

fn format_typed_period_span(p: &GleifPeriod) -> String {
    match (p.start_date.as_deref(), p.end_date.as_deref()) {
        (Some(s), Some(e)) => format!("{} &rarr; {}", html_escape(s), html_escape(e)),
        (Some(s), None) => format!("from {}", html_escape(s)),
        (None, Some(e)) => format!("until {}", html_escape(e)),
        (None, None) => "unspecified".to_string(),
    }
}

fn render_group_state_badge(state: &str) -> String {
    let cls = match state {
        "unchanged" => "badge-ok",
        "changed" | "newly_observed" | "reported_inactive" | "no_longer_observed" => "badge-warn",
        "review" => "badge-err",
        "exception" => "badge-info",
        _ => "badge-muted",
    };
    format!(
        "<span class=\"badge {cls}\">{}</span>",
        html_escape(&state.to_ascii_uppercase())
    )
}

fn render_role_comparison_row(label: &str, rc: &RoleComparison) -> String {
    let before = rc
        .before_parent_lei
        .as_deref()
        .map(|l| format!("<code>{}</code>", html_escape(l)))
        .unwrap_or_else(|| "<span class=\"muted\">None reported</span>".to_string());
    let after = rc
        .after_parent_lei
        .as_deref()
        .map(|l| format!("<code>{}</code>", html_escape(l)))
        .unwrap_or_else(|| "<span class=\"muted\">None reported</span>".to_string());
    let caveats_html = if rc.caveats.is_empty() {
        String::new()
    } else {
        format!(
            "<br><span class=\"muted\">Caveats: {}</span>",
            html_escape(&rc.caveats.join(", "))
        )
    };
    format!(
        "<tr><td><strong>{}</strong></td><td>{before}</td><td>{after}</td><td>{}</td><td>{}{caveats_html}</td></tr>",
        html_escape(label),
        render_group_state_badge(&rc.state),
        html_escape(&rc.reason),
    )
}

fn render_parent_role_block(
    heading: &str,
    parents: &[GleifRelationship],
    role_exc_cat: &str,
    view: &GroupView,
) -> String {
    let mut out = format!("<h3>{}</h3>", html_escape(heading));
    if parents.is_empty() {
        let matching_excs: Vec<&str> = view
            .exceptions
            .iter()
            .filter(|e| e.exception_category == role_exc_cat)
            .map(|e| e.exception_reason.as_str())
            .collect();
        if !matching_excs.is_empty() {
            out.push_str(&format!(
                "<p>No confirmed active parent reported; supplied reporting exception reason(s): <code>{}</code>. \
                 <span class=\"muted\">(Explains missing reporting only; does not prove ownership or independence.)</span></p>\n",
                html_escape(&matching_excs.join(", "))
            ));
        } else {
            out.push_str(
                "<p class=\"muted\">Unknown — no confirmed active parent for this role in the supplied snapshot. Absence of a link does not establish independence.</p>\n",
            );
        }
    } else {
        out.push_str(
            "<div class=\"table-wrap\"><table><thead><tr>\
             <th>Parent LEI</th><th>Status &amp; Freshness</th><th>Reported Dates</th>\
             </tr></thead><tbody>",
        );
        for r in parents {
            let reg = r
                .registration_status
                .as_deref()
                .map(|rs| format!(" · reg: <code>{}</code>", html_escape(rs)))
                .unwrap_or_default();
            let freshness = r
                .freshness
                .as_deref()
                .map(|fr| {
                    format!(
                        " <span class=\"badge badge-warn\">FRESHNESS CAVEAT: {}</span>",
                        html_escape(&fr.to_ascii_uppercase())
                    )
                })
                .unwrap_or_default();
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code>{reg}{freshness}</td><td>{}</td></tr>",
                html_escape(&r.parent_lei),
                html_escape(&r.relationship_status),
                format_gleif_dates_html(r),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }
    out
}

fn render_group_supplement_html(grp: &GroupSupplementData) -> String {
    let v = &grp.view;
    let mut out = String::new();
    out.push_str("<section class=\"card\">\n");
    out.push_str(
        "<div class=\"section-head\"><h2>Accounting Parent &amp; Group Evidence (GLEIF Level 2)</h2>\
         <span class=\"badge badge-info\">SEPARATELY SUPPLIED LOCAL FILE</span></div>\n",
    );

    out.push_str("<div class=\"suppl-meta\">");
    out.push_str(&format!(
        "<strong>Matched accepted LEI:</strong> <code>{}</code> · <strong>Period format:</strong> <code>{}</code> · <strong>Freshness policy:</strong> <code>{}</code>",
        html_escape(&v.lei),
        html_escape(&v.global_summary.period_format),
        html_escape(&v.global_summary.freshness_policy),
    ));
    for (role, meta) in &grp.files {
        out.push_str(&format!(
            "<br><strong>{}:</strong> <code>{}</code> ({} bytes) · SHA-256 <code>{}</code>",
            html_escape(role),
            html_escape(&meta.filename),
            meta.bytes,
            html_escape(&meta.sha256),
        ));
    }
    out.push_str(&format!(
        "<br><span class=\"muted\">{}</span>\
         </div>\n",
        html_escape(SUPPLEMENT_SCOPE_NOTE),
    ));
    out.push_str(
        "<p class=\"muted\">GLEIF Level 2 records describe reported accounting consolidation only — not beneficial ownership. \
         Absence of a parent link leaves parentage unknown and does not prove independence; changes between snapshots do not by themselves prove an acquisition or sale.</p>\n",
    );

    if v.global_summary.coverage_incomplete || v.global_summary.exceptions_coverage_incomplete {
        out.push_str(
            "<div class=\"callout callout-err\"><strong>Coverage caveat:</strong> The supplied snapshot contains unscoped material parse/validation corruption; absence-based conclusions are unreliable.</div>\n",
        );
    }

    // Comparison section (when --compare-relationships supplied).
    if let Some(ref cmp) = v.comparison {
        out.push_str(
            "<h3>Parent Snapshot Comparison (Previous &rarr; Current)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Accounting Role</th><th>Previous Parent LEI</th><th>Current Parent LEI</th><th>Comparison State</th><th>Explanation &amp; Caveats</th>\
             </tr></thead><tbody>",
        );
        out.push_str(&render_role_comparison_row(
            "Direct accounting parent",
            &cmp.direct,
        ));
        out.push_str(&render_role_comparison_row(
            "Ultimate accounting parent",
            &cmp.ultimate,
        ));
        out.push_str("</tbody></table></div>\n");
        out.push_str(&format!(
            "<p class=\"muted\">{} {}</p>\n",
            html_escape(&cmp.ordering_note),
            html_escape(&cmp.policy_note),
        ));
    }

    // Direct & Ultimate parents strictly separated.
    out.push_str(&render_parent_role_block(
        "Direct Accounting Parent (Current Snapshot)",
        &v.direct_parents,
        crate::sources::gleif_l2::EXC_CAT_DIRECT,
        v,
    ));
    out.push_str(&render_parent_role_block(
        "Ultimate Accounting Parent (Current Snapshot)",
        &v.ultimate_parents,
        crate::sources::gleif_l2::EXC_CAT_ULTIMATE,
        v,
    ));

    // Reported children (strictly preserving child -> parent direction).
    if !v.reported_children.is_empty() {
        out.push_str(&format!(
            "<h3>Reported Children ({} where this entity is listed as accounting parent)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Child LEI</th><th>Consolidation Role</th><th>Status &amp; Freshness</th><th>Reported Dates</th>\
             </tr></thead><tbody>",
            v.reported_children.len()
        ));
        for r in v.reported_children.iter().take(MAX_HTML_CHILDREN) {
            let freshness = r
                .freshness
                .as_deref()
                .map(|fr| {
                    format!(
                        " <span class=\"badge badge-warn\">{}</span>",
                        html_escape(&fr.to_ascii_uppercase())
                    )
                })
                .unwrap_or_default();
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code>{freshness}</td><td>{}</td></tr>",
                html_escape(&r.child_lei),
                html_escape(&r.relationship_type),
                html_escape(&r.relationship_status),
                format_gleif_dates_html(r),
            ));
        }
        out.push_str("</tbody></table></div>\n");
        if v.reported_children.len() > MAX_HTML_CHILDREN {
            out.push_str(&format!(
                "<p class=\"muted\">Showing first {} of {} reported children for bounded report size.</p>\n",
                MAX_HTML_CHILDREN,
                v.reported_children.len()
            ));
        }
    }

    // Reporting exceptions strictly scoped to this LEI.
    if !v.exceptions.is_empty() {
        out.push_str(
            "<h3>Reporting Exceptions (Scoped to This Entity)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Exception Category</th><th>Exception Reason</th><th>Meaning</th>\
             </tr></thead><tbody>",
        );
        for ex in &v.exceptions {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td>\
                 <td class=\"muted\">Explains non-reporting in GLEIF Level 2; does not establish beneficial ownership or independence.</td></tr>",
                html_escape(&ex.exception_category),
                html_escape(&ex.exception_reason),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    // Historical / inactive relationships scoped to this LEI.
    if !v.historical_relationships.is_empty() {
        out.push_str(
            "<h3>Historical / Inactive Relationships (Scoped to This Entity)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Direction (Child &rarr; Parent)</th><th>Role</th><th>Status</th><th>Reported Dates</th>\
             </tr></thead><tbody>",
        );
        for r in v.historical_relationships.iter().take(MAX_HTML_CHILDREN) {
            out.push_str(&format!(
                "<tr><td><code>{}</code> &rarr; <code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&r.child_lei),
                html_escape(&r.parent_lei),
                html_escape(&r.relationship_type),
                html_escape(&r.relationship_status),
                format_gleif_dates_html(r),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    // Disputed relationships scoped to this LEI.
    if !v.disputed_relationships.is_empty() {
        out.push_str(
            "<div class=\"callout callout-err\"><strong>Disputed / review-required relationships detected:</strong> Conflicting, cyclic, or contradictory records touching this LEI were quarantined from confirmed parents.</div>\n\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Direction (Child &rarr; Parent)</th><th>Role</th><th>Status</th><th>Review Reasons</th>\
             </tr></thead><tbody>",
        );
        for r in v.disputed_relationships.iter().take(MAX_HTML_CHILDREN) {
            out.push_str(&format!(
                "<tr><td><code>{}</code> &rarr; <code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                html_escape(&r.child_lei),
                html_escape(&r.parent_lei),
                html_escape(&r.relationship_type),
                html_escape(&r.relationship_status),
                html_escape(&r.review_reasons.join(", ")),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    // Excluded records scoped to this LEI.
    if !v.excluded_relationships.is_empty() {
        out.push_str(
            "<h3>Excluded Records (Scoped to This Entity)</h3>\
             <div class=\"table-wrap\"><table><thead><tr>\
             <th>Row</th><th>Category</th><th>Reason Code</th><th>Detail</th>\
             </tr></thead><tbody>",
        );
        for ex in v.excluded_relationships.iter().take(MAX_HTML_DIAGNOSTICS) {
            let row_s = ex
                .row_number
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string());
            out.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&row_s),
                html_escape(&ex.category),
                html_escape(&ex.reason_code),
                html_escape(&ex.message),
            ));
        }
        out.push_str("</tbody></table></div>\n");
    }

    out.push_str("</section>\n");
    out
}

/// Render a standalone, print-ready, offline HTML company report with explicit run completion context
/// and optional separately supplied local financial / corporate-group evidence.
#[allow(clippy::too_many_arguments)]
pub fn render_company_report_html_with_context(
    run_id: &str,
    row_index: u64,
    row_id: &str,
    row_key: &str,
    row_status: &str,
    record: Option<&IntelRecord>,
    deferred: Option<&DeferredDiagnostics>,
    synthetic_or_replay: bool,
    source_label: &str,
    run_ctx: &ReportRunContext,
    supplements: Option<&ReportSupplementsData>,
) -> String {
    let is_done = row_status == "done" && record.is_some();
    let is_synth = synthetic_or_replay
        || record.is_some_and(|r| r.synthetic_demo)
        || deferred.is_some_and(|d| d.synthetic_demo);

    let (title, title_kind_chip, title_note, state_badge, badge_class, retrieval_label, is_manual) =
        if let Some(rec) = record.filter(|_| is_done) {
            let accepted = rec.identity_state.is_accepted();
            let manual = rec.identity_state == crate::model::IdentityState::UserSelected;
            let (display_title, kind_chip, kind_note) = if accepted {
                if let Some(ln) = rec
                    .fields
                    .get("legal_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    (ln, None, None)
                } else if let Some(fn_name) = rec
                    .fields
                    .get("filer_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    (
                        fn_name,
                        Some("SEC filer name"),
                        Some(
                            "Displayed from accepted SEC EDGAR filer_name (not renamed as a verified registry legal name).",
                        ),
                    )
                } else {
                    (
                        "Accepted company (legal name unavailable)".to_string(),
                        None,
                        None,
                    )
                }
            } else {
                (
                    format!(
                        "Identity withheld — {}",
                        rec.input
                            .name
                            .as_deref()
                            .or(rec.input.domain.as_deref())
                            .or(rec.input.lei.as_deref())
                            .or(rec.input.cik.as_deref())
                            .or(rec.input.number.as_deref())
                            .unwrap_or(row_id)
                    ),
                    None,
                    None,
                )
            };
            let (lbl, cls) = match rec.identity_state {
                crate::model::IdentityState::Verified => ("VERIFIED", "badge-ok"),
                crate::model::IdentityState::UserSelected => ("USER SELECTED", "badge-ok"),
                crate::model::IdentityState::Review => ("NEEDS REVIEW", "badge-warn"),
                crate::model::IdentityState::Conflict => ("CONFLICT", "badge-err"),
                crate::model::IdentityState::Unresolved => ("UNRESOLVED", "badge-muted"),
            };
            (
                display_title,
                kind_chip,
                kind_note,
                lbl.to_string(),
                cls,
                rec.retrieval_state.as_str().to_string(),
                manual,
            )
        } else if row_status == "deferred" {
            (
                "Paused row — identity not completed".to_string(),
                None,
                None,
                "PAUSED / DEFERRED".to_string(),
                "badge-warn",
                "deferred".to_string(),
                false,
            )
        } else {
            (
                "Pending row — not yet processed".to_string(),
                None,
                None,
                "PAUSED / PENDING".to_string(),
                "badge-warn",
                "deferred".to_string(),
                false,
            )
        };

    let mut body = String::new();

    if is_synth {
        body.push_str(
            "<div class=\"banner banner-synth\" role=\"status\"><strong>SYNTHETIC / REPLAY / SAMPLE DATA</strong> — Generated from local fixture inputs, not live production registry data.</div>\n",
        );
    }
    let counts_text = format_run_counts(run_ctx);
    if !is_done {
        let counts_suffix = counts_text
            .as_deref()
            .map(|c| format!(" ({}.)", html_escape(c)))
            .unwrap_or_default();
        body.push_str(&format!(
            "<div class=\"banner banner-paused\" role=\"status\"><strong>PAUSED / INCOMPLETE SNAPSHOT</strong> — No legal entity claims or business totals are asserted for this row until the originating SQLite run resumes and completes.{counts_suffix}</div>\n"
        ));
    } else if !run_ctx.run_complete {
        let counts_suffix = counts_text
            .as_deref()
            .map(|c| format!(" Verified run counts: <strong>{}</strong>.", html_escape(c)))
            .unwrap_or_default();
        body.push_str(&format!(
            "<div class=\"banner banner-paused\" role=\"status\"><strong>PAUSED RUN — INCOMPLETE SNAPSHOT</strong> — This selected row is complete, but the overall run is paused and other rows remain unfinished. Do not assume other rows in this snapshot have completed.{counts_suffix}</div>\n"
        ));
    }

    let manual_chip = if is_manual {
        " <span class=\"meta-chip meta-chip-manual\">Manually selected</span>"
    } else {
        ""
    };
    let title_chip_html = title_kind_chip
        .map(|lbl| {
            format!(
                " <span class=\"meta-chip meta-chip-sec\">{}</span>",
                html_escape(lbl)
            )
        })
        .unwrap_or_default();
    let title_note_html = title_note
        .map(|n| format!("<p class=\"muted\">{}</p>\n", html_escape(n)))
        .unwrap_or_default();

    body.push_str(&format!(
        "<header class=\"hero\">\n\
         <div class=\"hero-top\">\n\
           <span class=\"badge {badge_class}\">{}</span>{manual_chip}{title_chip_html}\n\
           <span class=\"meta-chip\">Retrieval: {}</span>\n\
           <span class=\"meta-chip\">Row #{}</span>\n\
         </div>\n\
         <h1>{}</h1>\n\
         {title_note_html}\
         <p class=\"subtitle\">Run <code>{}</code> · Row ID <code>{}</code> · Source: {}</p>\n\
         </header>\n",
        html_escape(&state_badge),
        html_escape(&retrieval_label),
        row_index,
        html_escape(&title),
        html_escape(run_id),
        html_escape(row_id),
        html_escape(source_label),
    ));

    if let Some(rec) = record.filter(|_| is_done) {
        let accepted = rec.identity_state.is_accepted();
        body.push_str(&format!(
            "<section class=\"card\"><h2>Summary &amp; Decision</h2>\
             <p>{}</p>\
             <p class=\"muted\">Acceptance rule: <code>{}</code> · Candidate fingerprint: <code>{}</code></p>",
            html_escape(&rec.summary),
            html_escape(&rec.acceptance_rule),
            html_escape(&rec.candidate_set_fingerprint),
        ));
        if let Some(note) = &rec.review_note {
            body.push_str(&format!(
                "<p><strong>Reviewer note:</strong> {}</p>",
                html_escape(note)
            ));
        }
        if let Some(miss) = &rec.missing_information {
            body.push_str(&format!(
                "<div class=\"callout\"><strong>Missing / Next step:</strong> {}</div>",
                html_escape(miss)
            ));
        }
        if !rec.withheld_fields.is_empty() {
            body.push_str(&format!(
                "<p class=\"muted\">Withheld fields: {}</p>",
                html_escape(&rec.withheld_fields.join(", "))
            ));
        }
        body.push_str("</section>\n");

        // Accepted key facts & provenance table.
        if accepted && !rec.fields.is_empty() {
            body.push_str(
                "<section class=\"card\"><h2>Accepted Evidence &amp; Provenance</h2>\
                 <div class=\"table-wrap\"><table><thead><tr>\
                 <th>Field</th><th>Value</th><th>Source</th><th>Reference</th><th>Observed</th><th>Mode / Freshness</th>\
                 </tr></thead><tbody>",
            );
            for (k, ev) in &rec.fields {
                let val_str = if k == "open_postings" && ev.value.as_u64() == Some(0) {
                    "0 observed (complete owned board)".to_string()
                } else {
                    val_to_plain(&ev.value)
                };
                let eff = ev
                    .effective_date
                    .as_deref()
                    .map(|d| {
                        let short = d.get(..10).unwrap_or(d);
                        format!(
                            "<br><span class=\"muted\" title=\"{}\">eff: {}</span>",
                            html_escape(d),
                            html_escape(short)
                        )
                    })
                    .unwrap_or_default();
                let obs_iso = ev.observed_at.to_rfc3339();
                let obs_short = obs_iso.get(..10).unwrap_or(&obs_iso);
                let ref_html = if let Some(u) = safe_http_url(&ev.record_ref) {
                    let esc = html_escape(u);
                    let label = if u.chars().count() > 42 {
                        let short: String = u.chars().take(40).collect();
                        format!("{}…", html_escape(&short))
                    } else {
                        esc.clone()
                    };
                    format!(
                        "<a href=\"{esc}\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"{esc}\">{label}</a>"
                    )
                } else {
                    html_escape(&ev.record_ref)
                };
                body.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{ref_html}</td><td><span title=\"{}\">{}</span>{eff}</td><td>{:?}<br><span class=\"muted\">{:?}</span></td></tr>",
                    html_escape(k),
                    html_escape(&val_str),
                    html_escape(&ev.source_name),
                    html_escape(&obs_iso),
                    html_escape(obs_short),
                    ev.retrieval_mode,
                    ev.freshness,
                ));
            }
            body.push_str("</tbody></table></div></section>\n");
        } else if !accepted {
            body.push_str(
                "<section class=\"card\"><h2>Accepted Facts</h2><p class=\"muted\">No legal facts are displayed because this row's identity is not accepted (review, conflict, or unresolved).</p></section>\n",
            );
        }

        // Separately supplied local evidence sections (ONLY for completed accepted rows when explicitly requested).
        if accepted {
            if let Some(supp) = supplements {
                if let Some(ref fin) = supp.financials {
                    body.push_str(&render_financial_supplement_html(fin));
                }
                if let Some(ref grp) = supp.groups {
                    body.push_str(&render_group_supplement_html(grp));
                }
            }
        }

        // Conflicts.
        if !rec.conflicts.is_empty() {
            body.push_str(
                "<section class=\"card card-alert\"><h2>Conflicts Detected</h2>\
                 <div class=\"table-wrap\"><table><thead><tr>\
                 <th>Field</th><th>Left Source / Value</th><th>Right Source / Value</th><th>Reason</th>\
                 </tr></thead><tbody>",
            );
            for cf in &rec.conflicts {
                body.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><strong>{}</strong>: {}</td><td><strong>{}</strong>: {}</td><td>{}</td></tr>",
                    html_escape(&cf.field),
                    html_escape(&cf.left_source),
                    html_escape(&cf.left_value),
                    html_escape(&cf.right_source),
                    html_escape(&cf.right_value),
                    html_escape(&cf.reason),
                ));
            }
            body.push_str("</tbody></table></div></section>\n");
        }

        // Competing field claims.
        if !rec.competing_fields.is_empty() {
            body.push_str("<section class=\"card\"><h2>Competing Claims</h2><ul>");
            for (field, evs) in &rec.competing_fields {
                for ev in evs {
                    body.push_str(&format!(
                        "<li><code>{}</code>: {} <span class=\"muted\">({} · {})</span></li>",
                        html_escape(field),
                        html_escape(&val_to_plain(&ev.value)),
                        html_escape(&ev.source_name),
                        render_link_or_text(&ev.record_ref),
                    ));
                }
            }
            body.push_str("</ul></section>\n");
        }

        // Candidates & score reasoning.
        if !rec.candidates.is_empty() {
            body.push_str(
                "<section class=\"card\"><h2>Candidates &amp; Confidence Reasons</h2>\
                 <div class=\"table-wrap\"><table><thead><tr>\
                 <th>Score</th><th>Name</th><th>Scoped ID</th><th>Source</th><th>Details</th>\
                 </tr></thead><tbody>",
            );
            for c in &rec.candidates {
                let selected_mark =
                    if rec.selected_candidate_id.as_deref() == Some(c.candidate_id.as_str()) {
                        " <span class=\"badge badge-ok\">SELECTED</span>"
                    } else {
                        ""
                    };
                let mut details = Vec::new();
                for contrib in &c.contributions {
                    let sign = if contrib.points >= 0 { "+" } else { "" };
                    details.push(format!(
                        "{sign}{} {} — {}",
                        contrib.points,
                        html_escape(&contrib.rule),
                        html_escape(&contrib.reason)
                    ));
                }
                for dq in &c.disqualifiers {
                    details.push(format!(
                        "<span class=\"err-text\">CONFLICT: {}</span>",
                        html_escape(dq)
                    ));
                }
                body.push_str(&format!(
                    "<tr><td><strong>{}/100</strong></td><td>{}{selected_mark}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    c.score,
                    html_escape(&c.display_name),
                    html_escape(&candidate_scope_label(c)),
                    html_escape(&c.source_name),
                    details.join("<br>"),
                ));
            }
            body.push_str("</tbody></table></div></section>\n");
        }

        // Website observations (strictly separate from legal identity).
        if let Some(obs) = &rec.website {
            body.push_str(
                "<section class=\"card\"><h2>Website Observations</h2>\
                 <p class=\"muted\">Unverified observations attached to the website itself — distinct from legal entity identity.</p>",
            );
            if let Some(t) = &obs.title {
                body.push_str(&format!(
                    "<p><strong>Title:</strong> {}</p>",
                    html_escape(t)
                ));
            }
            if let Some(u) = &obs.final_url {
                body.push_str(&format!(
                    "<p><strong>Final URL:</strong> {}</p>",
                    render_link_or_text(u)
                ));
            }
            if obs.is_shared_platform {
                body.push_str("<p class=\"muted\">Note: shared platform host; cannot uniquely identify one tenant.</p>");
            }
            if !obs.stated_operators.is_empty() {
                body.push_str("<h3>Stated Site Operators</h3><ul>");
                for op in &obs.stated_operators {
                    body.push_str(&format!(
                        "<li>{} <span class=\"muted\">({} · {})</span></li>",
                        html_escape(&op.entity_name),
                        render_link_or_text(&op.source_url),
                        html_escape(&op.block_ref),
                    ));
                }
                body.push_str("</ul>");
            }
            if !obs.extracted_legal_ids.is_empty() {
                body.push_str(
                    "<h3>Extracted Legal Notice IDs</h3><div class=\"table-wrap\"><table><thead><tr>\
                     <th>Identifier</th><th>Role / Reason</th><th>Source Block</th>\
                     </tr></thead><tbody>",
                );
                for id in &obs.extracted_legal_ids {
                    body.push_str(&format!(
                        "<tr><td><code>{}:{}</code></td><td>{} / {}</td><td>{} · {}</td></tr>",
                        html_escape(&id.registry),
                        html_escape(&id.number),
                        html_escape(id.relation.as_str()),
                        html_escape(id.reason_code.as_deref().unwrap_or("legacy")),
                        render_link_or_text(&id.source_url),
                        html_escape(id.block_ref.as_deref().unwrap_or("-")),
                    ));
                }
                body.push_str("</tbody></table></div>");
            }
            if !obs.rejected_notes.is_empty() {
                body.push_str("<h3>Excluded / Rejected Notices</h3><ul>");
                for n in &obs.rejected_notes {
                    body.push_str(&format!("<li>{}</li>", html_escape(n)));
                }
                body.push_str("</ul>");
            }
            if !obs.tech_observations.is_empty() {
                body.push_str(
                    "<h3>Passive Technology Observations</h3>\
                     <p class=\"muted\">Structural HTML signals only — adds zero extra requests and does not prove legal identity or company-wide adoption.</p>\
                     <div class=\"table-wrap\"><table><thead><tr>\
                     <th>Technology</th><th>Category</th><th>Rule</th><th>Host</th><th>Excerpt</th>\
                     </tr></thead><tbody>",
                );
                for t in &obs.tech_observations {
                    body.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                        html_escape(&t.technology),
                        html_escape(&t.category),
                        html_escape(&t.rule_id),
                        html_escape(&t.observed_host),
                        html_escape(&t.evidence_excerpt),
                    ));
                }
                body.push_str("</tbody></table></div>");
            }
            body.push_str("</section>\n");
        }

        // Job boards.
        if !rec.job_boards.is_empty() {
            body.push_str(
                "<section class=\"card\"><h2>Observed Job Boards</h2>\
                 <div class=\"table-wrap\"><table><thead><tr>\
                 <th>Board</th><th>Outcome</th><th>Ownership</th><th>Observed At</th>\
                 </tr></thead><tbody>",
            );
            for jb in &rec.job_boards {
                let outcome = match jb.outcome {
                    JobBoardOutcome::ZeroObserved => {
                        "0 observed listings (complete query)".to_string()
                    }
                    JobBoardOutcome::ListingsObserved => {
                        format!("{} observed listing(s)", jb.observed_count.unwrap_or(0))
                    }
                    JobBoardOutcome::LowerBound => {
                        format!(
                            ">={} observed listing(s) (partial)",
                            jb.observed_count.unwrap_or(0)
                        )
                    }
                    JobBoardOutcome::NotFound => "Not found (404/410)".to_string(),
                    JobBoardOutcome::Unavailable => format!(
                        "Unavailable ({})",
                        jb.partial_reason.as_deref().unwrap_or("error")
                    ),
                    JobBoardOutcome::NoBoardLinked => "No board linked".to_string(),
                };
                let own = if jb.ownership_verified {
                    "Verified owned"
                } else {
                    "Unverified / withheld"
                };
                body.push_str(&format!(
                    "<tr><td><code>{}:{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(jb.provider.as_str()),
                    html_escape(&jb.board_token),
                    html_escape(&outcome),
                    html_escape(own),
                    html_escape(&jb.observed_at.to_rfc3339()),
                ));
            }
            body.push_str("</tbody></table></div></section>\n");
        }

        // Attributed local timeline (only from evidence already stored in this accepted record).
        if accepted {
            let tl = crate::jobs_history::extract_record_timeline_with_origin(
                rec,
                if is_synth { Some(true) } else { None },
                None,
                None,
            );
            let events = tl.events;
            let tl_note = tl.note;
            let tl_synth = tl.synthetic_demo;
            let tl_tags = tl.origin_tags;
            let tl_limited = tl.limited_coverage;
            if !events.is_empty() {
                let origin_banner = if tl_synth {
                    format!(
                        "<p class=\"callout\"><strong>Synthetic/demo origin:</strong> {} — not verified live production history.</p>",
                        html_escape(&tl_tags.join(", "))
                    )
                } else {
                    String::new()
                };
                let cov_badge = if tl_limited {
                    " <span class=\"badge\">Limited coverage (latest filing only)</span>"
                } else {
                    ""
                };
                body.push_str(&format!(
                    "<section class=\"card\"><h2>Attributed Event Timeline{cov_badge}</h2>\
                     {origin_banner}<p class=\"muted\">{}</p>\
                     <div class=\"table-wrap\"><table><thead><tr>\
                     <th>Date</th><th>Kind</th><th>Publisher</th><th>Origin</th><th>Headline</th><th>Reference</th>\
                     </tr></thead><tbody>",
                    html_escape(&tl_note),
                ));
                for ev in &events {
                    let ev_origin = if ev.synthetic_demo {
                        if ev.origin_tags.is_empty() {
                            "synthetic_demo".to_string()
                        } else {
                            format!("synthetic: {}", ev.origin_tags.join(", "))
                        }
                    } else {
                        "local_evidence".to_string()
                    };
                    body.push_str(&format!(
                        "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        html_escape(&ev.event_date),
                        html_escape(&ev.event_kind),
                        html_escape(&ev.publisher),
                        html_escape(&ev_origin),
                        html_escape(&ev.headline),
                        render_link_or_text(&ev.reference_url),
                    ));
                }
                body.push_str("</tbody></table></div></section>\n");
            }
        }

        // Sources & diagnostics.
        if !rec.sources.is_empty() || !rec.stale_warnings.is_empty() {
            body.push_str("<section class=\"card\"><h2>Source Checks &amp; Freshness</h2>");
            for sw in &rec.stale_warnings {
                body.push_str(&format!(
                    "<p class=\"callout\">Stale notice: {}</p>",
                    html_escape(sw)
                ));
            }
            if !rec.sources.is_empty() {
                body.push_str(
                    "<div class=\"table-wrap\"><table><thead><tr>\
                     <th>Source</th><th>Status</th><th>Detail</th>\
                     </tr></thead><tbody>",
                );
                for s in &rec.sources {
                    body.push_str(&format!(
                        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                        html_escape(&s.source_name),
                        html_escape(&s.status),
                        html_escape(&s.detail),
                    ));
                }
                body.push_str("</tbody></table></div>");
            }
            body.push_str("</section>\n");
        }
    } else {
        // Unfinished (deferred / pending) safe section.
        let pause_msg = deferred
            .and_then(|d| d.pause_reason.as_deref())
            .unwrap_or("Run paused before this row completed.");
        let next = deferred
            .map(|d| d.next_step.as_str())
            .unwrap_or("Resume the originating SQLite run to process this row.");
        body.push_str(&format!(
            "<section class=\"card\"><h2>Why This Row Is Incomplete</h2>\
             <p><strong>Status:</strong> <code>{}</code></p>\
             <p><strong>Pause reason:</strong> {}</p>\
             <div class=\"callout\"><strong>Next step:</strong> {}</div>\
             <p class=\"muted\">Provisional legal names, identifiers, and candidate lists are withheld while paused.</p>",
            html_escape(row_status),
            html_escape(pause_msg),
            html_escape(next),
        ));
        if let Some(wt) = deferred.and_then(|d| {
            d.website_title_evidence
                .as_ref()
                .filter(|ev| ev.subject_kind == crate::model::SubjectKind::Website)
                .map(|ev| val_to_plain(&ev.value))
                .or_else(|| d.website_title.clone())
        }) {
            body.push_str(&format!(
                "<p><strong>Completed website title observation</strong> <span class=\"muted\">(website only, not legal identity)</span>: {}</p>",
                html_escape(&wt),
            ));
        }
        body.push_str("</section>\n");
    }

    format!(
        "<!doctype html>\n\
         <html lang=\"en\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n\
         <title>Company Intel Report — {}</title>\n\
         <style>\n\
         :root{{--bg:#f6f7f9;--card:#fff;--ink:#141b24;--muted:#526071;--line:#dce2ea;--ok:#156f3d;--ok-bg:#e7f6ed;--warn:#8a4f00;--warn-bg:#fff4e2;--err:#9e1c24;--err-bg:#fdebec;--code:#eef2f6;}}\n\
         *{{box-sizing:border-box;}}\n\
         body{{margin:0;padding:24px 16px 48px;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}}\n\
         .wrap{{max-width:1040px;margin:0 auto;}}\n\
         .banner{{padding:12px 16px;border-radius:10px;margin-bottom:14px;border:1px solid;}}\n\
         .banner-synth{{background:#eef4ff;border-color:#9cbdf7;color:#143e84;}}\n\
         .banner-paused{{background:var(--warn-bg);border-color:#f0c377;color:var(--warn);}}\n\
         .hero,.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin-bottom:16px;box-shadow:0 1px 2px rgba(0,0,0,.03);}}\n\
         .card-alert{{border-color:#ebb5ba;}}\n\
         .hero-top{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px;}}\n\
         .section-head{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;}}\n\
         .section-head h2{{margin:0;}}\n\
         h1{{font-size:1.55rem;margin:4px 0 6px;word-break:break-word;}}\n\
         h2{{font-size:1.1rem;margin:0 0 10px;}}\n\
         h3{{font-size:0.96rem;margin:14px 0 6px;}}\n\
         .subtitle,.muted{{color:var(--muted);font-size:0.92rem;overflow-wrap:anywhere;}}\n\
         .badge{{display:inline-block;padding:3px 9px;border-radius:999px;font-size:0.78rem;font-weight:700;letter-spacing:.03em;max-width:100%;}}\n\
         .badge-ok{{background:var(--ok-bg);color:var(--ok);}}\n\
         .badge-warn{{background:var(--warn-bg);color:var(--warn);}}\n\
         .badge-err{{background:var(--err-bg);color:var(--err);}}\n\
         .badge-info{{background:#eef4ff;color:#143e84;}}\n\
         .badge-muted{{background:var(--code);color:var(--muted);}}\n\
         .meta-chip{{font-size:0.8rem;color:var(--muted);background:var(--code);padding:2px 8px;border-radius:999px;}}\n\
         .meta-chip-sec{{background:#eef4ff;color:#143e84;font-weight:600;}}\n\
         .meta-chip-manual{{background:var(--warn-bg);color:var(--warn);font-weight:600;}}\n\
         .suppl-meta{{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-bottom:10px;font-size:0.86rem;overflow-wrap:anywhere;}}\n\
         .callout{{background:var(--warn-bg);border-left:4px solid #d9822b;padding:10px 12px;border-radius:6px;margin:10px 0;overflow-wrap:anywhere;}}\n\
         .callout-err{{background:var(--err-bg);border-left-color:var(--err);color:var(--err);}}\n\
         .err-text{{color:var(--err);font-weight:600;}}\n\
         code{{background:var(--code);padding:1px 5px;border-radius:4px;font-size:0.86em;overflow-wrap:anywhere;word-break:break-word;}}\n\
         td{{overflow-wrap:break-word;}}\n\
         td:first-child code,.nowrap,.nowrap code{{white-space:nowrap;overflow-wrap:normal;word-break:normal;}}\n\
         .num-cell{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}}\n\
         .yoy-cell{{text-align:right;font-variant-numeric:tabular-nums;}}\n\
         a{{color:#175cd3;text-decoration:underline;overflow-wrap:anywhere;}}\n\
         a:focus-visible{{outline:2px solid #175cd3;outline-offset:2px;}}\n\
         .table-wrap{{overflow-x:auto;max-width:100%;-webkit-overflow-scrolling:touch;}}\n\
         table{{width:100%;border-collapse:collapse;font-size:0.88rem;}}\n\
         th,td{{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line);}}\n\
         th{{background:#fafbfc;font-weight:600;white-space:nowrap;}}\n\
         footer{{color:var(--muted);font-size:0.82rem;border-top:1px solid var(--line);padding-top:12px;margin-top:24px;overflow-wrap:anywhere;}}\n\
         @media (max-width:600px){{body{{padding:12px 10px 32px;}}.hero,.card{{padding:14px 12px;}}h1{{font-size:1.3rem;}}th,td{{padding:6px 8px;}}}}\n\
         @media print{{body{{background:#fff;padding:0;font-size:12px;}}.wrap{{max-width:100%;}}.hero,.card{{box-shadow:none;break-inside:avoid;border-color:#bbb;padding:12px 14px;}}.table-wrap{{overflow:visible;}}table{{width:100%;table-layout:fixed;font-size:10.5px;}}th,td{{white-space:normal;overflow-wrap:anywhere;word-break:break-word;padding:4px 5px;}}td:first-child code,.num-cell{{white-space:normal;overflow-wrap:anywhere;word-break:break-word;}}a{{color:#000;}}}}\n\
         </style>\n</head>\n<body>\n<main class=\"wrap\">\n\
         {body}\
         <footer>\
         Canonical key: <code>{}</code> · Generated offline by Company Intel (no remote assets or scripts).<br>\
         Bundle integrity verifies internal hash and projection consistency only; it does not independently authenticate external source truth.\
         </footer>\n</main>\n</body>\n</html>\n",
        html_escape(&title),
        html_escape(row_key),
    )
}

fn safe_basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "file".to_string())
}

fn validate_supplements_request(req: &ReportSupplementsRequest<'_>) -> Result<()> {
    if req.exceptions.is_some() && req.relationships.is_none() {
        return Err(IntelError::InvalidInput(
            "--exceptions requires --relationships".to_string(),
        ));
    }
    if req.compare_relationships.is_some() && req.relationships.is_none() {
        return Err(IntelError::InvalidInput(
            "--compare-relationships requires --relationships".to_string(),
        ));
    }
    if req.compare_exceptions.is_some()
        && (req.relationships.is_none() || req.compare_relationships.is_none())
    {
        return Err(IntelError::InvalidInput(
            "--compare-exceptions requires both --relationships and --compare-relationships"
                .to_string(),
        ));
    }
    Ok(())
}

fn check_output_does_not_alias_inputs(output_html: &Path, inputs: &[&Path]) -> Result<()> {
    let out_parent_raw = output_html.parent().unwrap_or_else(|| Path::new("."));
    let out_parent = if out_parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        out_parent_raw
    };
    let Some(out_fname) = output_html.file_name() else {
        return Err(IntelError::InvalidInput(format!(
            "invalid report output path '{}'",
            output_html.display()
        )));
    };
    let out_canon: Option<PathBuf> = std::fs::canonicalize(out_parent)
        .ok()
        .map(|p| p.join(out_fname));
    for inp in inputs {
        if *inp == output_html {
            return Err(IntelError::InvalidInput(format!(
                "report output path '{}' aliases an input file; refusing",
                output_html.display()
            )));
        }
        if let (Some(oc), Ok(ic)) = (&out_canon, std::fs::canonicalize(inp)) {
            if *oc == ic {
                return Err(IntelError::InvalidInput(format!(
                    "report output path '{}' aliases input file '{}'; refusing",
                    output_html.display(),
                    inp.display()
                )));
            }
        }
    }
    Ok(())
}

fn read_bounded_file_with_sha256(
    path: &Path,
    role: &str,
    max_bytes: u64,
) -> Result<(Vec<u8>, String, u64)> {
    let meta = std::fs::metadata(path).map_err(|e| {
        IntelError::InvalidInput(format!("unreadable {role} file '{}': {e}", path.display()))
    })?;
    if meta.is_dir() {
        return Err(IntelError::InvalidInput(format!(
            "unreadable {role} file '{}': expected a regular file, got a directory",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: meta.len(),
            limit_bytes: max_bytes,
            reason: format!("{role} file exceeds bounded read limit ({max_bytes} bytes)"),
        });
    }
    let mut f = File::open(path).map_err(|e| {
        IntelError::InvalidInput(format!("unreadable {role} file '{}': {e}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut out = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: total,
                limit_bytes: max_bytes,
                reason: format!("{role} file exceeded bounded read limit ({max_bytes} bytes)"),
            });
        }
        hasher.update(&buf[..n]);
        out.extend_from_slice(&buf[..n]);
    }
    Ok((out, hex::encode(hasher.finalize()), total))
}

fn extract_verified_single_cik_and_lei(
    rec: &IntelRecord,
    need_cik: bool,
    need_lei: bool,
) -> Result<(Option<String>, Option<String>)> {
    if !rec.identity_state.is_accepted() {
        return Err(IntelError::InvalidInput(format!(
            "cannot attach supplemental evidence to an unaccepted row (identity_state='{}')",
            rec.identity_state.as_str()
        )));
    }

    let accepted_ids = extract_accepted_ids(rec);

    // Check explicit field normalization and conflict absence on requested identifier scopes.
    if need_cik {
        if rec.withheld_fields.iter().any(|w| w == "cik") {
            return Err(IntelError::InvalidInput(
                "selected record has a withheld CIK; refusing to attach --companyfacts".to_string(),
            ));
        }
        if rec.conflicts.iter().any(|c| c.field == "cik") {
            return Err(IntelError::InvalidInput(
                "selected record has a CIK conflict; refusing to attach --companyfacts".to_string(),
            ));
        }
        if let Some(ev) = rec.fields.get("cik") {
            if ev.value.as_str().and_then(normalize_cik).is_none() {
                return Err(IntelError::InvalidInput(
                    "selected record has an invalid accepted CIK field".to_string(),
                ));
            }
        }
        if let Some(comp) = rec.competing_fields.get("cik") {
            let mut cset: BTreeSet<String> = accepted_ids.ciks.clone();
            for ev in comp {
                if let Some(c) = ev.value.as_str().and_then(normalize_cik) {
                    cset.insert(c);
                }
            }
            if cset.len() > 1 {
                return Err(IntelError::InvalidInput(
                    "selected record has competing/contradictory CIKs; refusing to attach --companyfacts".to_string(),
                ));
            }
        }
        if accepted_ids.ciks.is_empty() {
            return Err(IntelError::InvalidInput(
                "selected accepted record has no supported CIK; cannot attach --companyfacts"
                    .to_string(),
            ));
        }
        if accepted_ids.ciks.len() > 1 {
            return Err(IntelError::InvalidInput(
                "selected accepted record has multiple contradictory CIKs; refusing to attach --companyfacts"
                    .to_string(),
            ));
        }
    }

    if need_lei {
        if rec.withheld_fields.iter().any(|w| w == "lei") {
            return Err(IntelError::InvalidInput(
                "selected record has a withheld LEI; refusing to attach --relationships"
                    .to_string(),
            ));
        }
        if rec.conflicts.iter().any(|c| c.field == "lei") {
            return Err(IntelError::InvalidInput(
                "selected record has an LEI conflict; refusing to attach --relationships"
                    .to_string(),
            ));
        }
        if let Some(ev) = rec.fields.get("lei") {
            if ev.value.as_str().and_then(normalize_lei).is_none() {
                return Err(IntelError::InvalidInput(
                    "selected record has an invalid accepted LEI field".to_string(),
                ));
            }
        }
        if let Some(comp) = rec.competing_fields.get("lei") {
            let mut lset: BTreeSet<String> = accepted_ids.leis.clone();
            for ev in comp {
                if let Some(l) = ev.value.as_str().and_then(normalize_lei) {
                    lset.insert(l);
                }
            }
            if lset.len() > 1 {
                return Err(IntelError::InvalidInput(
                    "selected record has competing/contradictory LEIs; refusing to attach --relationships".to_string(),
                ));
            }
        }
        if accepted_ids.leis.is_empty() {
            return Err(IntelError::InvalidInput(
                "selected accepted record has no supported LEI; cannot attach --relationships"
                    .to_string(),
            ));
        }
        if accepted_ids.leis.len() > 1 {
            return Err(IntelError::InvalidInput(
                "selected accepted record has multiple contradictory LEIs; refusing to attach --relationships"
                    .to_string(),
            ));
        }
    }

    let cik = if need_cik {
        accepted_ids.ciks.into_iter().next()
    } else {
        None
    };
    let lei = if need_lei {
        accepted_ids.leis.into_iter().next()
    } else {
        None
    };
    Ok((cik, lei))
}

/// Render a compact 1-page print-optimized sign-off HTML brief with source + date provenance
/// and a reviewer sign-off box (zero remote assets or scripts).
#[allow(clippy::too_many_arguments)]
pub fn render_company_brief_html_with_context(
    run_id: &str,
    row_index: u64,
    row_id: &str,
    row_key: &str,
    row_status: &str,
    record: Option<&IntelRecord>,
    deferred: Option<&DeferredDiagnostics>,
    synthetic_or_replay: bool,
    source_label: &str,
    run_ctx: &ReportRunContext,
    supplements: Option<&ReportSupplementsData>,
) -> String {
    let is_done = row_status == "done" && record.is_some();
    let is_synth = synthetic_or_replay
        || record.is_some_and(|r| r.synthetic_demo)
        || deferred.is_some_and(|d| d.synthetic_demo);

    let (title, title_tag, state_badge, badge_class, retrieval_label) =
        if let Some(rec) = record.filter(|_| is_done) {
            let accepted = rec.identity_state.is_accepted();
            let (display_title, tag) = if accepted {
                if let Some(ln) = rec
                    .fields
                    .get("legal_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    let t = if rec.identity_state == crate::model::IdentityState::UserSelected {
                        Some("Manually selected")
                    } else {
                        None
                    };
                    (ln, t)
                } else if let Some(fn_name) = rec
                    .fields
                    .get("filer_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    (fn_name, Some("SEC filer name"))
                } else {
                    (
                        "Accepted company (legal name unavailable)".to_string(),
                        None,
                    )
                }
            } else {
                (
                    format!(
                        "Identity withheld — {}",
                        rec.input
                            .name
                            .as_deref()
                            .or(rec.input.domain.as_deref())
                            .or(rec.input.lei.as_deref())
                            .or(rec.input.cik.as_deref())
                            .or(rec.input.number.as_deref())
                            .unwrap_or(row_id)
                    ),
                    None,
                )
            };
            let (lbl, cls) = match rec.identity_state {
                crate::model::IdentityState::Verified => ("VERIFIED", "badge-ok"),
                crate::model::IdentityState::UserSelected => ("USER SELECTED", "badge-ok"),
                crate::model::IdentityState::Review => ("NEEDS REVIEW", "badge-warn"),
                crate::model::IdentityState::Conflict => ("CONFLICT", "badge-err"),
                crate::model::IdentityState::Unresolved => ("UNRESOLVED", "badge-muted"),
            };
            (display_title, tag, lbl, cls, rec.retrieval_state.as_str())
        } else if row_status == "deferred" {
            (
                "Paused row — identity not completed".to_string(),
                None,
                "PAUSED / DEFERRED",
                "badge-warn",
                "deferred",
            )
        } else {
            (
                "Pending row — not yet processed".to_string(),
                None,
                "PAUSED / PENDING",
                "badge-warn",
                "deferred",
            )
        };

    let mut body = String::new();
    if is_synth {
        body.push_str(
            "<div class=\"banner banner-synth\" role=\"status\"><strong>SYNTHETIC / REPLAY / SAMPLE DATA</strong> — Generated from local fixture inputs, not live production registry data.</div>\n",
        );
    }
    let counts_text = format_run_counts(run_ctx);
    if !is_done {
        let suffix = counts_text
            .as_deref()
            .map(|c| format!(" ({}.)", html_escape(c)))
            .unwrap_or_default();
        body.push_str(&format!(
            "<div class=\"banner banner-paused\" role=\"status\"><strong>PAUSED / INCOMPLETE SNAPSHOT</strong> — No legal entity claims are asserted for this row until the originating run completes.{suffix}</div>\n"
        ));
    } else if !run_ctx.run_complete {
        let suffix = counts_text
            .as_deref()
            .map(|c| format!(" Verified counts: <strong>{}</strong>.", html_escape(c)))
            .unwrap_or_default();
        body.push_str(&format!(
            "<div class=\"banner banner-paused\" role=\"status\"><strong>PAUSED RUN — INCOMPLETE SNAPSHOT</strong> — Selected row is complete, but other rows remain unfinished.{suffix}</div>\n"
        ));
    }

    let tag_html = title_tag
        .map(|t| format!(" <span class=\"meta-chip\">{}</span>", html_escape(t)))
        .unwrap_or_default();
    body.push_str(&format!(
        "<header class=\"brief-head\">\
           <div class=\"brief-bar\">\
             <div><div class=\"kicker\">COMPANY DUE-DILIGENCE SIGN-OFF BRIEF</div><div class=\"sub-kicker\">Local offline deliverable · Source-backed facts &amp; dates</div></div>\
             <span class=\"badge {badge_class}\">{}</span>\
           </div>\
           <h1>{}{tag_html}</h1>\
           <div class=\"meta-line\">Run <code>{}</code> · Row #{} (<code>{}</code>) · Retrieval: {} · Source: {}</div>\
         </header>\n",
        html_escape(state_badge),
        html_escape(&title),
        html_escape(run_id),
        row_index,
        html_escape(row_id),
        html_escape(retrieval_label),
        html_escape(source_label),
    ));

    if let Some(rec) = record.filter(|_| is_done) {
        let accepted = rec.identity_state.is_accepted();
        if accepted {
            let get_v = |k: &str| -> String {
                rec.fields
                    .get(k)
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "—".to_string())
            };
            let jurisdiction = rec
                .fields
                .get("jurisdiction")
                .or_else(|| rec.fields.get("country"))
                .map(|e| val_to_plain(&e.value))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".to_string());
            let reg_id = rec
                .fields
                .get("registry_id")
                .or_else(|| rec.fields.get("company_number"))
                .map(|e| val_to_plain(&e.value))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".to_string());
            let latest_obs = rec
                .fields
                .values()
                .map(|e| e.observed_at)
                .max()
                .map(|d| d.to_rfc3339().chars().take(10).collect::<String>())
                .unwrap_or_else(|| "—".to_string());
            body.push_str(&format!(
                "<section class=\"kv-grid\">\
                   <div><span>Country / Jurisdiction</span><strong>{}</strong></div>\
                   <div><span>Company Status</span><strong>{}</strong></div>\
                   <div><span>LEI</span><code>{}</code></div>\
                   <div><span>SEC CIK</span><code>{}</code></div>\
                   <div><span>Registry ID</span><code>{}</code></div>\
                   <div><span>Latest Observed</span><strong>{}</strong></div>\
                 </section>\n",
                html_escape(&jurisdiction),
                html_escape(&get_v("company_status")),
                html_escape(&get_v("lei")),
                html_escape(&get_v("cik")),
                html_escape(&reg_id),
                html_escape(&latest_obs),
            ));
        }

        body.push_str(&format!(
            "<section class=\"sec\"><h2>Decision Summary</h2><p>{}</p>",
            html_escape(&rec.summary),
        ));
        if let Some(ref note) = rec.review_note {
            body.push_str(&format!(
                "<p><strong>Reviewer note:</strong> {}</p>",
                html_escape(note)
            ));
        }
        if let Some(ref miss) = rec.missing_information {
            body.push_str(&format!(
                "<div class=\"callout\"><strong>Missing / Next step:</strong> {}</div>",
                html_escape(miss)
            ));
        }
        body.push_str("</section>\n");

        if accepted && !rec.fields.is_empty() {
            body.push_str(
                "<section class=\"sec\"><h2>Verified Facts, Sources &amp; Dates</h2>\
                 <table><thead><tr><th>Field</th><th>Value</th><th>Source</th><th>Observed / Effective</th><th>Mode</th></tr></thead><tbody>",
            );
            for (k, ev) in &rec.fields {
                let val_str = if k == "open_postings" && ev.value.as_u64() == Some(0) {
                    "0 observed (complete owned board)".to_string()
                } else {
                    val_to_plain(&ev.value)
                };
                let obs_iso = ev.observed_at.to_rfc3339();
                let obs_short = obs_iso.get(..10).unwrap_or(&obs_iso);
                let eff_part = ev
                    .effective_date
                    .as_deref()
                    .map(|d| format!(" · eff {}", d.get(..10).unwrap_or(d)))
                    .unwrap_or_default();
                body.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td class=\"nowrap\">{}{}</td><td class=\"muted\">{:?} / {:?}</td></tr>",
                    html_escape(k),
                    html_escape(&val_str),
                    html_escape(&ev.source_name),
                    html_escape(obs_short),
                    html_escape(&eff_part),
                    ev.retrieval_mode,
                    ev.freshness,
                ));
            }
            body.push_str("</tbody></table></section>\n");
        } else if !accepted {
            body.push_str(
                "<section class=\"sec\"><h2>Verified Facts</h2><p class=\"muted\">Identity is not accepted; legal facts are intentionally withheld.</p></section>\n",
            );
        }

        if accepted {
            if let Some(supp) = supplements {
                if let Some(ref fin) = supp.financials {
                    body.push_str(&render_financial_supplement_html(fin));
                }
                if let Some(ref grp) = supp.groups {
                    body.push_str(&render_group_supplement_html(grp));
                }
            }
        }

        let has_flags = !rec.conflicts.is_empty()
            || !rec.withheld_fields.is_empty()
            || !rec.stale_warnings.is_empty();
        body.push_str("<section class=\"sec\"><h2>Alerts &amp; Conflicts</h2>");
        if !has_flags {
            body.push_str("<p class=\"ok-line\">No field conflicts, withheld fields, or stale-cache warnings detected.</p>");
        } else {
            for cf in &rec.conflicts {
                body.push_str(&format!(
                    "<div class=\"callout callout-err\"><strong>Conflict on <code>{}</code>:</strong> {} ({}) vs {} ({}) — {}</div>",
                    html_escape(&cf.field),
                    html_escape(&cf.left_value),
                    html_escape(&cf.left_source),
                    html_escape(&cf.right_value),
                    html_escape(&cf.right_source),
                    html_escape(&cf.reason),
                ));
            }
            if !rec.withheld_fields.is_empty() {
                body.push_str(&format!(
                    "<p class=\"muted\"><strong>Withheld fields:</strong> {}</p>",
                    html_escape(&rec.withheld_fields.join(", "))
                ));
            }
            for sw in &rec.stale_warnings {
                body.push_str(&format!(
                    "<div class=\"callout\"><strong>Stale notice:</strong> {}</div>",
                    html_escape(sw)
                ));
            }
        }
        body.push_str("</section>\n");
    } else {
        let pause_msg = deferred
            .and_then(|d| d.pause_reason.as_deref())
            .unwrap_or("Run paused before this row completed.");
        let next = deferred
            .map(|d| d.next_step.as_str())
            .unwrap_or("Resume the originating SQLite run to process this row.");
        body.push_str(&format!(
            "<section class=\"sec\"><h2>Incomplete Row</h2>\
             <div class=\"callout\"><strong>Pause reason:</strong> {} · <strong>Next step:</strong> {}</div>\
             <p class=\"muted\">Provisional legal names and identifiers are withheld while paused.</p></section>\n",
            html_escape(pause_msg),
            html_escape(next),
        ));
    }

    body.push_str(
        "<section class=\"signoff\">\
           <div class=\"signoff-title\">COMPLIANCE / PROCUREMENT SIGN-OFF</div>\
           <div class=\"signoff-row\"><span>Reviewed by: __________________________</span><span>Decision: &#9744; Approved &nbsp; &#9744; Hold &nbsp; &#9744; Reject</span><span>Date: ______________</span></div>\
           <div class=\"signoff-notes\">Notes: _______________________________________________________________________________________</div>\
         </section>\n",
    );

    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n\
         <title>Sign-Off Brief — {}</title>\n<style>\n\
         @page{{size:auto;margin:10mm;}}\n\
         *{{box-sizing:border-box;}}\n\
         body{{margin:0;padding:16px;background:#f4f6f9;color:#141b24;font:12.5px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}}\n\
         .sheet{{max-width:820px;margin:0 auto;background:#fff;border:1px solid #d6dee8;border-radius:8px;padding:16px 20px;}}\n\
         .brief-bar{{display:flex;justify-content:space-between;align-items:center;gap:10px;background:#14253d;color:#fff;padding:10px 14px;border-radius:6px;margin-bottom:10px;}}\n\
         .kicker{{font-weight:700;font-size:0.9rem;letter-spacing:.04em;}}\n\
         .sub-kicker{{font-size:0.74rem;color:#c5d4e8;}}\n\
         h1{{font-size:1.3rem;margin:4px 0 4px;word-break:break-word;}}\n\
         h2{{font-size:0.9rem;text-transform:uppercase;letter-spacing:.04em;color:#14253d;border-bottom:1px solid #dce2ea;padding-bottom:3px;margin:12px 0 6px;}}\n\
         .meta-line,.muted{{color:#526071;font-size:0.82rem;}}\n\
         .meta-chip{{display:inline-block;font-size:0.72rem;background:#eef4ff;color:#143e84;padding:2px 7px;border-radius:999px;vertical-align:middle;font-weight:600;}}\n\
         .badge{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:0.75rem;font-weight:700;letter-spacing:.03em;white-space:nowrap;}}\n\
         .badge-ok{{background:#e7f6ed;color:#156f3d;}}.badge-warn{{background:#fff4e2;color:#8a4f00;}}.badge-err{{background:#fdebec;color:#9e1c24;}}.badge-muted{{background:#eef2f6;color:#475569;}}\n\
         .banner{{padding:7px 10px;border-radius:5px;margin-bottom:8px;font-size:0.82rem;border:1px solid;}}\n\
         .banner-synth{{background:#eef4ff;border-color:#9cbdf7;color:#143e84;}}.banner-paused{{background:#fff4e2;border-color:#f0c377;color:#8a4f00;}}\n\
         .kv-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px 12px;background:#f8fafc;border:1px solid #dce2ea;border-radius:6px;padding:8px 10px;margin:8px 0;}}\n\
         .kv-grid div{{display:flex;flex-direction:column;gap:1px;}}.kv-grid span{{font-size:0.72rem;color:#526071;text-transform:uppercase;}}\n\
         table{{width:100%;border-collapse:collapse;font-size:0.8rem;margin-top:4px;}}\n\
         th,td{{text-align:left;vertical-align:top;padding:5px 7px;border-bottom:1px solid #e4e9f0;overflow-wrap:anywhere;}}\n\
         th{{background:#14253d;color:#fff;font-weight:600;}}.nowrap{{white-space:nowrap;}}\n\
         code{{background:#eef2f6;padding:1px 4px;border-radius:3px;font-size:0.88em;}}\n\
         .callout{{background:#fff4e2;border-left:3px solid #d9822b;padding:6px 9px;border-radius:4px;margin:6px 0;font-size:0.82rem;}}\n\
         .callout-err{{background:#fdebec;border-left-color:#9e1c24;color:#9e1c24;}}\n\
         .ok-line{{color:#156f3d;background:#e7f6ed;padding:6px 9px;border-radius:4px;margin:4px 0;font-size:0.82rem;font-weight:600;}}\n\
         .signoff{{margin-top:12px;border:1px solid #14253d;background:#f8fafc;border-radius:6px;padding:9px 12px;break-inside:avoid;}}\n\
         .signoff-title{{font-weight:700;font-size:0.78rem;color:#14253d;margin-bottom:6px;}}\n\
         .signoff-row{{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;font-size:0.8rem;margin-bottom:6px;}}\n\
         .signoff-notes{{font-size:0.8rem;}}\n\
         footer{{margin-top:10px;padding-top:6px;border-top:1px solid #dce2ea;color:#526071;font-size:0.73rem;}}\n\
         @media print{{body{{background:#fff;padding:0;}}.sheet{{border:none;border-radius:0;padding:0;max-width:100%;}}th,.brief-bar{{-webkit-print-color-adjust:exact;print-color-adjust:exact;}}}}\n\
         </style>\n</head>\n<body>\n<main class=\"sheet\">\n{body}\
         <footer>Canonical key: <code>{}</code> · Generated locally offline by Company Intel (no vendor list uploaded). Bundle integrity verifies internal hash consistency only; does not independently authenticate external source truth.</footer>\n\
         </main>\n</body>\n</html>\n",
        html_escape(&title),
        html_escape(row_key),
    )
}

/// Verify a portable `.zip` or `.manifest.json` bundle, select one row unambiguously,
/// and atomically write a standalone offline HTML report (refuses overwriting existing files).
pub fn generate_bundle_report(
    bundle_path: &Path,
    selector: RowSelector<'_>,
    output_html: &Path,
    max_disk_bytes: u64,
) -> Result<ReportSummary> {
    generate_bundle_report_with_options(
        bundle_path,
        selector,
        output_html,
        &ReportSupplementsRequest::default(),
        false,
        max_disk_bytes,
    )
}

/// Verify a portable `.zip` or `.manifest.json` bundle, optionally attach strictly validated local
/// SEC Company Facts and/or GLEIF Level 2 group snapshots for a completed accepted row, and
/// atomically write a standalone offline HTML or 1-page sign-off PDF report.
pub fn generate_bundle_report_with_supplements(
    bundle_path: &Path,
    selector: RowSelector<'_>,
    output_html: &Path,
    supplements_req: &ReportSupplementsRequest<'_>,
    max_disk_bytes: u64,
) -> Result<ReportSummary> {
    generate_bundle_report_with_options(
        bundle_path,
        selector,
        output_html,
        supplements_req,
        false,
        max_disk_bytes,
    )
}

/// Full report generator supporting `.html` (full or compact `--brief` 1-page sign-off layout)
/// and standalone `.pdf` 1-page sign-off briefs (auto-detected by `.pdf` extension).
pub fn generate_bundle_report_with_options(
    bundle_path: &Path,
    selector: RowSelector<'_>,
    output_path: &Path,
    supplements_req: &ReportSupplementsRequest<'_>,
    brief_html: bool,
    max_disk_bytes: u64,
) -> Result<ReportSummary> {
    validate_supplements_request(supplements_req)?;

    if output_path.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "--output report path is empty".to_string(),
        ));
    }
    if std::fs::symlink_metadata(output_path).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "report output path '{}' already exists; refusing to overwrite",
            output_path.display()
        )));
    }
    let mut initial_inputs = vec![bundle_path];
    initial_inputs.extend(supplements_req.supplied_paths());
    check_output_does_not_alias_inputs(output_path, &initial_inputs)?;

    let limit = effective_archive_limit(max_disk_bytes);
    let (_guard, rep, vf_opt, staged_bytes) =
        open_verified_bundle_with_remaining(bundle_path, limit)?;
    if !rep.ok {
        return Err(IntelError::InvalidInput(format!(
            "bundle '{}' failed verification: {}",
            bundle_path.display(),
            rep.errors.join("; ")
        )));
    }
    let vf = vf_opt.ok_or_else(|| {
        IntelError::InvalidInput("verified bundle metadata unexpectedly missing".to_string())
    })?;
    check_output_does_not_alias_inputs(
        output_path,
        &[&vf.manifest_path, &vf.csv_path, &vf.ev_path],
    )?;

    let mut remaining_budget = limit.saturating_sub(staged_bytes);
    let is_pdf = output_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pdf"));

    let (target_idx, target_rid, sel_label) = match selector {
        RowSelector::RowIndex(idx) => {
            if idx == 0 {
                return Err(IntelError::InvalidInput(
                    "row_index is 1-based; 0 is invalid".to_string(),
                ));
            }
            (Some(idx), None, format!("row_index {idx}"))
        }
        RowSelector::RowId(rid) => (None, Some(rid.to_string()), format!("row_id '{rid}'")),
        RowSelector::RowKey(rk) => {
            let rid = decode_row_key(rk)?;
            (None, Some(rid), format!("row_key '{rk}'"))
        }
        RowSelector::Auto(_) => {
            return Err(IntelError::InvalidInput(
                "specify exactly one of --row-id, --row-index, or --row-key".to_string(),
            ));
        }
    };

    let run_id = rep.run_id.clone().unwrap_or_else(|| "portable".to_string());
    let synth = rep.replay_data_present == Some(true)
        || rep.replay_configured == Some(true)
        || rep.sample_data_present == Some(true)
        || rep.sample_dataset_configured == Some(true);
    let run_ctx = ReportRunContext {
        run_complete: rep.complete,
        run_status: rep.run_status.clone(),
        total_rows: rep.declared_row_count.or(Some(rep.csv_row_count)),
        completed_rows: rep.completed_rows,
        deferred_rows: rep.deferred_rows,
        pending_rows: rep.pending_rows,
    };

    let reader = BufReader::new(File::open(&vf.ev_path)?).lines();
    let mut line_no = 0u64;
    for line_res in reader {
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
        let matched = match (target_idx, target_rid.as_deref()) {
            (Some(ti), _) => row_idx == ti,
            (None, Some(tr)) => row_id == tr,
            _ => false,
        };
        if !matched {
            continue;
        }

        let row_status = val.get("status").and_then(|v| v.as_str()).unwrap_or("done");
        let row_key = encode_row_key(row_id);
        let (rec_opt, diag_opt, id_state) = if row_status == "done" {
            let rec: IntelRecord = match serde_json::from_value::<BundleEnvelope>(val.clone()) {
                Ok(env) => env.record.ok_or_else(|| {
                    IntelError::InvalidInput("completed envelope missing record".to_string())
                })?,
                Err(_) => {
                    let rv = val
                        .get("record")
                        .ok_or_else(|| IntelError::InvalidInput("missing record".to_string()))?;
                    serde_json::from_value(rv.clone())?
                }
            };
            let st = rec.identity_state.as_str().to_string();
            (Some(rec), None, st)
        } else {
            let diag: Option<DeferredDiagnostics> = val
                .get("deferred_diagnostics")
                .filter(|v| v.is_object())
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?;
            (None, diag, row_status.to_string())
        };

        let mut supplements_meta: BTreeMap<String, SupplementMetadata> = BTreeMap::new();
        let mut supplements_data = ReportSupplementsData::default();

        if supplements_req.any_requested() {
            let Some(rec) = rec_opt.as_ref() else {
                return Err(IntelError::InvalidInput(format!(
                    "cannot attach supplemental evidence to an unfinished row (status='{row_status}')"
                )));
            };
            let need_cik = supplements_req.companyfacts.is_some();
            let need_lei = supplements_req.relationships.is_some();
            let (accepted_cik, accepted_lei) =
                extract_verified_single_cik_and_lei(rec, need_cik, need_lei)?;

            if let Some(cf_path) = supplements_req.companyfacts {
                let cik = accepted_cik.as_deref().unwrap();
                let cf_cap = remaining_budget.min(MAX_COMPANYFACTS_BYTES);
                let (bytes, sha, consumed) =
                    read_bounded_file_with_sha256(cf_path, "companyfacts", cf_cap)?;
                remaining_budget = remaining_budget.saturating_sub(consumed);
                let summary = parse_sec_company_facts(cik, &bytes)?;
                let meta = SupplementMetadata {
                    filename: safe_basename(cf_path),
                    sha256: sha,
                    bytes: consumed,
                    identifier: format!("CIK:{cik}"),
                    scope_note: SUPPLEMENT_SCOPE_NOTE,
                };
                supplements_meta.insert("companyfacts".to_string(), meta.clone());
                supplements_data.financials = Some(FinancialSupplementData { summary, meta });
            }

            if let Some(rel_path) = supplements_req.relationships {
                let lei = accepted_lei.as_deref().unwrap();
                let after_role = if supplements_req.compare_relationships.is_some() {
                    "after"
                } else {
                    "current"
                };
                let (graph, after_fp) =
                    parse_gleif_level2_files(rel_path, supplements_req.exceptions, after_role)?;
                let mut grp_files: BTreeMap<String, SupplementMetadata> = BTreeMap::new();
                let rel_meta = SupplementMetadata {
                    filename: after_fp
                        .filename
                        .clone()
                        .unwrap_or_else(|| safe_basename(rel_path)),
                    sha256: after_fp.sha256.clone(),
                    bytes: after_fp.bytes,
                    identifier: format!("LEI:{lei}"),
                    scope_note: SUPPLEMENT_SCOPE_NOTE,
                };
                supplements_meta.insert("relationships".to_string(), rel_meta.clone());
                grp_files.insert("relationships".to_string(), rel_meta);

                if let Some(exc_path) = supplements_req.exceptions {
                    let exc_meta = SupplementMetadata {
                        filename: after_fp
                            .exceptions_filename
                            .clone()
                            .unwrap_or_else(|| safe_basename(exc_path)),
                        sha256: after_fp.exceptions_sha256.clone().unwrap_or_default(),
                        bytes: after_fp.exceptions_bytes.unwrap_or(0),
                        identifier: format!("LEI:{lei}"),
                        scope_note: SUPPLEMENT_SCOPE_NOTE,
                    };
                    supplements_meta.insert("exceptions".to_string(), exc_meta.clone());
                    grp_files.insert("exceptions".to_string(), exc_meta);
                }

                let comparison = if let Some(prev_rel) = supplements_req.compare_relationships {
                    let (before_graph, before_fp) = parse_gleif_level2_files(
                        prev_rel,
                        supplements_req.compare_exceptions,
                        "before",
                    )?;
                    let prev_rel_meta = SupplementMetadata {
                        filename: before_fp
                            .filename
                            .clone()
                            .unwrap_or_else(|| safe_basename(prev_rel)),
                        sha256: before_fp.sha256.clone(),
                        bytes: before_fp.bytes,
                        identifier: format!("LEI:{lei}"),
                        scope_note: SUPPLEMENT_SCOPE_NOTE,
                    };
                    supplements_meta
                        .insert("compare_relationships".to_string(), prev_rel_meta.clone());
                    grp_files.insert("compare_relationships".to_string(), prev_rel_meta);

                    if let Some(prev_exc) = supplements_req.compare_exceptions {
                        let prev_exc_meta = SupplementMetadata {
                            filename: before_fp
                                .exceptions_filename
                                .clone()
                                .unwrap_or_else(|| safe_basename(prev_exc)),
                            sha256: before_fp.exceptions_sha256.clone().unwrap_or_default(),
                            bytes: before_fp.exceptions_bytes.unwrap_or(0),
                            identifier: format!("LEI:{lei}"),
                            scope_note: SUPPLEMENT_SCOPE_NOTE,
                        };
                        supplements_meta
                            .insert("compare_exceptions".to_string(), prev_exc_meta.clone());
                        grp_files.insert("compare_exceptions".to_string(), prev_exc_meta);
                    }

                    Some(compare_gleif_level2_snapshots(
                        lei,
                        &before_graph,
                        &before_fp,
                        &graph,
                        &after_fp,
                    )?)
                } else {
                    None
                };

                let view = build_group_view(&graph, lei, comparison);
                supplements_data.groups = Some(GroupSupplementData {
                    view,
                    files: grp_files,
                });
            }
        }

        let supp_opt = if supplements_req.any_requested() {
            Some(&supplements_data)
        } else {
            None
        };
        let (rendered_bytes, output_kind): (Vec<u8>, &'static str) = if is_pdf {
            (
                crate::pdf::render_company_signoff_pdf(
                    &run_id,
                    row_idx,
                    row_id,
                    &row_key,
                    row_status,
                    rec_opt.as_ref(),
                    diag_opt.as_ref(),
                    synth,
                    rep.source_kind,
                    &run_ctx,
                    supp_opt,
                ),
                "pdf",
            )
        } else if brief_html {
            (
                render_company_brief_html_with_context(
                    &run_id,
                    row_idx,
                    row_id,
                    &row_key,
                    row_status,
                    rec_opt.as_ref(),
                    diag_opt.as_ref(),
                    synth,
                    rep.source_kind,
                    &run_ctx,
                    supp_opt,
                )
                .into_bytes(),
                "brief_html",
            )
        } else {
            (
                render_company_report_html_with_context(
                    &run_id,
                    row_idx,
                    row_id,
                    &row_key,
                    row_status,
                    rec_opt.as_ref(),
                    diag_opt.as_ref(),
                    synth,
                    rep.source_kind,
                    &run_ctx,
                    supp_opt,
                )
                .into_bytes(),
                "html",
            )
        };

        let bytes = rendered_bytes.as_slice();
        if (bytes.len() as u64) > remaining_budget {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: staged_bytes.saturating_add(bytes.len() as u64),
                limit_bytes: limit,
                reason: "rendered report exceeds remaining --max-disk budget".to_string(),
            });
        }

        let parent_raw = output_path.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent_raw.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent_raw
        };
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        let sha = hex::encode(Sha256::digest(bytes));
        tmp.persist_noclobber(output_path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                IntelError::InvalidInput(format!(
                    "report output path '{}' already exists; refusing to overwrite",
                    output_path.display()
                ))
            } else {
                IntelError::Io(e.error)
            }
        })?;

        return Ok(ReportSummary {
            ok: true,
            output_path: output_path.display().to_string(),
            output_kind,
            source_path: bundle_path.display().to_string(),
            source_kind: rep.source_kind,
            run_id,
            row_index: row_idx,
            row_id: row_id.to_string(),
            row_key,
            row_status: row_status.to_string(),
            identity_state: id_state,
            complete: row_status == "done" && rep.complete,
            synthetic_demo: synth || rec_opt.as_ref().is_some_and(|r| r.synthetic_demo),
            bytes_written: bytes.len() as u64,
            sha256: sha,
            supplements: supplements_meta,
        });
    }

    Err(IntelError::NotFound(format!(
        "{sel_label} not found in bundle '{}'",
        bundle_path.display()
    )))
}
