use crate::model::{IntelRecord, JobBoardOutcome};
use crate::security::csv_formula_safe;
use std::io::Write;

/// Render a single `IntelRecord` for terminal human output (plain language, no ANSI color codes).
pub fn render_record_human(rec: &IntelRecord, explain: bool) -> String {
    let mut out = String::new();
    if rec.synthetic_demo {
        out.push_str("[SYNTHETIC DEMO FIXTURE — not live production data]\n");
    }

    let row_label = rec
        .input
        .row_id
        .as_deref()
        .map(|id| format!("Row {id}"))
        .unwrap_or_else(|| "Lookup".to_string());
    let query = rec
        .input
        .name
        .as_deref()
        .or(rec.input.domain.as_deref())
        .or(rec.input.raw_query.as_deref())
        .or(rec.input.lei.as_deref())
        .or(rec.input.cik.as_deref())
        .or(rec.input.ticker.as_deref())
        .or(rec.input.number.as_deref())
        .unwrap_or("-");
    let country = rec
        .input
        .country
        .as_deref()
        .or(rec.input.registry.as_deref())
        .unwrap_or("");
    let state = rec.identity_state.as_str().to_ascii_uppercase();

    out.push_str(&format!(
        "{row_label:<8}  {query:<28}  {country:<8}  {state}\n"
    ));
    if !rec.summary.is_empty() {
        out.push_str(&format!("{}\n", rec.summary));
    }

    if rec.identity_state.is_accepted() {
        if let Some(ev) = rec.fields.get("legal_name") {
            out.push_str(&format!(
                "  Legal name   : {} [{} · {:?}]\n",
                val_to_plain(&ev.value),
                ev.source_name,
                ev.freshness
            ));
        }
        for key in [
            "lei",
            "cik",
            "registry_id",
            "jurisdiction",
            "company_status",
            "company_category",
            "incorporation_date",
            "lei_registration_status",
            "registered_address",
            "headquarters_address",
            "tickers",
            "exchanges",
            "latest_filing",
            "open_postings",
        ] {
            if let Some(ev) = rec.fields.get(key) {
                out.push_str(&format!(
                    "  {:<13}: {} [{}]\n",
                    key,
                    val_to_plain(&ev.value),
                    ev.source_name
                ));
            }
        }
        if explain {
            let cmp = rec
                .source_comparison
                .clone()
                .unwrap_or_else(|| crate::resolver::build_source_comparison(rec));
            out.push_str(&format!(
                "Comparison   : {}\n",
                crate::sources::site::sanitize_excerpt(&cmp.headline, 360)
            ));
            if !cmp.member_sources.is_empty() {
                out.push_str(&format!(
                    "  Sources    : {}  |  Winning ID: {}\n",
                    cmp.member_sources.join(" + "),
                    cmp.winning_id_source.as_deref().unwrap_or("-")
                ));
            }
            if !cmp.entity_link_basis.is_empty() {
                out.push_str(&format!(
                    "  Link basis : {}\n",
                    cmp.entity_link_basis.join(", ")
                ));
            }
            let codes_part = if cmp.website_reason_codes.is_empty() {
                String::new()
            } else {
                format!(" [{}]", cmp.website_reason_codes.join(", "))
            };
            out.push_str(&format!(
                "  Site check : {}{codes_part}  |  Manual choice: {}\n",
                cmp.website_verdict, cmp.manual_choice
            ));
            if !cmp.excluded_job_boards.is_empty() {
                out.push_str(&format!(
                    "  Excluded   : {}\n",
                    cmp.excluded_job_boards.join("; ")
                ));
            }
            out.push_str(&format!(
                "Why this match : {} (rule: {})\n",
                rec.summary, rec.acceptance_rule
            ));
            if let Some(sel_id) = &rec.selected_candidate_id {
                if let Some(cand) = rec.candidates.iter().find(|c| &c.candidate_id == sel_id) {
                    for c in &cand.contributions {
                        let sign = if c.points >= 0 { "+" } else { "" };
                        out.push_str(&format!(
                            "    {sign}{:<3}  {} — {}\n",
                            c.points, c.rule, c.reason
                        ));
                    }
                }
            }
        }
    } else {
        for cand in rec.candidates.iter().take(5) {
            let scoped = cand
                .lei
                .as_deref()
                .map(|l| format!("LEI · {l}"))
                .or_else(|| {
                    cand.registry
                        .as_deref()
                        .zip(cand.registry_number.as_deref())
                        .map(|(r, n)| format!("{r} · {n}"))
                })
                .or_else(|| cand.cik.as_deref().map(|c| format!("CIK · {c}")))
                .unwrap_or_else(|| cand.source_name.clone());
            let loc = cand
                .city
                .as_deref()
                .or(cand.country.as_deref())
                .unwrap_or("-");
            out.push_str(&format!(
                "  {:<22}  {:<32}  {:<12}  {}/100\n",
                scoped, cand.display_name, loc, cand.score
            ));
            if explain {
                for c in &cand.contributions {
                    let sign = if c.points >= 0 { "+" } else { "" };
                    out.push_str(&format!("      {sign}{:<3}  {}\n", c.points, c.reason));
                }
                for d in &cand.disqualifiers {
                    out.push_str(&format!("      CONFLICT: {d}\n"));
                }
            }
        }
        if let Some(top) = rec.candidates.first() {
            if matches!(rec.identity_state, crate::model::IdentityState::Review) {
                let top_scope = candidate_scope_label(top);
                let tied = rec.candidates.get(1).is_some_and(|r| r.score == top.score);
                let runner = rec.candidates.get(1).map(|r| {
                    format!(
                        "{} ({}, {}/100)",
                        r.display_name,
                        candidate_scope_label(r),
                        r.score
                    )
                });
                if tied {
                    out.push_str(&format!(
                        "Review note  : Top score tied ({}/100) between '{}' ({}) and {}. Do not auto-pick; confirm the exact scoped ID independently.\n",
                        top.score,
                        top.display_name,
                        top_scope,
                        runner.unwrap_or_else(|| "runner-up".to_string())
                    ));
                } else {
                    let runner_part = runner
                        .map(|r| format!(" Runner-up: {r}."))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "Suggestion   : Leading unverified candidate is '{}' ({}, source: {}, score: {}/100).{} Do NOT treat this suggestion copied back into the input as independent corroboration; confirm from an official register or first-party legal notice.\n",
                        top.display_name, top_scope, top.source_name, top.score, runner_part
                    ));
                }
            }
        }
        if !rec.conflicts.is_empty() {
            out.push_str("Conflicts\n");
            for cf in &rec.conflicts {
                out.push_str(&format!(
                    "  {} : {}={} vs {}={} ({})\n",
                    cf.field,
                    cf.left_source,
                    cf.left_value,
                    cf.right_source,
                    cf.right_value,
                    cf.reason
                ));
            }
        }
        if let Some(next) = &rec.missing_information {
            out.push_str(&format!("Next step    : {next}\n"));
        }
        if !rec.withheld_fields.is_empty() {
            out.push_str(&format!(
                "Withheld     : {}\n",
                rec.withheld_fields.join(", ")
            ));
        }
    }

    if let Some(obs) = &rec.website {
        out.push_str("Website observations (unverified, distinct from legal identity)\n");
        if let Some(t) = &obs.title {
            out.push_str(&format!("  Title        : {t}\n"));
        }
        if obs.is_shared_platform {
            out.push_str("  Note         : shared platform host; cannot identify all tenants\n");
        }
        if obs.client_rendered_warning {
            out.push_str(
                "  Note         : page appears client-side rendered; some text may be hidden\n",
            );
        }
        for op in obs.stated_operators.iter().take(4) {
            out.push_str(&format!(
                "  Operator     : {} ({} · {})\n",
                crate::sources::site::sanitize_excerpt(&op.entity_name, 80),
                op.source_url,
                op.block_ref
            ));
        }
        for id in obs.extracted_legal_ids.iter().take(12) {
            let role = id.relation.as_str();
            let blk = id.block_ref.as_deref().unwrap_or("-");
            let reason = id
                .reason_code
                .as_deref()
                .unwrap_or("legacy_uncontextualized");
            let ent = id
                .entity_name
                .as_deref()
                .map(|n| format!(" '{}'", crate::sources::site::sanitize_excerpt(n, 60)))
                .unwrap_or_default();
            out.push_str(&format!(
                "  Legal notice : {}:{} [{role}/{reason}]{ent} ({} · {blk})\n",
                id.registry, id.number, id.source_url
            ));
        }
        for note in obs.rejected_notes.iter().take(6) {
            out.push_str(&format!(
                "  Excluded     : {}\n",
                crate::sources::site::sanitize_excerpt(note, 180)
            ));
        }
        if obs.truncated_id_candidates {
            out.push_str("  Note         : additional legal ID mentions truncated by cap\n");
        }
        for tech in obs.tech_observations.iter().take(12) {
            out.push_str(&format!(
                "  Tech signal  : {} [{} / {}] ({})\n",
                tech.technology, tech.category, tech.rule_id, tech.observed_host
            ));
        }
    }

    if !rec.job_boards.is_empty() {
        for jb in &rec.job_boards {
            let desc = match jb.outcome {
                JobBoardOutcome::ZeroObserved => "0 observed listings (complete query)".to_string(),
                JobBoardOutcome::ListingsObserved => format!(
                    "{} observed listing(s) on {}:{}",
                    jb.observed_count.unwrap_or(0),
                    jb.provider.as_str(),
                    jb.board_token
                ),
                JobBoardOutcome::LowerBound => format!(
                    ">={} observed listing(s) on {}:{} (partial lower bound)",
                    jb.observed_count.unwrap_or(0),
                    jb.provider.as_str(),
                    jb.board_token
                ),
                JobBoardOutcome::NotFound => {
                    format!(
                        "board not found ({}:{})",
                        jb.provider.as_str(),
                        jb.board_token
                    )
                }
                JobBoardOutcome::Unavailable => format!(
                    "unavailable ({})",
                    jb.partial_reason.as_deref().unwrap_or("error")
                ),
                JobBoardOutcome::NoBoardLinked => "no board linked (unknown coverage)".to_string(),
            };
            let scope_suffix =
                if !jb.ownership_verified && jb.outcome != JobBoardOutcome::NoBoardLinked {
                    jb.board_scope_note
                        .as_deref()
                        .map(|n| {
                            format!(
                                " [WITHHELD: {}]",
                                crate::sources::site::sanitize_excerpt(n, 120)
                            )
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
            out.push_str(&format!("Job board    : {desc}{scope_suffix}\n"));
        }
    }

    if !rec.stale_warnings.is_empty() {
        for w in &rec.stale_warnings {
            out.push_str(&format!("Stale        : {w}\n"));
        }
    }

    out.push_str(&format!(
        "Retrieval    : {}  |  Fingerprint: {}\n",
        rec.retrieval_state.as_str(),
        rec.candidate_set_fingerprint
    ));

    if explain && !rec.sources.is_empty() {
        out.push_str("Sources\n");
        for s in &rec.sources {
            out.push_str(&format!(
                "  {:<22} {:<20} {}\n",
                s.source_name, s.status, s.detail
            ));
        }
    }

    if !rec.skipped_calls.is_empty() && explain {
        for sk in &rec.skipped_calls {
            out.push_str(&format!("Skipped      : {sk}\n"));
        }
    }

    out
}

pub fn render_record_json(rec: &IntelRecord) -> serde_json::Result<String> {
    serde_json::to_string_pretty(rec)
}

pub fn render_record_jsonl(rec: &IntelRecord) -> serde_json::Result<String> {
    to_compact_jsonl_line(rec)
}

/// Serialize a value as a single compact UTF-8 JSON line, escaping U+2028/U+2029 so even
/// line splitters that treat Unicode line separators as breaks never fragment an object.
pub fn to_compact_jsonl_line<T: serde::Serialize + ?Sized>(
    value: &T,
) -> serde_json::Result<String> {
    let raw = serde_json::to_string(value)?;
    if raw.contains('\u{2028}') || raw.contains('\u{2029}') {
        Ok(raw
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"))
    } else {
        Ok(raw)
    }
}

/// Write UTF-8 text to stdout with trailing newline, flushing and propagating I/O errors.
pub fn write_stdout_checked(text: &str) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(text.as_bytes())?;
    if !text.ends_with('\n') {
        handle.write_all(b"\n")?;
    }
    handle.flush()
}

/// Emit one structured report in either pretty JSON (`--format json`) or compact single-line JSONL (`--format jsonl`).
pub fn write_json_or_jsonl<T: serde::Serialize + ?Sized>(
    value: &T,
    format: crate::cli::OutputFormat,
) -> crate::error::Result<()> {
    match format {
        crate::cli::OutputFormat::Json => {
            write_stdout_checked(&serde_json::to_string_pretty(value)?)?;
        }
        crate::cli::OutputFormat::Jsonl => {
            write_stdout_checked(&to_compact_jsonl_line(value)?)?;
        }
        _ => {}
    }
    Ok(())
}

/// Emit a top-level collection as a JSON array (`--format json`) or one compact JSON object per line (`--format jsonl`).
/// An empty collection emits `[]` in JSON mode and zero lines in JSONL mode.
pub fn write_collection_json_or_jsonl<T: serde::Serialize>(
    items: &[T],
    format: crate::cli::OutputFormat,
) -> crate::error::Result<()> {
    match format {
        crate::cli::OutputFormat::Json => {
            write_stdout_checked(&serde_json::to_string_pretty(items)?)?;
        }
        crate::cli::OutputFormat::Jsonl if !items.is_empty() => {
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            for item in items {
                let line = to_compact_jsonl_line(item)?;
                handle.write_all(line.as_bytes())?;
                handle.write_all(b"\n")?;
            }
            handle.flush()?;
        }
        _ => {}
    }
    Ok(())
}

pub fn candidate_scope_label(cand: &crate::model::Candidate) -> String {
    cand.lei
        .as_deref()
        .map(|l| format!("LEI:{l}"))
        .or_else(|| {
            cand.registry
                .as_deref()
                .zip(cand.registry_number.as_deref())
                .map(|(r, n)| format!("{r}:{n}"))
        })
        .or_else(|| cand.cik.as_deref().map(|c| format!("CIK:{c}")))
        .unwrap_or_else(|| cand.source_name.clone())
}

pub fn val_to_plain(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Array(a) => a.iter().map(val_to_plain).collect::<Vec<_>>().join("; "),
        serde_json::Value::Object(map) => {
            if let (Some(form), Some(date)) = (
                map.get("form").and_then(|x| x.as_str()),
                map.get("filing_date").and_then(|x| x.as_str()),
            ) {
                let url = map.get("url").and_then(|x| x.as_str()).unwrap_or("");
                return format!("{form} ({date}) {url}").trim().to_string();
            }
            serde_json::to_string(v).unwrap_or_default()
        }
        serde_json::Value::Null => String::new(),
    }
}

/// Write flat CSV header + row for a single lookup (stdout `--format csv`).
pub fn render_record_csv(rec: &IntelRecord, safe_csv: bool) -> std::io::Result<String> {
    let mut buf = Vec::new();
    {
        let mut wtr = csv::Writer::from_writer(&mut buf);
        wtr.write_record([
            "row_id",
            "identity_state",
            "retrieval_state",
            "legal_name",
            "lei",
            "cik",
            "registry_id",
            "jurisdiction",
            "company_status",
            "open_postings",
            "candidate_set_fingerprint",
            "summary",
        ])?;
        let get = |k: &str| {
            rec.fields
                .get(k)
                .map(|e| val_to_plain(&e.value))
                .unwrap_or_default()
        };
        let cell = |s: &str| -> String {
            if safe_csv {
                csv_formula_safe(s)
            } else {
                s.to_string()
            }
        };
        let accepted = rec.identity_state.is_accepted();
        let accepted_field = |k: &str| {
            if accepted {
                cell(&get(k))
            } else {
                String::new()
            }
        };
        wtr.write_record([
            cell(rec.input.row_id.as_deref().unwrap_or("")),
            cell(rec.identity_state.as_str()),
            cell(rec.retrieval_state.as_str()),
            accepted_field("legal_name"),
            accepted_field("lei"),
            accepted_field("cik"),
            accepted_field("registry_id"),
            accepted_field("jurisdiction"),
            accepted_field("company_status"),
            accepted_field("open_postings"),
            cell(&rec.candidate_set_fingerprint),
            cell(&rec.summary),
        ])?;
        wtr.flush()?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn write_stdout_line(text: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = handle.write_all(text.as_bytes());
    if !text.ends_with('\n') {
        let _ = handle.write_all(b"\n");
    }
}
