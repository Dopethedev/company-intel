use clap::Parser;
use company_intel::benchmark::{
    BenchmarkReport, run_identity_benchmark, run_identity_benchmark_embedded, run_scale_benchmark,
};
use company_intel::bundle::{
    explain_bundle_cell, inspect_bundle, pack_bundle, unpack_bundle, verify_bundle_path,
};
use company_intel::cli::{
    BundleAction, CacheAction, Cli, Commands, DatasetsAction, HistoryAction, OutputFormat,
    RunsAction, SanctionsAction, SourcesAction, StorageAction, WatchAction,
};
use company_intel::clock::shared_system_clock;
use company_intel::config::{AppConfig, DEFAULT_MAX_DISK_BYTES, parse_byte_size, resolve_data_dir};
use company_intel::dashboard::{DiscoveryFilter, query_saved_rows, run_dashboard_with_options};
use company_intel::datasets::{
    activate_multipart_ch, catalog, dry_run_activate_multipart_ch, dry_run_local_dataset_ns,
    dry_run_update, dry_run_update_readonly, import_local_dataset_ns_with_alt,
    load_multipart_manifest,
};
use company_intel::diff::{diff_bundles, diff_runs_with_options};
use company_intel::discover::{DiscoverQuery, render_discover_human, run_discover_readonly};
use company_intel::enrich::{
    ColumnMapping, dry_run_enrich_full, export_run_outputs, run_enrich_new, run_enrich_resume,
};
use company_intel::error::{ExitCode, IntelError, Result};
use company_intel::explain::{RowSelector, explain_cell_selected, render_explanation_human};
use company_intel::model::{IdentityState, LookupInput};
use company_intel::pipeline::{LookupOptions, run_lookup};
use company_intel::render::{
    render_record_csv, render_record_human, render_record_json, render_record_jsonl,
    write_collection_json_or_jsonl, write_json_or_jsonl, write_stdout_checked,
};
use company_intel::report::{ReportSupplementsRequest, generate_bundle_report_with_options};
use company_intel::review::{
    apply_decisions_csv, export_review_queue_with_options, preview_decisions_csv,
};
use company_intel::scheduler::Scheduler;
use company_intel::sources::all_descriptors;
use company_intel::store::Store;
use company_intel::store::storage_ops::{
    audit_storage_dir, compact_copy_storage, restore_copy_storage,
};
use company_intel::transport::{HttpTransport, ReplayTransport, ReqwestTransport};
use company_intel::watchlist::{
    acknowledge_alert, check_watchlist_against_run, create_watchlist, load_watchlist,
};
use company_intel::xlsx::{export_bundle_packet, export_bundle_xlsx};
use std::collections::HashSet;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            err.exit_code()
        }
    };
    std::process::exit(code.as_i32());
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let max_disk_bytes = match cli.max_disk.as_deref() {
        Some(md) => parse_byte_size(md)?,
        None => DEFAULT_MAX_DISK_BYTES,
    };

    // `intel verify` and `intel bundle ...` require ZERO database and ZERO network access.
    match &cli.command {
        Commands::Storage(args) => {
            let source_dir = cli.data_dir.as_deref().ok_or_else(|| {
                IntelError::InvalidInput(
                    "storage commands require an explicit --data-dir <SOURCE> (never implicitly targets the default state directory)"
                        .to_string(),
                )
            })?;
            match &args.action {
                StorageAction::Audit => {
                    let rep = audit_storage_dir(source_dir)?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&rep, cli.format)?;
                        }
                        _ => {
                            let status = if rep.ok { "OK" } else { "INCONSISTENT" };
                            let mut out = format!(
                                "Storage Audit: {status}\n  schema   : v{} ({})\n  integrity: sqlite_ok={}  logical_ok={}\n  runs     : {} ({:?})\n  rows     : {} checked ({:?})\n  payloads : inline={} ({} bytes)  compacted={} ({} blob bytes / {} raw bytes)\n  files    : db={} bytes  wal={} bytes  shm={} bytes  watchlists={} ({} bytes)\n",
                                rep.schema_version,
                                rep.storage_format,
                                rep.sqlite_integrity_ok,
                                rep.logical_consistency_ok,
                                rep.run_count,
                                rep.run_status_counts,
                                rep.rows_checked,
                                rep.row_status_counts,
                                rep.inline_payload_rows,
                                rep.bytes.inline_record_bytes,
                                rep.compacted_payload_rows,
                                rep.bytes.compacted_blob_bytes,
                                rep.bytes.compacted_raw_bytes,
                                rep.bytes.db_bytes,
                                rep.bytes.wal_bytes,
                                rep.bytes.shm_bytes,
                                rep.watchlist_count,
                                rep.bytes.watchlists_bytes,
                            );
                            if rep.total_issues > 0 {
                                out.push_str(&format!(
                                    "  issues   : {} total (truncated={})  by_code={:?}\n",
                                    rep.total_issues,
                                    rep.issues_truncated,
                                    rep.issue_counts_by_code
                                ));
                                for iss in &rep.issues {
                                    out.push_str(&format!(
                                        "    - [{} / {}] run={} row_index={}: {}\n",
                                        iss.category,
                                        iss.code,
                                        iss.run_id.as_deref().unwrap_or("-"),
                                        iss.row_index
                                            .map(|i| i.to_string())
                                            .unwrap_or_else(|| "-".to_string()),
                                        iss.message
                                    ));
                                }
                            }
                            out.push_str(&format!("  advice   : {}\n", rep.recommendation));
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(if rep.ok {
                        ExitCode::Success
                    } else {
                        ExitCode::InvalidInvocation
                    });
                }
                StorageAction::CompactCopy { output_dir } => {
                    let rep = compact_copy_storage(source_dir, output_dir, max_disk_bytes)?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&rep, cli.format)?;
                        }
                        _ => {
                            let out = format!(
                                "Storage Compact Copy: OK\n  format   : v{} ({}) -> v{} ({})\n  rows     : {} validated, {} compacted (inline={}, compacted={})\n  payloads : {} raw -> {} compressed bytes (delta={} bytes, {:.2}%)\n  database : {} -> {} bytes (WAL {} -> {} bytes, delta={} bytes, {:.2}%)\n  assets   : {} watchlist(s) copied, peak_stage={} bytes\n  note     : {}\n",
                                rep.source_schema_version,
                                rep.source_storage_format,
                                rep.output_schema_version,
                                rep.output_storage_format,
                                rep.rows_validated,
                                rep.rows_transformed,
                                rep.inline_payload_rows,
                                rep.compacted_payload_rows,
                                rep.raw_record_bytes,
                                rep.compressed_blob_bytes,
                                rep.blob_savings_bytes,
                                rep.blob_savings_percent,
                                rep.source_db_bytes,
                                rep.output_db_bytes,
                                rep.source_wal_bytes,
                                rep.output_wal_bytes,
                                rep.db_savings_bytes,
                                rep.db_savings_percent,
                                rep.watchlists_copied,
                                rep.staging_peak_bytes,
                                rep.working_copy_note,
                            );
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(ExitCode::Success);
                }
                StorageAction::RestoreCopy { output_dir } => {
                    let rep = restore_copy_storage(source_dir, output_dir, max_disk_bytes)?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&rep, cli.format)?;
                        }
                        _ => {
                            let out = format!(
                                "Storage Restore Copy: OK\n  format   : v{} ({}) -> v{} ({})\n  rows     : {} validated, {} restored to inline (inline={}, compacted={})\n  payloads : {} compressed -> {} raw bytes\n  database : {} -> {} bytes (WAL {} -> {} bytes)\n  assets   : {} watchlist(s) copied, peak_stage={} bytes\n  note     : {}\n",
                                rep.source_schema_version,
                                rep.source_storage_format,
                                rep.output_schema_version,
                                rep.output_storage_format,
                                rep.rows_validated,
                                rep.rows_transformed,
                                rep.inline_payload_rows,
                                rep.compacted_payload_rows,
                                rep.compressed_blob_bytes,
                                rep.raw_record_bytes,
                                rep.source_db_bytes,
                                rep.output_db_bytes,
                                rep.source_wal_bytes,
                                rep.output_wal_bytes,
                                rep.watchlists_copied,
                                rep.staging_peak_bytes,
                                rep.working_copy_note,
                            );
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(ExitCode::Success);
                }
            }
        }
        Commands::Verify(args) => {
            let rep = verify_bundle_path(&args.manifest, max_disk_bytes)?;
            return emit_verify_report(&rep, cli.format);
        }
        Commands::Discover(args) => {
            let data_dir = resolve_data_dir(cli.data_dir.as_deref());
            let query = DiscoverQuery {
                dataset_id: args.dataset.clone(),
                q: args.q.clone(),
                town: args.town.clone(),
                status: args.status.clone(),
                sic: args.sic.clone(),
                page: args.page,
                limit: args.limit,
                export_path: args.export.clone(),
                sample_dataset: cli.sample_dataset,
            };
            let rep = run_discover_readonly(&data_dir, &query)?;
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&rep, cli.format)?;
                }
                _ => {
                    write_stdout_checked(&render_discover_human(&rep))?;
                }
            }
            return Ok(ExitCode::Success);
        }
        Commands::Datasets(args) => match &args.action {
            DatasetsAction::PreviewMultipart { manifest } => {
                let parts = load_multipart_manifest(manifest)?;
                let plan =
                    company_intel::datasets::preview_multipart_download(&parts, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&plan, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Multipart plan  snapshot={}  parts={}  bytes={}  max_disk={}  fits_budget={}\n  files: {}\n",
                            plan.snapshot_date,
                            plan.total_parts,
                            plan.total_expected_bytes,
                            plan.max_disk_bytes,
                            plan.fits_budget,
                            plan.files.join(", ")
                        ))?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            DatasetsAction::Update {
                dataset,
                from_path: Some(fp),
                effective_date,
                dry_run: true,
                ..
            } => {
                let id = dataset.as_deref().ok_or_else(|| {
                    IntelError::InvalidInput("specify dataset id with --from <file>".into())
                })?;
                let data_dir = resolve_data_dir(cli.data_dir.as_deref());
                let rep = dry_run_local_dataset_ns(
                    &data_dir,
                    id,
                    fp,
                    effective_date.as_deref(),
                    max_disk_bytes,
                    cli.sample_dataset,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Dry-run dataset {} version={} rows={} (input={} dup={}) bytes={} sha256={} ({})\n",
                            rep.dataset_id,
                            rep.version.as_deref().unwrap_or("-"),
                            rep.row_count.unwrap_or(0),
                            rep.input_rows.unwrap_or(0),
                            rep.duplicate_rows.unwrap_or(0),
                            rep.byte_size.unwrap_or(0),
                            rep.sha256.as_deref().unwrap_or("-"),
                            rep.action
                        ))?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            DatasetsAction::Update {
                dataset,
                from_path: None,
                dry_run: true,
                ..
            } => {
                let data_dir = resolve_data_dir(cli.data_dir.as_deref());
                let reps = dry_run_update_readonly(
                    &data_dir,
                    dataset.as_deref(),
                    max_disk_bytes,
                    cli.sample_dataset,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_collection_json_or_jsonl(&reps, cli.format)?;
                    }
                    _ => {
                        let mut out = String::new();
                        for r in &reps {
                            out.push_str(&format!("  {} : {}\n", r.dataset_id, r.action));
                            for n in &r.notes {
                                out.push_str(&format!("    - {n}\n"));
                            }
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            DatasetsAction::ActivateMultipart {
                dataset,
                manifest,
                staging_dir,
                dry_run: true,
            } => {
                let parts = load_multipart_manifest(manifest)?;
                let data_dir = resolve_data_dir(cli.data_dir.as_deref());
                let rep = dry_run_activate_multipart_ch(
                    &data_dir,
                    dataset,
                    &parts,
                    staging_dir,
                    max_disk_bytes,
                    cli.sample_dataset,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Dry-run multipart {} version={} parts={} rows={} (input={} dup={}) bytes={} sha256={} ({})\n",
                            rep.dataset_id,
                            rep.version,
                            rep.parts_verified,
                            rep.row_count,
                            rep.input_rows,
                            rep.duplicate_rows,
                            rep.byte_size,
                            rep.sha256,
                            rep.action
                        ))?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            _ => {
                // Fall through to SQLite-backed store handling below.
            }
        },
        Commands::Financials(args) => {
            if args.from_path.is_some() == args.fetch {
                return Err(IntelError::InvalidInput(
                    "specify exactly one of --from <companyfacts.json> or --fetch".to_string(),
                ));
            }
            if let Some(ref fp) = args.from_path {
                let bytes = std::fs::read(fp)?;
                let summary =
                    company_intel::financials::parse_sec_company_facts(&args.cik, &bytes)?;
                emit_financials_summary(&summary, cli.format)?;
                return Ok(ExitCode::Success);
            }
            // Fall through to SQLite-backed scheduler path below for `--fetch`.
        }
        Commands::FormD(args) => {
            if args.from_path.is_some() == args.from_quarter.is_some() {
                return Err(IntelError::InvalidInput(
                    "specify exactly one of --from <form_d.csv> or --from-quarter <dir>"
                        .to_string(),
                ));
            }
            let offerings = if let Some(ref fp) = args.from_path {
                let bytes = std::fs::read(fp)?;
                company_intel::financials::parse_form_d_csv(&bytes)?
            } else {
                let dir = args.from_quarter.as_ref().unwrap();
                company_intel::financials::parse_form_d_quarter_dir(dir)?
            };
            match cli.format {
                OutputFormat::Json => write_json_or_jsonl(&offerings, cli.format)?,
                OutputFormat::Jsonl => write_collection_json_or_jsonl(&offerings, cli.format)?,
                _ => {
                    let mut out = format!("Form D offerings: {}\n", offerings.len());
                    for o in &offerings {
                        out.push_str(&format!(
                            "  CIK={}  {}  key={}  offered={}  sold={}  form={}  filed={}  amendments={}\n",
                            o.cik,
                            o.entity_name,
                            o.offering_key,
                            o.total_offering_amount
                                .as_deref()
                                .or(o.offering_amount_status.as_deref())
                                .unwrap_or("-"),
                            o.total_amount_sold.as_deref().unwrap_or("-"),
                            o.latest_form,
                            o.latest_filing_date,
                            o.amendment_count
                        ));
                    }
                    write_stdout_checked(&out)?;
                }
            }
            return Ok(ExitCode::Success);
        }
        Commands::Sanctions(args) => match &args.action {
            SanctionsAction::Parse {
                list,
                from_path,
                alt,
                query,
                limit,
            } => {
                use company_intel::sources::sanctions::{
                    SanctionsListKind, load_sanctions_snapshot, score_sanctions_name_match,
                };
                let kind = SanctionsListKind::parse(list)?;
                let snap =
                    load_sanctions_snapshot(kind, from_path, alt.as_deref(), max_disk_bytes)?;
                if let Some(q) = query.as_deref() {
                    let mut hits = Vec::new();
                    for e in &snap.entries {
                        let mut best: Option<(&'static str, f64, String, bool)> = None;
                        if let Some((mk, sc)) = score_sanctions_name_match(q, &e.primary_name) {
                            best = Some((mk, sc, e.primary_name.clone(), false));
                        }
                        for al in &e.aliases {
                            if let Some((mk, sc)) = score_sanctions_name_match(q, al) {
                                if best.as_ref().map(|b| sc > b.1).unwrap_or(true) {
                                    best = Some((mk, sc, al.clone(), true));
                                }
                            }
                        }
                        if let Some((mk, sc, mname, is_alias)) = best {
                            hits.push(serde_json::json!({
                                "entry_id": e.entry_id,
                                "entity_type": e.entity_type,
                                "primary_name": e.primary_name,
                                "matched_name": mname,
                                "is_alias": is_alias,
                                "match_kind": mk,
                                "score": sc,
                                "programs": e.programs,
                            }));
                        }
                    }
                    let payload = serde_json::json!({
                        "list": kind.label(),
                        "query": q,
                        "total_entries": snap.entries.len(),
                        "raw_sha256": snap.raw_sha256,
                        "matches": hits,
                    });
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&payload, cli.format)?;
                        }
                        _ => {
                            let mut out = format!(
                                "Parsed {} ({} entries, sha256={}) — {} match(es) for '{}'\n",
                                kind.label(),
                                snap.entries.len(),
                                snap.raw_sha256,
                                hits.len(),
                                q
                            );
                            for h in &hits {
                                out.push_str(&format!(
                                    "  [{} {}] #{} ({}) {} via {}\n",
                                    h["match_kind"].as_str().unwrap_or(""),
                                    h["score"],
                                    h["entry_id"].as_str().unwrap_or(""),
                                    h["entity_type"].as_str().unwrap_or(""),
                                    h["primary_name"].as_str().unwrap_or(""),
                                    h["matched_name"].as_str().unwrap_or(""),
                                ));
                            }
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(if hits.is_empty() {
                        ExitCode::Success
                    } else {
                        ExitCode::CompletedWithUnresolved
                    });
                }
                let shown: Vec<_> = snap.entries.iter().take(*limit).collect();
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let payload = serde_json::json!({
                            "list": kind.label(),
                            "total_entries": snap.entries.len(),
                            "raw_sha256": snap.raw_sha256,
                            "entries": shown,
                        });
                        write_json_or_jsonl(&payload, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Parsed {} ({} entries, sha256={}, showing {})\n",
                            kind.label(),
                            snap.entries.len(),
                            snap.raw_sha256,
                            shown.len()
                        );
                        for e in &shown {
                            out.push_str(&format!(
                                "  #{} [{}] {} (aliases={})\n",
                                e.entry_id,
                                e.entity_type,
                                e.primary_name,
                                e.aliases.len()
                            ));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            _ => {
                // Check / Screen use the SQLite store below.
            }
        },
        Commands::Sirene(args) => {
            let file = std::fs::File::open(&args.from_path)?;
            let reader = std::io::BufReader::with_capacity(64 * 1024, file);
            let summary = company_intel::sources::sirene::parse_sirene_legal_units_reader(
                reader,
                args.query.as_deref(),
                Some(args.limit),
            )?;
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&summary, cli.format)?;
                }
                _ => {
                    let mut out = format!(
                        "INSEE Sirene legal units: {} returned / {} matched (truncated={}, excluded non_diffusible={}, invalid_or_siret={})\n",
                        summary.records.len(),
                        summary.total_matched,
                        summary.truncated,
                        summary.excluded_non_diffusible,
                        summary.excluded_invalid_or_siret
                    );
                    for r in &summary.records {
                        out.push_str(&format!(
                            "  {}  {}  status={}  workforce_band={} ({})\n",
                            r.scoped_id,
                            r.legal_name,
                            r.administrative_status,
                            r.workforce_band_range.as_deref().unwrap_or("unknown"),
                            r.workforce_year.as_deref().unwrap_or("-")
                        ));
                    }
                    write_stdout_checked(&out)?;
                }
            }
            return Ok(ExitCode::Success);
        }
        Commands::Groups(args) => {
            if args.compare_exceptions.is_some() && args.compare_from.is_none() {
                return Err(IntelError::InvalidInput(
                    "--compare-exceptions requires --compare-from".to_string(),
                ));
            }
            if args.compare_from.is_some() && args.lei.is_none() {
                return Err(IntelError::InvalidInput(
                    "--compare-from requires --lei".to_string(),
                ));
            }
            let lei_norm = if let Some(ref lei_raw) = args.lei {
                Some(
                    company_intel::normalize::normalize_lei(lei_raw).ok_or_else(|| {
                        IntelError::InvalidInput(format!("invalid LEI '{lei_raw}'"))
                    })?,
                )
            } else {
                None
            };
            let after_role = if args.compare_from.is_some() {
                "after"
            } else {
                "current"
            };
            let (graph, after_fp) = company_intel::sources::gleif_l2::parse_gleif_level2_files(
                &args.from_path,
                args.exceptions.as_deref(),
                after_role,
            )?;
            if let Some(ref lei) = lei_norm {
                let comparison = if let Some(ref before_path) = args.compare_from {
                    let (before_graph, before_fp) =
                        company_intel::sources::gleif_l2::parse_gleif_level2_files(
                            before_path,
                            args.compare_exceptions.as_deref(),
                            "before",
                        )?;
                    Some(
                        company_intel::sources::gleif_l2::compare_gleif_level2_snapshots(
                            lei,
                            &before_graph,
                            &before_fp,
                            &graph,
                            &after_fp,
                        )?,
                    )
                } else {
                    None
                };
                let view =
                    company_intel::sources::gleif_l2::build_group_view(&graph, lei, comparison);
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&view, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(
                            &company_intel::sources::gleif_l2::render_group_view_human(&view),
                        )?;
                    }
                }
            } else {
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&graph, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(
                            &company_intel::sources::gleif_l2::render_group_graph_human(&graph),
                        )?;
                    }
                }
            }
            return Ok(ExitCode::Success);
        }
        Commands::Report(args) => {
            let count = args.row_id.is_some() as u8
                + args.row_index.is_some() as u8
                + args.row_key.is_some() as u8;
            if count != 1 {
                return Err(IntelError::InvalidInput(
                    "specify exactly one of --row-id, --row-index, or --row-key".to_string(),
                ));
            }
            let selector = if let Some(rk) = &args.row_key {
                RowSelector::RowKey(rk)
            } else if let Some(rid) = &args.row_id {
                RowSelector::RowId(rid)
            } else {
                RowSelector::RowIndex(args.row_index.unwrap_or(0))
            };
            let supp_req = ReportSupplementsRequest {
                companyfacts: args.companyfacts.as_deref(),
                relationships: args.relationships.as_deref(),
                exceptions: args.exceptions.as_deref(),
                compare_relationships: args.compare_relationships.as_deref(),
                compare_exceptions: args.compare_exceptions.as_deref(),
            };
            let rep = generate_bundle_report_with_options(
                &args.input,
                selector,
                &args.output,
                &supp_req,
                args.brief,
                max_disk_bytes,
            )?;
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&rep, cli.format)?;
                }
                _ => {
                    let mut out = format!(
                        "Report ({}) written to {} ({} bytes, sha256={})\n  run={}  row={} (#{})  status={}  identity={}  complete={}  synthetic={}",
                        rep.output_kind,
                        rep.output_path,
                        rep.bytes_written,
                        rep.sha256,
                        rep.run_id,
                        rep.row_id,
                        rep.row_index,
                        rep.row_status,
                        rep.identity_state,
                        rep.complete,
                        rep.synthetic_demo
                    );
                    if !rep.supplements.is_empty() {
                        out.push_str("\n  supplements:");
                        for (role, meta) in &rep.supplements {
                            out.push_str(&format!(
                                "\n    {role}: {} ({} bytes, sha256={}, id={})",
                                meta.filename, meta.bytes, meta.sha256, meta.identifier
                            ));
                        }
                    }
                    write_stdout_checked(&out)?;
                }
            }
            return Ok(if rep.complete {
                ExitCode::Success
            } else {
                ExitCode::CompletedWithUnresolved
            });
        }
        Commands::Bundle(args) => match &args.action {
            BundleAction::Verify { path } => {
                let rep = verify_bundle_path(path, max_disk_bytes)?;
                return emit_verify_report(&rep, cli.format);
            }
            BundleAction::Pack { manifest, output } => {
                let rep = pack_bundle(manifest, output, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let state = if rep.complete {
                            "COMPLETE"
                        } else {
                            "PAUSED / INCOMPLETE"
                        };
                        let mut out = format!(
                            "Packed   {} ({state})\n  members  : {}\n  rows     : {}/{} completed (deferred={}, pending={})\n",
                            rep.output_path,
                            rep.members.join(", "),
                            rep.completed_rows.unwrap_or(rep.row_count),
                            rep.row_count,
                            rep.deferred_rows.unwrap_or(0),
                            rep.pending_rows.unwrap_or(0),
                        );
                        out.push_str(&format!(
                            "  size     : {} -> {} bytes (saved {} bytes, {:.2}%)\n  sha256   : {}\n",
                            rep.original_bytes,
                            rep.packed_bytes,
                            rep.saved_bytes,
                            rep.saved_percent,
                            rep.archive_sha256
                        ));
                        if rep.replay_data_present == Some(true)
                            || rep.replay_configured == Some(true)
                            || rep.sample_data_present == Some(true)
                            || rep.sample_dataset_configured == Some(true)
                        {
                            out.push_str(&format!(
                                "  origin   : sample_data={} (configured={})  replay_data={} (configured={})\n",
                                rep.sample_data_present.unwrap_or(false),
                                rep.sample_dataset_configured.unwrap_or(false),
                                rep.replay_data_present.unwrap_or(false),
                                rep.replay_configured.unwrap_or(false)
                            ));
                        }
                        out.push_str(&format!("  privacy  : {}\n", rep.privacy_note));
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            BundleAction::Unpack {
                archive,
                output_dir,
            } => {
                let rep = unpack_bundle(archive, output_dir, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let state = if rep.verify.complete {
                            "COMPLETE"
                        } else {
                            "PAUSED / INCOMPLETE"
                        };
                        let mut out = format!(
                            "Unpacked {} -> {} ({state})\n  members  : {}\n  restored : {} bytes\n  manifest : {}\n",
                            rep.archive_path,
                            rep.output_dir,
                            rep.members.join(", "),
                            rep.restored_bytes,
                            rep.manifest_path
                        );
                        for w in &rep.verify.warnings {
                            out.push_str(&format!("  WARNING  : {w}\n"));
                        }
                        if let Some(next) = &rep.verify.next_step {
                            out.push_str(&format!("  Next     : {next}\n"));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            BundleAction::Explain {
                path,
                row_id,
                row_index,
                row_key,
                field,
            } => {
                let count =
                    row_id.is_some() as u8 + row_index.is_some() as u8 + row_key.is_some() as u8;
                if count != 1 {
                    return Err(IntelError::InvalidInput(
                        "specify exactly one of --row-id, --row-index, or --row-key".to_string(),
                    ));
                }
                let selector = if let Some(rk) = row_key {
                    RowSelector::RowKey(rk)
                } else if let Some(rid) = row_id {
                    RowSelector::RowId(rid)
                } else {
                    RowSelector::RowIndex(row_index.unwrap_or(0))
                };
                let exp = explain_bundle_cell(path, selector, field, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&exp, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&render_explanation_human(&exp))?;
                    }
                }
                let accepted = exp.row_status == "done"
                    && (exp.identity_state == IdentityState::Verified.as_str()
                        || exp.identity_state == IdentityState::UserSelected.as_str());
                return Ok(if accepted {
                    ExitCode::Success
                } else {
                    ExitCode::CompletedWithUnresolved
                });
            }
            BundleAction::Inspect { path } => {
                let rep = inspect_bundle(path, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let state = if rep.complete {
                            "COMPLETE"
                        } else {
                            "PAUSED / INCOMPLETE"
                        };
                        let mut out = format!(
                            "Bundle   {}  ({state}, source={})\n  run_id   : {}  output_version={}  schema={}  envelope={}\n  rows     : {} (completion={:?})\n  identity : {:?}\n  origins  : {:?}\n  fields   : {}\n",
                            rep.path,
                            rep.source_kind,
                            rep.run_id.as_deref().unwrap_or("-"),
                            rep.output_version
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            rep.schema_version.as_deref().unwrap_or("-"),
                            rep.envelope_version.as_deref().unwrap_or("legacy"),
                            rep.row_count,
                            rep.completion_totals,
                            rep.identity_totals,
                            rep.origin_totals,
                            if rep.available_fields.is_empty() {
                                "(none)".to_string()
                            } else {
                                rep.available_fields.join(", ")
                            }
                        );
                        for w in &rep.warnings {
                            out.push_str(&format!("  WARNING  : {w}\n"));
                        }
                        out.push_str("  Next steps:\n");
                        for s in &rep.next_steps {
                            out.push_str(&format!("    {s}\n"));
                        }
                        out.push_str(&format!("  Privacy  : {}\n", rep.privacy_note));
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            BundleAction::Diff {
                old,
                new,
                changes_out,
            } => {
                let rep = diff_bundles(old, new, changes_out.as_deref(), max_disk_bytes)?;
                return emit_diff_report(&rep, cli.format);
            }
            BundleAction::Xlsx { path, output } => {
                let rep = export_bundle_xlsx(path, output, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let state = if rep.complete {
                            "COMPLETE"
                        } else {
                            "PAUSED / INCOMPLETE"
                        };
                        let out = format!(
                            "Excel workbook written to {} ({state}, {} bytes, sha256={})\n  run      : {}  rows={}  accepted={}  flagged={}  facts={}\n  sheets   : {}\n  synthetic: {}\n",
                            rep.output_path,
                            rep.bytes_written,
                            rep.sha256,
                            rep.run_id,
                            rep.total_rows,
                            rep.accepted_rows,
                            rep.review_or_flagged_rows,
                            rep.facts_exported,
                            rep.sheets.join(", "),
                            rep.synthetic_demo
                        );
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(if rep.complete {
                    ExitCode::Success
                } else {
                    ExitCode::CompletedWithUnresolved
                });
            }
            BundleAction::Packet { path, output_dir } => {
                let rep = export_bundle_packet(path, output_dir, max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let state = if rep.complete {
                            "COMPLETE"
                        } else {
                            "PAUSED / INCOMPLETE"
                        };
                        let out = format!(
                            "Deliverable packet written to {} ({state})\n  run      : {}  rows={}  accepted={}  flagged={}  synthetic={}\n  excel    : {} ({} bytes, sha256={})\n  pdfs     : {} file(s) ({} bytes total) in pdfs/\n  manifest : {}\n",
                            rep.output_dir,
                            rep.run_id,
                            rep.total_rows,
                            rep.accepted_rows,
                            rep.review_or_flagged_rows,
                            rep.synthetic_demo,
                            rep.xlsx_path,
                            rep.xlsx_bytes,
                            rep.xlsx_sha256,
                            rep.pdf_count,
                            rep.pdf_total_bytes,
                            rep.manifest_path,
                        );
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(if rep.complete {
                    ExitCode::Success
                } else {
                    ExitCode::CompletedWithUnresolved
                });
            }
        },
        _ => {}
    }

    let data_dir = resolve_data_dir(cli.data_dir.as_deref());
    let mut cfg = AppConfig::default_with_data_dir(data_dir.clone());
    cfg.offline = cli.offline;
    cfg.sample_dataset = cli.sample_dataset;
    cfg.sequential = cli.sequential;
    cfg.max_requests = cli.max_requests;
    cfg.max_disk_bytes = max_disk_bytes;
    if let Some(mw) = cli.max_wait_secs {
        cfg.max_wait_secs = mw;
    }
    cfg.validate()?;

    let store = Store::open(&cfg.data_dir)?;
    let clock = shared_system_clock();

    let build_scheduler = |cfg: &AppConfig,
                           store: &Store,
                           replay: &Option<std::path::PathBuf>|
     -> Result<Scheduler> {
        let transport: Arc<dyn HttpTransport> = if let Some(path) = replay {
            Arc::new(ReplayTransport::from_file(path)?)
        } else {
            Arc::new(ReqwestTransport::new(
                cfg.request_timeout_secs,
                cfg.max_redirects,
            )?)
        };
        Ok(Scheduler::new(
            cfg.clone(),
            store.clone(),
            clock.clone(),
            transport,
        ))
    };

    match cli.command {
        Commands::Lookup(args) => {
            if let Some(ref tk_raw) = args.ticker {
                if tk_raw.trim().is_empty() {
                    return Err(IntelError::InvalidInput(
                        "--ticker cannot be empty or whitespace-only".to_string(),
                    ));
                }
                if company_intel::normalize::normalize_ticker(tk_raw).is_none() {
                    return Err(IntelError::InvalidInput(format!(
                        "invalid --ticker '{tk_raw}': expected 1-24 ASCII alphanumeric characters with optional '.', '-', or '/' separators"
                    )));
                }
            }
            let input = LookupInput {
                row_id: None,
                raw_query: args.query,
                name: args.name,
                domain: args.domain,
                country: args.country,
                registry: args.registry,
                number: args.number,
                lei: args.lei,
                cik: args.cik,
                ticker: args.ticker,
                job_board_urls: args.board_urls,
                extra: Default::default(),
            };
            if input.raw_query.is_none()
                && input.name.is_none()
                && input.domain.is_none()
                && input.lei.is_none()
                && input.cik.is_none()
                && input.ticker.is_none()
                && input.number.is_none()
            {
                return Err(IntelError::InvalidInput(
                    "provide a query, --name, --domain, --lei, --cik, --ticker, or --registry + --number"
                        .to_string(),
                ));
            }
            let opts = LookupOptions {
                requested_fields: parse_csv_list(args.fields.as_deref()),
                enabled_sources: args
                    .sources
                    .as_deref()
                    .map(|s| parse_csv_list(Some(s)).into_iter().collect::<HashSet<_>>()),
                explain: args.explain,
                pinned_datasets: None,
                pinned_dataset_shas: None,
            };
            let sched = build_scheduler(&cfg, &store, &cli.replay)?;
            let rec = run_lookup(&sched, input, &opts).await;
            let text = match cli.format {
                OutputFormat::Human => render_record_human(&rec, args.explain),
                OutputFormat::Json => render_record_json(&rec)?,
                OutputFormat::Jsonl => render_record_jsonl(&rec)?,
                OutputFormat::Csv => render_record_csv(&rec, !args.raw_csv)?,
            };
            write_stdout_checked(&text)?;

            Ok(if rec.identity_state.is_accepted() {
                ExitCode::Success
            } else {
                ExitCode::CompletedWithUnresolved
            })
        }

        Commands::Enrich(args) => {
            let opts = LookupOptions {
                requested_fields: parse_csv_list(args.fields.as_deref()),
                enabled_sources: args
                    .sources
                    .as_deref()
                    .map(|s| parse_csv_list(Some(s)).into_iter().collect::<HashSet<_>>()),
                explain: false,
                pinned_datasets: None,
                pinned_dataset_shas: None,
            };
            let explicit_map = match args.map.as_deref() {
                Some(spec) => ColumnMapping::parse_spec(spec)?,
                None => ColumnMapping::default(),
            };

            if args.dry_run {
                let input = args.input.as_deref().ok_or_else(|| {
                    IntelError::InvalidInput("enrich --dry-run requires an input CSV path".into())
                })?;
                let ds_ns = if cfg.sample_dataset {
                    "sample"
                } else {
                    "normal"
                };
                let report = dry_run_enrich_full(
                    &store,
                    input,
                    &explicit_map,
                    &opts.requested_fields,
                    opts.enabled_sources.as_ref(),
                    cfg.offline,
                    ds_ns,
                    cfg.sec_user_agent.is_some(),
                    cli.replay.is_some(),
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&report, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Dry run  input={}  rows={}  duplicates={}  invalid={}  offline={}  dataset_ns={}\n",
                            report.input_path,
                            report.total_rows,
                            report.duplicate_input_rows,
                            report.invalid_rows.len(),
                            report.offline,
                            report.dataset_namespace
                        );
                        out.push_str(&format!(
                            "Unique   domains={}  names={}  tickers={} (mapped_ciks={} unmatched={} ambiguous={})\n",
                            report.unique_domains,
                            report.unique_names,
                            report.unique_tickers,
                            report.ticker_mapped_ciks,
                            report.ticker_unmatched_count,
                            report.ticker_ambiguous_count
                        ));
                        out.push_str(&format!(
                            "Est reqs {}-{} (potential cold-cache: {}-{}; zero network calls made)\n",
                            report.estimated_requests_min,
                            report.estimated_requests_max,
                            report.potential_cold_requests_min,
                            report.potential_cold_requests_max
                        ));
                        for lds in &report.local_datasets_used {
                            out.push_str(&format!("  Local: {lds}\n"));
                        }
                        for d in &report.destination_services {
                            out.push_str(&format!("  -> {d}\n"));
                        }
                        for m in &report.missing_prerequisites {
                            out.push_str(&format!("  Prerequisite: {m}\n"));
                        }
                        for w in &report.input_warnings {
                            out.push_str(&format!("  Input warning: {w}\n"));
                        }
                        for inv in &report.invalid_rows {
                            out.push_str(&format!("  Warning: {inv}\n"));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                return Ok(ExitCode::Success);
            }

            let sched = build_scheduler(&cfg, &store, &cli.replay)?;
            let res = if let Some(ref run_id) = args.resume {
                run_enrich_resume(&sched, run_id, args.output.as_deref(), args.overwrite).await?
            } else {
                let input = args.input.as_deref().ok_or_else(|| {
                    IntelError::InvalidInput("provide an input CSV path or --resume RUN_ID".into())
                })?;
                run_enrich_new(
                    &sched,
                    input,
                    &explicit_map,
                    &opts,
                    args.output.as_deref(),
                    !args.raw_csv,
                    args.overwrite,
                )
                .await?
            };

            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&res, cli.format)?;
                }
                _ => {
                    let banner = if res.status == "paused" {
                        "PAUSED"
                    } else {
                        "COMPLETED"
                    };
                    let mut out = format!(
                        "Run {}  [{banner}]  status={}  completed={}/{} (deferred={}, pending={})\n",
                        res.run_id,
                        res.status,
                        res.completed_rows,
                        res.total_rows,
                        res.deferred_rows,
                        res.pending_rows
                    );
                    out.push_str(&format!(
                        "  verified={}  review={}  conflict={}  unresolved={}  requests_used={}\n",
                        res.verified_rows,
                        res.review_rows,
                        res.conflict_rows,
                        res.unresolved_rows,
                        res.requests_used
                    ));
                    if let Some(p) = &res.output_csv {
                        out.push_str(&format!("  output   : {p}\n"));
                    }
                    if let Some(p) = &res.evidence_jsonl {
                        out.push_str(&format!("  evidence : {p}\n"));
                    }
                    if let Some(p) = &res.manifest_json {
                        out.push_str(&format!("  manifest : {p}\n"));
                    }
                    if let Some(next) = &res.next_action {
                        out.push_str(&format!("  next     : {next}\n"));
                    }
                    write_stdout_checked(&out)?;
                }
            }

            if res.status == "paused" {
                Ok(ExitCode::SafelyPaused)
            } else if res.review_rows > 0 || res.conflict_rows > 0 || res.unresolved_rows > 0 {
                Ok(ExitCode::CompletedWithUnresolved)
            } else {
                Ok(ExitCode::Success)
            }
        }

        Commands::Review(args) => {
            if args.export.is_some() && (args.apply.is_some() || args.preview) {
                return Err(IntelError::InvalidInput(
                    "cannot combine --export with --apply or --preview".to_string(),
                ));
            }
            if args.preview && args.output.is_some() {
                return Err(IntelError::InvalidInput(
                    "cannot combine --preview with --output (preview writes no files)".to_string(),
                ));
            }
            if args.preview && args.apply.is_none() {
                return Err(IntelError::InvalidInput(
                    "--preview requires --apply <decisions.csv>".to_string(),
                ));
            }

            if let Some(export_path) = args.export {
                let count = export_review_queue_with_options(
                    &store,
                    &args.run_id,
                    &export_path,
                    args.overwrite,
                    args.include_decided,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "run_id": args.run_id,
                            "exported_rows": count,
                            "path": export_path.display().to_string(),
                            "include_decided": args.include_decided,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Exported {count} candidate row(s) for run {} to {}",
                            args.run_id,
                            export_path.display()
                        ))?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            if let Some(decisions_path) = args.apply {
                if args.preview {
                    let rep = preview_decisions_csv(
                        &store,
                        &args.run_id,
                        &decisions_path,
                        clock.as_ref(),
                    )?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&rep, cli.format)?;
                        }
                        _ => {
                            let mut out = format!(
                                "Preview (NO changes written)  run={}  output_version={}\n  actions={}  select={}  reject={}  revert={}  blank_ignored={}\n",
                                rep.run_id,
                                rep.output_version,
                                rep.total_actions,
                                rep.applied,
                                rep.rejected,
                                rep.reverted,
                                rep.blank_lines_ignored
                            );
                            for ch in &rep.sample_changes {
                                out.push_str(&format!(
                                    "  row={}  {}  {} -> {}  fields=[{}]\n",
                                    ch.row_id,
                                    ch.action,
                                    ch.from_state,
                                    ch.to_state,
                                    ch.affected_fields.join(",")
                                ));
                            }
                            if rep.changes_truncated {
                                out.push_str("  (sample truncated to 25 rows)\n");
                            }
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(ExitCode::Success);
                }

                // Pre-check destination conflicts BEFORE mutating the database.
                if let Some(ref out_path) = args.output {
                    let parent = out_path
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."));
                    let stem = out_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("results");
                    let ev_path = parent.join(format!("{stem}.evidence.jsonl"));
                    let man_path = parent.join(format!("{stem}.manifest.json"));
                    if !args.overwrite
                        && (out_path.exists() || ev_path.exists() || man_path.exists())
                    {
                        return Err(IntelError::InvalidInput(format!(
                            "one or more output files already exist near '{}'; refusing before applying decisions (choose a new path or pass --overwrite)",
                            out_path.display()
                        )));
                    }
                }

                let rep =
                    apply_decisions_csv(&store, &args.run_id, &decisions_path, clock.as_ref())?;
                if let Some(ref out_path) = args.output {
                    if let Err(export_err) = export_run_outputs(
                        &store,
                        &args.run_id,
                        out_path,
                        !args.raw_csv,
                        args.overwrite,
                        clock.now(),
                    ) {
                        return Err(IntelError::Io(std::io::Error::other(format!(
                            "decisions WERE COMMITTED to SQLite (run={}, output_version={}, applied={}, rejected={}, reverted={}), but exporting to '{}' failed: {export_err}. Do NOT re-apply decisions; recover export with: intel runs export {} --output {}",
                            rep.run_id,
                            rep.output_version,
                            rep.applied,
                            rep.rejected,
                            rep.reverted,
                            out_path.display(),
                            rep.run_id,
                            out_path.display()
                        ))));
                    }
                }
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Applied={}  rejected={}  reverted={}  output_version={}  affected={}",
                            rep.applied,
                            rep.rejected,
                            rep.reverted,
                            rep.output_version,
                            rep.affected_row_ids.join(",")
                        ))?;
                    }
                }
                return Ok(ExitCode::Success);
            }
            Err(IntelError::InvalidInput(
                "specify --export <file.csv> or --apply <decisions.csv>".to_string(),
            ))
        }

        Commands::Runs(args) => match args.action {
            RunsAction::List { limit } => {
                let runs = store.list_runs(limit)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let summaries: Vec<serde_json::Value> = runs
                            .iter()
                            .map(|r| {
                                let pause = if r.status == "paused" {
                                    store.latest_pause_reason(&r.run_id).ok().flatten()
                                } else {
                                    None
                                };
                                let next_action = if r.status == "paused" {
                                    format!("intel enrich --resume {}", r.run_id)
                                } else if r.review_rows > 0 || r.conflict_rows > 0 {
                                    format!("intel review {} --export queue.csv", r.run_id)
                                } else {
                                    format!("intel runs export {} --output results.csv", r.run_id)
                                };
                                serde_json::json!({
                                    "run_id": r.run_id,
                                    "status": r.status,
                                    "completed_rows": r.completed_rows,
                                    "total_rows": r.total_rows,
                                    "verified_rows": r.verified_rows,
                                    "review_rows": r.review_rows,
                                    "conflict_rows": r.conflict_rows,
                                    "unresolved_rows": r.unresolved_rows,
                                    "dataset_namespace": r.dataset_namespace.as_deref().unwrap_or("legacy_unknown"),
                                    "output_version": r.output_version,
                                    "requests_used": r.requests_used,
                                    "pause_reason": pause,
                                    "updated_at": r.updated_at,
                                    "next_action": next_action,
                                })
                            })
                            .collect();
                        write_collection_json_or_jsonl(&summaries, cli.format)?;
                    }
                    _ => {
                        if runs.is_empty() {
                            write_stdout_checked("No runs recorded.")?;
                        } else {
                            let mut out = String::from("Recent runs\n");
                            for r in &runs {
                                let ds_ns = r.dataset_namespace.as_deref().unwrap_or("legacy");
                                out.push_str(&format!(
                                    "  {}  {:<10}  {}/{}  v={}  req={}  ds={}  ok={} rev={} conf={} unres={}\n",
                                    r.run_id,
                                    r.status,
                                    r.completed_rows,
                                    r.total_rows,
                                    r.output_version,
                                    r.requests_used,
                                    ds_ns,
                                    r.verified_rows,
                                    r.review_rows,
                                    r.conflict_rows,
                                    r.unresolved_rows
                                ));
                            }
                            write_stdout_checked(&out)?;
                        }
                    }
                }
                Ok(ExitCode::Success)
            }
            RunsAction::Show { run_id } => {
                let meta = store
                    .get_run(&run_id)?
                    .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;
                let pause = if meta.status == "paused" {
                    store.latest_pause_reason(&run_id)?
                } else {
                    None
                };
                let pins: serde_json::Value = meta
                    .dataset_pins_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str(j).ok())
                    .unwrap_or(serde_json::Value::Null);
                let next_action = if meta.status == "paused" {
                    format!("intel enrich --resume {}", meta.run_id)
                } else if meta.review_rows > 0 || meta.conflict_rows > 0 {
                    format!("intel review {} --export queue.csv", meta.run_id)
                } else {
                    format!("intel runs export {} --output results.csv", meta.run_id)
                };
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "run_id": meta.run_id,
                            "status": meta.status,
                            "completed_rows": meta.completed_rows,
                            "total_rows": meta.total_rows,
                            "verified_rows": meta.verified_rows,
                            "review_rows": meta.review_rows,
                            "conflict_rows": meta.conflict_rows,
                            "unresolved_rows": meta.unresolved_rows,
                            "output_version": meta.output_version,
                            "requests_used": meta.requests_used,
                            "schema_version": meta.schema_version,
                            "resolver_version": meta.resolver_version,
                            "dataset_namespace": meta.dataset_namespace.as_deref().unwrap_or("legacy_unknown"),
                            "dataset_pins": pins,
                            "pause_reason": pause,
                            "created_at": meta.created_at,
                            "updated_at": meta.updated_at,
                            "next_action": next_action,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Run {}  status={}  completed={}/{}  output_version={}\n",
                            meta.run_id,
                            meta.status,
                            meta.completed_rows,
                            meta.total_rows,
                            meta.output_version
                        );
                        out.push_str(&format!(
                            "  verified={}  review={}  conflict={}  unresolved={}  requests_used={}\n",
                            meta.verified_rows,
                            meta.review_rows,
                            meta.conflict_rows,
                            meta.unresolved_rows,
                            meta.requests_used
                        ));
                        out.push_str(&format!(
                            "  dataset_namespace={}  pins={}\n",
                            meta.dataset_namespace
                                .as_deref()
                                .unwrap_or("legacy_unknown"),
                            pins
                        ));
                        if let Some(pr) = pause {
                            out.push_str(&format!("  pause_reason={pr}\n"));
                        }
                        out.push_str(&format!("  next_action: {next_action}\n"));
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            RunsAction::Export {
                run_id,
                output,
                overwrite,
                raw_csv,
            } => {
                let meta = store
                    .get_run(&run_id)?
                    .ok_or_else(|| IntelError::NotFound(format!("run '{run_id}' not found")))?;
                let (ev_path, man_path) =
                    export_run_outputs(&store, &run_id, &output, !raw_csv, overwrite, clock.now())?;
                let counts = store.reconcile_run_counts(&run_id)?;
                let partial = counts.completed_rows < counts.total_rows;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "run_id": run_id,
                            "status": if partial && meta.status == "running" { "running" } else if partial { "paused" } else { "completed" },
                            "complete": !partial,
                            "partial": partial,
                            "completed_rows": counts.completed_rows,
                            "deferred_rows": counts.deferred_rows,
                            "pending_rows": counts.pending_rows,
                            "total_rows": counts.total_rows,
                            "output_version": meta.output_version,
                            "output_csv": output.display().to_string(),
                            "evidence_jsonl": ev_path.display().to_string(),
                            "manifest_json": man_path.display().to_string(),
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let partial_note = if partial {
                            format!(
                                " [PAUSED / PARTIAL — {} deferred, {} pending; resume with `intel enrich --resume {run_id}`]",
                                counts.deferred_rows, counts.pending_rows
                            )
                        } else {
                            String::new()
                        };
                        write_stdout_checked(&format!(
                            "Exported run {} (v={}, {}/{} completed){partial_note} to {}",
                            run_id,
                            meta.output_version,
                            counts.completed_rows,
                            counts.total_rows,
                            output.display()
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
            RunsAction::Diff {
                old_run_id,
                new_run_id,
                changes_out,
            } => {
                let rep = diff_runs_with_options(
                    &store,
                    &old_run_id,
                    &new_run_id,
                    changes_out.as_deref(),
                    max_disk_bytes,
                )?;
                emit_diff_report(&rep, cli.format)
            }
            RunsAction::AuditTickers { run_id } => {
                let rep = company_intel::ticker_audit::audit_run_tickers(&store, &run_id)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(
                            &company_intel::ticker_audit::render_ticker_audit_human(&rep),
                        )?;
                    }
                }
                Ok(if rep.ok {
                    ExitCode::Success
                } else {
                    ExitCode::CompletedWithUnresolved
                })
            }
        },

        Commands::Financials(args) => {
            let sched = build_scheduler(&cfg, &store, &cli.replay)?;
            let (summary_opt, report) =
                company_intel::sources::sec::lookup_company_facts(&sched, &args.cik).await;
            let Some(summary) = summary_opt else {
                return Err(IntelError::InvalidInput(format!(
                    "SEC companyfacts fetch did not produce verified facts ({}): {}",
                    report.status, report.detail
                )));
            };
            emit_financials_summary(&summary, cli.format)?;
            Ok(ExitCode::Success)
        }

        Commands::Verify(_)
        | Commands::Bundle(_)
        | Commands::Report(_)
        | Commands::Storage(_)
        | Commands::FormD(_)
        | Commands::Sirene(_)
        | Commands::Groups(_) => {
            unreachable!("handled before opening SQLite store")
        }

        Commands::Search(args) => {
            let filter = DiscoveryFilter {
                run_id: args.run_id,
                q: args.q,
                state: args.state,
                country: args.country,
                company_status: args.company_status,
                missing: args.missing,
                signal: args.signal,
            };
            let page = query_saved_rows(&store, &filter, args.page, args.limit)?;
            match cli.format {
                OutputFormat::Json => write_json_or_jsonl(&page, cli.format)?,
                OutputFormat::Jsonl => write_collection_json_or_jsonl(&page.items, cli.format)?,
                _ => {
                    if page.items.is_empty() {
                        write_stdout_checked("No matching saved rows.")?;
                    } else {
                        let mut out = format!(
                            "Matches: {} (page {}, showing {})\n",
                            page.total,
                            page.page,
                            page.items.len()
                        );
                        for it in &page.items {
                            let st = it.identity_state.as_deref().unwrap_or(&it.status);
                            out.push_str(&format!(
                                "  {} #{}  id={}  state={}  name={}  country={}  jobs={}\n",
                                it.run_id,
                                it.row_index,
                                it.row_id,
                                st,
                                it.legal_name.as_deref().unwrap_or("-"),
                                it.country.as_deref().unwrap_or("-"),
                                it.open_postings
                                    .as_ref()
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "-".to_string())
                            ));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
            }
            Ok(ExitCode::Success)
        }

        Commands::Dashboard(args) => {
            let print_json = matches!(cli.format, OutputFormat::Json | OutputFormat::Jsonl);
            run_dashboard_with_options(
                cfg, store, clock, cli.replay, args.port, print_json, args.open,
            )
            .await?;
            Ok(ExitCode::Success)
        }

        Commands::Watch(args) => match args.action {
            WatchAction::Create { name } => {
                let wf = create_watchlist(&cfg.data_dir, &name, clock.now())?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&wf, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!("Created watchlist '{}'.", wf.name))?;
                    }
                }
                Ok(ExitCode::Success)
            }
            WatchAction::Add {
                name,
                run_id,
                row_id,
                rebaseline,
                expect_baseline_run,
                expect_output_version,
                reason,
            } => {
                let opts = company_intel::watchlist::WatchAddOptions {
                    rebaseline,
                    expect_baseline_run,
                    expect_output_version,
                    reason,
                };
                let entry = company_intel::watchlist::add_confirmed_watch_with_options(
                    &cfg.data_dir,
                    &store,
                    &name,
                    &run_id,
                    &row_id,
                    clock.now(),
                    &opts,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&entry, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Added baseline row '{}' ({}) to watchlist '{}'.",
                            entry.row_id, entry.baseline_scoped_id, name
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
            WatchAction::Check { name, run_id } => {
                let rep = check_watchlist_against_run(
                    &cfg.data_dir,
                    &store,
                    &name,
                    &run_id,
                    clock.now(),
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Watch '{}' check vs {}  checked={}  new_alerts={}  suppressed_dups={}  baselines_preserved={}  missing={}\n",
                            rep.watchlist,
                            rep.run_id,
                            rep.checked_entries,
                            rep.new_alerts.len(),
                            rep.suppressed_duplicates,
                            rep.baseline_preserved_count,
                            rep.missing_entries.len()
                        );
                        for w in &rep.warnings {
                            out.push_str(&format!("  [warning] {w}\n"));
                        }
                        for a in &rep.new_alerts {
                            out.push_str(&format!("  [{} / {}] {}\n", a.class, a.kind, a.summary));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            WatchAction::Show { name } => {
                let wf = load_watchlist(&cfg.data_dir, &name)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&wf, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Watchlist '{}'  entries={}  alerts={}\n",
                            wf.name,
                            wf.entries.len(),
                            wf.alerts.len()
                        );
                        for a in &wf.alerts {
                            let ack = if a.acknowledged { "ACK" } else { "OPEN" };
                            out.push_str(&format!(
                                "  [{ack} / {}] {}  key={}\n",
                                a.kind, a.summary, a.event_key
                            ));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            WatchAction::Ack { name, event_key } => {
                let a = acknowledge_alert(&cfg.data_dir, &name, &event_key, clock.now())?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&a, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!("Acknowledged alert '{}'.", a.event_key))?;
                    }
                }
                Ok(ExitCode::Success)
            }
        },

        Commands::History(args) => match args.action {
            HistoryAction::Jobs {
                old_run,
                new_run,
                row_id,
            } => {
                let rep = company_intel::jobs_history::compare_runs_jobs_history(
                    &store, &old_run, &new_run, &row_id,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "Jobs history  {} -> {}  row={}  status={}  identity_relation={}\n",
                            rep.old_run_id,
                            rep.new_run_id,
                            rep.row_id,
                            rep.status,
                            rep.identity_relation.as_deref().unwrap_or("-")
                        );
                        for w in &rep.warnings {
                            out.push_str(&format!("  [warning] {w}\n"));
                        }
                        for b in &rep.boards {
                            out.push_str(&format!(
                                "  {}:{}  status={}  new={}  open={}  changed={}  no_longer_listed={}\n    {}\n",
                                b.provider,
                                b.board_token,
                                b.delta.status,
                                b.delta.newly_observed.len(),
                                b.delta.still_open.len(),
                                b.delta.changed.len(),
                                b.delta.no_longer_listed.len(),
                                b.delta.note
                            ));
                        }
                        out.push_str(&format!("  Note: {}\n", rep.note));
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            HistoryAction::Timeline { run_id, row_id } => {
                let rep =
                    company_intel::jobs_history::build_run_row_timeline(&store, &run_id, &row_id)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        let origin_banner = if rep.synthetic_demo {
                            format!("  [SYNTHETIC ORIGIN: {}]\n", rep.origin_tags.join(", "))
                        } else {
                            String::new()
                        };
                        let mut out = format!(
                            "Timeline  run={}  row={}  subject={}  events={}  synthetic={}\n{origin_banner}",
                            rep.run_id,
                            rep.row_id,
                            rep.subject_id.as_deref().unwrap_or("-"),
                            rep.events.len(),
                            rep.synthetic_demo
                        );
                        for w in &rep.warnings {
                            out.push_str(&format!("  [warning] {w}\n"));
                        }
                        for ev in &rep.events {
                            let ev_orig = if ev.synthetic_demo {
                                format!(" [synthetic:{}]", ev.origin_tags.join(","))
                            } else {
                                String::new()
                            };
                            out.push_str(&format!(
                                "  {}  [{} / {}]{ev_orig} {}  {}\n",
                                ev.event_date,
                                ev.event_kind,
                                ev.publisher,
                                ev.headline,
                                ev.reference_url
                            ));
                        }
                        out.push_str(&format!("  Note: {}\n", rep.note));
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
        },

        Commands::Explain(args) => {
            let count = args.row.is_some() as u8
                + args.row_id.is_some() as u8
                + args.row_index.is_some() as u8
                + args.row_key.is_some() as u8;
            if count != 1 {
                return Err(IntelError::InvalidInput(
                    "specify exactly one of --row, --row-id, --row-index, or --row-key".to_string(),
                ));
            }
            let selector = if let Some(ref rk) = args.row_key {
                RowSelector::RowKey(rk)
            } else if let Some(ref rid) = args.row_id {
                RowSelector::RowId(rid)
            } else if let Some(idx) = args.row_index {
                RowSelector::RowIndex(idx)
            } else {
                RowSelector::Auto(args.row.as_deref().unwrap_or(""))
            };
            let exp = explain_cell_selected(&store, &args.run_id, selector, &args.field)?;
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&exp, cli.format)?;
                }
                _ => {
                    write_stdout_checked(&render_explanation_human(&exp))?;
                }
            }
            let accepted = exp.row_status == "done"
                && (exp.identity_state == IdentityState::Verified.as_str()
                    || exp.identity_state == IdentityState::UserSelected.as_str());
            Ok(if accepted {
                ExitCode::Success
            } else {
                ExitCode::CompletedWithUnresolved
            })
        }

        Commands::Sources(args) => match args.action {
            SourcesAction::Status => {
                let descs = all_descriptors();
                let states = store.list_provider_states()?;
                let datasets = store.active_dataset_versions()?;
                let sec_ready = cfg.sec_user_agent.is_some();

                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "sec_user_agent_configured": sec_ready,
                            "active_datasets": datasets,
                            "descriptors": descs,
                            "runtime_states": states,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let mut out = String::from("Sources status\n");
                        for d in &descs {
                            let ready = match d.id {
                                "sec-edgar" if !sec_ready => "NEEDS INTEL_SEC_USER_AGENT",
                                "companies-house-basic"
                                    if !datasets.contains_key("companies-house-basic") =>
                                {
                                    "OPTIONAL SNAPSHOT NOT IMPORTED"
                                }
                                _ => "READY",
                            };
                            out.push_str(&format!(
                                "  {:<24} {:<32} {}\n    {}\n",
                                d.id, ready, d.quota_scope, d.prerequisites
                            ));
                        }
                        if !states.is_empty() {
                            out.push_str("\nProvider request statistics\n");
                            for s in &states {
                                let cd = s
                                    .cooldown_until
                                    .map(|t| t.to_rfc3339())
                                    .unwrap_or_else(|| "none".to_string());
                                out.push_str(&format!(
                                    "  {:<18} attempts={} hit+={} hit-={} coal={} err={} 429={} 304={} rps={:.2}/{:.2} cooldown={}\n",
                                    s.provider,
                                    s.attempts,
                                    s.cache_hits_positive,
                                    s.cache_hits_negative,
                                    s.coalesced,
                                    s.errors,
                                    s.throttles_429,
                                    s.conditional_304,
                                    s.current_rps,
                                    s.max_rps,
                                    cd
                                ));
                            }
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
        },

        Commands::Cache(args) => match args.action {
            CacheAction::Stats => {
                let stats = store.cache_stats(clock.now())?;
                let disk = store.disk_usage_bytes();
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "data_dir": cfg.data_dir,
                            "disk": disk,
                            "disk_budget_bytes": cfg.max_disk_bytes,
                            "cache": stats,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let mut out = format!("Cache stats  dir={}\n", cfg.data_dir.display());
                        out.push_str(&format!(
                            "  entries={}  positive={}  negative_misses={}  expired={}\n",
                            stats.total_entries,
                            stats.positive_entries,
                            stats.negative_entries,
                            stats.expired_entries
                        ));
                        out.push_str(&format!(
                            "  disk_total={} bytes (db={} wal={} datasets={}) / budget={} bytes\n",
                            disk.total_bytes,
                            disk.db_bytes,
                            disk.wal_bytes,
                            disk.datasets_bytes,
                            cfg.max_disk_bytes
                        ));
                        for p in &stats.by_provider {
                            out.push_str(&format!(
                                "    {:<20} entries={} bytes={} neg_misses={}\n",
                                p.provider, p.entries, p.body_bytes, p.negative_misses
                            ));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            CacheAction::Prune { target_free } => {
                let bytes = parse_byte_size(&target_free)?;
                let freed = store.cache_evict_to_budget(bytes, clock.now())?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "freed_bytes": freed,
                            "target_free_bytes": bytes,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Freed {freed} bytes of replaceable cache."
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
        },

        Commands::Datasets(args) => match args.action {
            DatasetsAction::List => {
                let cat = catalog();
                let active = store.list_datasets()?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "catalog": cat,
                            "installed": active,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let mut out = String::from("Optional local datasets (all opt-in)\n");
                        for c in &cat {
                            out.push_str(&format!(
                                "  {:<24} {}\n    {}\n",
                                c.id, c.display_name, c.notes
                            ));
                        }
                        if !active.is_empty() {
                            out.push_str("\nInstalled snapshots\n");
                            for d in &active {
                                let q = if d.quarantined { " QUARANTINED" } else { "" };
                                out.push_str(&format!(
                                    "  {:<24} ver={} ns={} origin={} rows={} active={}{q} retrieved={}\n",
                                    d.dataset_id,
                                    d.version,
                                    d.dataset_namespace,
                                    d.origin_kind,
                                    d.row_count,
                                    d.is_active,
                                    d.retrieved_at
                                ));
                            }
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            DatasetsAction::Update {
                dataset,
                from_path,
                alt,
                effective_date,
                dry_run,
            } => {
                if dry_run || (from_path.is_none() && dataset.is_none()) {
                    let reps = dry_run_update(&store, dataset.as_deref(), cfg.max_disk_bytes)?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_collection_json_or_jsonl(&reps, cli.format)?;
                        }
                        _ => {
                            let mut out = String::new();
                            for r in &reps {
                                out.push_str(&format!("  {} : {}\n", r.dataset_id, r.action));
                                for n in &r.notes {
                                    out.push_str(&format!("    - {n}\n"));
                                }
                            }
                            write_stdout_checked(&out)?;
                        }
                    }
                    return Ok(ExitCode::Success);
                }
                let id = dataset.as_deref().ok_or_else(|| {
                    IntelError::InvalidInput("specify dataset id with --from <file>".into())
                })?;
                if let Some(fp) = from_path {
                    let rep = import_local_dataset_ns_with_alt(
                        &store,
                        id,
                        &fp,
                        alt.as_deref(),
                        effective_date.as_deref(),
                        cfg.max_disk_bytes,
                        cfg.sample_dataset,
                    )?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&rep, cli.format)?;
                        }
                        _ => {
                            write_stdout_checked(&format!(
                                "Dataset {} version={} rows={} (input={} dup={}) bytes={} sha256={} ({})\n",
                                rep.dataset_id,
                                rep.version.as_deref().unwrap_or("-"),
                                rep.row_count.unwrap_or(0),
                                rep.input_rows.unwrap_or(rep.row_count.unwrap_or(0)),
                                rep.duplicate_rows.unwrap_or(0),
                                rep.byte_size.unwrap_or(0),
                                rep.sha256.as_deref().unwrap_or("-"),
                                rep.action
                            ))?;
                        }
                    }
                    return Ok(ExitCode::Success);
                }
                // Automatic remote bulk downloads remain intentionally opt-in via explicit local import
                // or future streaming downloader to prevent multi-GB surprises.
                let reps = dry_run_update(&store, Some(id), cfg.max_disk_bytes)?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        let json = serde_json::json!({
                            "dataset_id": id,
                            "download_initiated": false,
                            "message": format!(
                                "No automatic bulk download initiated for '{id}'. Download the official snapshot yourself and run: intel datasets update {id} --from <downloaded-file>"
                            ),
                            "plans": reps,
                        });
                        write_json_or_jsonl(&json, cli.format)?;
                    }
                    _ => {
                        let mut out = format!(
                            "No automatic bulk download initiated for '{id}'. Download the official snapshot yourself and run:\n  intel datasets update {id} --from <downloaded-file>\n"
                        );
                        for r in reps {
                            out.push_str(&format!("  Info: {}\n", r.action));
                        }
                        write_stdout_checked(&out)?;
                    }
                }
                Ok(ExitCode::Success)
            }
            DatasetsAction::PreviewMultipart { manifest } => {
                let parts = load_multipart_manifest(&manifest)?;
                let plan = company_intel::datasets::preview_multipart_download(
                    &parts,
                    cfg.max_disk_bytes,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&plan, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Multipart plan  snapshot={}  parts={}  bytes={}  max_disk={}  fits_budget={}\n  files: {}\n",
                            plan.snapshot_date,
                            plan.total_parts,
                            plan.total_expected_bytes,
                            plan.max_disk_bytes,
                            plan.fits_budget,
                            plan.files.join(", ")
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
            DatasetsAction::StageMultipart {
                manifest,
                staging_dir,
            } => {
                let parts = load_multipart_manifest(&manifest)?;
                let sched = build_scheduler(&cfg, &store, &cli.replay)?;
                let res = company_intel::datasets::stage_multipart_download(
                    &sched,
                    &parts,
                    &staging_dir,
                    cfg.max_disk_bytes,
                )
                .await?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&res, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Staged multipart snapshot={}  verified={}  fetched={}  resumed={}  bytes={}\n",
                            res.snapshot_date,
                            res.parts_verified,
                            res.parts_fetched,
                            res.parts_resumed_from_staging,
                            res.total_bytes_staged
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
            DatasetsAction::ActivateMultipart {
                dataset,
                manifest,
                staging_dir,
                dry_run: _,
            } => {
                let parts = load_multipart_manifest(&manifest)?;
                let rep = activate_multipart_ch(
                    &store,
                    &dataset,
                    &parts,
                    &staging_dir,
                    cfg.max_disk_bytes,
                    cfg.sample_dataset,
                )?;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&rep, cli.format)?;
                    }
                    _ => {
                        write_stdout_checked(&format!(
                            "Multipart dataset {} version={} parts={} rows={} (input={} dup={}) bytes={} sha256={} ({})\n",
                            rep.dataset_id,
                            rep.version,
                            rep.parts_verified,
                            rep.row_count,
                            rep.input_rows,
                            rep.duplicate_rows,
                            rep.byte_size,
                            rep.sha256,
                            rep.action
                        ))?;
                    }
                }
                Ok(ExitCode::Success)
            }
        },
        Commands::Discover(_) => unreachable!("handled before Store::open"),

        Commands::Sanctions(args) => {
            use company_intel::security::csv_formula_safe;
            use company_intel::sources::sanctions::{SanctionsListKind, render_sanctions_human};
            let ns = if cfg.sample_dataset {
                "sample"
            } else {
                "normal"
            };
            let parse_lists = |spec: &str| -> Result<Vec<SanctionsListKind>> {
                let s = spec.trim();
                if s.is_empty() || s.eq_ignore_ascii_case("all") {
                    return Ok(vec![
                        SanctionsListKind::Ofac,
                        SanctionsListKind::Eu,
                        SanctionsListKind::Uk,
                        SanctionsListKind::Un,
                    ]);
                }
                let mut out = Vec::new();
                for tok in s.split(',') {
                    let k = SanctionsListKind::parse(tok)?;
                    if !out.contains(&k) {
                        out.push(k);
                    }
                }
                Ok(out)
            };

            match args.action {
                SanctionsAction::Parse { .. } => unreachable!("handled before Store::open"),
                SanctionsAction::Check {
                    name,
                    country,
                    lists,
                } => {
                    let requested = parse_lists(&lists)?;
                    let res = store.screen_name_against_sanctions_ns(
                        &name,
                        country.as_deref(),
                        &requested,
                        ns,
                    )?;
                    match cli.format {
                        OutputFormat::Json | OutputFormat::Jsonl => {
                            write_json_or_jsonl(&res, cli.format)?;
                        }
                        OutputFormat::Csv => {
                            let mut wtr = csv::Writer::from_writer(Vec::new());
                            wtr.write_record([
                                "query_name",
                                "query_country",
                                "status",
                                "match_count",
                                "lists_missing",
                                "top_list",
                                "top_entry_id",
                                "top_primary_name",
                                "top_score",
                            ])?;
                            let top = res.matches.first();
                            wtr.write_record([
                                csv_formula_safe(&res.query_name),
                                csv_formula_safe(res.query_country.as_deref().unwrap_or("")),
                                csv_formula_safe(&res.status),
                                res.matches.len().to_string(),
                                csv_formula_safe(&res.lists_missing.join("; ")),
                                csv_formula_safe(top.map(|m| m.list_label.as_str()).unwrap_or("")),
                                csv_formula_safe(top.map(|m| m.entry_id.as_str()).unwrap_or("")),
                                csv_formula_safe(
                                    top.map(|m| m.primary_name.as_str()).unwrap_or(""),
                                ),
                                top.map(|m| format!("{:.3}", m.score)).unwrap_or_default(),
                            ])?;
                            let bytes = wtr
                                .into_inner()
                                .map_err(|e| IntelError::Fatal(e.to_string()))?;
                            write_stdout_checked(&String::from_utf8_lossy(&bytes))?;
                        }
                        OutputFormat::Human => {
                            write_stdout_checked(&render_sanctions_human(&res))?;
                        }
                    }
                    Ok(if res.status == "no_match_in_loaded_lists" {
                        ExitCode::Success
                    } else {
                        ExitCode::CompletedWithUnresolved
                    })
                }
                SanctionsAction::Screen {
                    input,
                    name_col,
                    country_col,
                    lists,
                    output,
                    overwrite,
                    raw_csv,
                } => {
                    use std::io::Read as _;
                    let requested = parse_lists(&lists)?;
                    let csv_bytes = if company_intel::xlsx::is_xlsx_path(&input) {
                        const MAX_XLSX: u64 = 32 * 1024 * 1024;
                        let f = std::fs::File::open(&input)?;
                        let mut b = Vec::new();
                        f.take(MAX_XLSX + 1).read_to_end(&mut b)?;
                        if b.len() as u64 > MAX_XLSX {
                            return Err(IntelError::InvalidInput(
                                "XLSX input exceeds 32 MiB safety cap".into(),
                            ));
                        }
                        company_intel::xlsx::parse_xlsx_bytes_to_csv(&b)?
                            .csv_text
                            .into_bytes()
                    } else {
                        std::fs::read(&input)?
                    };
                    let text = csv_bytes
                        .strip_prefix(b"\xef\xbb\xbf")
                        .unwrap_or(&csv_bytes);
                    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text);
                    let headers: Vec<String> = rdr
                        .headers()
                        .map_err(|e| IntelError::InvalidInput(format!("CSV header error: {e}")))?
                        .iter()
                        .map(|h| h.trim().to_string())
                        .collect();
                    let find_ci = |target: Option<&str>, defaults: &[&str]| -> Option<usize> {
                        if let Some(t) = target {
                            headers
                                .iter()
                                .position(|h| h.eq_ignore_ascii_case(t.trim()))
                        } else {
                            headers.iter().position(|h| {
                                let lo = h.to_ascii_lowercase();
                                defaults.iter().any(|d| lo == *d)
                            })
                        }
                    };
                    let idx_name = find_ci(
                        name_col.as_deref(),
                        &[
                            "company",
                            "name",
                            "legal_name",
                            "vendor",
                            "vendor_name",
                            "supplier",
                        ],
                    )
                    .ok_or_else(|| {
                        IntelError::InvalidInput(
                            "could not find company name column; pass --name-col <HEADER>".into(),
                        )
                    })?;
                    let idx_country = find_ci(
                        country_col.as_deref(),
                        &["country", "jurisdiction", "country_code"],
                    );

                    let mut results = Vec::new();
                    let mut any_flag = false;
                    for rec_res in rdr.records() {
                        let rec = rec_res
                            .map_err(|e| IntelError::InvalidInput(format!("CSV row error: {e}")))?;
                        let qname = rec.get(idx_name).unwrap_or("").trim();
                        if qname.is_empty() {
                            continue;
                        }
                        let qcountry = idx_country
                            .and_then(|i| rec.get(i))
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let r = store
                            .screen_name_against_sanctions_ns(qname, qcountry, &requested, ns)?;
                        if r.status != "no_match_in_loaded_lists" {
                            any_flag = true;
                        }
                        results.push(r);
                    }

                    if let Some(ref out_path) = output {
                        if out_path.exists() && !overwrite {
                            return Err(IntelError::InvalidInput(format!(
                                "output file '{}' already exists (pass --overwrite to replace)",
                                out_path.display()
                            )));
                        }
                        if let Some(parent) = out_path.parent() {
                            if !parent.as_os_str().is_empty() {
                                std::fs::create_dir_all(parent)?;
                            }
                        }
                        let safe = |v: &str| {
                            if raw_csv {
                                v.to_string()
                            } else {
                                csv_formula_safe(v)
                            }
                        };
                        let mut wtr = csv::Writer::from_writer(Vec::new());
                        wtr.write_record([
                            "query_name",
                            "query_country",
                            "status",
                            "match_count",
                            "lists_missing",
                            "top_list",
                            "top_entry_id",
                            "top_entity_type",
                            "top_primary_name",
                            "top_matched_name",
                            "top_score",
                        ])?;
                        for r in &results {
                            let top = r.matches.first();
                            wtr.write_record([
                                safe(&r.query_name),
                                safe(r.query_country.as_deref().unwrap_or("")),
                                safe(&r.status),
                                r.matches.len().to_string(),
                                safe(&r.lists_missing.join("; ")),
                                safe(top.map(|m| m.list_label.as_str()).unwrap_or("")),
                                safe(top.map(|m| m.entry_id.as_str()).unwrap_or("")),
                                safe(top.map(|m| m.entity_type.as_str()).unwrap_or("")),
                                safe(top.map(|m| m.primary_name.as_str()).unwrap_or("")),
                                safe(top.map(|m| m.matched_name.as_str()).unwrap_or("")),
                                top.map(|m| format!("{:.3}", m.score)).unwrap_or_default(),
                            ])?;
                        }
                        let bytes = wtr
                            .into_inner()
                            .map_err(|e| IntelError::Fatal(e.to_string()))?;
                        std::fs::write(out_path, bytes)?;
                    }

                    match cli.format {
                        OutputFormat::Json => {
                            write_json_or_jsonl(&results, cli.format)?;
                        }
                        OutputFormat::Jsonl => {
                            write_collection_json_or_jsonl(&results, cli.format)?;
                        }
                        _ => {
                            let mut out = format!(
                                "Screened {} vendor row(s) offline (namespace={ns})\n",
                                results.len()
                            );
                            for r in &results {
                                out.push_str(&format!(
                                    "  [{}] {} ({} match(es))\n",
                                    r.status,
                                    r.query_name,
                                    r.matches.len()
                                ));
                            }
                            if let Some(ref p) = output {
                                out.push_str(&format!("  CSV written to {}\n", p.display()));
                            }
                            write_stdout_checked(&out)?;
                        }
                    }
                    Ok(if any_flag {
                        ExitCode::CompletedWithUnresolved
                    } else {
                        ExitCode::Success
                    })
                }
            }
        }
        Commands::Vat(args) => {
            use company_intel::security::csv_formula_safe;
            use company_intel::sources::vies::{VatStatus, check_eu_vat, render_vat_human};
            if args.vat.is_some() == args.from_path.is_some() {
                return Err(IntelError::InvalidInput(
                    "specify exactly one of <VAT_NUMBER> or --from <file.csv>".into(),
                ));
            }
            let sched = build_scheduler(&cfg, &store, &cli.replay)?;
            if let Some(vat_raw) = args.vat {
                let res = check_eu_vat(&sched, &vat_raw, args.country.as_deref()).await;
                match cli.format {
                    OutputFormat::Json | OutputFormat::Jsonl => {
                        write_json_or_jsonl(&res, cli.format)?;
                    }
                    OutputFormat::Csv => {
                        let mut wtr = csv::Writer::from_writer(Vec::new());
                        wtr.write_record([
                            "input_vat",
                            "normalized_vat",
                            "status",
                            "legal_name",
                            "address",
                            "request_identifier",
                            "request_date",
                            "detail",
                        ])?;
                        wtr.write_record([
                            csv_formula_safe(&res.input_vat),
                            csv_formula_safe(res.normalized_vat.as_deref().unwrap_or("")),
                            csv_formula_safe(res.status.as_str()),
                            csv_formula_safe(res.legal_name.as_deref().unwrap_or("")),
                            csv_formula_safe(res.address.as_deref().unwrap_or("")),
                            csv_formula_safe(res.request_identifier.as_deref().unwrap_or("")),
                            csv_formula_safe(res.request_date.as_deref().unwrap_or("")),
                            csv_formula_safe(&res.detail),
                        ])?;
                        let bytes = wtr
                            .into_inner()
                            .map_err(|e| IntelError::Fatal(e.to_string()))?;
                        write_stdout_checked(&String::from_utf8_lossy(&bytes))?;
                    }
                    OutputFormat::Human => {
                        write_stdout_checked(&render_vat_human(&res))?;
                    }
                }
                return Ok(match res.status {
                    VatStatus::Valid => ExitCode::Success,
                    VatStatus::InvalidInput => ExitCode::InvalidInvocation,
                    VatStatus::Deferred => ExitCode::SafelyPaused,
                    VatStatus::Invalid | VatStatus::Unavailable => {
                        ExitCode::CompletedWithUnresolved
                    }
                });
            }

            let fp = args.from_path.unwrap();
            let raw = std::fs::read(&fp)?;
            let text = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw);
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text);
            let headers: Vec<String> = rdr
                .headers()
                .map_err(|e| IntelError::InvalidInput(format!("CSV header error: {e}")))?
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            let idx_vat = headers
                .iter()
                .position(|h| matches!(h.as_str(), "vat" | "vat_number" | "eu_vat" | "tax_id"))
                .ok_or_else(|| {
                    IntelError::InvalidInput(
                        "CSV missing 'vat' / 'vat_number' / 'eu_vat' column".into(),
                    )
                })?;
            let idx_cc = headers
                .iter()
                .position(|h| matches!(h.as_str(), "country" | "country_code"));
            let mut results = Vec::new();
            let mut all_valid = true;
            for rec_res in rdr.records() {
                let rec =
                    rec_res.map_err(|e| IntelError::InvalidInput(format!("CSV row error: {e}")))?;
                let v = rec.get(idx_vat).unwrap_or("").trim();
                if v.is_empty() {
                    continue;
                }
                let cc = idx_cc
                    .and_then(|i| rec.get(i))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let r = check_eu_vat(&sched, v, cc).await;
                if r.status != VatStatus::Valid {
                    all_valid = false;
                }
                results.push(r);
            }
            match cli.format {
                OutputFormat::Json => write_json_or_jsonl(&results, cli.format)?,
                OutputFormat::Jsonl => write_collection_json_or_jsonl(&results, cli.format)?,
                _ => {
                    let mut out = format!("Checked {} EU VAT number(s)\n", results.len());
                    for r in &results {
                        out.push_str(&format!(
                            "  [{}] {} — {}\n",
                            r.status.as_str(),
                            r.normalized_vat.as_deref().unwrap_or(&r.input_vat),
                            r.legal_name.as_deref().unwrap_or(&r.detail)
                        ));
                    }
                    write_stdout_checked(&out)?;
                }
            }
            Ok(if all_valid {
                ExitCode::Success
            } else {
                ExitCode::CompletedWithUnresolved
            })
        }
        Commands::Psc(args) => {
            use company_intel::sources::ch_psc::humanize_control_code;
            use company_intel::sources::sanctions::SanctionsListKind;
            let ns = if cfg.sample_dataset {
                "sample"
            } else {
                "normal"
            };
            let outcome =
                store.lookup_ch_psc_by_company_ns(&args.company_number, ns, args.include_ceased)?;
            let mut sanctions_hits = Vec::new();
            let mut sanctions_missing = Vec::new();
            if args.check_sanctions && !outcome.entries.is_empty() {
                let all_lists = vec![
                    SanctionsListKind::Ofac,
                    SanctionsListKind::Eu,
                    SanctionsListKind::Uk,
                    SanctionsListKind::Un,
                ];
                for e in &outcome.entries {
                    if !e.is_active || e.name_retrieval.is_empty() {
                        continue;
                    }
                    let sr =
                        store.screen_name_against_sanctions_ns(&e.name, None, &all_lists, ns)?;
                    if sanctions_missing.is_empty() {
                        sanctions_missing = sr.lists_missing.clone();
                    }
                    if !sr.matches.is_empty() {
                        sanctions_hits.push(sr);
                    }
                }
            }
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    let payload = serde_json::json!({
                        "psc": outcome,
                        "sanctions_owner_hits": sanctions_hits,
                        "sanctions_lists_missing": sanctions_missing,
                    });
                    write_json_or_jsonl(&payload, cli.format)?;
                }
                _ => {
                    if !outcome.dataset_loaded {
                        write_stdout_checked(
                            "UK Companies House PSC snapshot is not imported locally in this namespace.\n  Import with: intel datasets update companies-house-psc --from <psc-snapshot.zip|jsonl>\n",
                        )?;
                        return Ok(ExitCode::CompletedWithUnresolved);
                    }
                    let mut out = format!(
                        "UK PSC beneficial owners for GB:{} (snapshot={}, eff={}, {} shown, {} ceased hidden)\n",
                        outcome.company_number,
                        outcome.dataset_version.as_deref().unwrap_or("-"),
                        outcome.effective_date.as_deref().unwrap_or("unknown"),
                        outcome.entries.len(),
                        outcome.ceased_omitted
                    );
                    for e in &outcome.entries {
                        let status = if e.is_active { "active" } else { "ceased" };
                        let controls: Vec<String> = e
                            .natures_of_control
                            .iter()
                            .map(|c| humanize_control_code(c))
                            .collect();
                        out.push_str(&format!("  [{status}] {} ({})", e.name, e.kind));
                        if let Some(ref ym) = e.dob_year_month {
                            out.push_str(&format!(" dob={ym}"));
                        }
                        if let Some(ref rle) = e.rle_reg_number {
                            out.push_str(&format!(" rle_reg={rle}"));
                        }
                        if !controls.is_empty() {
                            out.push_str(&format!(" | {}", controls.join(", ")));
                        }
                        out.push('\n');
                    }
                    if args.check_sanctions {
                        out.push_str(&format!(
                            "  owner sanctions hits: {} (note: name-match review hint only; missing lists: {})\n",
                            sanctions_hits.len(),
                            if sanctions_missing.is_empty() {
                                "none".to_string()
                            } else {
                                sanctions_missing.join(", ")
                            }
                        ));
                    }
                    write_stdout_checked(&out)?;
                }
            }
            Ok(
                if outcome.dataset_loaded
                    && !outcome.entries.is_empty()
                    && sanctions_hits.is_empty()
                {
                    ExitCode::Success
                } else {
                    ExitCode::CompletedWithUnresolved
                },
            )
        }
        Commands::Benchmark(args) => {
            let (b1, b2, ours, synth_only) = match args.identity.as_deref() {
                Some(path) => run_identity_benchmark(path)?,
                None => run_identity_benchmark_embedded()?,
            };
            let scale = if let Some(n) = args.scale_rows {
                Some(
                    run_scale_benchmark(
                        n,
                        args.unique_entities.max(1),
                        &args.phase,
                        args.bench_dir.as_deref(),
                    )
                    .await?,
                )
            } else {
                None
            };
            let report = BenchmarkReport {
                synthetic_only: synth_only,
                note: if synth_only {
                    "SYNTHETIC ONLY — independent real-world gold set (>=200 cases) not yet collected; do not treat synthetic scores as real-world accuracy.".to_string()
                } else {
                    "Mixed or real-world evaluation set.".to_string()
                },
                baseline_exact_id: b1,
                baseline_norm_name: b2,
                company_intel_resolver: ours,
                scale,
            };
            match cli.format {
                OutputFormat::Json | OutputFormat::Jsonl => {
                    write_json_or_jsonl(&report, cli.format)?;
                }
                _ => {
                    let mut out = format!(
                        "Benchmark report (synthetic_only={})\n{}\n\n",
                        report.synthetic_only, report.note
                    );
                    for m in [
                        &report.baseline_exact_id,
                        &report.baseline_norm_name,
                        &report.company_intel_resolver,
                    ] {
                        out.push_str(&format!(
                            "  {:<26} n={} tp={} fp={} abst={} conflict_auto={} prec={:?}% cov={:?}% correct/1k={}\n",
                            m.name,
                            m.total_cases,
                            m.true_positives,
                            m.false_positives,
                            m.abstained,
                            m.conflict_auto_merges,
                            m.precision_pct,
                            m.coverage_pct,
                            m.correct_per_1000
                        ));
                    }
                    if let Some(sc) = &report.scale {
                        out.push_str(&format!(
                            "\nScale ({} rows, {} unique)\n",
                            sc.rows, sc.unique_entities
                        ));
                        for p in &sc.phases {
                            out.push_str(&format!(
                                "  {:<13} {}ms ({:.0} rows/s) sched_reqs={} transport={} peak_rss={:?} MiB integrity_ok={} dup={} miss={} reorder={} hash=({},{})\n    disk: db={} wal={} shm={} data_total={} in_csv={} out_csv={} out_jsonl={} manifest={}\n",
                                p.phase,
                                p.elapsed_ms,
                                p.rows_per_sec,
                                p.scheduler_requests,
                                p.transport_dispatches,
                                p.peak_rss_mib,
                                p.integrity.ok,
                                p.integrity.duplicate_row_ids.len(),
                                p.integrity.missing_row_ids.len(),
                                p.integrity.reordered_rows,
                                p.integrity.csv_hash_match,
                                p.integrity.jsonl_hash_match,
                                p.disk.db_bytes,
                                p.disk.wal_bytes,
                                p.disk.shm_bytes,
                                p.disk.data_dir_total_bytes,
                                p.disk.input_csv_bytes,
                                p.disk.export_csv_bytes,
                                p.disk.export_jsonl_bytes,
                                p.disk.export_manifest_bytes,
                            ));
                        }
                    }
                    write_stdout_checked(&out)?;
                }
            }
            Ok(ExitCode::Success)
        }
    }
}

fn emit_diff_report(
    rep: &company_intel::diff::RunDiffReport,
    format: OutputFormat,
) -> Result<ExitCode> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            write_json_or_jsonl(rep, format)?;
        }
        _ => {
            let c = &rep.counts;
            let status_note = if rep.complete {
                "COMPLETE"
            } else {
                "INCOMPLETE"
            };
            let mut out = format!(
                "Diff {} ({}) -> {} ({})  [{status_note}]  needs_attention={}  unchanged={}\n",
                rep.old_run_id,
                rep.old_source_kind,
                rep.new_run_id,
                rep.new_source_kind,
                c.needs_attention,
                c.unchanged
            );
            out.push_str(&format!(
                "  incomplete={}  alignment_uncertain={}  identity_changed={}  identity_unlinked={}  newly_conflicting={}  now_ambiguous={}  newly_resolved={}  reviewed={}  candidates={}  retrieval={}  conflicts={}  field_updated={}  outage_unavailable={}  added={}  removed={}  other={}\n",
                c.incomplete,
                c.alignment_uncertain,
                c.identity_changed,
                c.identity_unlinked,
                c.newly_conflicting,
                c.now_ambiguous,
                c.newly_resolved,
                c.corrected_by_reviewer,
                c.candidate_set_changed,
                c.retrieval_changed,
                c.conflict_details_changed,
                c.field_updated,
                c.unavailable_due_to_retrieval_failure,
                c.added,
                c.removed,
                c.other_state_changed
            ));
            for w in &rep.warnings {
                out.push_str(&format!("  WARNING: {w}\n"));
            }
            for ch in &rep.sample_changes {
                let rel = ch
                    .identity_relation
                    .as_deref()
                    .map(|r| format!(" rel={r}"))
                    .unwrap_or_default();
                let safe_rid = company_intel::sources::site::sanitize_excerpt(&ch.row_id, 60);
                out.push_str(&format!(
                    "  row={safe_rid}  [{} / {}]{rel}  {} -> {}  ({} -> {})\n",
                    ch.category,
                    ch.severity,
                    ch.old_state
                        .as_deref()
                        .or(ch.old_row_status.as_deref())
                        .unwrap_or("-"),
                    ch.new_state
                        .as_deref()
                        .or(ch.new_row_status.as_deref())
                        .unwrap_or("-"),
                    ch.old_scoped_id.as_deref().unwrap_or("-"),
                    ch.new_scoped_id.as_deref().unwrap_or("-")
                ));
            }
            if let (Some(p), Some(n)) = (&rep.changes_out, rep.changes_written) {
                out.push_str(&format!(
                    "  Changes export: {n} row(s) written to {p} (sha256={})\n",
                    rep.changes_sha256.as_deref().unwrap_or("-")
                ));
            }
            if rep.changes_truncated {
                out.push_str(
                    "  (preview capped at 50 prioritized changes; pass --changes-out <file.jsonl> to export every change in row order)\n",
                );
            }
            write_stdout_checked(&out)?;
        }
    }
    Ok(ExitCode::Success)
}

fn emit_verify_report(
    rep: &company_intel::verify::VerifyReport,
    format: OutputFormat,
) -> Result<ExitCode> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            write_json_or_jsonl(rep, format)?;
        }
        _ => {
            let status = if !rep.ok {
                "FAILED"
            } else if rep.complete {
                "VERIFIED (COMPLETE)"
            } else {
                "VERIFIED (PAUSED — INCOMPLETE SNAPSHOT)"
            };
            let mut out = format!(
                "Bundle {status}  manifest={}  rows={}/{}/{}\n",
                rep.manifest_path,
                rep.csv_row_count,
                rep.jsonl_row_count,
                rep.declared_row_count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "?".to_string())
            );
            if let (Some(done), Some(def), Some(pend)) =
                (rep.completed_rows, rep.deferred_rows, rep.pending_rows)
            {
                out.push_str(&format!(
                    "  completion: complete={}  run_status={}  completed={done}  deferred={def}  pending={pend}\n",
                    rep.complete,
                    rep.run_status.as_deref().unwrap_or("legacy_inferred")
                ));
            }
            out.push_str(&format!(
                "  sha256 csv={}  jsonl={}  order={}  semantic={}\n",
                rep.csv_sha256_match,
                rep.jsonl_sha256_match,
                rep.row_id_order_match,
                rep.semantic_parity_ok
            ));
            if rep.dataset_namespace.is_some()
                || rep.replay_configured.is_some()
                || rep.sample_dataset_configured.is_some()
            {
                out.push_str(&format!(
                    "  dataset_namespace={}  sample_data={} (configured={})  replay_data={} (configured={})\n",
                    rep.dataset_namespace.as_deref().unwrap_or("-"),
                    rep.sample_data_present.unwrap_or(false),
                    rep.sample_dataset_configured.unwrap_or(false),
                    rep.replay_data_present.unwrap_or(false),
                    rep.replay_configured.unwrap_or(false)
                ));
            }
            for w in &rep.warnings {
                out.push_str(&format!("  WARNING: {w}\n"));
            }
            if let Some(next) = &rep.next_step {
                out.push_str(&format!("  Next: {next}\n"));
            }
            for e in &rep.errors {
                out.push_str(&format!("  ERROR: {e}\n"));
            }
            out.push_str(&format!("  Note: {}\n", rep.integrity_note));
            write_stdout_checked(&out)?;
        }
    }
    Ok(if rep.ok {
        ExitCode::Success
    } else {
        ExitCode::InvalidInvocation
    })
}

fn emit_financials_summary(
    summary: &company_intel::financials::CompanyFinancialSummary,
    format: OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => {
            write_json_or_jsonl(summary, format)?;
        }
        _ => {
            let mut out = format!(
                "SEC Financials  CIK={}  entity={}  facts={}  skipped_incompatible={}  disputed={}\n",
                summary.cik,
                summary.entity_name.as_deref().unwrap_or("-"),
                summary.facts.len(),
                summary.skipped_incompatible_count,
                summary.disputed_facts.len()
            );
            for f in &summary.facts {
                let period_span = match (&f.start_date, f.alternative_start_dates.is_empty()) {
                    (Some(s), _) => format!("{s}..{}", f.end_date),
                    (None, false) => {
                        format!(
                            "ambiguous({})..{}",
                            f.alternative_start_dates.join("|"),
                            f.end_date
                        )
                    }
                    (None, true) => format!("as of {}", f.end_date),
                };
                out.push_str(&format!(
                    "  {}  {}  {} {}  [{} filed {}]\n",
                    period_span, f.metric, f.value, f.unit, f.form, f.filed_date
                ));
            }
            for g in &summary.growth {
                let pct = g
                    .growth_pct
                    .as_deref()
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| {
                        format!(
                            "withheld ({})",
                            g.withheld_reason.as_deref().unwrap_or("incomparable")
                        )
                    });
                out.push_str(&format!(
                    "  [YOY] {} {} ({} -> {}): {} — {}\n",
                    g.metric, g.unit, g.from_end_date, g.to_end_date, pct, g.note
                ));
            }
            for sc in &summary.snapshot_changes {
                let pct = sc
                    .growth_pct
                    .as_deref()
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| {
                        format!(
                            "withheld ({})",
                            sc.withheld_reason.as_deref().unwrap_or("incomparable")
                        )
                    });
                out.push_str(&format!(
                    "  [SNAPSHOT] {} {} ({} -> {}): {} — {}\n",
                    sc.metric, sc.unit, sc.from_end_date, sc.to_end_date, pct, sc.note
                ));
            }
            for d in &summary.disputed_facts {
                out.push_str(&format!(
                    "  [DISPUTED] {} {} {}: {} [refs: {}] ({})\n",
                    d.end_date,
                    d.metric,
                    d.unit,
                    d.conflicting_values.join(" vs "),
                    if d.accessions.is_empty() {
                        d.accession.clone()
                    } else {
                        d.accessions.join(", ")
                    },
                    d.reason
                ));
            }
            for diag in &summary.diagnostics {
                out.push_str(&format!("  [DIAG:{}] {}\n", diag.code, diag.message));
            }
            out.push_str(&format!("  Note: {}\n", summary.coverage_note));
            write_stdout_checked(&out)?;
        }
    }
    Ok(())
}

fn parse_csv_list(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}
