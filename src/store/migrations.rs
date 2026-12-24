use crate::error::{IntelError, Result};
use rusqlite::Connection;

pub const LATEST_SCHEMA_VERSION: i64 = 6;
pub const COMPACT_SCHEMA_VERSION: i64 = 7;
pub const MAX_SUPPORTED_SCHEMA_VERSION: i64 = 7;

/// Run all pending forward-only schema migrations inside transactions.
/// Ordinary startup remains v6; v7 compact working copies are opened read/write cleanly;
/// unsupported future versions fail closed.
pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            description TEXT NOT NULL
        );",
    )?;

    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;

    if current > MAX_SUPPORTED_SCHEMA_VERSION {
        return Err(IntelError::InvalidInput(format!(
            "unsupported database schema version {current} (maximum supported version is {MAX_SUPPORTED_SCHEMA_VERSION}); refusing to open with an older reader"
        )));
    }

    if current == COMPACT_SCHEMA_VERSION {
        // Verify the compact side table is present and structurally valid before proceeding.
        let kind = crate::store::compaction::inspect_compacted_table(conn)?;
        if kind == crate::store::compaction::CompactedTableKind::None {
            return Err(IntelError::Fatal(
                "database schema version 7 is missing required table 'run_rows_compacted_v7'"
                    .to_string(),
            ));
        }
        return Ok(());
    }

    if current < 1 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            -- HTTP response cache (positive + definitive-miss negative cache ONLY).
            CREATE TABLE IF NOT EXISTS http_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                is_negative_miss INTEGER NOT NULL DEFAULT 0,
                content_type TEXT,
                etag TEXT,
                last_modified TEXT,
                body BLOB NOT NULL,
                body_sha256 TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                last_accessed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_http_cache_provider ON http_cache(provider);
            CREATE INDEX IF NOT EXISTS idx_http_cache_expires ON http_cache(expires_at);
            CREATE INDEX IF NOT EXISTS idx_http_cache_lru ON http_cache(last_accessed_at);

            -- Provider health, cooldowns, AIMD state & aggregate counters (persisted across restarts).
            CREATE TABLE IF NOT EXISTS provider_state (
                provider TEXT PRIMARY KEY,
                current_rps REAL NOT NULL,
                max_rps REAL NOT NULL,
                consecutive_successes INTEGER NOT NULL DEFAULT 0,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                cooldown_until TEXT,
                next_allowed_at TEXT,
                last_success_at TEXT,
                last_error_at TEXT,
                last_error_detail TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                cache_hits_positive INTEGER NOT NULL DEFAULT 0,
                cache_hits_negative INTEGER NOT NULL DEFAULT 0,
                coalesced INTEGER NOT NULL DEFAULT 0,
                errors INTEGER NOT NULL DEFAULT 0,
                throttles_429 INTEGER NOT NULL DEFAULT 0,
                conditional_304 INTEGER NOT NULL DEFAULT 0,
                quota_remaining INTEGER,
                quota_limit INTEGER,
                quota_reset_at TEXT
            );

            -- Enrich runs ledger (resumable & reproducible).
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                input_path TEXT NOT NULL,
                input_sha256 TEXT NOT NULL,
                options_json TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                resolver_version TEXT NOT NULL,
                dataset_versions_json TEXT NOT NULL,
                total_rows INTEGER NOT NULL,
                completed_rows INTEGER NOT NULL DEFAULT 0,
                requests_used INTEGER NOT NULL DEFAULT 0,
                max_requests INTEGER,
                status TEXT NOT NULL,
                output_version INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            -- Per-row ledger with ordered logical row numbers & checkpointed canonical JSON record.
            CREATE TABLE IF NOT EXISTS run_rows (
                run_id TEXT NOT NULL,
                row_index INTEGER NOT NULL,
                row_id TEXT NOT NULL,
                input_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                identity_state TEXT,
                retrieval_state TEXT,
                record_json TEXT,
                error_detail TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (run_id, row_index)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_run_rows_rowid ON run_rows(run_id, row_id);

            -- Append-only review decision audit trail (supports reversal).
            CREATE TABLE IF NOT EXISTS review_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                row_id TEXT NOT NULL,
                candidate_set_fingerprint TEXT NOT NULL,
                action TEXT NOT NULL,
                selected_candidate_id TEXT,
                previous_record_json TEXT,
                note TEXT,
                applied_at TEXT NOT NULL,
                reverted_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_review_run_row ON review_decisions(run_id, row_id);

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (1, datetime('now'), 'core cache, provider state, ledger, and review audit tables');
            ",
        )?;
        tx.commit()?;
    }

    if current < 2 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            -- Versioned optional datasets metadata.
            CREATE TABLE IF NOT EXISTS datasets (
                dataset_id TEXT NOT NULL,
                version TEXT NOT NULL,
                source_url TEXT NOT NULL,
                retrieved_at TEXT NOT NULL,
                effective_date TEXT,
                sha256 TEXT,
                byte_size INTEGER NOT NULL,
                row_count INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (dataset_id, version)
            );

            -- Local UK Companies House basic index (optional imported snapshot).
            CREATE TABLE IF NOT EXISTS ch_companies (
                dataset_version TEXT NOT NULL,
                company_number TEXT NOT NULL,
                company_name TEXT NOT NULL,
                name_retrieval TEXT NOT NULL,
                company_status TEXT,
                company_category TEXT,
                country_of_origin TEXT,
                reg_address_post_town TEXT,
                reg_address_country TEXT,
                reg_address_postcode TEXT,
                incorporation_date TEXT,
                sic_code_1 TEXT,
                PRIMARY KEY (dataset_version, company_number)
            );
            CREATE INDEX IF NOT EXISTS idx_ch_name ON ch_companies(dataset_version, name_retrieval);

            -- Local SEC ticker crosswalk index (optional imported snapshot).
            CREATE TABLE IF NOT EXISTS sec_tickers (
                dataset_version TEXT NOT NULL,
                cik TEXT NOT NULL,
                ticker TEXT NOT NULL,
                name TEXT NOT NULL,
                name_retrieval TEXT NOT NULL,
                exchange TEXT,
                PRIMARY KEY (dataset_version, cik, ticker)
            );
            CREATE INDEX IF NOT EXISTS idx_sec_ticker ON sec_tickers(dataset_version, ticker);
            CREATE INDEX IF NOT EXISTS idx_sec_name ON sec_tickers(dataset_version, name_retrieval);

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (2, datetime('now'), 'datasets, UK Companies House basic index, and SEC ticker index');
            ",
        )?;
        tx.commit()?;
    }

    if current < 3 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            ALTER TABLE runs ADD COLUMN verified_rows INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE runs ADD COLUMN review_rows INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE runs ADD COLUMN conflict_rows INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE runs ADD COLUMN unresolved_rows INTEGER NOT NULL DEFAULT 0;

            UPDATE runs SET
                verified_rows = (SELECT COUNT(*) FROM run_rows WHERE run_rows.run_id = runs.run_id AND status = 'done' AND identity_state IN ('verified','user_selected')),
                review_rows = (SELECT COUNT(*) FROM run_rows WHERE run_rows.run_id = runs.run_id AND status = 'done' AND identity_state = 'review'),
                conflict_rows = (SELECT COUNT(*) FROM run_rows WHERE run_rows.run_id = runs.run_id AND status = 'done' AND identity_state = 'conflict'),
                unresolved_rows = (SELECT COUNT(*) FROM run_rows WHERE run_rows.run_id = runs.run_id AND status = 'done' AND identity_state = 'unresolved'),
                completed_rows = (SELECT COUNT(*) FROM run_rows WHERE run_rows.run_id = runs.run_id AND status = 'done');

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (3, datetime('now'), 'materialized idempotent run summary counters');
            ",
        )?;
        tx.commit()?;
    }

    if current < 4 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            -- Isolate live vs replay/synthetic cache namespaces; quarantine pre-v4 ambiguous entries.
            ALTER TABLE http_cache ADD COLUMN cache_namespace TEXT NOT NULL DEFAULT 'legacy_unscoped';
            ALTER TABLE http_cache ADD COLUMN is_synthetic INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE http_cache ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0;
            UPDATE http_cache SET quarantined = 1 WHERE cache_namespace = 'legacy_unscoped';
            CREATE INDEX IF NOT EXISTS idx_http_cache_ns ON http_cache(cache_namespace, quarantined);

            -- Persist run mode namespace to refuse silent live/replay switches on resume.
            ALTER TABLE runs ADD COLUMN cache_namespace TEXT NOT NULL DEFAULT 'live';
            ALTER TABLE runs ADD COLUMN is_synthetic INTEGER NOT NULL DEFAULT 0;

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (4, datetime('now'), 'isolate live and synthetic cache/run namespaces; quarantine legacy unscoped cache entries');
            ",
        )?;
        tx.commit()?;
    }

    if current < 5 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            -- Isolate sample datasets from normal datasets and label provenance explicitly.
            ALTER TABLE datasets ADD COLUMN dataset_namespace TEXT NOT NULL DEFAULT 'normal';
            ALTER TABLE datasets ADD COLUMN origin_kind TEXT NOT NULL DEFAULT 'legacy_unverified';
            ALTER TABLE datasets ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0;
            UPDATE datasets SET quarantined = 1, origin_kind = 'legacy_unverified' WHERE origin_kind = 'legacy_unverified';
            CREATE INDEX IF NOT EXISTS idx_datasets_ns ON datasets(dataset_id, dataset_namespace, is_active, quarantined);

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (5, datetime('now'), 'isolate sample vs normal datasets with provenance origin_kind and quarantine legacy imports');
            ",
        )?;
        tx.commit()?;
    }

    if current < 6 {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            -- Persist dataset namespace and pinned dataset snapshots on runs.
            -- NULL indicates a legacy pre-v6 run whose dataset mode cannot be recovered safely.
            ALTER TABLE runs ADD COLUMN dataset_namespace TEXT;
            ALTER TABLE runs ADD COLUMN dataset_pins_json TEXT;

            -- Reconcile any pre-v6 SEC ticker sample imports misclassified in the normal namespace.
            UPDATE datasets
               SET dataset_namespace = 'sample',
                   origin_kind = 'legacy_sample_reconciled',
                   quarantined = 1
             WHERE dataset_id = 'sec-tickers'
               AND version LIKE 'sample:%'
               AND dataset_namespace = 'normal';

            INSERT INTO schema_migrations(version, applied_at, description)
            VALUES (6, datetime('now'), 'persist run dataset namespace/pins and reconcile misclassified sample sec-tickers rows');
            ",
        )?;
        tx.commit()?;
    }

    Ok(())
}

pub fn schema_version(conn: &Connection) -> Result<i64> {
    let v: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    Ok(v)
}
