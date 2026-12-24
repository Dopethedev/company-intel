//! Opt-in reversible SQLite payload compaction rehearsal on a **disposable copy**.
//!
//! Usage:
//!   cargo run --release --offline --example rehearse_compaction -- <src_data_dir> <fresh_work_dir> <run_id> [interrupt_after_rows]
//!
//! Never modifies `<src_data_dir>/intel.db`. Creates `<fresh_work_dir>/rehearsal/intel.db`
//! via SQLite `VACUUM INTO`, compacts `run_rows.record_json` with deflate compression in two
//! batches (simulating interruption + resume), verifies DB/WAL savings, rolls every row back
//! to raw JSON, and checks per-row SHA-256 + byte-identical CSV export + `PRAGMA integrity_check`.

use company_intel::store::compaction::rehearse_reversible_compaction;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 || args.len() > 5 {
        eprintln!(
            "usage: {} <src_data_dir> <fresh_work_dir> <run_id> [interrupt_after_rows]",
            args.first()
                .map(String::as_str)
                .unwrap_or("rehearse_compaction")
        );
        std::process::exit(2);
    }
    let src = PathBuf::from(&args[1]);
    let work = PathBuf::from(&args[2]);
    let run_id = &args[3];
    let interrupt_after: usize = args
        .get(4)
        .map(|s| s.parse().expect("interrupt_after_rows must be an integer"))
        .unwrap_or(500);

    match rehearse_reversible_compaction(&src, &work, run_id, interrupt_after) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
