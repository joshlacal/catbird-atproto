#![forbid(unsafe_code)]

use atproto_spacesd::db::preflight_revisions_readonly;
use atproto_spacesd::router;
use atproto_spacesd::service::{shutdown_signal, ServiceConfig};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;

const PREFLIGHT_STOP_EXIT_CODE: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        return run_cli(&args);
    }

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atproto-spacesd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(args: &[String]) -> ExitCode {
    match args {
        [cmd] if cmd == "preflight-revisions" => {
            let db_path = std::env::var("SPACESD_DB_PATH")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            match db_path {
                Some(path) => run_preflight_revisions(&path),
                None => {
                    eprintln!(
                        "usage: atproto-spacesd preflight-revisions <db-path> (or set SPACESD_DB_PATH)"
                    );
                    ExitCode::FAILURE
                }
            }
        }
        [cmd, db_path] if cmd == "preflight-revisions" => run_preflight_revisions(db_path),
        _ => {
            eprintln!("usage: atproto-spacesd [preflight-revisions <db-path>]");
            ExitCode::FAILURE
        }
    }
}

fn run_preflight_revisions(db_path: &str) -> ExitCode {
    let trimmed = db_path.trim();
    if trimmed.is_empty() || trimmed == ":memory:" {
        eprintln!(
            "atproto-spacesd: preflight-revisions requires a SQLite file path, not {db_path:?}"
        );
        return ExitCode::FAILURE;
    }

    match preflight_revisions_readonly(&PathBuf::from(trimmed)) {
        Ok(report) => {
            match serde_json::to_string_pretty(&report) {
                Ok(json) => println!("{json}"),
                Err(error) => {
                    eprintln!("atproto-spacesd: serialize preflight report: {error}");
                    return ExitCode::FAILURE;
                }
            }
            if report.safe_to_rollout {
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "atproto-spacesd: preflight stop condition triggered \
                     (space_writers affected={}, exhausted={}, noncanonical={}; \
                      space_inventory_state affected={}, exhausted={}, noncanonical={})",
                    report.space_writers.affected_count,
                    report.space_writers.exhausted_count,
                    report.space_writers.noncanonical_count,
                    report.space_inventory_state.affected_count,
                    report.space_inventory_state.exhausted_count,
                    report.space_inventory_state.noncanonical_count,
                );
                ExitCode::from(PREFLIGHT_STOP_EXIT_CODE)
            }
        }
        Err(error) => {
            eprintln!("atproto-spacesd: preflight-revisions failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServiceConfig::from_env_with(|name| std::env::var(name).ok())?;
    if config.uses_temporary_keys() {
        eprintln!("atproto-spacesd: no key files set; this run's DID keys end with the process");
    }

    let listener = TcpListener::bind(config.bind).await?;
    let local_addr = listener.local_addr()?;
    let state = Arc::new(config.into_state(local_addr)?);
    eprintln!(
        "atproto-spacesd listening on http://{} (service_did={})",
        local_addr, state.service_did
    );

    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}
