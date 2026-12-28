#![forbid(unsafe_code)]

use atproto_spacesd::router;
use atproto_spacesd::service::{shutdown_signal, ServiceConfig};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atproto-spacesd: {error}");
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
