#![forbid(unsafe_code)]

use atproto_spacesd::{router, SpacesdDb, SpacesdState};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = std::env::var("SPACESD_BIND")
        .unwrap_or_else(|_| "127.0.0.1:4100".to_string())
        .parse()?;
    let db_path = std::env::var("SPACESD_DB_PATH").unwrap_or_else(|_| ":memory:".to_string());

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let service_did = std::env::var("SPACESD_SERVICE_DID")
        .unwrap_or_else(|_| format!("did:web:127.0.0.1%3A{}", local_addr.port()));

    let mut state = SpacesdState::new(service_did, SpacesdDb::from(db_path))?;
    if matches!(
        std::env::var("SPACESD_ALLOW_HTTP_DID_WEB").as_deref(),
        Ok("1" | "true")
    ) {
        state.set_allow_insecure_http_did_web(true);
    }
    if let Ok(endpoint) = std::env::var("SPACESD_ENDPOINT") {
        if !endpoint.trim().is_empty() {
            state.set_endpoint_url(endpoint);
        }
    } else if local_addr.ip().is_loopback() {
        state.set_endpoint_url(format!("http://{local_addr}"));
    }

    let state = Arc::new(state);
    eprintln!(
        "atproto-spacesd listening on http://{} (service_did={})",
        local_addr, state.service_did
    );

    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
