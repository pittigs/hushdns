//! hushdns API, SQLite Storage, Auth & Embedded Web UI

pub mod auth;
pub mod db;
pub mod error;
pub mod lists;
pub mod routes;

use anyhow::Result;
use routes::{build_router, AppState};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tracing::info;

/// Serve the API and web UI until `shutdown` resolves; requests in progress
/// are still answered. Open WebSockets keep this from returning, so the
/// caller has to limit the time.
pub async fn serve(
    bind_addr: SocketAddr,
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let app = build_router(state);
    let listener = TcpListener::bind(bind_addr).await?;
    info!("Web Dashboard & API listening on http://{}", bind_addr);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}
