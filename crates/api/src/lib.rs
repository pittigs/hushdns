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

pub async fn serve(bind_addr: SocketAddr, state: AppState) -> Result<()> {
    let app = build_router(state);
    let listener = TcpListener::bind(bind_addr).await?;
    info!("Web Dashboard & API listening on http://{}", bind_addr);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
