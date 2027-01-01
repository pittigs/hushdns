use crate::auth::{
    build_session_cookie, extract_session_token, generate_session_token, hash_password,
    verify_password, LoginThrottle, RateLimiter, SetupToken,
};
use crate::db::{BlocklistRecord, BypassRequest, CustomRule, Database, StatsSnapshot, StoredQuery};
use crate::error::{is_constraint_violation, AppError};
use crate::lists::{ListReloader, Scope};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use hushdns_core::arp::{normalize_mac, ArpTable};
use hushdns_core::bypass::{BypassManager, ClientBypass};
use hushdns_core::domain::normalize_domain;
use hushdns_core::filter::{is_list_url, FilterEngine};
use hushdns_core::local_dns::{LocalDnsRecord, LocalDnsStore};
use hushdns_core::server::DnsServer;
use hushdns_core::upstream::{test_upstream, UpstreamProtocol, UpstreamResolver};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tracing::{info, warn};

#[derive(RustEmbed)]
#[folder = "../../frontend/dist"]
struct FrontendAssets;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub filter: Arc<FilterEngine>,
    pub lists: Arc<ListReloader>,
    pub dns_server: Arc<DnsServer>,
    pub bypass: Arc<BypassManager>,
    pub arp: Arc<ArpTable>,
    pub local_dns: Arc<LocalDnsStore>,
    pub login_throttle: Arc<LoginThrottle>,
    /// Per-IP request rate limit for the public bypass-request endpoint.
    pub bypass_request_limiter: Arc<RateLimiter>,
    /// Honour X-Forwarded-For / X-Real-IP from a loopback peer
    /// (`--trust-proxy-headers` / `DNS_TRUST_PROXY_HEADERS`). Default false.
    pub trust_proxy_headers: bool,
    /// One-time first-run setup token; `None` inside once a password exists.
    pub setup_token: Arc<SetupToken>,
}

#[derive(Serialize)]
struct DashboardStatsResponse {
    #[serde(flatten)]
    stats: StatsSnapshot,
    blocked_rules_count: usize,
    allowed_rules_count: usize,
    cache_entries: u64,
    blocking_paused: bool,
    upstreams: Vec<String>,
    pending_requests_count: i64,
    active_bypasses_count: usize,
}

#[derive(Serialize)]
struct AuthStatusResponse {
    configured: bool,
    authenticated: bool,
}

#[derive(Deserialize)]
struct AuthPasswordPayload {
    password: String,
}

#[derive(Deserialize)]
struct ChangePasswordPayload {
    current_password: String,
    new_password: String,
}

/// Minimum admin password length (setup and change).
const MIN_PASSWORD_LEN: usize = 6;

#[derive(Deserialize)]
struct AuthSetupPayload {
    password: String,
    /// One-time token printed to the server log on first start.
    #[serde(default)]
    setup_token: String,
}

#[derive(Serialize)]
struct PublicMeResponse {
    client_ip: String,
    client_mac: Option<String>,
    global_paused: bool,
    active_bypass: Option<ClientBypass>,
    recent_requests: Vec<BypassRequest>,
}

#[derive(Deserialize)]
struct CreateBypassRequestPayload {
    duration_minutes: i64,
    reason: Option<String>,
    device_name: Option<String>,
    client_mac: Option<String>,
}

#[derive(Deserialize)]
struct ApproveBypassPayload {
    duration_minutes: Option<i64>,
    admin_note: Option<String>,
}

#[derive(Deserialize)]
struct RejectBypassPayload {
    admin_note: Option<String>,
}

#[derive(Deserialize)]
struct CreateAdminBypassPayload {
    client_ip: Option<String>,
    client_mac: Option<String>,
    device_name: Option<String>,
    reason: Option<String>,
    duration_minutes: Option<i64>,
}

#[derive(Serialize)]
struct KnownClient {
    client_ip: String,
    client_mac: Option<String>,
    query_count: i64,
    active_bypass: Option<ClientBypass>,
}

#[derive(Deserialize)]
struct QueryParams {
    limit: Option<usize>,
    search: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize)]
struct RulePayload {
    domain: String,
    rule_type: String, // "block" or "allow"
}

#[derive(Deserialize)]
struct PausePayload {
    paused: bool,
}

#[derive(Deserialize)]
struct AddListPayload {
    name: String,
    url: String,
}

#[derive(Deserialize)]
struct ToggleListPayload {
    enabled: bool,
}

#[derive(Serialize)]
struct ActionResult {
    ok: bool,
    message: String,
}

/// Result of an action that downloads blocklists.
#[derive(Serialize)]
struct ListActionResult {
    /// `false` if a download failed; earlier rules of that list stay active.
    ok: bool,
    message: String,
    /// Names of the lists that could not be downloaded.
    failed: Vec<String>,
}

#[derive(Deserialize)]
struct UpsertLocalDnsPayload {
    domain: String,
    record_type: String,
    value: String,
    ttl: Option<i64>,
}

#[derive(Serialize)]
struct UpstreamsResponse {
    upstreams: Vec<String>,
}

#[derive(Deserialize)]
struct UpdateUpstreamsPayload {
    upstreams: Vec<String>,
}

#[derive(Serialize)]
struct UpdateUpstreamsResponse {
    ok: bool,
    upstreams: Vec<String>,
}

#[derive(Deserialize)]
struct TestUpstreamPayload {
    upstream: String,
}

#[derive(Serialize)]
struct TestUpstreamResponse {
    ok: bool,
    upstream: String,
    latency_ms: f64,
    answers: Vec<String>,
    error: Option<String>,
}

// No CORS layer on purpose: the SPA is served same-origin (and Vite proxies /api
// in dev), so cross-origin browser access is never needed. A permissive CORS
// policy would let any website read unauthenticated /api/public/me from a LAN
// user's browser.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        // Auth routes
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        // Public user portal routes
        .route("/api/public/me", get(public_me))
        .route("/api/public/bypass-requests", post(create_bypass_request))
        // Protected admin routes
        .route("/api/stats", get(get_stats))
        .route("/api/admin/metrics", get(admin_metrics))
        .route("/api/pause", post(set_pause))
        .route("/api/queries", get(get_queries))
        .route("/api/rules", get(get_rules).post(add_rule))
        .route("/api/rules/:domain", delete(delete_rule))
        .route("/api/lists", get(get_lists).post(add_list))
        .route("/api/lists/refresh", post(refresh_lists))
        .route("/api/lists/:id/toggle", post(toggle_list))
        .route("/api/lists/:id", delete(delete_list))
        .route("/api/admin/clients", get(admin_clients))
        .route(
            "/api/admin/bypass-requests",
            get(admin_list_bypass_requests),
        )
        .route(
            "/api/admin/bypass-requests/:id/approve",
            post(admin_approve_bypass_request),
        )
        .route(
            "/api/admin/bypass-requests/:id/reject",
            post(admin_reject_bypass_request),
        )
        .route(
            "/api/admin/bypasses",
            get(admin_list_bypasses).post(admin_create_bypass),
        )
        .route("/api/admin/bypasses/:id", delete(admin_revoke_bypass))
        .route(
            "/api/admin/local-dns",
            get(admin_list_local_dns).post(admin_upsert_local_dns),
        )
        .route("/api/admin/local-dns/:id", delete(admin_delete_local_dns))
        .route(
            "/api/admin/upstreams",
            get(admin_get_upstreams).post(admin_set_upstreams),
        )
        .route("/api/admin/upstreams/test", post(admin_test_upstream))
        .route("/api/admin/password", post(admin_change_password))
        .route("/api/ws", get(ws_handler))
        .fallback(static_handler)
        .with_state(state)
}

/// Sync the admin's own rules from SQLite into the live FilterEngine
pub fn sync_custom_rules(db: &Database, filter: &FilterEngine) -> anyhow::Result<()> {
    filter.sync_custom(|| {
        let rules = db.list_rules()?;
        Ok(rules
            .into_iter()
            .map(|r| (r.domain, r.rule_type == "allow"))
            .collect())
    })
}

/// Sync active bypasses from SQLite into the in-memory BypassManager
pub fn sync_bypasses(db: &Database, bypass: &BypassManager) -> anyhow::Result<()> {
    let active = db.list_active_bypasses()?;
    bypass.replace_all(active);
    Ok(())
}

/// Sync custom local DNS records from SQLite into the in-memory LocalDnsStore
pub fn sync_local_dns(db: &Database, local_dns: &LocalDnsStore) -> anyhow::Result<()> {
    let records = db.list_local_dns()?;
    local_dns.replace_all(&records);
    Ok(())
}

async fn ensure_admin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let token = extract_session_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let valid = state.db.call(move |db| db.validate_session(&token)).await?;
    if valid {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED.into())
    }
}

/// Trim an optional user string; `None` if absent or blank.
fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Client IP used for throttling, rate limits and bypass matching.
///
/// `X-Forwarded-For` / `X-Real-IP` are honoured only when the operator
/// enabled `--trust-proxy-headers` AND the TCP peer is loopback (a local
/// reverse proxy). Otherwise any local process could spoof its address and
/// sidestep the login throttle and per-IP limits.
///
/// The address is canonicalised: on a dual-stack listener IPv4 clients
/// arrive as `::ffff:a.b.c.d`, which would not match ARP entries, DNS-side
/// client IPs or bypasses, so they are reported as plain IPv4.
fn extract_client_ip(headers: &HeaderMap, peer: SocketAddr, trust_proxy_headers: bool) -> String {
    client_ip_addr(headers, peer, trust_proxy_headers)
        .to_canonical()
        .to_string()
}

fn client_ip_addr(headers: &HeaderMap, peer: SocketAddr, trust_proxy_headers: bool) -> IpAddr {
    // `to_canonical` so a loopback proxy on `::ffff:127.0.0.1` counts too.
    if trust_proxy_headers && peer.ip().to_canonical().is_loopback() {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    peer.ip()
}

/// Key for the login throttle and per-client rate limits. IPv4 addresses
/// are used as-is; native IPv6 addresses are grouped by their /64, since one
/// client typically controls a whole /64 and could otherwise rotate through
/// addresses for fresh quotas.
fn throttle_key(client_ip: &str) -> String {
    match client_ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(v6)) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            format!("{}/64", Ipv6Addr::from(prefix))
        }
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => client_ip.to_string(),
    }
}

// --- Health ---

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    db: &'static str,
}

/// Health response: 200 `{"status":"ok","db":"ok"}` or
/// 503 `{"status":"degraded","db":"error"}`.
fn health_response(db_ok: bool) -> Response {
    if db_ok {
        Json(HealthResponse {
            status: "ok",
            db: "ok",
        })
        .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "degraded",
                db: "error",
            }),
        )
            .into_response()
    }
}

/// Public liveness/readiness probe for Docker and systemd.
async fn health(State(state): State<AppState>) -> Response {
    let check = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        state.db.call(|db| db.ping()),
    )
    .await;
    let db_ok = match check {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            warn!("Health check: database error: {e:#}");
            false
        }
        Err(_) => {
            warn!("Health check: database did not answer within 2 s");
            false
        }
    };
    health_response(db_ok)
}

// --- Auth Handlers ---

/// Session lifetime for admin logins.
const SESSION_TTL_HOURS: i64 = 168;

/// Verify a password against its PBKDF2 hash on the blocking pool (the
/// derivation is deliberately slow and would stall a runtime thread).
async fn check_password(password: String, stored: String) -> Result<bool, AppError> {
    Ok(tokio::task::spawn_blocking(move || verify_password(&password, &stored)).await?)
}

/// Create a fresh admin session and answer `{ok, message}` with its cookie.
async fn new_session_response(state: &AppState, message: &str) -> Result<Response, AppError> {
    let token = generate_session_token()?;
    let new_token = token.clone();
    state
        .db
        .call(move |db| db.create_session(&new_token, SESSION_TTL_HOURS))
        .await?;

    let cookie = build_session_cookie(&token, SESSION_TTL_HOURS * 3600);
    let mut resp = Json(ActionResult {
        ok: true,
        message: message.to_string(),
    })
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthStatusResponse>, AppError> {
    let configured = state
        .db
        .call(|db| db.get_setting("admin_password_hash"))
        .await?
        .is_some();

    let authenticated = if configured {
        if let Some(token) = extract_session_token(&headers) {
            state
                .db
                .call(move |db| db.validate_session(&token))
                .await
                .unwrap_or_else(|e| {
                    warn!("Session lookup failed in auth status: {e:#}");
                    false
                })
        } else {
            false
        }
    } else {
        false
    };

    Ok(Json(AuthStatusResponse {
        configured,
        authenticated,
    }))
}

async fn auth_setup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<AuthSetupPayload>,
) -> Result<Response, AppError> {
    let existing = state
        .db
        .call(|db| db.get_setting("admin_password_hash"))
        .await?;
    if existing.is_some() {
        return Err(StatusCode::CONFLICT.into());
    }

    let throttle_key = throttle_key(&extract_client_ip(
        &headers,
        peer,
        state.trust_proxy_headers,
    ));
    // Counts the attempt up front; reset below once the token is correct.
    if !state
        .login_throttle
        .try_acquire(&throttle_key, std::time::Instant::now())
    {
        return Err(StatusCode::TOO_MANY_REQUESTS.into());
    }
    // First-run takeover protection: only someone who can read the server log
    // (and therefore the one-time token) may set the initial admin password.
    if !state.setup_token.verify(&payload.setup_token) {
        warn!("Rejected admin setup from {throttle_key}: missing or invalid setup token");
        return Err(StatusCode::FORBIDDEN.into());
    }
    state.login_throttle.reset(&throttle_key);
    if payload.password.len() < MIN_PASSWORD_LEN {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    let password = payload.password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&password)).await??;
    state
        .db
        .call(move |db| db.set_setting("admin_password_hash", &hash))
        .await?;
    state.setup_token.consume();

    new_session_response(&state, "Admin-Passwort eingerichtet").await
}

async fn auth_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<AuthPasswordPayload>,
) -> Result<Response, AppError> {
    let throttle_key = throttle_key(&extract_client_ip(
        &headers,
        peer,
        state.trust_proxy_headers,
    ));
    // Counts the attempt before the slow PBKDF2 check, so concurrent requests
    // cannot all pass the limit; a correct password resets it below.
    if !state
        .login_throttle
        .try_acquire(&throttle_key, std::time::Instant::now())
    {
        return Err(StatusCode::TOO_MANY_REQUESTS.into());
    }

    let stored = state
        .db
        .call(|db| db.get_setting("admin_password_hash"))
        .await?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    if !check_password(payload.password, stored).await? {
        return Err(StatusCode::UNAUTHORIZED.into());
    }
    state.login_throttle.reset(&throttle_key);

    if let Err(e) = state.db.call(|db| db.prune_expired_sessions()).await {
        warn!("Failed to prune expired sessions: {e:#}");
    }
    new_session_response(&state, "Erfolgreich angemeldet").await
}

async fn auth_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_token(&headers) {
        if let Err(e) = state.db.call(move |db| db.delete_session(&token)).await {
            warn!("Failed to delete session on logout: {e:#}");
        }
    }
    let cookie = build_session_cookie("", 0);
    let mut resp = Json(ActionResult {
        ok: true,
        message: "Abgemeldet".to_string(),
    })
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

/// Change the admin password. Wrong current password answers 403 (not 401,
/// which the frontend treats as an expired session) and counts toward the
/// per-IP login throttle. On success every session is revoked and the
/// caller gets a fresh session cookie.
async fn admin_change_password(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<ChangePasswordPayload>,
) -> Result<Response, AppError> {
    ensure_admin(&state, &headers).await?;

    if payload.new_password.len() < MIN_PASSWORD_LEN {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let throttle_key = throttle_key(&extract_client_ip(
        &headers,
        peer,
        state.trust_proxy_headers,
    ));
    // Counts the attempt before the slow PBKDF2 check (see `auth_login`).
    if !state
        .login_throttle
        .try_acquire(&throttle_key, std::time::Instant::now())
    {
        return Err(StatusCode::TOO_MANY_REQUESTS.into());
    }

    let stored = state
        .db
        .call(|db| db.get_setting("admin_password_hash"))
        .await?
        .ok_or(StatusCode::FORBIDDEN)?;
    if !check_password(payload.current_password, stored).await? {
        warn!("Rejected admin password change from {throttle_key}: wrong current password");
        return Err(StatusCode::FORBIDDEN.into());
    }
    state.login_throttle.reset(&throttle_key);

    let new_password = payload.new_password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&new_password)).await??;
    let revoked = state
        .db
        .call(move |db| db.replace_admin_password(&hash))
        .await?;
    info!("Admin password changed; {revoked} session(s) logged out");

    new_session_response(&state, "Passwort geändert").await
}

// --- Public User Portal Handlers ---

async fn lookup_mac_with_fallback(arp: &ArpTable, ip_str: &str) -> Option<String> {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return None;
    };
    if let Some(mac) = arp.lookup(ip) {
        return Some(mac);
    }
    if !ip.is_loopback() {
        arp.refresh().await;
        return arp.lookup(ip);
    }
    None
}

/// Pick the MAC for a bypass request. The ARP table wins; a client-supplied
/// MAC is only a fallback and is marked unverified so the admin can check it
/// before approving (Phase 0 decision 3: keep it, admin verifies).
fn resolve_request_mac(
    arp_mac: Option<String>,
    user_mac: Option<String>,
) -> (Option<String>, bool) {
    match (arp_mac, user_mac) {
        (Some(arp), _) => (Some(arp), true),
        (None, user) => (user, false),
    }
}

async fn public_me(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<PublicMeResponse>, AppError> {
    let client_ip = extract_client_ip(&headers, peer, state.trust_proxy_headers);
    let client_mac = lookup_mac_with_fallback(&state.arp, &client_ip).await;
    let active_bypass = state
        .bypass
        .active_bypass_for(&client_ip, client_mac.as_deref());

    let (ip, mac) = (client_ip.clone(), client_mac.clone());
    let recent_requests = state
        .db
        .call(move |db| db.list_bypass_requests_for_client(&ip, mac.as_deref()))
        .await?;

    Ok(Json(PublicMeResponse {
        client_ip,
        client_mac,
        global_paused: state.filter.is_paused(),
        active_bypass,
        recent_requests,
    }))
}

async fn create_bypass_request(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<CreateBypassRequestPayload>,
) -> Result<Json<BypassRequest>, AppError> {
    if !(1..=1440).contains(&payload.duration_minutes) {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    let client_ip = extract_client_ip(&headers, peer, state.trust_proxy_headers);
    let (limiter, key) = (&state.bypass_request_limiter, throttle_key(&client_ip));
    let now = std::time::Instant::now();
    if !limiter.try_acquire(&key, now) {
        warn!("Bypass request rate limit hit for {client_ip}");
        return Err(AppError::RetryAfter(limiter.retry_after(&key, now)));
    }
    let ip = client_ip.clone();
    let pending_count = state
        .db
        .call(move |db| db.count_pending_requests_for_ip(&ip))
        .await?;
    if pending_count >= 3 {
        // No Retry-After: this ends when an admin decides, not with time.
        return Err(StatusCode::TOO_MANY_REQUESTS.into());
    }

    let arp_mac = lookup_mac_with_fallback(&state.arp, &client_ip).await;
    let user_mac = match payload.client_mac.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(raw) => Some(normalize_mac(raw).ok_or(StatusCode::BAD_REQUEST)?),
    };
    let (resolved_mac, mac_verified) = resolve_request_mac(arp_mac, user_mac);

    let device_name = non_empty(payload.device_name);
    let reason = non_empty(payload.reason);
    let duration_minutes = payload.duration_minutes;

    let created = state
        .db
        .call(move |db| {
            db.create_bypass_request(
                &client_ip,
                resolved_mac.as_deref(),
                mac_verified,
                device_name.as_deref(),
                reason.as_deref(),
                duration_minutes,
            )
        })
        .await?;

    info!(
        "New bypass request #{} from {} (MAC: {:?}, verified: {}) for {} min",
        created.id,
        created.client_ip,
        created.client_mac,
        created.mac_verified,
        created.duration_minutes
    );
    Ok(Json(created))
}

// --- Admin Handlers ---

/// Live DNS engine counters. Admin-only on purpose: query volumes reveal how a
/// network is used, so they are not part of the public `/api/health` probe.
async fn admin_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<hushdns_core::metrics::DnsMetrics>, AppError> {
    ensure_admin(&state, &headers).await?;
    Ok(Json(state.dns_server.metrics()))
}

async fn get_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DashboardStatsResponse>, AppError> {
    ensure_admin(&state, &headers).await?;

    let stats = state.db.call(|db| db.get_stats()).await?;
    let (blocked_rules_count, allowed_rules_count) = state.filter.count_rules();
    let cache_entries = state.dns_server.cache().entry_count().await;
    let pending_requests_count = state
        .db
        .call(|db| db.count_pending_requests())
        .await
        .unwrap_or_else(|e| {
            warn!("Failed to count pending bypass requests: {e:#}");
            0
        });
    let active_bypasses_count = state.bypass.list_active().len();

    Ok(Json(DashboardStatsResponse {
        stats,
        blocked_rules_count,
        allowed_rules_count,
        cache_entries,
        blocking_paused: state.filter.is_paused(),
        upstreams: state.dns_server.current_upstreams(),
        pending_requests_count,
        active_bypasses_count,
    }))
}

async fn set_pause(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<PausePayload>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    state.filter.set_paused(payload.paused);
    info!("DNS blocking paused = {}", payload.paused);
    Ok(Json(ActionResult {
        ok: true,
        message: if payload.paused {
            "Blocking paused".to_string()
        } else {
            "Blocking active".to_string()
        },
    }))
}

async fn get_queries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<QueryParams>,
) -> Result<Json<Vec<StoredQuery>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let limit = params.limit.unwrap_or(100);
    let rows = state
        .db
        .call(move |db| db.get_queries(limit, params.search.as_deref(), params.status.as_deref()))
        .await?;
    Ok(Json(rows))
}

async fn get_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CustomRule>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let rules = state.db.call(|db| db.list_rules()).await?;
    Ok(Json(rules))
}

async fn add_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RulePayload>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let domain = normalize_domain(&payload.domain)
        .filter(|d| d.contains('.'))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let rule_type = match payload.rule_type.as_str() {
        "allow" | "whitelist" => "allow",
        "block" | "blacklist" => "block",
        _ => return Err(StatusCode::BAD_REQUEST.into()),
    };

    let d = domain.clone();
    let filter = state.filter.clone();
    state
        .db
        .call(move |db| {
            db.upsert_rule(&d, rule_type)?;
            sync_custom_rules(db, &filter)
        })
        .await?;

    Ok(Json(ActionResult {
        ok: true,
        message: format!("Rule '{rule_type}' added for {domain}"),
    }))
}

async fn delete_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let d = domain.clone();
    let filter = state.filter.clone();
    state
        .db
        .call(move |db| {
            db.delete_rule(&d)?;
            sync_custom_rules(db, &filter)
        })
        .await?;

    Ok(Json(ActionResult {
        ok: true,
        message: format!("Rule removed for {domain}"),
    }))
}

async fn get_lists(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<BlocklistRecord>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let lists = state.db.call(|db| db.list_blocklists()).await?;
    Ok(Json(lists))
}

async fn add_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AddListPayload>,
) -> Result<Json<ListActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    if payload.name.trim().is_empty() || !is_list_url(payload.url.trim()) {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let (name, url) = (payload.name.clone(), payload.url.clone());
    let id = match state.db.call(move |db| db.add_blocklist(&name, &url)).await {
        Ok(id) => id,
        Err(e) if is_constraint_violation(&e) => return Err(StatusCode::CONFLICT.into()),
        Err(e) => return Err(e.into()),
    };

    let report = state.lists.reload(Scope::One(id)).await?;
    let ok = !report.has_failed(id);
    Ok(Json(ListActionResult {
        ok,
        message: if ok {
            format!("Added blocklist '{}'", payload.name)
        } else {
            format!(
                "Added blocklist '{}', but it could not be downloaded; retrying in the background",
                payload.name
            )
        },
        failed: report.failed_names(),
    }))
}

async fn toggle_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(payload): Json<ToggleListPayload>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let enabled = payload.enabled;
    let lists = state.lists.clone();
    state
        .db
        .call(move |db| {
            db.toggle_blocklist(id, enabled)?;
            if !enabled {
                lists.deactivate(id);
            }
            Ok(())
        })
        .await?;
    state.lists.spawn_reload(Scope::Stale);

    Ok(Json(ActionResult {
        ok: true,
        message: "Blocklist updated, reloading filters...".to_string(),
    }))
}

async fn delete_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let lists = state.lists.clone();
    state
        .db
        .call(move |db| {
            db.delete_blocklist(id)?;
            lists.deactivate(id);
            Ok(())
        })
        .await?;

    state.lists.spawn_reload(Scope::Stale);

    Ok(Json(ActionResult {
        ok: true,
        message: "Blocklist deleted".to_string(),
    }))
}

async fn refresh_lists(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ListActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let report = state.lists.reload(Scope::All).await?;
    let mut message = format!("Refreshed blocklists ({} entries loaded)", report.loaded);
    if !report.failed.is_empty() {
        message.push_str(&format!("; failed: {}", report.failed_names().join(", ")));
    }

    Ok(Json(ListActionResult {
        ok: report.failed.is_empty(),
        message,
        failed: report.failed_names(),
    }))
}

// --- Admin Client & Bypass Management ---

async fn admin_clients(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<KnownClient>>, AppError> {
    ensure_admin(&state, &headers).await?;
    state.arp.refresh().await;

    let mut merged: BTreeMap<String, (Option<String>, i64)> = BTreeMap::new();
    for (ip, mac) in state.arp.all_entries() {
        merged.insert(ip, (Some(mac), 0));
    }

    let recent = state.db.call(|db| db.list_recent_clients()).await?;
    for (ip, mac, count) in recent {
        merged
            .entry(ip)
            .and_modify(|entry| {
                if entry.0.is_none() {
                    entry.0 = mac.clone();
                }
                entry.1 = count;
            })
            .or_insert((mac, count));
    }

    let mut clients: Vec<KnownClient> = merged
        .into_iter()
        .map(|(ip, (mac, count))| {
            let active_bypass = state.bypass.active_bypass_for(&ip, mac.as_deref());
            KnownClient {
                client_ip: ip,
                client_mac: mac,
                query_count: count,
                active_bypass,
            }
        })
        .collect();

    clients.sort_by_key(|c| std::cmp::Reverse(c.query_count));
    Ok(Json(clients))
}

async fn admin_list_bypass_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<BypassRequest>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let list = state.db.call(|db| db.list_all_bypass_requests()).await?;
    Ok(Json(list))
}

/// Durations an admin may grant: one minute to one week.
const BYPASS_MINUTES: std::ops::RangeInclusive<i64> = 1..=10_080;

async fn admin_approve_bypass_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(payload): Json<ApproveBypassPayload>,
) -> Result<Json<ClientBypass>, AppError> {
    ensure_admin(&state, &headers).await?;
    let req = state
        .db
        .call(move |db| db.get_bypass_request(id))
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;

    let minutes = payload.duration_minutes.unwrap_or(req.duration_minutes);
    if !BYPASS_MINUTES.contains(&minutes) {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let expires_at = Some(Utc::now() + Duration::minutes(minutes));

    let admin_note = non_empty(payload.admin_note);
    let bypass_mgr = state.bypass.clone();
    let r = req.clone();
    let bypass = state
        .db
        .call(move |db| {
            // Only a pending request can be approved (atomically), so a
            // double click or a stale admin view cannot create a second bypass.
            let Some(bypass) = db.approve_bypass_request(&r, admin_note.as_deref(), expires_at)?
            else {
                return Ok(None);
            };
            sync_bypasses(db, &bypass_mgr)?;
            Ok(Some(bypass))
        })
        .await?
        .ok_or(StatusCode::CONFLICT)?;
    info!(
        "Approved bypass request #{} -> bypass #{} for IP {} (MAC: {:?}) for {} min",
        id, bypass.id, req.client_ip, req.client_mac, minutes
    );
    Ok(Json(bypass))
}

async fn admin_reject_bypass_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(payload): Json<RejectBypassPayload>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    state
        .db
        .call(move |db| db.get_bypass_request(id))
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;

    let admin_note = non_empty(payload.admin_note);
    let rejected = state
        .db
        .call(move |db| db.reject_bypass_request(id, admin_note.as_deref()))
        .await?;
    if !rejected {
        // Already approved or rejected.
        return Err(StatusCode::CONFLICT.into());
    }

    Ok(Json(ActionResult {
        ok: true,
        message: "Anfrage abgelehnt".to_string(),
    }))
}

async fn admin_list_bypasses(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ClientBypass>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let list = state.db.call(|db| db.list_active_bypasses()).await?;
    Ok(Json(list))
}

async fn admin_create_bypass(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateAdminBypassPayload>,
) -> Result<Json<ClientBypass>, AppError> {
    ensure_admin(&state, &headers).await?;

    let clean_ip = match payload.client_ip.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .to_canonical()
                .to_string(),
        ),
    };

    let clean_mac = match payload.client_mac.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(raw) => Some(normalize_mac(raw).ok_or(StatusCode::BAD_REQUEST)?),
    };

    if clean_ip.is_none() && clean_mac.is_none() {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    let expires_at = match payload.duration_minutes {
        Some(m) if BYPASS_MINUTES.contains(&m) => Some(Utc::now() + Duration::minutes(m)),
        Some(_) => return Err(StatusCode::BAD_REQUEST.into()),
        None => None, // Unbefristet
    };

    let device_name = non_empty(payload.device_name);
    let reason = non_empty(payload.reason);

    let bypass_mgr = state.bypass.clone();
    let bypass = state
        .db
        .call(move |db| {
            let bypass = db.create_bypass(
                clean_ip.as_deref(),
                clean_mac.as_deref(),
                device_name.as_deref(),
                reason.as_deref(),
                "admin",
                expires_at,
            )?;
            sync_bypasses(db, &bypass_mgr)?;
            Ok(bypass)
        })
        .await?;
    info!(
        "Admin created bypass #{} for IP={:?}, MAC={:?}",
        bypass.id, bypass.client_ip, bypass.client_mac
    );
    Ok(Json(bypass))
}

async fn admin_revoke_bypass(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let bypass_mgr = state.bypass.clone();
    state
        .db
        .call(move |db| {
            db.revoke_bypass(id)?;
            sync_bypasses(db, &bypass_mgr)
        })
        .await?;
    Ok(Json(ActionResult {
        ok: true,
        message: "Freigabe widerrufen".to_string(),
    }))
}

// --- Admin Local DNS & Upstream Settings ---

fn is_valid_local_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

async fn admin_list_local_dns(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<LocalDnsRecord>>, AppError> {
    ensure_admin(&state, &headers).await?;
    let records = state.db.call(|db| db.list_local_dns()).await?;
    Ok(Json(records))
}

async fn admin_upsert_local_dns(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UpsertLocalDnsPayload>,
) -> Result<Json<LocalDnsRecord>, AppError> {
    ensure_admin(&state, &headers).await?;

    let domain = normalize_domain(&payload.domain).ok_or(StatusCode::BAD_REQUEST)?;
    if !is_valid_local_domain(&domain) {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    let record_type = payload.record_type.trim().to_ascii_uppercase();
    let clean_value = match record_type.as_str() {
        "A" => payload
            .value
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .to_string(),
        "AAAA" => payload
            .value
            .trim()
            .parse::<Ipv6Addr>()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .to_string(),
        _ => return Err(StatusCode::BAD_REQUEST.into()),
    };

    let ttl = payload.ttl.unwrap_or(300).clamp(10, 86400) as u32;

    let store = state.local_dns.clone();
    let record = state
        .db
        .call(move |db| {
            let record = db.upsert_local_dns(&domain, &record_type, &clean_value, ttl)?;
            sync_local_dns(db, &store)?;
            Ok(record)
        })
        .await?;

    info!(
        "Upserted Local DNS record #{}: {} {} -> {} (ttl={}s)",
        record.id, record.domain, record.record_type, record.value, record.ttl
    );
    Ok(Json(record))
}

async fn admin_delete_local_dns(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<ActionResult>, AppError> {
    ensure_admin(&state, &headers).await?;
    let store = state.local_dns.clone();
    state
        .db
        .call(move |db| {
            db.delete_local_dns(id)?;
            sync_local_dns(db, &store)
        })
        .await?;
    Ok(Json(ActionResult {
        ok: true,
        message: "Local DNS record deleted".to_string(),
    }))
}

async fn admin_get_upstreams(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UpstreamsResponse>, AppError> {
    ensure_admin(&state, &headers).await?;
    Ok(Json(UpstreamsResponse {
        upstreams: state.dns_server.current_upstreams(),
    }))
}

async fn admin_set_upstreams(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<UpdateUpstreamsPayload>,
) -> Result<Json<UpdateUpstreamsResponse>, AppError> {
    ensure_admin(&state, &headers).await?;

    let cleaned: Vec<String> = payload
        .upstreams
        .iter()
        .map(|s| s.trim().to_string())
        .collect();
    if cleaned.is_empty() {
        return Err(StatusCode::BAD_REQUEST.into());
    }

    for entry in &cleaned {
        UpstreamProtocol::parse(entry).map_err(|_| StatusCode::BAD_REQUEST)?;
    }

    let new_resolver =
        Arc::new(UpstreamResolver::new(&cleaned).map_err(|_| StatusCode::BAD_REQUEST)?);
    let active = new_resolver.configured_upstreams();

    let to_store = active.clone();
    state
        .db
        .call(move |db| db.set_upstreams_setting(&to_store))
        .await?;

    state.dns_server.replace_upstream(new_resolver);
    info!("Updated live DNS upstreams: {:?}", active);

    Ok(Json(UpdateUpstreamsResponse {
        ok: true,
        upstreams: active,
    }))
}

async fn admin_test_upstream(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<TestUpstreamPayload>,
) -> Result<Json<TestUpstreamResponse>, AppError> {
    ensure_admin(&state, &headers).await?;

    // Only strings that are valid upstream specs (https:// DoH, quic:// DoQ,
    // udp:// or bare IP[:port]) may be probed. Loopback/LAN targets stay
    // allowed: local resolvers are legitimate upstreams.
    let trimmed = payload.upstream.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_UPSTREAM_LEN {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let canonical_name = UpstreamProtocol::parse(trimmed)
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .display_name();

    Ok(Json(
        run_upstream_test(canonical_name, UPSTREAM_TEST_TIMEOUT).await,
    ))
}

const MAX_UPSTREAM_LEN: usize = 512;
/// Upper bound for one upstream test, so a slow or blackholed target can't
/// hold the request open for the sum of the per-protocol timeouts.
const UPSTREAM_TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

async fn run_upstream_test(upstream: String, limit: std::time::Duration) -> TestUpstreamResponse {
    let result = match tokio::time::timeout(limit, test_upstream(&upstream)).await {
        Ok(res) => res,
        Err(_) => Err(anyhow::anyhow!(
            "Upstream test timed out after {} ms",
            limit.as_millis()
        )),
    };
    match result {
        Ok((latency_ms, answers)) => TestUpstreamResponse {
            ok: true,
            upstream,
            latency_ms,
            answers,
            error: None,
        },
        Err(err) => TestUpstreamResponse {
            ok: false,
            upstream,
            latency_ms: 0.0,
            answers: Vec::new(),
            error: Some(err.to_string()),
        },
    }
}

// --- WebSocket & Static Assets ---

/// Live query stream. Authenticated only by session cookie or
/// `Authorization: Bearer`; tokens in the URL would end up in access logs.
/// Auth is checked before the upgrade so unauthenticated clients always get 401.
async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    ensure_admin(&state, &headers).await?;
    // ensure_admin succeeded, so a token is present.
    let token = extract_session_token(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    match ws {
        Ok(ws) => Ok(ws.on_upgrade(move |socket| handle_ws(socket, state, token))),
        Err(rejection) => Ok(rejection.into_response()),
    }
}

/// How often an open live stream re-checks its admin session, so logout or
/// a password change (which revokes all sessions) also ends open streams.
const WS_SESSION_RECHECK: std::time::Duration = std::time::Duration::from_secs(30);

/// `true` while `token` is a valid admin session. A database error counts as
/// invalid: the client reconnects and is re-authenticated at the upgrade.
async fn session_is_valid(state: &AppState, token: &str) -> bool {
    let token = token.to_string();
    match state.db.call(move |db| db.validate_session(&token)).await {
        Ok(valid) => valid,
        Err(e) => {
            warn!("Session re-check for live stream failed: {e:#}");
            false
        }
    }
}

/// Where the live stream writes serialised query events.
trait EventSink {
    /// Send one message; `false` if the peer is gone.
    async fn send_text(&mut self, text: String) -> bool;
}

impl EventSink for WebSocket {
    async fn send_text(&mut self, text: String) -> bool {
        self.send(WsMessage::Text(text)).await.is_ok()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StreamEnd {
    /// The session was revoked or expired.
    SessionInvalid,
    /// The event channel closed (server shutting down).
    ChannelClosed,
    /// Sending failed: the client disconnected.
    ClientGone,
}

/// Forward query events to `sink` until the session stops being valid, the
/// channel closes or the client goes away. A slow client that lags behind
/// the broadcast buffer skips the missed events instead of disconnecting.
async fn stream_query_events<S, V, Fut>(
    sink: &mut S,
    mut rx: tokio::sync::broadcast::Receiver<hushdns_core::server::QueryEvent>,
    recheck_every: std::time::Duration,
    mut session_valid: V,
) -> StreamEnd
where
    S: EventSink,
    V: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    use tokio::sync::broadcast::error::RecvError;
    let mut recheck =
        tokio::time::interval_at(tokio::time::Instant::now() + recheck_every, recheck_every);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = recheck.tick() => {
                if !session_valid().await {
                    return StreamEnd::SessionInvalid;
                }
            }
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    if let Ok(json) = serde_json::to_string(&ev) {
                        if !sink.send_text(json).await {
                            return StreamEnd::ClientGone;
                        }
                    }
                }
                Err(RecvError::Lagged(n)) => {
                    tracing::debug!("Live stream client lagged; skipped {n} query events");
                }
                Err(RecvError::Closed) => return StreamEnd::ChannelClosed,
            },
        }
    }
}

async fn handle_ws(mut socket: WebSocket, state: AppState, token: String) {
    let rx = state.dns_server.subscribe();
    let end = stream_query_events(&mut socket, rx, WS_SESSION_RECHECK, || {
        session_is_valid(&state, &token)
    })
    .await;
    if end == StreamEnd::SessionInvalid {
        // 1008 = policy violation: the session is no longer authorised.
        let _ = socket
            .send(WsMessage::Close(Some(axum::extract::ws::CloseFrame {
                code: 1008,
                reason: "session expired".into(),
            })))
            .await;
    }
}

/// Cache policy for embedded frontend files. Vite emits content-hashed files
/// under `assets/`, so they can be cached forever. Everything else (the SPA
/// shell `index.html`) must be revalidated, so that after an upgrade the
/// browser loads the new `index.html` and with it the new lazy-loaded chunks.
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_REVALIDATE: &str = "no-cache";

async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let asset_path = if path.is_empty() { "index.html" } else { path };

    if let Some(content) = FrontendAssets::get(asset_path) {
        let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
        let cache = if asset_path.starts_with("assets/") {
            CACHE_IMMUTABLE
        } else {
            CACHE_REVALIDATE
        };
        return (
            [
                (header::CONTENT_TYPE, mime.as_ref()),
                (header::CACHE_CONTROL, cache),
            ],
            content.data,
        )
            .into_response();
    }

    // A missing hashed asset (e.g. an old chunk after an upgrade) or an unknown
    // API route must be a real 404. Answering with the HTML shell would make the
    // browser try to execute HTML as JavaScript, or an API client parse HTML.
    if asset_path.starts_with("assets/") || asset_path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }

    // Client-side routes (e.g. /admin) get the SPA shell.
    match FrontendAssets::get("index.html") {
        Some(content) => (
            [
                (header::CONTENT_TYPE, "text/html"),
                (header::CACHE_CONTROL, CACHE_REVALIDATE),
            ],
            content.data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "Frontend not built yet").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Method, Request};
    use hushdns_core::server::{QueryEvent, QueryStatus};
    use tower::ServiceExt;

    const TEST_SETUP_TOKEN: &str = "test-setup-token";

    fn test_app_state() -> (AppState, String) {
        let db = Database::open(":memory:").unwrap();
        let token = "test_admin_token_123".to_string();
        db.create_session(&token, 24).unwrap();

        let filter = FilterEngine::new();
        let upstream =
            Arc::new(UpstreamResolver::new(&["udp://185.222.222.222:53".to_string()]).unwrap());
        let bypass = BypassManager::new();
        let arp = ArpTable::new();
        let local_dns = LocalDnsStore::new();
        let (dns_server, _rx) = DnsServer::new(
            filter.clone(),
            upstream,
            bypass.clone(),
            arp.clone(),
            local_dns.clone(),
            100,
        );

        let state = AppState {
            lists: ListReloader::new(db.clone(), filter.clone(), None),
            db,
            filter,
            dns_server,
            bypass,
            arp,
            local_dns,
            login_throttle: Arc::new(LoginThrottle::new()),
            bypass_request_limiter: Arc::new(RateLimiter::for_bypass_requests()),
            trust_proxy_headers: false,
            setup_token: Arc::new(SetupToken::new(Some(TEST_SETUP_TOKEN.to_string()))),
        };
        (state, token)
    }

    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn test_admin_auth_required_on_new_endpoints() {
        let (state, _token) = test_app_state();
        let app = build_router(state);

        for (method, path, body) in [
            (Method::GET, "/api/admin/local-dns", None),
            (
                Method::POST,
                "/api/admin/local-dns",
                Some(r#"{"domain":"nas.local","record_type":"A","value":"192.168.1.2"}"#),
            ),
            (Method::DELETE, "/api/admin/local-dns/1", None),
            (Method::GET, "/api/admin/upstreams", None),
            (Method::GET, "/api/admin/metrics", None),
            (
                Method::POST,
                "/api/admin/upstreams",
                Some(r#"{"upstreams":["1.1.1.1"]}"#),
            ),
            (
                Method::POST,
                "/api/admin/upstreams/test",
                Some(r#"{"upstream":"1.1.1.1"}"#),
            ),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.unwrap_or("")))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "failed on {path}");
        }
    }

    #[tokio::test]
    async fn test_local_dns_endpoints_and_validation() {
        let (state, token) = test_app_state();
        let app = build_router(state.clone());

        // Invalid IPv4 for A record -> 400
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/local-dns")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"domain":"nas.local","record_type":"A","value":"::1"}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Invalid IPv6 for AAAA record -> 400
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/local-dns")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"domain":"nas.local","record_type":"AAAA","value":"10.0.0.1"}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Valid A record with default TTL (300)
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/local-dns")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"domain":"NAS.Local.","record_type":"A","value":"192.168.1.50"}"#,
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let created = json_body(resp).await;
        assert_eq!(created["domain"], "nas.local");
        assert_eq!(created["record_type"], "A");
        assert_eq!(created["ttl"], 300);
        let id = created["id"].as_i64().unwrap();

        // In-memory store must be synced immediately
        assert!(state
            .local_dns
            .lookup("nas.local", hushdns_core::local_dns::RecordType::A)
            .is_some());

        // List records
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/admin/local-dns")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let list = json_body(resp).await;
        assert_eq!(list.as_array().unwrap().len(), 1);

        // Delete record
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/admin/local-dns/{id}"))
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let del_body = json_body(resp).await;
        assert_eq!(del_body["ok"], true);
        assert!(state
            .local_dns
            .lookup("nas.local", hushdns_core::local_dns::RecordType::A)
            .is_none());
    }

    #[tokio::test]
    async fn test_upstreams_endpoints_and_live_stats() {
        let (state, token) = test_app_state();
        state
            .db
            .insert_queries(&[
                QueryEvent {
                    timestamp: Utc::now(),
                    client_ip: "127.0.0.1".into(),
                    client_mac: None,
                    domain: "nas.local".into(),
                    query_type: "A".into(),
                    status: QueryStatus::Local,
                    upstream: Some("local-dns".into()),
                    latency_ms: 0.1,
                },
                QueryEvent {
                    timestamp: Utc::now(),
                    client_ip: "127.0.0.1".into(),
                    client_mac: None,
                    domain: "err.test".into(),
                    query_type: "A".into(),
                    status: QueryStatus::Error,
                    upstream: None,
                    latency_ms: 2.0,
                },
            ])
            .unwrap();

        let app = build_router(state.clone());

        // Empty upstreams rejected -> 400
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/upstreams")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"upstreams":[]}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Invalid entry rejected -> 400
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/upstreams")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"upstreams":["http://invalid.example"]}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Valid update hot-swaps and persists
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/upstreams")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"upstreams":["https://doh.dns.sb/dns-query","1.1.1.1"]}"#,
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["ok"], true);
        assert_eq!(
            body["upstreams"],
            serde_json::json!(["https://doh.dns.sb/dns-query", "udp://1.1.1.1:53"])
        );

        let persisted = state.db.get_setting("upstreams_json").unwrap().unwrap();
        assert!(persisted.contains("udp://1.1.1.1:53"));

        // GET /api/admin/upstreams reflects live upstreams
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/admin/upstreams")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let up_body = json_body(resp).await;
        assert_eq!(
            up_body["upstreams"],
            serde_json::json!(["https://doh.dns.sb/dns-query", "udp://1.1.1.1:53"])
        );

        // GET /api/stats reflects live upstreams + local_queries + error_queries
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/stats")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let stats = json_body(resp).await;
        assert_eq!(stats["local_queries"], 1);
        assert_eq!(stats["error_queries"], 1);
        assert_eq!(
            stats["upstreams"],
            serde_json::json!(["https://doh.dns.sb/dns-query", "udp://1.1.1.1:53"])
        );

        // POST /api/admin/upstreams/test only accepts valid upstream specs
        for bad in [
            "http://invalid.example",
            "",
            "ftp://10.0.0.1",
            "not an upstream",
            "file:///etc/passwd",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upstreams/test")
                .header(
                    header::COOKIE,
                    format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "upstream": bad }).to_string(),
                ))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "upstream {bad:?}");
        }
    }

    #[tokio::test]
    async fn test_upstream_test_is_time_limited() {
        // TEST-NET-1 never answers; the core UDP timeout is 3 s, ours fires first
        let started = std::time::Instant::now();
        let resp = run_upstream_test(
            "udp://192.0.2.1:53".to_string(),
            std::time::Duration::from_millis(200),
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(!resp.ok);
        assert_eq!(resp.upstream, "udp://192.0.2.1:53");
        assert!(resp.error.unwrap().contains("timed out"));
    }

    fn admin_request(method: Method, uri: &str, token: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn test_invalid_rules_lists_and_durations_are_rejected() {
        let (state, token) = test_app_state();
        let app = build_router(state.clone());
        let status = |uri: &'static str, body: &'static str| {
            let request = admin_request(Method::POST, uri, &token, body);
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        for (uri, body) in [
            ("/api/rules", r#"{"domain":"a.test","rule_type":"blok"}"#),
            ("/api/rules", r#"{"domain":"a.test","rule_type":""}"#),
            ("/api/lists", r#"{"name":"x","url":"httpfoo"}"#),
            ("/api/lists", r#"{"name":"x","url":"http://"}"#),
            ("/api/lists", r#"{"name":"x","url":"ftp://a.test/list"}"#),
            (
                "/api/admin/bypasses",
                r#"{"client_ip":"192.168.1.9","duration_minutes":0}"#,
            ),
            (
                "/api/admin/bypasses",
                r#"{"client_ip":"192.168.1.9","duration_minutes":-5}"#,
            ),
            (
                "/api/admin/bypasses",
                r#"{"client_ip":"192.168.1.9","duration_minutes":10081}"#,
            ),
        ] {
            assert_eq!(status(uri, body).await, StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(state.db.list_active_bypasses().unwrap().is_empty());

        for (uri, body) in [
            ("/api/rules", r#"{"domain":"a.test","rule_type":"block"}"#),
            ("/api/rules", r#"{"domain":"b.test","rule_type":"allow"}"#),
            (
                "/api/admin/bypasses",
                r#"{"client_ip":"::ffff:192.168.1.9","duration_minutes":10080}"#,
            ),
            (
                "/api/admin/bypasses",
                r#"{"client_ip":"192.168.1.10","duration_minutes":null}"#,
            ),
        ] {
            assert_eq!(status(uri, body).await, StatusCode::OK, "{body}");
        }
        let bypasses = state.db.list_active_bypasses().unwrap();
        assert!(bypasses
            .iter()
            .any(|b| b.client_ip.as_deref() == Some("192.168.1.9") && b.expires_at.is_some()));
        assert!(bypasses.iter().any(|b| b.expires_at.is_none()));
    }

    #[tokio::test]
    async fn test_deleting_own_rule_restores_the_blocklist() {
        let (state, token) = test_app_state();
        let app = build_router(state.clone());
        let list = hushdns_core::filter::parse_list("listed.test\nxn--bcher-kva.test");
        state.filter.replace_lists(vec![(1, Arc::new(list))]);

        for (domain, stored) in [
            ("Listed.test", "listed.test"),
            ("bücher.test", "xn--bcher-kva.test"),
        ] {
            let body = format!(r#"{{"domain":"{domain}","rule_type":"allow"}}"#);
            let req = admin_request(Method::POST, "/api/rules", &token, &body);
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(state.db.list_rules().unwrap()[0].domain, stored);
            assert!(!state.filter.is_blocked(stored));

            let uri = format!("/api/rules/{stored}");
            let req = admin_request(Method::DELETE, &uri, &token, "");
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::OK
            );
            assert!(state.filter.is_blocked(stored));
        }
    }

    #[tokio::test]
    async fn test_failed_list_download_is_reported() {
        let (state, token) = test_app_state();
        for list in state.db.list_blocklists().unwrap() {
            state.db.delete_blocklist(list.id).unwrap();
        }
        let app = build_router(state);
        // Port 9 (discard): connection refused
        let body = r#"{"name":"dead","url":"http://127.0.0.1:9/list.txt"}"#;
        for (uri, body) in [("/api/lists", body), ("/api/lists/refresh", "")] {
            let req = admin_request(Method::POST, uri, &token, body);
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let json = json_body(resp).await;
            assert_eq!(json["ok"], false, "{uri}");
            assert_eq!(json["failed"], serde_json::json!(["dead"]), "{uri}");
        }
    }

    #[tokio::test]
    async fn test_add_duplicate_blocklist_is_conflict() {
        let (state, token) = test_app_state();
        let app = build_router(state);
        let body = format!(
            r#"{{"name":"dup","url":"{}"}}"#,
            crate::db::HAGEZI_PRO_PLUS_URL
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/lists")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(
            app.oneshot(req).await.unwrap().status(),
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn test_resolve_request_mac_prefers_arp() {
        let arp = Some("aa:bb:cc:dd:ee:ff".to_string());
        let user = Some("11:22:33:44:55:66".to_string());
        assert_eq!(
            resolve_request_mac(arp.clone(), user.clone()),
            (arp.clone(), true)
        );
        assert_eq!(resolve_request_mac(arp.clone(), None), (arp, true));
        assert_eq!(resolve_request_mac(None, user.clone()), (user, false));
        assert_eq!(resolve_request_mac(None, None), (None, false));
    }

    fn public_bypass_request(peer: [u8; 4], body: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/api/public/bypass-requests")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from((peer, 40000))))
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn test_client_supplied_mac_is_unverified() {
        let (state, token) = test_app_state();
        let app = build_router(state);
        // TEST-NET-3 address: never present in the host ARP table
        let resp = app
            .clone()
            .oneshot(public_bypass_request(
                [203, 0, 113, 9],
                r#"{"duration_minutes":30,"client_mac":"AA-BB-CC-DD-EE-01"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["client_mac"], "aa:bb:cc:dd:ee:01");
        assert_eq!(body["mac_verified"], false);

        // Admin list exposes the flag too
        let req = Request::builder()
            .uri("/api/admin/bypass-requests")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let list = json_body(app.oneshot(req).await.unwrap()).await;
        assert_eq!(list[0]["mac_verified"], false);
    }

    fn password_request(cookie: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/password")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::COOKIE,
                format!("{}={cookie}", crate::auth::SESSION_COOKIE_NAME),
            )
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 60], 50000))))
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn stats_request(cookie: &str) -> Request<Body> {
        Request::builder()
            .uri("/api/stats")
            .header(
                header::COOKIE,
                format!("{}={cookie}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap()
    }

    fn session_from_set_cookie(resp: &Response) -> String {
        let raw = resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("session cookie")
            .to_str()
            .unwrap();
        let prefix = format!("{}=", crate::auth::SESSION_COOKIE_NAME);
        raw.split(';')
            .next()
            .unwrap()
            .strip_prefix(&prefix)
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn test_change_password_flow() {
        let (state, token) = test_app_state();
        state
            .db
            .set_setting("admin_password_hash", &hash_password("old-secret").unwrap())
            .unwrap();
        let other_session = "second_device_session";
        state.db.create_session(other_session, 24).unwrap();
        let app = build_router(state.clone());

        // Not logged in -> 401
        let resp = app
            .clone()
            .oneshot(password_request(
                "bogus",
                r#"{"current_password":"old-secret","new_password":"new-secret"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Wrong current password -> 403 (not 401) and the session survives
        let resp = app
            .clone()
            .oneshot(password_request(
                &token,
                r#"{"current_password":"nope","new_password":"new-secret"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp = app.clone().oneshot(stats_request(&token)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // New password too short -> 400
        let resp = app
            .clone()
            .oneshot(password_request(
                &token,
                r#"{"current_password":"old-secret","new_password":"short"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Success -> 200 with a fresh cookie
        let resp = app
            .clone()
            .oneshot(password_request(
                &token,
                r#"{"current_password":"old-secret","new_password":"new-secret"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let new_token = session_from_set_cookie(&resp);
        let body = json_body(resp).await;
        assert_eq!(body["ok"], true);
        assert!(body["message"].is_string());
        assert_ne!(new_token, token);

        // All old sessions are gone, the new one works
        for old in [token.as_str(), other_session] {
            let resp = app.clone().oneshot(stats_request(old)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let resp = app
            .clone()
            .oneshot(stats_request(&new_token))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let stored = state
            .db
            .get_setting("admin_password_hash")
            .unwrap()
            .unwrap();
        assert!(verify_password("new-secret", &stored));
        assert!(!verify_password("old-secret", &stored));
    }

    #[tokio::test]
    async fn test_change_password_wrong_current_is_throttled() {
        let (state, token) = test_app_state();
        state
            .db
            .set_setting("admin_password_hash", &hash_password("old-secret").unwrap())
            .unwrap();
        let app = build_router(state);
        let wrong = r#"{"current_password":"guess","new_password":"new-secret"}"#;
        for _ in 0..crate::auth::LOGIN_MAX_FAILURES {
            let resp = app
                .clone()
                .oneshot(password_request(&token, wrong))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        // Locked out, even with the right password
        let resp = app
            .oneshot(password_request(
                &token,
                r#"{"current_password":"old-secret","new_password":"new-secret"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_parallel_logins_cannot_bypass_throttle() {
        let (state, _token) = test_app_state();
        state
            .db
            .set_setting(
                "admin_password_hash",
                &hash_password("right-secret").unwrap(),
            )
            .unwrap();
        let app = build_router(state);

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..50 {
            let app = app.clone();
            tasks.spawn(async move {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 66], 40000))))
                    .body(Body::from(r#"{"password":"guess"}"#))
                    .unwrap();
                app.oneshot(req).await.unwrap().status()
            });
        }
        let mut verified = 0;
        let mut throttled = 0;
        while let Some(status) = tasks.join_next().await {
            match status.unwrap() {
                StatusCode::UNAUTHORIZED => verified += 1,
                StatusCode::TOO_MANY_REQUESTS => throttled += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        // Only LOGIN_MAX_FAILURES requests ever reach the password check
        assert_eq!(verified, crate::auth::LOGIN_MAX_FAILURES);
        assert_eq!(throttled, 50 - crate::auth::LOGIN_MAX_FAILURES);
    }

    fn decide_request(token: &str, id: i64, action: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/admin/bypass-requests/{id}/{action}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::from("{}"))
            .unwrap()
    }

    #[tokio::test]
    async fn test_bypass_request_can_be_decided_only_once() {
        let (state, token) = test_app_state();
        let app = build_router(state.clone());
        let new_request = |db: &Database| {
            db.create_bypass_request("192.168.1.30", None, false, None, None, 30)
                .unwrap()
                .id
        };

        // Approving twice: the second click is a conflict, one bypass only
        let id = new_request(&state.db);
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "approve"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "approve"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(state.db.list_active_bypasses().unwrap().len(), 1);
        // ...and an approved request cannot be rejected afterwards
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "reject"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        // A rejected request can neither be approved nor rejected again
        let id = new_request(&state.db);
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "reject"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "approve"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let resp = app
            .clone()
            .oneshot(decide_request(&token, id, "reject"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(state.db.list_active_bypasses().unwrap().len(), 1);
        assert_eq!(
            state.db.get_bypass_request(id).unwrap().unwrap().status,
            "rejected"
        );

        // Unknown request -> 404
        let resp = app
            .oneshot(decide_request(&token, 9999, "approve"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_bypass_request_rate_limit_per_ip() {
        let (state, _token) = test_app_state();
        let app = build_router(state.clone());
        let body = r#"{"duration_minutes":15}"#;

        for i in 0..crate::auth::BYPASS_REQUEST_LIMIT {
            let resp = app
                .clone()
                .oneshot(public_bypass_request([203, 0, 113, 20], body))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "request {i}");
            // Decide it so the separate 3-pending cap never triggers
            let id = json_body(resp).await["id"].as_i64().unwrap();
            state.db.reject_bypass_request(id, None).unwrap();
        }

        let resp = app
            .clone()
            .oneshot(public_bypass_request([203, 0, 113, 20], body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after = resp.headers()[header::RETRY_AFTER].to_str().unwrap();
        let retry_after: u64 = retry_after.parse().unwrap();
        assert!((3500..=3600).contains(&retry_after), "{retry_after}");

        // Another client is not affected
        let resp = app
            .oneshot(public_bypass_request([203, 0, 113, 21], body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_pending_cap_still_applies() {
        let (state, _token) = test_app_state();
        let app = build_router(state);
        let body = r#"{"duration_minutes":15}"#;
        for _ in 0..3 {
            let resp = app
                .clone()
                .oneshot(public_bypass_request([203, 0, 113, 30], body))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        let resp = app
            .oneshot(public_bypass_request([203, 0, 113, 30], body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(!resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[test]
    fn test_extract_client_ip_proxy_trust_modes() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.7, 10.0.0.1".parse().unwrap());
        let loopback = SocketAddr::from(([127, 0, 0, 1], 1234));
        let lan = SocketAddr::from(([192, 168, 1, 9], 1234));

        // Default: headers ignored, even from loopback
        assert_eq!(extract_client_ip(&headers, loopback, false), "127.0.0.1");
        // Enabled: honoured from loopback only
        assert_eq!(extract_client_ip(&headers, loopback, true), "203.0.113.7");
        assert_eq!(extract_client_ip(&headers, lan, true), "192.168.1.9");

        let mut real_ip = HeaderMap::new();
        real_ip.insert("x-real-ip", "203.0.113.8".parse().unwrap());
        assert_eq!(extract_client_ip(&real_ip, loopback, false), "127.0.0.1");
        assert_eq!(extract_client_ip(&real_ip, loopback, true), "203.0.113.8");

        // Garbage header falls back to the peer
        let mut bad = HeaderMap::new();
        bad.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
        assert_eq!(extract_client_ip(&bad, loopback, true), "127.0.0.1");
    }

    #[test]
    fn test_extract_client_ip_canonicalises_ipv4_mapped() {
        let headers = HeaderMap::new();
        let mapped: SocketAddr = "[::ffff:192.168.1.20]:5000".parse().unwrap();
        assert_eq!(extract_client_ip(&headers, mapped, false), "192.168.1.20");
        let v6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        assert_eq!(extract_client_ip(&headers, v6, false), "2001:db8::1");

        // A mapped loopback proxy is still trusted, and mapped forwarded
        // addresses are canonicalised as well
        let mut xff = HeaderMap::new();
        xff.insert("x-forwarded-for", "::ffff:203.0.113.9".parse().unwrap());
        let mapped_lo: SocketAddr = "[::ffff:127.0.0.1]:5000".parse().unwrap();
        assert_eq!(extract_client_ip(&xff, mapped_lo, true), "203.0.113.9");
    }

    #[test]
    fn test_throttle_key_groups_ipv6_by_64() {
        assert_eq!(throttle_key("192.168.1.20"), "192.168.1.20");
        assert_eq!(throttle_key("::ffff:192.168.1.20"), "192.168.1.20");
        assert_eq!(throttle_key("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64");
        assert_eq!(
            throttle_key("2001:db8:1:2:ffff:ffff:ffff:ffff"),
            throttle_key("2001:db8:1:2::1")
        );
        assert_ne!(
            throttle_key("2001:db8:1:2::1"),
            throttle_key("2001:db8:1:3::1")
        );
    }

    #[tokio::test]
    async fn test_login_throttle_shared_across_ipv6_64() {
        let (state, _token) = test_app_state();
        state
            .db
            .set_setting(
                "admin_password_hash",
                &hash_password("right-secret").unwrap(),
            )
            .unwrap();
        let app = build_router(state);
        let login = |peer: &str| {
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()))
                .body(Body::from(r#"{"password":"guess"}"#))
                .unwrap()
        };
        // Every guess comes from a different address in the same /64
        for i in 0..crate::auth::LOGIN_MAX_FAILURES {
            let resp = app
                .clone()
                .oneshot(login(&format!("[2001:db8::{:x}]:4000", i + 1)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let resp = app
            .clone()
            .oneshot(login("[2001:db8::beef]:4000"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        // Another /64 is unaffected
        let resp = app.oneshot(login("[2001:db8:0:1::1]:4000")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn public_me_ip(state: AppState) -> serde_json::Value {
        let req = Request::builder()
            .uri("/api/public/me")
            .header("x-forwarded-for", "203.0.113.50")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
            .body(Body::empty())
            .unwrap();
        let resp = build_router(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        json_body(resp).await["client_ip"].clone()
    }

    #[tokio::test]
    async fn test_proxy_headers_respect_app_state_flag() {
        let (state, _token) = test_app_state();
        assert_eq!(public_me_ip(state.clone()).await, "127.0.0.1");
        let trusted = AppState {
            trust_proxy_headers: true,
            ..state
        };
        assert_eq!(public_me_ip(trusted).await, "203.0.113.50");
    }

    #[tokio::test]
    async fn test_health_endpoint_is_public() {
        let (state, _token) = test_app_state();
        let app = build_router(state);
        let req = Request::builder()
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            json_body(resp).await,
            serde_json::json!({"status": "ok", "db": "ok"})
        );
    }

    #[tokio::test]
    async fn test_health_degraded_shape() {
        let resp = health_response(false);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            json_body(resp).await,
            serde_json::json!({"status": "degraded", "db": "error"})
        );
    }

    fn ws_request(uri: &str, cookie: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");
        if let Some(token) = cookie {
            builder = builder.header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            );
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn test_ws_rejects_query_token() {
        let (state, token) = test_app_state();
        let app = build_router(state);

        // A valid token in the URL is no longer accepted
        let resp = app
            .clone()
            .oneshot(ws_request(&format!("/api/ws?token={token}"), None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // No credentials at all
        let resp = app
            .clone()
            .oneshot(ws_request("/api/ws", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Cookie passes auth (the upgrade itself can't complete in oneshot tests)
        let resp = app
            .clone()
            .oneshot(ws_request("/api/ws", Some(&token)))
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);

        // Bearer header passes auth too
        let mut req = ws_request("/api/ws", None);
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[derive(Default)]
    struct VecSink(Vec<String>);

    impl EventSink for VecSink {
        async fn send_text(&mut self, text: String) -> bool {
            self.0.push(text);
            true
        }
    }

    fn query_event(domain: &str) -> QueryEvent {
        QueryEvent {
            timestamp: Utc::now(),
            client_ip: "192.168.1.10".into(),
            client_mac: None,
            domain: domain.into(),
            query_type: "A".into(),
            status: QueryStatus::Forwarded,
            upstream: None,
            latency_ms: 1.0,
        }
    }

    #[tokio::test]
    async fn test_session_is_valid_follows_revocation() {
        let (state, token) = test_app_state();
        assert!(session_is_valid(&state, &token).await);
        state.db.delete_session(&token).unwrap();
        assert!(!session_is_valid(&state, &token).await);
    }

    #[tokio::test]
    async fn test_live_stream_ends_when_session_revoked() {
        let (state, token) = test_app_state();
        let (_tx, rx) = tokio::sync::broadcast::channel::<QueryEvent>(8);
        let recheck = std::time::Duration::from_millis(20);
        let st = state.clone();
        let tk = token.clone();
        let stream = tokio::spawn(async move {
            let mut sink = VecSink::default();
            stream_query_events(&mut sink, rx, recheck, || session_is_valid(&st, &tk)).await
        });
        // Several re-checks pass while the session is valid
        tokio::time::sleep(recheck * 5).await;
        assert!(!stream.is_finished());

        // Logout revokes the session; the next re-check closes the stream
        state.db.delete_session(&token).unwrap();
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), stream)
            .await
            .expect("stream should end after revocation")
            .unwrap();
        assert_eq!(end, StreamEnd::SessionInvalid);
    }

    #[tokio::test]
    async fn test_live_stream_survives_lag() {
        let (tx, rx) = tokio::sync::broadcast::channel::<QueryEvent>(2);
        // Overflow the buffer before the consumer reads: it lags by 2
        for i in 0..4 {
            tx.send(query_event(&format!("d{i}.example"))).unwrap();
        }
        drop(tx);
        let mut sink = VecSink::default();
        let end = stream_query_events(&mut sink, rx, WS_SESSION_RECHECK, || async { true }).await;
        assert_eq!(end, StreamEnd::ChannelClosed);
        // The two newest events still arrive after the lag
        assert_eq!(sink.0.len(), 2);
        assert!(sink.0[1].contains("d3.example"));
    }

    fn setup_request(body: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/api/auth/setup")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 50], 50000))))
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn test_setup_requires_one_time_token() {
        let (state, _token) = test_app_state();
        let app = build_router(state);

        // Missing token -> 403
        let resp = app
            .clone()
            .oneshot(setup_request(r#"{"password":"supersecret"}"#))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Wrong token -> 403
        let resp = app
            .clone()
            .oneshot(setup_request(
                r#"{"password":"supersecret","setup_token":"guess"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Right token but too-short password -> 400, token stays valid
        let body = format!(r#"{{"password":"short","setup_token":"{TEST_SETUP_TOKEN}"}}"#);
        let resp = app.clone().oneshot(setup_request(&body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Right token and valid password -> 200 with a session cookie
        let body = format!(r#"{{"password":"supersecret","setup_token":"{TEST_SETUP_TOKEN}"}}"#);
        let resp = app.clone().oneshot(setup_request(&body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::SET_COOKIE).is_some());

        // Already configured -> 409, even with the old token
        let resp = app.clone().oneshot(setup_request(&body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_setup_wrong_tokens_trigger_lockout() {
        let (state, _token) = test_app_state();
        let app = build_router(state);

        for _ in 0..crate::auth::LOGIN_MAX_FAILURES {
            let resp = app
                .clone()
                .oneshot(setup_request(
                    r#"{"password":"supersecret","setup_token":"guess"}"#,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        // Locked out: even the correct token is refused for now
        let body = format!(r#"{{"password":"supersecret","setup_token":"{TEST_SETUP_TOKEN}"}}"#);
        let resp = app.clone().oneshot(setup_request(&body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn test_admin_metrics_returns_dns_counters() {
        let (state, token) = test_app_state();
        let app = build_router(state);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/admin/metrics")
            .header(
                header::COOKIE,
                format!("{}={token}", crate::auth::SESSION_COOKIE_NAME),
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        for key in [
            "total_queries",
            "blocked",
            "cache_hits",
            "stale_served",
            "prefetches",
        ] {
            assert!(body.get(key).is_some(), "missing {key} in {body}");
        }
    }

    async fn get_path(app: &Router, path: &str) -> Response {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        app.clone().oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn test_static_missing_assets_and_api_routes_are_404() {
        let (state, _token) = test_app_state();
        let app = build_router(state);
        assert_eq!(
            get_path(&app, "/assets/AdminPanel-oldhash.js")
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_path(&app, "/api/does-not-exist").await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn test_static_spa_shell_revalidates_and_routes_fall_back() {
        let (state, _token) = test_app_state();
        let app = build_router(state);
        for path in ["/", "/admin"] {
            let resp = get_path(&app, path).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert_eq!(
                resp.headers()[header::CACHE_CONTROL],
                CACHE_REVALIDATE,
                "{path}"
            );
            assert!(resp.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/html"));
        }
        // A real hashed asset is cached long-term
        let asset = FrontendAssets::iter()
            .find(|p| p.starts_with("assets/"))
            .expect("frontend/dist must be built before testing");
        let resp = get_path(&app, &format!("/{asset}")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], CACHE_IMMUTABLE);
    }
}
