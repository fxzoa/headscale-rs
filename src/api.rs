use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use blake2::{Blake2s256, Digest};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{RwLock, broadcast};

use crate::{
    acl::AclEngine,
    auth::PendingAuthStore,
    config::Config,
    crypto::NoiseKeypair,
    db::Database,
    derp, ts2021,
};

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub db: Database,
    pub noise_key: NoiseKeypair,
    pub derp_map: Arc<RwLock<Option<serde_json::Value>>>,
    pub acl: Arc<RwLock<AclEngine>>,
    pub pending_auths: Arc<PendingAuthStore>,
    pub online_nodes: Arc<RwLock<HashMap<i64, usize>>>,
    pub embedded_derp: crate::derp_server::EmbeddedDerpState,
    pub map_updates_tx: broadcast::Sender<()>,
}

impl AppState {
    pub async fn mark_node_online(&self, node_id: i64) -> bool {
        let mut guard = self.online_nodes.write().await;
        let entry = guard.entry(node_id).or_insert(0);
        let was_offline = *entry == 0;
        *entry += 1;
        was_offline
    }

    pub async fn mark_node_offline(&self, node_id: i64, is_ephemeral: bool) {
        let became_offline = {
            let mut guard = self.online_nodes.write().await;
            if let Some(count) = guard.get_mut(&node_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&node_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if !became_offline {
            return;
        }
        let _ = self.map_updates_tx.send(());
        if is_ephemeral {
            let db = self.db.clone();
            let online_nodes = self.online_nodes.clone();
            let tx = self.map_updates_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let still_offline = {
                    let guard = online_nodes.read().await;
                    guard.get(&node_id).copied().unwrap_or(0) == 0
                };
                if still_offline
                    && let Ok(true) = db.delete_ephemeral_node(node_id).await
                {
                    tracing::info!(node_id, "auto-deleted offline ephemeral node");
                    let _ = tx.send(());
                }
            });
        }
    }
}

pub fn hash_api_key(plaintext: &str) -> String {
    let mut hasher = Blake2s256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn generate_api_key_pair() -> (String, String, String) {
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    let hex_part = hex::encode(raw);
    let prefix = format!("hskey-api-{}", &hex_part[..8]);
    let plaintext = format!("hskey-api-{hex_part}");
    let hash = hash_api_key(&plaintext);
    (prefix, plaintext, hash)
}

pub fn generate_preauth_key() -> String {
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    format!("hskey-auth-{}", hex::encode(raw))
}

pub enum TagValidationError {
    InvalidPrefix(String),
    Forbidden { user: String, tag: String },
}

impl std::fmt::Display for TagValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPrefix(tag) => write!(f, "tag must start with 'tag:': {tag}"),
            Self::Forbidden { user, tag } => {
                write!(f, "user '{user}' is not allowed to own {tag}")
            }
        }
    }
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

pub fn validate_node_tags(
    acl: &AclEngine,
    user_name: &str,
    tags: &[String],
) -> Result<(), TagValidationError> {
    for tag in tags {
        if !tag.starts_with("tag:") {
            return Err(TagValidationError::InvalidPrefix(tag.clone()));
        }
        if !acl.can_own_tag(user_name, tag) {
            return Err(TagValidationError::Forbidden {
                user: user_name.to_string(),
                tag: tag.clone(),
            });
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct KeyQuery {
    pub v: Option<u32>,
}

#[derive(Serialize)]
pub struct ServerKeyResponse {
    #[serde(rename = "publicKey")]
    pub public_key: String,
    #[serde(rename = "legacyPublicKey", skip_serializing_if = "Option::is_none")]
    pub legacy_public_key: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct RegisterNodeRequest {
    pub machine_key: String,
    pub node_key: String,
    #[serde(default)]
    pub disco_key: String,
    pub hostname: String,
    pub user: String,
}

pub async fn log_request(layer: &'static str, req: Request<Body>, next: Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let client_ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_string();
    let start = Instant::now();
    tracing::info!(
        layer = layer,
        client_ip = %client_ip,
        method = %method,
        uri = %uri,
        "--> request started"
    );
    let resp = next.run(req).await;
    tracing::info!(
        layer = layer,
        client_ip = %client_ip,
        method = %method,
        uri = %uri,
        status = resp.status().as_u16(),
        elapsed_ms = start.elapsed().as_millis(),
        "<-- request finished"
    );
    resp
}

pub fn router(state: Arc<AppState>) -> Router {
    let api_router = Router::new()
        .route("/user", get(list_users).post(create_user))
        .route(
            "/user/{id}",
            put(rename_user).patch(rename_user).delete(delete_user),
        )
        .route("/preauthkey", get(list_preauthkeys).post(create_preauthkey))
        .route("/preauthkey/expire", post(expire_preauthkey))
        .route("/apikey", get(list_api_keys).post(create_api_key))
        .route("/apikey/expire", post(expire_api_key))
        .route("/node", get(list_nodes).post(register_node))
        .route("/node/{id}", delete(delete_node))
        .route("/node/{id}/rename", post(rename_node))
        .route("/node/{id}/move", post(move_node))
        .route("/node/{id}/expire", post(expire_node))
        .route("/node/{id}/tags", post(set_node_tags))
        .route("/node/{id}/routes/enable", post(enable_node_routes))
        .route("/routes", get(list_routes))
        .route("/routes/{id}/enable", post(enable_route))
        .route("/routes/{id}/disable", post(disable_route))
        .route("/derp", get(get_derp_map))
        .route("/derp/reload", post(reload_derp_map))
        .route("/policy", get(get_policy_summary))
        .route("/policy/reload", post(reload_policy))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key_if_enabled,
        ));

    Router::new()
        .route("/health", get(health))
        .route("/key", get(get_server_key))
        .route("/ts2021", post(ts2021::ts2021_upgrade_handler))
        .route("/derp", get(crate::derp_server::derp_upgrade_handler))
        .route(
            "/derp/latency-check",
            get(crate::derp_server::derp_latency_check),
        )
        .route("/verify", post(derp_verify_client))
        .route(
            "/register/{auth_id}",
            get(crate::web_login::web_register_page).post(crate::web_login::web_register_approve),
        )
        .route("/admin", get(crate::webui::admin_ui_page))
        .route("/admin/", get(crate::webui::admin_ui_page))
        .nest("/admin/api", api_router.clone())
        .nest("/api/v1", api_router)
        .layer(middleware::from_fn(|req, next| log_request("http", req, next)))
        .with_state(state)
}

async fn require_api_key_if_enabled(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !state.config.api_auth.required {
        return next.run(req).await;
    }
    let Some(token) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ApiError::unauthorized("missing bearer api key").into_response();
    };
    let hash = hash_api_key(token);
    match state.db.validate_api_key_hash(&hash).await {
        Ok(true) => next.run(req).await,
        Ok(false) => ApiError::unauthorized("invalid or expired api key").into_response(),
        Err(e) => ApiError::internal(e.to_string()).into_response(),
    }
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "server_url": state.config.server_url,
        "base_domain": state.config.dns.base_domain,
    }))
}

async fn get_server_key(
    State(state): State<Arc<AppState>>,
    Query(q): Query<KeyQuery>,
) -> impl IntoResponse {
    tracing::info!(
        protocol_version = ?q.v,
        "[STEP 1/5] GET /key -> serving server Noise public key"
    );
    let pub_hex = state.noise_key.public_key_hex();
    Json(ServerKeyResponse {
        public_key: pub_hex,
        legacy_public_key: None,
    })
}

async fn list_users(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let users = state
        .db
        .list_users()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "users": users }))))
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .db
        .create_user(&req.name)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "user": user })),
    ))
}

async fn list_nodes(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let nodes = state
        .db
        .list_nodes()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let online_snapshot = state.online_nodes.read().await;
    let enriched: Vec<serde_json::Value> = nodes
        .into_iter()
        .map(|node| {
            let online = online_snapshot.get(&node.id).copied().unwrap_or(0) > 0;
            let mut val = serde_json::to_value(&node).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("online".to_string(), serde_json::Value::Bool(online));
            }
            val
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "nodes": enriched })),
    ))
}

async fn delete_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let deleted = state
        .db
        .delete_node(id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !deleted {
        return Err(ApiError::not_found("node not found"));
    }
    let _ = state.map_updates_tx.send(());
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "deleted": true, "id": id })),
    ))
}

async fn register_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterNodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .db
        .get_user_by_name(&req.user)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let node = state
        .db
        .upsert_node(
            &req.machine_key,
            &req.node_key,
            &req.disco_key,
            &req.hostname,
            user.id,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "node": node }))))
}

async fn get_derp_map(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let guard = state.derp_map.read().await;
    match guard.as_ref() {
        Some(map) => (StatusCode::OK, Json(map.clone())),
        None => (StatusCode::OK, Json(serde_json::json!({ "Regions": {} }))),
    }
}

async fn reload_derp_map(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let latest = derp::load_merged_derp_map(&state.config.derp).await;
    let region_count = latest
        .as_ref()
        .and_then(|v| v.get("Regions"))
        .and_then(|r| r.as_object())
        .map_or(0, |m| m.len());
    {
        let mut guard = state.derp_map.write().await;
        *guard = latest;
    }
    let _ = state.map_updates_tx.send(());
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "reloaded", "regions": region_count })),
    )
}

async fn get_policy_summary(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let guard = state.acl.read().await;
    Json(guard.summary())
}

async fn reload_policy(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let path = state.config.acl_policy_path.clone();
    let new_engine = tokio::task::spawn_blocking(move || AclEngine::load_optional(path.as_deref()))
        .await
        .map_err(|e| ApiError::bad_request(format!("policy reload task failed: {e}")))?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let summary = new_engine.summary();
    {
        let mut guard = state.acl.write().await;
        *guard = new_engine;
    }
    let _ = state.map_updates_tx.send(());
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "status": "reloaded", "policy": summary })),
    ))
}

async fn list_routes(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let routes = state
        .db
        .list_routes()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "routes": routes }))))
}

async fn enable_route(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    update_route_state(state, id, true).await
}

async fn disable_route(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    update_route_state(state, id, false).await
}

async fn update_route_state(
    state: Arc<AppState>,
    id: i64,
    enabled: bool,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let route = state
        .db
        .set_route_enabled(id, enabled)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("route not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "route": route }))))
}

async fn enable_node_routes(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<i64>,
) -> impl IntoResponse {
    match state.db.set_node_routes_enabled(node_id, true).await {
        Ok(updated) => {
            let _ = state.map_updates_tx.send(());
            (
                StatusCode::OK,
                Json(serde_json::json!({ "node_id": node_id, "enabled_routes": updated })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

#[cfg(test)]
pub(crate) use crate::web_login::constant_time_secret_eq;

#[derive(Deserialize)]
pub struct RenameRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct MoveNodeRequest {
    pub user: String,
}

#[derive(Deserialize, Default)]
pub struct ExpiryRequest {
    #[serde(default)]
    pub expiration: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct CreatePreAuthKeyRequest {
    pub user: String,
    #[serde(default)]
    pub reusable: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub expiration: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct PreAuthExpireRequest {
    pub key: String,
}

#[derive(Deserialize)]
pub struct PreAuthListQuery {
    pub user: Option<String>,
}

#[derive(Deserialize)]
pub struct ApiKeyExpireRequest {
    pub prefix: String,
}

async fn rename_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<RenameRequest>,
) -> impl IntoResponse {
    match state.db.rename_user(id, &req.name).await {
        Ok(Some(user)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "user": user })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "user not found" })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_user(id).await {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deleted": true, "id": id })),
        ),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "user not found" })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn list_preauthkeys(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PreAuthListQuery>,
) -> impl IntoResponse {
    let user_id = if let Some(ref uname) = q.user {
        match state.db.get_user_by_name(uname).await {
            Ok(Some(u)) => Some(u.id),
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "user not found" })),
                );
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                );
            }
        }
    } else {
        None
    };
    match state.db.list_preauth_keys(user_id).await {
        Ok(keys) => (
            StatusCode::OK,
            Json(serde_json::json!({ "preAuthKeys": keys })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn create_preauthkey(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePreAuthKeyRequest>,
) -> impl IntoResponse {
    let user = match state.db.get_user_by_name(&req.user).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "user not found" })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };
    let key = generate_preauth_key();
    match state
        .db
        .create_preauth_key(user.id, &key, req.reusable, req.ephemeral, req.expiration)
        .await
    {
        Ok(pak) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "preAuthKey": pak })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn expire_preauthkey(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreAuthExpireRequest>,
) -> impl IntoResponse {
    match state.db.expire_preauth_key(&req.key).await {
        Ok(Some(pak)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "preAuthKey": pak })),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "preauth key not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn rename_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<RenameRequest>,
) -> impl IntoResponse {
    match state.db.rename_node(id, &req.name).await {
        Ok(Some(node)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "node": node })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "node not found" })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn move_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<MoveNodeRequest>,
) -> impl IntoResponse {
    let user = match state.db.get_user_by_name(&req.user).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "target user not found" })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };
    match state.db.move_node(id, user.id).await {
        Ok(Some(node)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "node": node })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "node not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn expire_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    req: Option<Json<ExpiryRequest>>,
) -> impl IntoResponse {
    let exp = req.and_then(|Json(r)| r.expiration).unwrap_or_else(Utc::now);
    match state.db.set_node_expiry(id, Some(exp)).await {
        Ok(Some(node)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "node": node })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "node not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn list_api_keys(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.db.list_api_keys().await {
        Ok(keys) => (
            StatusCode::OK,
            Json(serde_json::json!({ "apiKeys": keys })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn create_api_key(
    State(state): State<Arc<AppState>>,
    req: Option<Json<ExpiryRequest>>,
) -> impl IntoResponse {
    let expiration = req.and_then(|Json(r)| r.expiration);
    let (prefix, plaintext, hash) = generate_api_key_pair();
    match state.db.create_api_key(&prefix, &hash, expiration).await {
        Ok(ak) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "apiKey": plaintext, "meta": ak })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn expire_api_key(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApiKeyExpireRequest>,
) -> impl IntoResponse {
    match state.db.expire_api_key(&req.prefix).await {
        Ok(Some(ak)) => (StatusCode::OK, Json(serde_json::json!({ "apiKey": ak }))),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "api key not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
pub struct DerpAdmitClientRequest {
    #[serde(rename = "NodePublic", default)]
    pub node_public: String,
    #[serde(rename = "Source", default)]
    pub source: String,
}

#[derive(Serialize)]
pub struct DerpAdmitClientResponse {
    #[serde(rename = "Allow")]
    pub allow: bool,
}

async fn derp_verify_client(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DerpAdmitClientRequest>,
) -> impl IntoResponse {
    let allow = match state.db.is_node_key_allowed(&req.node_public).await {
        Ok(allowed) => allowed,
        Err(e) => {
            tracing::error!(error = %e, "derp verify DB error");
            false
        }
    };
    tracing::info!(
        node_public = %req.node_public,
        source = %req.source,
        allow = allow,
        "derper client verification"
    );
    (StatusCode::OK, Json(DerpAdmitClientResponse { allow }))
}

#[derive(Deserialize)]
pub struct SetNodeTagsRequest {
    #[serde(default)]
    pub tags: Vec<String>,
}

async fn set_node_tags(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<SetNodeTagsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let node = state
        .db
        .get_node_by_id(id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("node not found"))?;
    let user = state.db.get_user_by_id(node.user_id).await.ok().flatten();
    let user_name = user.as_ref().map(|u| u.name.as_str()).unwrap_or("");
    {
        let acl = state.acl.read().await;
        if let Err(err) = validate_node_tags(&acl, user_name, &req.tags) {
            return Err(match err {
                TagValidationError::InvalidPrefix(_) => ApiError::bad_request(err.to_string()),
                TagValidationError::Forbidden { .. } => ApiError::forbidden(err.to_string()),
            });
        }
    }
    let updated = state
        .db
        .set_node_tags(id, &req.tags)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("node not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "node": updated }))))
}
