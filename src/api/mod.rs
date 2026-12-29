mod handlers;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use blake2::{Blake2s256, Digest};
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
    ts2021,
};
use handlers::*;

#[cfg(test)]
pub(crate) use crate::web_login::constant_time_secret_eq;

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
        self.notify_map_update();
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

    pub fn notify_map_update(&self) {
        let _ = self.map_updates_tx.send(());
    }
}

pub struct GeneratedApiKey {
    pub prefix: String,
    pub plaintext: String,
    pub hash: String,
}

pub fn hash_api_key(plaintext: &str) -> String {
    let mut hasher = Blake2s256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn generate_api_key_pair() -> GeneratedApiKey {
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    let hex_part = hex::encode(raw);
    let prefix = format!("hskey-api-{}", &hex_part[..8]);
    let plaintext = format!("hskey-api-{hex_part}");
    let hash = hash_api_key(&plaintext);
    GeneratedApiKey {
        prefix,
        plaintext,
        hash,
    }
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
