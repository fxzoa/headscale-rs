use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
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
            get(web_register_page).post(web_register_approve),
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
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "missing bearer api key" })),
        )
            .into_response();
    };
    let hash = hash_api_key(token);
    match state.db.validate_api_key_hash(&hash).await {
        Ok(true) => next.run(req).await,
        Ok(false) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid or expired api key" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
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

async fn list_users(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.db.list_users().await {
        Ok(users) => (StatusCode::OK, Json(serde_json::json!({ "users": users }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUserRequest>,
) -> impl IntoResponse {
    match state.db.create_user(&req.name).await {
        Ok(user) => (StatusCode::CREATED, Json(serde_json::json!({ "user": user }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn list_nodes(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.db.list_nodes().await {
        Ok(nodes) => {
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
            (
                StatusCode::OK,
                Json(serde_json::json!({ "nodes": enriched })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn delete_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_node(id).await {
        Ok(true) => {
            let _ = state.map_updates_tx.send(());
            (
                StatusCode::OK,
                Json(serde_json::json!({ "deleted": true, "id": id })),
            )
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "node not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn register_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterNodeRequest>,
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

    match state
        .db
        .upsert_node(
            &req.machine_key,
            &req.node_key,
            &req.disco_key,
            &req.hostname,
            user.id,
        )
        .await
    {
        Ok(node) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "node": node })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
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

async fn reload_policy(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match AclEngine::load_optional(state.config.acl_policy_path.as_deref()) {
        Ok(new_engine) => {
            let summary = new_engine.summary();
            {
                let mut guard = state.acl.write().await;
                *guard = new_engine;
            }
            let _ = state.map_updates_tx.send(());
            (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "reloaded", "policy": summary })),
            )
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
}

async fn list_routes(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.db.list_routes().await {
        Ok(routes) => (StatusCode::OK, Json(serde_json::json!({ "routes": routes }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn enable_route(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    update_route_state(state, id, true).await
}

async fn disable_route(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    update_route_state(state, id, false).await
}

async fn update_route_state(
    state: Arc<AppState>,
    id: i64,
    enabled: bool,
) -> (StatusCode, Json<serde_json::Value>) {
    match state.db.set_route_enabled(id, enabled).await {
        Ok(Some(route)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "route": route })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "route not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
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

#[derive(Deserialize)]
struct WebApproveForm {
    user: String,
    #[serde(default)]
    admin_token: String,
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Constant-time comparison of secrets via fixed-length BLAKE2s-256 digests so
/// neither contents nor secret length leak through timing.
pub(crate) fn constant_time_secret_eq(provided: &str, expected: &str) -> bool {
    if provided.is_empty() || expected.is_empty() {
        return false;
    }
    let a = Blake2s256::digest(provided.as_bytes());
    let b = Blake2s256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && provided.len() == expected.len()
}

fn no_store_html(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

fn web_login_disabled_response() -> Response {
    no_store_html(
        StatusCode::FORBIDDEN,
        "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>headscale-rs Web ログイン無効</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;padding:24px\"><main style=\"max-width:600px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #b91c1c;border-radius:8px;padding:20px 24px\"><h1 style=\"margin-top:0;font-size:22px;color:#b91c1c\">Web ログイン承認は無効です</h1><p>セキュリティ保護のため、ブラウザからのノード承認は無効化されています。</p><p>管理者がサーバー側で Pre-Auth Key を発行し、端末側で <code>tailscale up --login-server=&lt;URL&gt; --authkey=&lt;KEY&gt;</code> を実行してください。</p></main></body></html>"
            .to_string(),
    )
}

async fn web_register_page(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
) -> Response {
    if !state.config.web_login.is_active() {
        return web_login_disabled_response();
    }

    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return no_store_html(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>headscale-rs 認証</title></head><body style=\"font-family:sans-serif;padding:24px\"><h2>認証セッションが見つからないか期限切れです</h2><p>端末側で <code>tailscale up</code> を再実行してください。</p></body></html>"
                .to_string(),
        );
    };

    let user_note = if state.config.web_login.allow_user_creation {
        "既存ユーザー名、または新規作成するユーザー名を入力してください。"
    } else {
        "事前に登録済みの既存ユーザー名を入力してください（未登録ユーザーの自動作成は無効です）。"
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>headscale-rs Web ログイン承認</title>
</head>
<body style="font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px">
  <main style="max-width:600px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #0f766e;border-radius:8px;padding:20px 24px">
    <h1 style="margin-top:0;font-size:22px">headscale-rs 端末ログイン承認</h1>
    <p>以下の Tailscale クライアントからのログイン要求を承認するには、割り当てユーザー名と<strong>管理者承認トークン</strong>を入力してください。</p>
    <dl style="background:#f1f5f9;padding:12px 14px;border-radius:6px;font-family:monospace;font-size:13px;word-break:break-all">
      <dt style="font-weight:700">Hostname</dt><dd style="margin:0 0 8px 0">{hostname}</dd>
      <dt style="font-weight:700">Machine Key</dt><dd style="margin:0 0 8px 0">{mkey}</dd>
      <dt style="font-weight:700">Node Key</dt><dd style="margin:0">{nkey}</dd>
    </dl>
    <form method="POST" action="/register/{aid}" style="margin-top:16px">
      <div style="margin-bottom:14px">
        <label for="user" style="display:block;font-weight:600;margin-bottom:6px">割り当てユーザー</label>
        <input id="user" type="text" name="user" autocomplete="username" placeholder="例: alice" required style="padding:8px;width:100%;max-width:360px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box">
        <p style="margin:6px 0 0 0;font-size:12px;color:#475569">{user_note}</p>
      </div>
      <div style="margin-bottom:16px">
        <label for="admin_token" style="display:block;font-weight:600;margin-bottom:6px">管理者承認トークン</label>
        <input id="admin_token" type="password" name="admin_token" autocomplete="current-password" required style="padding:8px;width:100%;max-width:360px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box">
      </div>
      <div>
        <button type="submit" style="background:#0f766e;color:#fff;border:none;padding:10px 18px;border-radius:6px;font-size:15px;font-weight:600;cursor:pointer">この端末を承認してログイン完了</button>
      </div>
    </form>
  </main>
</body>
</html>"#,
        hostname = html_escape(&pending.hostname),
        mkey = html_escape(&pending.machine_key),
        nkey = html_escape(&pending.node_key),
        aid = html_escape(&pending.auth_id),
        user_note = user_note,
    );

    no_store_html(StatusCode::OK, html)
}

async fn web_register_approve(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
    Form(form): Form<WebApproveForm>,
) -> Response {
    let Some(expected_token) = state
        .config
        .web_login
        .effective_admin_token()
        .filter(|_| state.config.web_login.enabled)
    else {
        return web_login_disabled_response();
    };

    if !constant_time_secret_eq(form.admin_token.trim(), &expected_token) {
        tracing::warn!(
            auth_id = %auth_id,
            "rejected Web Login approval: invalid admin_token"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        return no_store_html(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>認証エラー</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;padding:24px\"><h2 style=\"color:#b91c1c\">管理者承認トークンが正しくありません</h2><p>ブラウザの戻るボタンで戻り、正しい管理者承認トークンを入力してください。</p></body></html>"
                .to_string(),
        );
    }

    let username = form.user.trim();
    if username.is_empty() {
        return no_store_html(
            StatusCode::BAD_REQUEST,
            "<!DOCTYPE html><html lang=\"ja\"><body><h2>ユーザー名を指定してください</h2></body></html>"
                .to_string(),
        );
    }

    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return no_store_html(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html lang=\"ja\"><body><h2>認証セッションが見つからないか、すでに承認済みです</h2></body></html>"
                .to_string(),
        );
    };

    let user = match state.db.get_user_by_name(username).await {
        Ok(Some(u)) => u,
        Ok(None) if state.config.web_login.allow_user_creation => {
            match state.db.create_user(username).await {
                Ok(u) => u,
                Err(err) => {
                    return no_store_html(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(
                            "<h2>ユーザー作成に失敗しました: {}</h2>",
                            html_escape(&err.to_string())
                        ),
                    );
                }
            }
        }
        Ok(None) => {
            tracing::warn!(
                auth_id = %auth_id,
                requested_user = %username,
                "rejected Web Login approval: unknown user and allow_user_creation=false"
            );
            return no_store_html(
                StatusCode::BAD_REQUEST,
                format!(
                    "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>ユーザー未登録</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;padding:24px\"><h2>ユーザー <code>{}</code> は登録されていません</h2><p>先にサーバー側で <code>headscale-rs users create {}</code> を実行してから再承認してください。</p></body></html>",
                    html_escape(username),
                    html_escape(username),
                ),
            );
        }
        Err(err) => {
            return no_store_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("<h2>DB エラー: {}</h2>", html_escape(&err.to_string())),
            );
        }
    };

    // Commit node & routes to SQLite BEFORE waking up the client's Followup long-poll.
    let node = match state
        .db
        .upsert_node(
            &pending.machine_key,
            &pending.node_key,
            "",
            &pending.hostname,
            user.id,
        )
        .await
    {
        Ok(n) => n,
        Err(err) => {
            return no_store_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "<h2>ノード登録に失敗しました: {}</h2>",
                    html_escape(&err.to_string())
                ),
            );
        }
    };

    if !pending.routable_ips.is_empty() {
        let _ = state
            .db
            .sync_advertised_routes(node.id, &pending.routable_ips)
            .await;
    }

    let _ = state.pending_auths.complete(&auth_id, user.id).await;
    let _ = state.map_updates_tx.send(());

    tracing::info!(
        node_id = node.id,
        hostname = %node.hostname,
        ipv4 = %node.ipv4,
        user = %user.name,
        "approved node via Web Login UI"
    );

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="ja">
<head><meta charset="UTF-8"><title>headscale-rs 承認完了</title></head>
<body style="font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;padding:24px">
  <main style="max-width:560px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #0f766e;border-radius:8px;padding:20px 24px">
    <h1 style="margin-top:0;font-size:22px;color:#0f766e">ログインを承認しました</h1>
    <p>端末側の <code>tailscale up</code> が自動的に完了します。このタブは閉じて問題ありません。</p>
    <ul>
      <li><strong>Hostname:</strong> {hostname}</li>
      <li><strong>User:</strong> {user}</li>
      <li><strong>IPv4:</strong> <code>{ipv4}</code></li>
      <li><strong>IPv6:</strong> <code>{ipv6}</code></li>
    </ul>
  </main>
</body>
</html>"#,
        hostname = html_escape(&node.hostname),
        user = html_escape(&user.name),
        ipv4 = html_escape(&node.ipv4),
        ipv6 = html_escape(&node.ipv6),
    );
    no_store_html(StatusCode::OK, html)
}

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
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    let key = format!("hskey-auth-{}", hex::encode(raw));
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
) -> impl IntoResponse {
    let Some(node) = (match state.db.get_node_by_id(id).await {
        Ok(n) => n,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    }) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "node not found" })),
        );
    };
    let user = state.db.get_user_by_id(node.user_id).await.ok().flatten();
    let user_name = user.as_ref().map(|u| u.name.as_str()).unwrap_or("");
    {
        let acl = state.acl.read().await;
        for tag in &req.tags {
            if !tag.starts_with("tag:") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("tag must start with 'tag:': {tag}") })),
                );
            }
            if !acl.can_own_tag(user_name, tag) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": format!("user '{user_name}' is not allowed to own {tag}") })),
                );
            }
        }
    }
    match state.db.set_node_tags(id, &req.tags).await {
        Ok(Some(updated)) => {
            let _ = state.map_updates_tx.send(());
            (StatusCode::OK, Json(serde_json::json!({ "node": updated })))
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
