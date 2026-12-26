use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Instant};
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
    pub map_updates_tx: broadcast::Sender<()>,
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
    Router::new()
        .route("/health", get(health))
        .route("/key", get(get_server_key))
        .route("/ts2021", post(ts2021::ts2021_upgrade_handler))
        .route(
            "/register/{auth_id}",
            get(web_register_page).post(web_register_approve),
        )
        .route("/api/v1/user", get(list_users).post(create_user))
        .route("/api/v1/node", get(list_nodes).post(register_node))
        .route("/api/v1/node/{id}/routes/enable", post(enable_node_routes))
        .route("/api/v1/routes", get(list_routes))
        .route("/api/v1/routes/{id}/enable", post(enable_route))
        .route("/api/v1/routes/{id}/disable", post(disable_route))
        .route("/api/v1/derp", get(get_derp_map))
        .route("/api/v1/derp/reload", post(reload_derp_map))
        .route("/api/v1/policy", get(get_policy_summary))
        .route("/api/v1/policy/reload", post(reload_policy))
        .layer(middleware::from_fn(|req, next| log_request("http", req, next)))
        .with_state(state)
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
        Ok(nodes) => (StatusCode::OK, Json(serde_json::json!({ "nodes": nodes }))),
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
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

async fn web_register_page(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
) -> impl IntoResponse {
    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return (
            StatusCode::NOT_FOUND,
            Html(
                "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>headscale-rs 認証</title></head><body style=\"font-family:sans-serif;padding:24px\"><h2>認証セッションが見つからないか期限切れです</h2><p>端末側で <code>tailscale up</code> を再実行してください。</p></body></html>"
                    .to_string(),
            ),
        );
    };

    let users = state.db.list_users().await.unwrap_or_default();
    let user_field = if users.is_empty() {
        "<input type=\"text\" name=\"user\" placeholder=\"例: alice\" required style=\"padding:8px;width:100%;max-width:320px;border:1px solid #cbd5e1;border-radius:4px\">"
            .to_string()
    } else {
        let mut opts = String::new();
        for u in &users {
            let esc = html_escape(&u.name);
            opts.push_str(&format!("<option value=\"{esc}\">{esc}</option>"));
        }
        format!(
            "<select name=\"user\" style=\"padding:8px;width:100%;max-width:320px;border:1px solid #cbd5e1;border-radius:4px\">{opts}</select>"
        )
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
    <p>以下の Tailscale クライアントからのログイン要求を承認しますか？</p>
    <dl style="background:#f1f5f9;padding:12px 14px;border-radius:6px;font-family:monospace;font-size:13px;word-break:break-all">
      <dt style="font-weight:700">Hostname</dt><dd style="margin:0 0 8px 0">{hostname}</dd>
      <dt style="font-weight:700">Machine Key</dt><dd style="margin:0 0 8px 0">{mkey}</dd>
      <dt style="font-weight:700">Node Key</dt><dd style="margin:0">{nkey}</dd>
    </dl>
    <form method="POST" action="/register/{aid}" style="margin-top:16px">
      <label style="display:block;font-weight:600;margin-bottom:6px">割り当てユーザー</label>
      {user_field}
      <div style="margin-top:16px">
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
        user_field = user_field,
    );

    (StatusCode::OK, Html(html))
}

async fn web_register_approve(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
    Form(form): Form<WebApproveForm>,
) -> impl IntoResponse {
    let username = form.user.trim();
    if username.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Html("<!DOCTYPE html><html lang=\"ja\"><body><h2>ユーザー名を指定してください</h2></body></html>".to_string()),
        );
    }

    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return (
            StatusCode::NOT_FOUND,
            Html("<!DOCTYPE html><html lang=\"ja\"><body><h2>認証セッションが見つからないか、すでに承認済みです</h2></body></html>".to_string()),
        );
    };

    let user = match state.db.get_user_by_name(username).await {
        Ok(Some(u)) => u,
        Ok(None) => match state.db.create_user(username).await {
            Ok(u) => u,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Html(format!("<h2>ユーザー作成に失敗しました: {}</h2>", html_escape(&err.to_string()))),
                );
            }
        },
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(format!("<h2>DB エラー: {}</h2>", html_escape(&err.to_string()))),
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
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(format!("<h2>ノード登録に失敗しました: {}</h2>", html_escape(&err.to_string()))),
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
    (StatusCode::OK, Html(html))
}
