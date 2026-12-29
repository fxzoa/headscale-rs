use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::{
    ApiError, AppState, CreateUserRequest, KeyQuery, RegisterNodeRequest,
    ServerKeyResponse, TagValidationError, generate_api_key_pair, generate_preauth_key,
    validate_node_tags,
};
use crate::{acl::AclEngine, derp};

pub(super) async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "server_url": state.config.server_url,
        "base_domain": state.config.dns.base_domain,
    }))
}

pub(super) async fn get_server_key(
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

pub(super) async fn list_users(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let users = state
        .db
        .list_users()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "users": users }))))
}

pub(super) async fn create_user(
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

pub(super) async fn list_nodes(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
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

pub(super) async fn delete_node(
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

pub(super) async fn register_node(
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

pub(super) async fn get_derp_map(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let guard = state.derp_map.read().await;
    match guard.as_ref() {
        Some(map) => (StatusCode::OK, Json(map.clone())),
        None => (StatusCode::OK, Json(serde_json::json!({ "Regions": {} }))),
    }
}

pub(super) async fn reload_derp_map(State(state): State<Arc<AppState>>) -> impl IntoResponse {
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

pub(super) async fn get_policy_summary(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let guard = state.acl.read().await;
    Json(guard.summary())
}

pub(super) async fn reload_policy(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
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

pub(super) async fn list_routes(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let routes = state
        .db
        .list_routes()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "routes": routes }))))
}

pub(super) async fn enable_route(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    update_route_state(state, id, true).await
}

pub(super) async fn disable_route(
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

pub(super) async fn enable_node_routes(
    State(state): State<Arc<AppState>>,
    Path(node_id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let updated = state
        .db
        .set_node_routes_enabled(node_id, true)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = state.map_updates_tx.send(());
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "node_id": node_id, "enabled_routes": updated })),
    ))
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

pub(super) async fn rename_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<RenameRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .db
        .rename_user(id, &req.name)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "user": user }))))
}

pub(super) async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let deleted = state
        .db
        .delete_user(id)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !deleted {
        return Err(ApiError::not_found("user not found"));
    }
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "deleted": true, "id": id })),
    ))
}

pub(super) async fn list_preauthkeys(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PreAuthListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = if let Some(ref uname) = q.user {
        let user = state
            .db
            .get_user_by_name(uname)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| ApiError::not_found("user not found"))?;
        Some(user.id)
    } else {
        None
    };
    let keys = state
        .db
        .list_preauth_keys(user_id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "preAuthKeys": keys })),
    ))
}

pub(super) async fn create_preauthkey(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePreAuthKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .db
        .get_user_by_name(&req.user)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    let key = generate_preauth_key();
    let pak = state
        .db
        .create_preauth_key(user.id, &key, req.reusable, req.ephemeral, req.expiration)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "preAuthKey": pak })),
    ))
}

pub(super) async fn expire_preauthkey(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreAuthExpireRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pak = state
        .db
        .expire_preauth_key(&req.key)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("preauth key not found"))?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "preAuthKey": pak })),
    ))
}

pub(super) async fn rename_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<RenameRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let node = state
        .db
        .rename_node(id, &req.name)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("node not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "node": node }))))
}

pub(super) async fn move_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<MoveNodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .db
        .get_user_by_name(&req.user)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("target user not found"))?;
    let node = state
        .db
        .move_node(id, user.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("node not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "node": node }))))
}

pub(super) async fn expire_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    req: Option<Json<ExpiryRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    let exp = req.and_then(|Json(r)| r.expiration).unwrap_or_else(Utc::now);
    let node = state
        .db
        .set_node_expiry(id, Some(exp))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("node not found"))?;
    let _ = state.map_updates_tx.send(());
    Ok((StatusCode::OK, Json(serde_json::json!({ "node": node }))))
}

pub(super) async fn list_api_keys(State(state): State<Arc<AppState>>) -> Result<impl IntoResponse, ApiError> {
    let keys = state
        .db
        .list_api_keys()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "apiKeys": keys })),
    ))
}

pub(super) async fn create_api_key(
    State(state): State<Arc<AppState>>,
    req: Option<Json<ExpiryRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    let expiration = req.and_then(|Json(r)| r.expiration);
    let (prefix, plaintext, hash) = generate_api_key_pair();
    let ak = state
        .db
        .create_api_key(&prefix, &hash, expiration)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "apiKey": plaintext, "meta": ak })),
    ))
}

pub(super) async fn expire_api_key(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApiKeyExpireRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ak = state
        .db
        .expire_api_key(&req.prefix)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("api key not found"))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "apiKey": ak }))))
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

pub(super) async fn derp_verify_client(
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

pub(super) async fn set_node_tags(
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
