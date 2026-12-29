use axum::{
    Json,
    body::Body,
    extract::State,
    http::{Response, StatusCode},
    response::IntoResponse,
};
use bytes::Bytes;
use std::{sync::Arc, time::Duration};

use super::{
    NoiseSessionState,
    types::{RegisterRequest, RegisterResponse, TailcfgLogin, TailcfgUser},
};
use crate::db::User;

pub(super) async fn register_handler(
    State(session): State<Arc<NoiseSessionState>>,
    body: Bytes,
) -> impl IntoResponse {
    let req: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(error = %err, "invalid register request JSON");
            return (
                StatusCode::BAD_REQUEST,
                Json(RegisterResponse {
                    error: format!("invalid register request JSON: {err}"),
                    ..Default::default()
                }),
            )
                .into_response();
        }
    };
    let hostname = req
        .hostinfo
        .as_ref()
        .map(|h| h.hostname.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or("node");
    let has_auth_key = req
        .auth
        .as_ref()
        .is_some_and(|a| !a.auth_key.trim().is_empty());

    tracing::info!(
        machine_key = %session.machine_key,
        hostname = %hostname,
        has_auth_key = has_auth_key,
        "[STEP 5/5] POST /machine/register received"
    );

    let auth_key = req
        .auth
        .as_ref()
        .map(|a| a.auth_key.trim())
        .unwrap_or("");
    let followup = req.followup.trim();

    if auth_key.is_empty() && followup.is_empty() && !req.node_key.trim().is_empty()
        && let Some(resp) = try_reauth_existing_node(&session, &req, hostname).await
    {
        return resp;
    }

    if auth_key.is_empty() {
        if !followup.is_empty() {
            return handle_followup_poll(&session, followup).await;
        }
        return issue_web_login_url(&session, &req, hostname).await;
    }

    register_with_preauth_key(&session, &req, auth_key, hostname).await
}

async fn try_reauth_existing_node(
    session: &NoiseSessionState,
    req: &RegisterRequest,
    hostname: &str,
) -> Option<Response<Body>> {
    let existing = session
        .app
        .db
        .get_node_by_machine_key(&session.machine_key)
        .await
        .ok()??;
    let is_expired = existing
        .expiry
        .is_some_and(|exp| exp <= chrono::Utc::now());
    if existing.node_key != req.node_key || is_expired {
        tracing::warn!(
            node_id = existing.id,
            machine_key = %session.machine_key,
            "[STEP 5/5] POST /machine/register -> node_key changed; requiring re-authentication"
        );
        return None;
    }
    Some(
        commit_and_authorize_node(
            session,
            req,
            crate::db::UpsertNodeParams {
                machine_key: &session.machine_key,
                node_key: &req.node_key,
                disco_key: &existing.disco_key,
                hostname,
                user_id: existing.user_id,
                ephemeral: existing.ephemeral,
            },
            "existing node authorized (matching node_key)",
            "database error",
            "on reauth",
        )
        .await,
    )
}

async fn handle_followup_poll(session: &NoiseSessionState, followup: &str) -> Response<Body> {
    let auth_id = followup.rsplit('/').next().unwrap_or(followup).trim();
    tracing::info!(
        machine_key = %session.machine_key,
        auth_id = %auth_id,
        "[STEP 5/5] POST /machine/register (Followup) waiting for Web Login approval"
    );

    let Some(mut rx) = session.app.pending_auths.subscribe(auth_id).await else {
        // If already approved just before Followup arrived, check DB directly.
        if let Ok(Some(node)) = session
            .app
            .db
            .get_node_by_machine_key(&session.machine_key)
            .await
        {
            let user = session
                .app
                .db
                .get_user_by_id(node.user_id)
                .await
                .ok()
                .flatten();
            return Json(authorized_register_response(
                &session.app.config.dns.base_domain,
                user.as_ref(),
                node.user_id,
            ))
            .into_response();
        }
        return Json(RegisterResponse {
            machine_authorized: false,
            error: "auth session not found or expired; re-run tailscale up".to_string(),
            ..Default::default()
        })
        .into_response();
    };

    let approved_user_id = tokio::time::timeout(Duration::from_secs(600), async {
        loop {
            if let Some(uid) = *rx.borrow() {
                return Some(uid);
            }
            if rx.changed().await.is_err() {
                return *rx.borrow();
            }
        }
    })
    .await
    .ok()
    .flatten();

    if let Some(uid) = approved_user_id {
        tracing::info!(
            machine_key = %session.machine_key,
            user_id = uid,
            "[STEP 5/5] POST /machine/register (Followup) -> approved via Web Login"
        );
        let user = session.app.db.get_user_by_id(uid).await.ok().flatten();
        return Json(authorized_register_response(
            &session.app.config.dns.base_domain,
            user.as_ref(),
            uid,
        ))
        .into_response();
    }

    Json(RegisterResponse {
        machine_authorized: false,
        error: "web login timed out; re-run tailscale up".to_string(),
        ..Default::default()
    })
    .into_response()
}

async fn issue_web_login_url(
    session: &NoiseSessionState,
    req: &RegisterRequest,
    hostname: &str,
) -> Response<Body> {
    let routable_ips = req
        .hostinfo
        .as_ref()
        .map(|h| h.routable_ips.clone())
        .unwrap_or_default();
    let auth_id = session
        .app
        .pending_auths
        .create_or_reuse(&session.machine_key, &req.node_key, hostname, routable_ips)
        .await;
    let auth_url = format!(
        "{}/register/{}",
        session.app.config.server_url.trim_end_matches('/'),
        auth_id
    );
    tracing::info!(
        machine_key = %session.machine_key,
        auth_url = %auth_url,
        "[STEP 5/5] POST /machine/register -> issued Web Login AuthURL"
    );
    Json(RegisterResponse {
        machine_authorized: false,
        auth_url,
        ..Default::default()
    })
    .into_response()
}

async fn register_with_preauth_key(
    session: &NoiseSessionState,
    req: &RegisterRequest,
    auth_key: &str,
    hostname: &str,
) -> Response<Body> {
    let pak = match session.app.db.validate_and_consume_preauth_key(auth_key).await {
        Ok(Some(k)) => k,
        Ok(None) => {
            return Json(RegisterResponse {
                machine_authorized: false,
                error: "invalid, expired, or already used pre-auth key".to_string(),
                ..Default::default()
            })
            .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(RegisterResponse {
                    error: format!("pre-auth key lookup failed: {err}"),
                    ..Default::default()
                }),
            )
                .into_response();
        }
    };

    commit_and_authorize_node(
        session,
        req,
        crate::db::UpsertNodeParams {
            machine_key: &session.machine_key,
            node_key: &req.node_key,
            disco_key: "",
            hostname,
            user_id: pak.user_id,
            ephemeral: pak.ephemeral,
        },
        "new node authorized via pre-auth key",
        "node registration failed",
        "on preauth registration",
    )
    .await
}

async fn commit_and_authorize_node(
    session: &NoiseSessionState,
    req: &RegisterRequest,
    params: crate::db::UpsertNodeParams<'_>,
    success_log: &str,
    error_prefix: &str,
    route_sync_context: &str,
) -> Response<Body> {
    let fallback_user_id = params.user_id;
    let node = match session.app.db.upsert_node_with_options(params).await {
        Ok(n) => n,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(RegisterResponse {
                    error: format!("{error_prefix}: {err}"),
                    ..Default::default()
                }),
            )
                .into_response();
        }
    };

    if let Some(hi) = req.hostinfo.as_ref()
        && let Err(err) = session
            .app
            .db
            .sync_advertised_routes(node.id, &hi.routable_ips)
            .await
    {
        tracing::warn!(
            node_id = node.id,
            error = %err,
            "failed to sync advertised routes {route_sync_context}"
        );
    }

    tracing::info!(
        node_id = node.id,
        hostname = %node.hostname,
        ipv4 = %node.ipv4,
        "[STEP 5/5] POST /machine/register -> {success_log}"
    );
    let user = session
        .app
        .db
        .get_user_by_id(node.user_id)
        .await
        .ok()
        .flatten();
    let _ = session.app.map_updates_tx.send(());
    Json(authorized_register_response(
        &session.app.config.dns.base_domain,
        user.as_ref(),
        fallback_user_id,
    ))
    .into_response()
}

fn authorized_register_response(
    base_domain: &str,
    user: Option<&User>,
    fallback_user_id: i64,
) -> RegisterResponse {
    let (uid, name, created) = match user {
        Some(u) => (u.id, u.name.clone(), Some(u.created_at)),
        None => (fallback_user_id, format!("user-{fallback_user_id}"), None),
    };
    let login_name = format!("{name}@{base_domain}");
    RegisterResponse {
        user: TailcfgUser {
            id: uid,
            display_name: name.clone(),
            created,
        },
        login: TailcfgLogin {
            id: uid,
            provider: "headscale-rs".to_string(),
            login_name,
            display_name: name,
        },
        node_key_expired: false,
        machine_authorized: true,
        auth_url: String::new(),
        error: String::new(),
    }
}
