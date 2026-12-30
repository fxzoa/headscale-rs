mod map;
mod register;
mod types;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderValue, Request, Response, StatusCode, header},
    middleware,
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hyper::server::conn::http2;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    service::TowerToHyperService,
};
use std::sync::Arc;

use crate::{
    api::AppState,
    noise::{INITIATION_LEN, NoiseStream},
};
use map::map_handler;
use register::register_handler;

pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
pub const HANDSHAKE_HEADER_NAME: &str = "X-Tailscale-Handshake";
pub(super) const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";

#[derive(Clone)]
pub(super) struct NoiseSessionState {
    pub(super) app: Arc<AppState>,
    pub(super) machine_key: String,
    pub(super) protocol_version: u16,
}

pub async fn ts2021_upgrade_handler(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> impl IntoResponse {
    let init_bytes = match extract_handshake_init(req.headers()) {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };

    tracing::info!(
        handshake_bytes = init_bytes.len(),
        "[STEP 2/5] POST /ts2021 -> sending HTTP/1.1 101 Switching Protocols"
    );

    let on_upgrade = hyper::upgrade::on(req);
    spawn_noise_h2_session(state, on_upgrade, init_bytes);
    switching_protocols_response()
}

fn extract_handshake_init(
    headers: &axum::http::HeaderMap,
) -> Result<Vec<u8>, axum::response::Response> {
    let upgrade_hdr = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !upgrade_hdr.eq_ignore_ascii_case(UPGRADE_HEADER_VALUE) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("expected Upgrade: {UPGRADE_HEADER_VALUE}"),
        )
            .into_response());
    }

    let Some(init_b64) = headers
        .get(HANDSHAKE_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("missing {HANDSHAKE_HEADER_NAME} header"),
        )
            .into_response());
    };

    match BASE64.decode(init_b64.trim()) {
        Ok(bytes) if bytes.len() == INITIATION_LEN => Ok(bytes),
        Ok(bytes) => Err((
            StatusCode::BAD_REQUEST,
            format!(
                "invalid handshake payload length: got {}, expected {}",
                bytes.len(),
                INITIATION_LEN
            ),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::BAD_REQUEST,
            format!("invalid base64 in {HANDSHAKE_HEADER_NAME}: {err}"),
        )
            .into_response()),
    }
}

fn spawn_noise_h2_session(
    state: Arc<AppState>,
    on_upgrade: hyper::upgrade::OnUpgrade,
    init_bytes: Vec<u8>,
) {
    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(err) => {
                tracing::warn!("[STEP 2/5] ts2021 HTTP upgrade failed: {}", err);
                return;
            }
        };

        let io = TokioIo::new(upgraded);
        let noise_stream =
            match NoiseStream::accept_server(io, &state.noise_key, Some(&init_bytes)).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!("[STEP 3/5] Noise_IK handshake failed: {}", err);
                    return;
                }
            };

        let session = Arc::new(NoiseSessionState {
            app: state,
            machine_key: noise_stream.peer_machine_key_hex(),
            protocol_version: noise_stream.protocol_version(),
        });
        tracing::info!(
            machine_key = %session.machine_key,
            protocol_version = session.protocol_version,
            "[STEP 3/5] Noise_IK handshake completed"
        );
        tracing::info!(
            machine_key = %session.machine_key,
            "[STEP 4/5] HTTP/2 (h2c) control channel established over Noise"
        );

        let router = inner_noise_router(session.clone());
        let service = TowerToHyperService::new(router);
        if let Err(err) = http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(noise_stream), service)
            .await
        {
            tracing::info!(
                machine_key = %session.machine_key,
                "ts2021 HTTP/2 connection closed: {}",
                err
            );
        }
    });
}

fn switching_protocols_response() -> axum::response::Response {
    match Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, HeaderValue::from_static(UPGRADE_HEADER_VALUE))
        .header(header::CONNECTION, HeaderValue::from_static("upgrade"))
        .body(Body::empty())
    {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err, "failed to build 101 Switching Protocols response");
            (StatusCode::INTERNAL_SERVER_ERROR, "upgrade response error").into_response()
        }
    }
}

fn inner_noise_router(session: Arc<NoiseSessionState>) -> Router {
    Router::new()
        .route("/machine/register", post(register_handler))
        .route("/machine/map", post(map_handler))
        .route("/machine/whoami", get(whoami_handler))
        .fallback(not_implemented_handler)
        .layer(middleware::from_fn(|req, next| {
            crate::api::log_request("ts2021-h2", req, next)
        }))
        .with_state(session)
}

async fn whoami_handler(State(session): State<Arc<NoiseSessionState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "machine_key": session.machine_key,
        "protocol_version": session.protocol_version,
    }))
}

async fn not_implemented_handler() -> impl IntoResponse {
    (StatusCode::NOT_IMPLEMENTED, "Not implemented yet")
}
