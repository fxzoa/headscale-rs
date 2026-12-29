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
use bytes::{BufMut, Bytes, BytesMut};
use chrono::{DateTime, Utc};
use hyper::server::conn::http2;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    service::TowerToHyperService,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    acl::FilterRule,
    api::AppState,
    db::{Node, Route, User},
    derp,
    noise::{INITIATION_LEN, NoiseStream},
};

pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
pub const HANDSHAKE_HEADER_NAME: &str = "X-Tailscale-Handshake";
const CAP_FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";

#[derive(Clone)]
struct NoiseSessionState {
    app: Arc<AppState>,
    machine_key: String,
    protocol_version: u16,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Hostinfo {
    hostname: String,
    #[serde(rename = "OS")]
    os: String,
    #[serde(rename = "RoutableIPs", default)]
    routable_ips: Vec<String>,
    #[serde(rename = "Services", default)]
    services: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct TailcfgHostinfo {
    hostname: String,
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty")]
    os: String,
    #[serde(rename = "RoutableIPs", skip_serializing_if = "Vec::is_empty")]
    routable_ips: Vec<String>,
    #[serde(rename = "Services", skip_serializing_if = "Vec::is_empty")]
    services: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct RegisterAuth {
    auth_key: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct RegisterRequest {
    node_key: String,
    auth: Option<RegisterAuth>,
    followup: String,
    hostinfo: Option<Hostinfo>,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct TailcfgUser {
    #[serde(rename = "ID")]
    id: i64,
    display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct TailcfgLogin {
    #[serde(rename = "ID")]
    id: i64,
    provider: String,
    login_name: String,
    display_name: String,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct RegisterResponse {
    user: TailcfgUser,
    login: TailcfgLogin,
    node_key_expired: bool,
    machine_authorized: bool,
    #[serde(rename = "AuthURL", skip_serializing_if = "String::is_empty")]
    auth_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct MapRequest {
    compress: String,
    node_key: String,
    disco_key: String,
    endpoints: Vec<String>,
    stream: bool,
    omit_peers: bool,
    hostinfo: Option<Hostinfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct TailcfgNode {
    #[serde(rename = "ID")]
    id: i64,
    #[serde(rename = "StableID")]
    stable_id: String,
    name: String,
    user: i64,
    key: String,
    machine: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    disco_key: String,
    addresses: Vec<String>,
    #[serde(rename = "AllowedIPs")]
    allowed_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<String>,
    #[serde(rename = "DERP", skip_serializing_if = "String::is_empty")]
    legacy_derp: String,
    #[serde(rename = "HomeDERP", skip_serializing_if = "is_zero_u16")]
    home_derp: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    primary_routes: Vec<String>,
    hostinfo: TailcfgHostinfo,
    created: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    online: bool,
    machine_authorized: bool,
    computed_name: String,
    #[serde(rename = "KeyExpiry", skip_serializing_if = "Option::is_none")]
    key_expiry: Option<DateTime<Utc>>,
    #[serde(rename = "Expired", skip_serializing_if = "is_false")]
    expired: bool,
    #[serde(rename = "Capabilities", skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    #[serde(rename = "CapMap", skip_serializing_if = "BTreeMap::is_empty")]
    cap_map: BTreeMap<String, Vec<serde_json::Value>>,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct UserProfile {
    #[serde(rename = "ID")]
    id: i64,
    login_name: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct DnsResolver {
    addr: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct TailcfgExtraRecord {
    name: String,
    #[serde(rename = "Type")]
    record_type: String,
    value: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct TailcfgDnsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    resolvers: Vec<DnsResolver>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    routes: BTreeMap<String, Vec<DnsResolver>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extra_records: Vec<TailcfgExtraRecord>,
    proxied: bool,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct MapResponse {
    #[serde(skip_serializing_if = "is_false")]
    keep_alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<TailcfgNode>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    derp_map: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peers: Option<Vec<TailcfgNode>>,
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    dns_config: Option<TailcfgDnsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packet_filter: Option<Vec<FilterRule>>,
    #[serde(rename = "SSHPolicy", skip_serializing_if = "Option::is_none")]
    ssh_policy: Option<crate::acl::TailcfgSshPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_profiles: Option<Vec<UserProfile>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_time: Option<DateTime<Utc>>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '-' {
            out.push(lower);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "node".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_exit_route(prefix: &str) -> bool {
    prefix == "0.0.0.0/0" || prefix == "::/0"
}

fn node_to_tailcfg(
    node: &Node,
    routes: &[&Route],
    base_domain: &str,
    home_derp: u16,
    is_online: bool,
    allow_file_sharing: bool,
) -> TailcfgNode {
    let label = sanitize_dns_label(&node.given_name);
    let domain = base_domain.trim_end_matches('.');
    let fqdn = format!("{label}.{domain}.");
    let addresses = vec![format!("{}/32", node.ipv4), format!("{}/128", node.ipv6)];
    let mut allowed_ips = addresses.clone();
    let mut primary_routes = Vec::new();
    let mut advertised_routes = Vec::new();

    for r in routes {
        if r.advertised {
            advertised_routes.push(r.prefix.clone());
        }
        if r.advertised && r.enabled {
            if !allowed_ips.contains(&r.prefix) {
                allowed_ips.push(r.prefix.clone());
            }
            if !is_exit_route(&r.prefix) && !primary_routes.contains(&r.prefix) {
                primary_routes.push(r.prefix.clone());
            }
        }
    }

    let endpoints: Vec<String> = node.parsed_endpoints();
    let services: Vec<serde_json::Value> = node.parsed_services();
    let mut capabilities = Vec::new();
    let mut cap_map = BTreeMap::new();
    if allow_file_sharing {
        capabilities.push(CAP_FILE_SHARING.to_string());
        cap_map.insert(CAP_FILE_SHARING.to_string(), Vec::new());
    }

    TailcfgNode {
        id: node.id,
        stable_id: node.id.to_string(),
        name: fqdn,
        user: node.user_id,
        key: node.node_key.clone(),
        machine: node.machine_key.clone(),
        disco_key: node.disco_key.clone(),
        addresses,
        allowed_ips,
        endpoints,
        legacy_derp: format!("127.3.3.40:{home_derp}"),
        home_derp,
        primary_routes,
        hostinfo: TailcfgHostinfo {
            hostname: node.hostname.clone(),
            os: node.os.clone(),
            routable_ips: advertised_routes,
            services,
        },
        created: node.created_at,
        last_seen: node.last_seen,
        online: is_online,
        machine_authorized: true,
        computed_name: label,
        key_expiry: node.expiry,
        expired: node.expiry.is_some_and(|exp| exp <= Utc::now()),
        capabilities,
        cap_map,
    }
}

fn encode_map_frame(resp: &MapResponse, compress: &str) -> anyhow::Result<Bytes> {
    let json = serde_json::to_vec(resp)?;
    let payload = if compress == "zstd" {
        zstd::stream::encode_all(json.as_slice(), 1)?
    } else {
        json
    };
    let mut frame = BytesMut::with_capacity(4 + payload.len());
    frame.put_u32_le(payload.len() as u32);
    frame.put_slice(&payload);
    Ok(frame.freeze())
}

async fn build_full_map_response(
    app: &AppState,
    self_node: &Node,
) -> anyhow::Result<MapResponse> {
    let all_nodes = app.db.list_nodes().await?;
    let all_users = app.db.list_users().await?;
    let all_routes = app.db.list_routes().await?;
    let user_map: HashMap<i64, &User> = all_users.iter().map(|u| (u.id, u)).collect();
    let mut routes_by_node: HashMap<i64, Vec<&Route>> = HashMap::new();
    for r in &all_routes {
        routes_by_node.entry(r.node_id).or_default().push(r);
    }

    let derp_map = {
        let guard = app.derp_map.read().await;
        guard.clone()
    };
    let home_derp = derp::default_home_derp(derp_map.as_ref());
    let base_domain = &app.config.dns.base_domain;

    let (packet_filter, allowed_peer_ids, ssh_policy, self_file_sharing, peer_file_sharing) = {
        let acl = app.acl.read().await;
        let (pf, ap) = acl.compile_for_node(self_node, &all_nodes, &user_map);
        let ssh = acl.compile_ssh_policy(self_node, &all_nodes, &user_map);
        let self_fs = acl.allows_file_sharing(self_node, &user_map);
        let peer_fs: HashMap<i64, bool> = all_nodes
            .iter()
            .map(|n| (n.id, acl.allows_file_sharing(n, &user_map)))
            .collect();
        (pf, ap, ssh, self_fs, peer_fs)
    };

    let online_snapshot = app.online_nodes.read().await;
    let empty_routes: Vec<&Route> = Vec::new();
    let self_routes = routes_by_node.get(&self_node.id).unwrap_or(&empty_routes);
    let self_online = online_snapshot.get(&self_node.id).copied().unwrap_or(0) > 0;
    let self_tailcfg = node_to_tailcfg(
        self_node,
        self_routes,
        base_domain,
        home_derp,
        self_online,
        self_file_sharing,
    );
    let peers: Vec<TailcfgNode> = all_nodes
        .iter()
        .filter(|n| n.id != self_node.id && allowed_peer_ids.contains(&n.id))
        .map(|n| {
            let nr = routes_by_node.get(&n.id).unwrap_or(&empty_routes);
            let n_online = online_snapshot.get(&n.id).copied().unwrap_or(0) > 0;
            let n_fs = peer_file_sharing.get(&n.id).copied().unwrap_or(true);
            node_to_tailcfg(n, nr, base_domain, home_derp, n_online, n_fs)
        })
        .collect();
    drop(online_snapshot);

    let mut seen_users = Vec::new();
    for uid in std::iter::once(self_node.user_id).chain(peers.iter().map(|p| p.user)) {
        if !seen_users.contains(&uid) {
            seen_users.push(uid);
        }
    }
    let user_profiles: Vec<UserProfile> = seen_users
        .into_iter()
        .filter_map(|uid| user_map.get(&uid))
        .map(|u| UserProfile {
            id: u.id,
            login_name: format!("{}@{}", u.name, base_domain),
            display_name: u.name.clone(),
        })
        .collect();

    let split_routes: BTreeMap<String, Vec<DnsResolver>> = app
        .config
        .dns
        .split_dns
        .iter()
        .map(|(dom, nss)| {
            (
                dom.clone(),
                nss.iter()
                    .map(|ns| DnsResolver { addr: ns.clone() })
                    .collect(),
            )
        })
        .collect();
    let extra_records: Vec<TailcfgExtraRecord> = app
        .config
        .dns
        .extra_records
        .iter()
        .map(|r| TailcfgExtraRecord {
            name: r.name.clone(),
            record_type: r.record_type.clone(),
            value: r.value.clone(),
        })
        .collect();

    let dns_config = TailcfgDnsConfig {
        resolvers: app
            .config
            .dns
            .nameservers
            .iter()
            .map(|ns| DnsResolver { addr: ns.clone() })
            .collect(),
        routes: split_routes,
        domains: if base_domain.is_empty() {
            vec![]
        } else {
            vec![base_domain.clone()]
        },
        extra_records,
        proxied: app.config.dns.magic_dns,
    };

    Ok(MapResponse {
        keep_alive: false,
        node: Some(self_tailcfg),
        derp_map,
        peers: Some(peers),
        dns_config: Some(dns_config),
        domain: Some(base_domain.clone()),
        packet_filter: Some(packet_filter),
        ssh_policy,
        user_profiles: Some(user_profiles),
        control_time: Some(Utc::now()),
    })
}

pub async fn ts2021_upgrade_handler(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> impl IntoResponse {
    let upgrade_hdr = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !upgrade_hdr.eq_ignore_ascii_case(UPGRADE_HEADER_VALUE) {
        return (
            StatusCode::BAD_REQUEST,
            format!("expected Upgrade: {UPGRADE_HEADER_VALUE}"),
        )
            .into_response();
    }

    let Some(init_b64) = req
        .headers()
        .get(HANDSHAKE_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return (
            StatusCode::BAD_REQUEST,
            format!("missing {HANDSHAKE_HEADER_NAME} header"),
        )
            .into_response();
    };

    let init_bytes = match BASE64.decode(init_b64.trim()) {
        Ok(bytes) if bytes.len() == INITIATION_LEN => bytes,
        Ok(bytes) => {
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid handshake payload length: got {}, expected {}",
                    bytes.len(),
                    INITIATION_LEN
                ),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("invalid base64 in {HANDSHAKE_HEADER_NAME}: {err}"),
            )
                .into_response();
        }
    };

    tracing::info!(
        handshake_bytes = init_bytes.len(),
        "[STEP 2/5] POST /ts2021 -> sending HTTP/1.1 101 Switching Protocols"
    );

    let on_upgrade = hyper::upgrade::on(req);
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

async fn register_handler(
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
    match session
        .app
        .db
        .upsert_node_with_options(crate::db::UpsertNodeParams {
            machine_key: &session.machine_key,
            node_key: &req.node_key,
            disco_key: &existing.disco_key,
            hostname,
            user_id: existing.user_id,
            ephemeral: existing.ephemeral,
        })
        .await
    {
        Ok(node) => {
            if let Some(hi) = req.hostinfo.as_ref()
                && let Err(err) = session
                    .app
                    .db
                    .sync_advertised_routes(node.id, &hi.routable_ips)
                    .await
            {
                tracing::warn!(node_id = node.id, error = %err, "failed to sync advertised routes on reauth");
            }
            tracing::info!(
                node_id = node.id,
                hostname = %node.hostname,
                ipv4 = %node.ipv4,
                "[STEP 5/5] POST /machine/register -> existing node authorized (matching node_key)"
            );
            let user = session
                .app
                .db
                .get_user_by_id(node.user_id)
                .await
                .ok()
                .flatten();
            let _ = session.app.map_updates_tx.send(());
            Some(
                Json(authorized_register_response(
                    &session.app.config.dns.base_domain,
                    user.as_ref(),
                    node.user_id,
                ))
                .into_response(),
            )
        }
        Err(err) => Some(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(RegisterResponse {
                    error: format!("database error: {err}"),
                    ..Default::default()
                }),
            )
                .into_response(),
        ),
    }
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

    match session
        .app
        .db
        .upsert_node_with_options(crate::db::UpsertNodeParams {
            machine_key: &session.machine_key,
            node_key: &req.node_key,
            disco_key: "",
            hostname,
            user_id: pak.user_id,
            ephemeral: pak.ephemeral,
        })
        .await
    {
        Ok(node) => {
            if let Some(hi) = req.hostinfo.as_ref()
                && let Err(err) = session
                    .app
                    .db
                    .sync_advertised_routes(node.id, &hi.routable_ips)
                    .await
            {
                tracing::warn!(node_id = node.id, error = %err, "failed to sync advertised routes on preauth registration");
            }
            tracing::info!(
                node_id = node.id,
                hostname = %node.hostname,
                ipv4 = %node.ipv4,
                "[STEP 5/5] POST /machine/register -> new node authorized via pre-auth key"
            );
            let user = session
                .app
                .db
                .get_user_by_id(pak.user_id)
                .await
                .ok()
                .flatten();
            let _ = session.app.map_updates_tx.send(());
            Json(authorized_register_response(
                &session.app.config.dns.base_domain,
                user.as_ref(),
                pak.user_id,
            ))
            .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(RegisterResponse {
                error: format!("node registration failed: {err}"),
                ..Default::default()
            }),
        )
            .into_response(),
    }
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

async fn sync_routes_and_auto_approve(app: &AppState, updated_node: &Node, routable_ips: &[String]) {
    if let Ok(routes_changed) = app
        .db
        .sync_advertised_routes(updated_node.id, routable_ips)
        .await
        && routes_changed
    {
        tracing::info!(
            node_id = updated_node.id,
            routable_ips = ?routable_ips,
            "[MAP] Synchronized advertised routes"
        );
    }
    // Apply autoApprovers from ACL policy
    if !routable_ips.is_empty()
        && let Ok(all_users) = app.db.list_users().await
        && let Ok(node_routes) = app.db.list_routes_for_node(updated_node.id).await
    {
        let user_map: HashMap<i64, &User> = all_users.iter().map(|u| (u.id, u)).collect();
        let acl = app.acl.read().await;
        for r in node_routes {
            if r.advertised
                && !r.enabled
                && acl.should_auto_approve_route(updated_node, &r.prefix, &user_map)
            {
                if let Err(err) = app.db.set_route_enabled(r.id, true).await {
                    tracing::warn!(node_id = updated_node.id, route_id = r.id, prefix = %r.prefix, error = %err, "[ACL] failed to auto-approve route");
                } else {
                    tracing::info!(
                        node_id = updated_node.id,
                        prefix = %r.prefix,
                        "[ACL] auto-approved route"
                    );
                }
            }
        }
    }
}

fn spawn_map_stream_task(
    app: Arc<AppState>,
    machine_key: String,
    updated_node: Node,
    compress: String,
) -> mpsc::Receiver<Result<Bytes, io::Error>> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(16);
    tokio::spawn(async move {
        let node_id = updated_node.id;
        let is_ephemeral = updated_node.ephemeral;
        let became_online = app.mark_node_online(node_id).await;
        if became_online {
            let _ = app.map_updates_tx.send(());
        }

        let mut updates_rx = app.map_updates_tx.subscribe();
        let mut keepalive = tokio::time::interval(Duration::from_secs(50));
        keepalive.tick().await;

        let initial_resp = match build_full_map_response(&app, &updated_node).await {
            Ok(r) => r,
            Err(err) => {
                tracing::error!("initial map response error: {}", err);
                app.mark_node_offline(node_id, is_ephemeral).await;
                return;
            }
        };
        tracing::info!(
            node_id = updated_node.id,
            ipv4 = %updated_node.ipv4,
            peers = initial_resp.peers.as_ref().map_or(0, Vec::len),
            filters = initial_resp.packet_filter.as_ref().map_or(0, Vec::len),
            has_derp = initial_resp.derp_map.is_some(),
            "[MAP] Streaming initial MapResponse"
        );
        match encode_map_frame(&initial_resp, &compress) {
            Ok(frame) => {
                if tx.send(Ok(frame)).await.is_err() {
                    app.mark_node_offline(node_id, is_ephemeral).await;
                    return;
                }
            }
            Err(err) => {
                tracing::error!("initial map encode error: {}", err);
                app.mark_node_offline(node_id, is_ephemeral).await;
                return;
            }
        }

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                _ = keepalive.tick() => {
                    let ka = MapResponse {
                        keep_alive: true,
                        control_time: Some(Utc::now()),
                        ..Default::default()
                    };
                    if let Ok(frame) = encode_map_frame(&ka, &compress)
                        && tx.send(Ok(frame)).await.is_err()
                    {
                        break;
                    }
                }
                recv = updates_rx.recv() => {
                    match recv {
                        Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let Ok(Some(current)) = app.db.get_node_by_machine_key(&machine_key).await else {
                                break;
                            };
                            if let Ok(resp) = build_full_map_response(&app, &current).await
                                && let Ok(frame) = encode_map_frame(&resp, &compress)
                                && tx.send(Ok(frame)).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        app.mark_node_offline(node_id, is_ephemeral).await;
    });
    rx
}

async fn map_handler(
    State(session): State<Arc<NoiseSessionState>>,
    body: Bytes,
) -> impl IntoResponse {
    let req: MapRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(error = %err, "invalid map request JSON");
            return (StatusCode::BAD_REQUEST, format!("invalid map JSON: {err}")).into_response();
        }
    };
    tracing::info!(
        machine_key = %session.machine_key,
        stream = req.stream,
        omit_peers = req.omit_peers,
        compress = %req.compress,
        endpoints = req.endpoints.len(),
        "[MAP] POST /machine/map received"
    );

    let node = match session
        .app
        .db
        .get_node_by_machine_key(&session.machine_key)
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return (StatusCode::NOT_FOUND, "node not registered").into_response(),
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("database error: {err}"),
            )
                .into_response();
        }
    };

    let hostname_opt = req
        .hostinfo
        .as_ref()
        .map(|h| h.hostname.as_str())
        .filter(|h| !h.is_empty());
    let os_opt = req
        .hostinfo
        .as_ref()
        .map(|h| h.os.as_str())
        .filter(|o| !o.is_empty());
    let services_json = req
        .hostinfo
        .as_ref()
        .filter(|h| !h.services.is_empty())
        .and_then(|h| serde_json::to_string(&h.services).ok());
    let endpoints_json = if !req.endpoints.is_empty() {
        serde_json::to_string(&req.endpoints).ok()
    } else {
        None
    };

    let updated_node = match session
        .app
        .db
        .update_node_runtime(
            node.id,
            crate::db::NodeRuntimeUpdate {
                node_key: if req.node_key.is_empty() {
                    None
                } else {
                    Some(req.node_key.as_str())
                },
                disco_key: if req.disco_key.is_empty() {
                    None
                } else {
                    Some(req.disco_key.as_str())
                },
                hostname: hostname_opt,
                endpoints_json: endpoints_json.as_deref(),
                os: os_opt,
                services_json: services_json.as_deref(),
            },
        )
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return (StatusCode::NOT_FOUND, "node disappeared").into_response(),
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed updating node: {err}"),
            )
                .into_response();
        }
    };

    if let Some(hi) = req.hostinfo.as_ref() {
        sync_routes_and_auto_approve(&session.app, &updated_node, &hi.routable_ips).await;
    }

    let _ = session.app.map_updates_tx.send(());

    // Lite endpoint update: !Stream && OmitPeers -> empty 200 OK
    if !req.stream && req.omit_peers {
        return StatusCode::OK.into_response();
    }

    let compress = req.compress.clone();
    if !req.stream {
        let resp = match build_full_map_response(&session.app, &updated_node).await {
            Ok(r) => r,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to build map response: {err}"),
                )
                    .into_response();
            }
        };
        let frame = match encode_map_frame(&resp, &compress) {
            Ok(f) => f,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to encode map response: {err}"),
                )
                    .into_response();
            }
        };
        return (StatusCode::OK, frame).into_response();
    }

    let rx = spawn_map_stream_task(
        session.app.clone(),
        session.machine_key.clone(),
        updated_node,
        compress,
    );

    match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(ReceiverStream::new(rx)))
    {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err, "failed to build streaming map response");
            (StatusCode::INTERNAL_SERVER_ERROR, "map response error").into_response()
        }
    }
}
