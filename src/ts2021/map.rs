use axum::{
    body::Body,
    extract::State,
    http::{Response, StatusCode, header},
    response::IntoResponse,
};
use bytes::{BufMut, Bytes, BytesMut};
use chrono::Utc;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::{
    CAP_FILE_SHARING, NoiseSessionState,
    types::{
        DnsResolver, MapRequest, MapResponse, TailcfgDnsConfig, TailcfgExtraRecord,
        TailcfgHostinfo, TailcfgNode, UserProfile,
    },
};
use crate::{
    api::AppState,
    db::{Node, Route, User},
    derp,
};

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

struct NodeTailcfgContext<'a> {
    base_domain: &'a str,
    home_derp: u16,
}

fn node_to_tailcfg(
    node: &Node,
    routes: &[&Route],
    ctx: &NodeTailcfgContext<'_>,
    is_online: bool,
    allow_file_sharing: bool,
) -> TailcfgNode {
    let label = sanitize_dns_label(&node.given_name);
    let domain = ctx.base_domain.trim_end_matches('.');
    let home_derp = ctx.home_derp;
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
    let tailcfg_ctx = NodeTailcfgContext {
        base_domain,
        home_derp,
    };
    let self_routes = routes_by_node.get(&self_node.id).unwrap_or(&empty_routes);
    let self_online = online_snapshot.get(&self_node.id).copied().unwrap_or(0) > 0;
    let self_tailcfg = node_to_tailcfg(
        self_node,
        self_routes,
        &tailcfg_ctx,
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
            node_to_tailcfg(n, nr, &tailcfg_ctx, n_online, n_fs)
        })
        .collect();
    drop(online_snapshot);

    let user_profiles = build_user_profiles(self_node.user_id, &peers, &user_map, base_domain);

    let dns_config = build_dns_config(&app.config.dns);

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

fn build_user_profiles(
    self_user_id: i64,
    peers: &[TailcfgNode],
    user_map: &HashMap<i64, &User>,
    base_domain: &str,
) -> Vec<UserProfile> {
    let mut seen_users = Vec::new();
    for uid in std::iter::once(self_user_id).chain(peers.iter().map(|p| p.user)) {
        if !seen_users.contains(&uid) {
            seen_users.push(uid);
        }
    }
    seen_users
        .into_iter()
        .filter_map(|uid| user_map.get(&uid))
        .map(|u| UserProfile {
            id: u.id,
            login_name: format!("{}@{}", u.name, base_domain),
            display_name: u.name.clone(),
        })
        .collect()
}

fn build_dns_config(cfg: &crate::config::DnsConfig) -> TailcfgDnsConfig {
    let base_domain = &cfg.base_domain;
    let split_routes: BTreeMap<String, Vec<DnsResolver>> = cfg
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
    let extra_records: Vec<TailcfgExtraRecord> = cfg
        .extra_records
        .iter()
        .map(|r| TailcfgExtraRecord {
            name: r.name.clone(),
            record_type: r.record_type.clone(),
            value: r.value.clone(),
        })
        .collect();

    TailcfgDnsConfig {
        resolvers: cfg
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
        proxied: cfg.magic_dns,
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

async fn send_initial_map_frame(
    app: &AppState,
    updated_node: &Node,
    compress: &str,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
) -> bool {
    let initial_resp = match build_full_map_response(app, updated_node).await {
        Ok(r) => r,
        Err(err) => {
            tracing::error!("initial map response error: {}", err);
            return false;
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
    match encode_map_frame(&initial_resp, compress) {
        Ok(frame) => tx.send(Ok(frame)).await.is_ok(),
        Err(err) => {
            tracing::error!("initial map encode error: {}", err);
            false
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
        if app.mark_node_online(node_id).await {
            app.notify_map_update();
        }

        let mut updates_rx = app.map_updates_tx.subscribe();
        let mut keepalive = tokio::time::interval(Duration::from_secs(50));
        keepalive.tick().await;

        if !send_initial_map_frame(&app, &updated_node, &compress, &tx).await {
            app.mark_node_offline(node_id, is_ephemeral).await;
            return;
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

async fn apply_map_runtime_update(
    app: &AppState,
    node_id: i64,
    req: &MapRequest,
) -> Result<Node, Response<Body>> {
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
    let endpoints_json = (!req.endpoints.is_empty())
        .then(|| serde_json::to_string(&req.endpoints).ok())
        .flatten();

    let updated = app
        .db
        .update_node_runtime(
            node_id,
            crate::db::NodeRuntimeUpdate {
                node_key: (!req.node_key.is_empty()).then_some(req.node_key.as_str()),
                disco_key: (!req.disco_key.is_empty()).then_some(req.disco_key.as_str()),
                hostname: hostname_opt,
                endpoints_json: endpoints_json.as_deref(),
                os: os_opt,
                services_json: services_json.as_deref(),
            },
        )
        .await;

    match updated {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Err((StatusCode::NOT_FOUND, "node disappeared").into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed updating node: {err}"),
        )
            .into_response()),
    }
}

async fn build_non_streaming_map_response(
    app: &AppState,
    updated_node: &Node,
    compress: &str,
) -> Response<Body> {
    let resp = match build_full_map_response(app, updated_node).await {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to build map response: {err}"),
            )
                .into_response();
        }
    };
    let frame = match encode_map_frame(&resp, compress) {
        Ok(f) => f,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to encode map response: {err}"),
            )
                .into_response();
        }
    };
    (StatusCode::OK, frame).into_response()
}

fn build_streaming_map_response(
    app: Arc<AppState>,
    machine_key: String,
    updated_node: Node,
    compress: String,
) -> Response<Body> {
    let rx = spawn_map_stream_task(app, machine_key, updated_node, compress);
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

pub(super) async fn map_handler(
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

    let updated_node = match apply_map_runtime_update(&session.app, node.id, &req).await {
        Ok(n) => n,
        Err(resp) => return resp,
    };

    if let Some(hi) = req.hostinfo.as_ref() {
        sync_routes_and_auto_approve(&session.app, &updated_node, &hi.routable_ips).await;
    }

    session.app.notify_map_update();

    // Lite endpoint update: !Stream && OmitPeers -> empty 200 OK
    if !req.stream && req.omit_peers {
        return StatusCode::OK.into_response();
    }

    if !req.stream {
        return build_non_streaming_map_response(&session.app, &updated_node, &req.compress).await;
    }

    build_streaming_map_response(
        session.app.clone(),
        session.machine_key.clone(),
        updated_node,
        req.compress.clone(),
    )
}
