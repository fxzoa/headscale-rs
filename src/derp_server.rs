use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, Request, Response, StatusCode, header},
    response::IntoResponse,
};
use crypto_box::{
    PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey,
    aead::{Aead, AeadCore, OsRng},
};
use serde_json::{Map, Value, json};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{RwLock, mpsc},
};

use crate::{api::AppState, config::EmbeddedDerpConfig, crypto::NoiseKeypair};

const DERP_MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_KEEP_ALIVE: u8 = 0x06;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PEER_GONE: u8 = 0x08;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;
const MAX_FRAME_LEN: usize = 64 * 1024;

type DerpClients = Arc<RwLock<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>;

#[derive(Clone)]
pub struct EmbeddedDerpState {
    pub public_key: [u8; 32],
    pub secret_key: [u8; 32],
    pub clients: DerpClients,
}

impl EmbeddedDerpState {
    pub fn from_noise_key(kp: &NoiseKeypair) -> Self {
        Self {
            public_key: kp.public,
            secret_key: kp.secret,
            clients: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key)
    }

    pub async fn relay_packet(&self, from: [u8; 32], to: [u8; 32], packet: &[u8]) -> bool {
        let sender = {
            let guard = self.clients.read().await;
            guard.get(&to).cloned()
        };
        let Some(tx) = sender else {
            return false;
        };
        let mut frame = Vec::with_capacity(5 + 32 + packet.len());
        frame.push(FRAME_RECV_PACKET);
        frame.extend_from_slice(&((32 + packet.len()) as u32).to_be_bytes());
        frame.extend_from_slice(&from);
        frame.extend_from_slice(packet);
        tx.try_send(frame).is_ok()
    }
}

pub fn encode_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).await?;
    let ftype = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DERP frame too large: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((ftype, payload))
}

pub fn inject_embedded_derp_region(
    derp_map: Option<Value>,
    cfg: &EmbeddedDerpConfig,
    server_url: &str,
) -> Option<Value> {
    if !cfg.enabled {
        return derp_map;
    }
    let hostname = cfg
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            reqwest::Url::parse(server_url)
                .ok()
                .and_then(|u| u.host_str().map(ToString::to_string))
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let mut root = match derp_map {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let regions = root
        .entry("Regions".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(map) = regions {
        let id_str = cfg.region_id.to_string();
        map.insert(
            id_str,
            json!({
                "RegionID": cfg.region_id,
                "RegionCode": cfg.region_code,
                "RegionName": cfg.region_name,
                "Nodes": [{
                    "Name": format!("{}a", cfg.region_id),
                    "RegionID": cfg.region_id,
                    "HostName": hostname,
                    "DERPPort": cfg.derp_port,
                    "STUNPort": if cfg.stun_enabled { cfg.stun_port as i32 } else { -1 }
                }]
            }),
        );
    }
    Some(Value::Object(root))
}

pub async fn derp_latency_check() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

fn finalize_response(
    result: Result<Response<Body>, axum::http::Error>,
    context: &str,
) -> Response<Body> {
    match result {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err, context, "failed to build DERP HTTP response");
            let mut resp = Response::new(Body::from("internal server error"));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            resp
        }
    }
}

pub async fn derp_upgrade_handler(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
) -> Response<Body> {
    if !state.config.embedded_derp.enabled {
        return finalize_response(
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from("embedded DERP is disabled")),
            "derp disabled",
        );
    }

    let upgrade_ok = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("derp"));
    if !upgrade_ok {
        return finalize_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from("headscale-rs embedded DERP server (v2)\n")),
            "derp non-upgrade",
        );
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    let app = state.clone();
    let derp_pub = state.embedded_derp.public_key;
    let derp_pub_hex = state.embedded_derp.public_key_hex();

    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let io = hyper_util::rt::TokioIo::new(upgraded);
                if let Err(err) = handle_derp_connection(app, derp_pub, io).await {
                    tracing::debug!(error = %err, "embedded DERP session ended");
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "embedded DERP upgrade failed");
            }
        }
    });

    finalize_response(
        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
            .header(header::UPGRADE, HeaderValue::from_static("DERP"))
            .header("Derp-Version", HeaderValue::from_static("2"))
            .header(
                "Derp-Public-Key",
                HeaderValue::from_str(&derp_pub_hex).unwrap_or_else(|_| HeaderValue::from_static("")),
            )
            .body(Body::empty()),
        "derp switching protocols",
    )
}

async fn send_server_key<W>(writer: &mut W, server_pub: [u8; 32]) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut key_payload = Vec::with_capacity(8 + 32);
    key_payload.extend_from_slice(DERP_MAGIC);
    key_payload.extend_from_slice(&server_pub);
    writer
        .write_all(&encode_frame(FRAME_SERVER_KEY, &key_payload))
        .await?;
    writer.flush().await
}

async fn recv_and_decrypt_client_info<R>(
    reader: &mut R,
    server_secret: [u8; 32],
) -> io::Result<([u8; 32], SalsaBox)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let (ftype, payload) = read_frame(reader).await?;
    if ftype != FRAME_CLIENT_INFO || payload.len() < 32 + 24 + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected frameClientInfo with pubkey, nonce, and sealed payload",
        ));
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&payload[..32]);
    let mut client_nonce = [0u8; 24];
    client_nonce.copy_from_slice(&payload[32..56]);
    let ciphertext = &payload[56..];

    let server_sk = BoxSecretKey::from(server_secret);
    let client_pk = BoxPublicKey::from(client_pub);
    let crypto = SalsaBox::new(&client_pk, &server_sk);

    let plaintext = crypto
        .decrypt((&client_nonce).into(), ciphertext)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to decrypt frameClientInfo NaCl box",
            )
        })?;
    let client_info: Value = serde_json::from_slice(&plaintext).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frameClientInfo JSON: {e}"),
        )
    })?;
    let client_ver = client_info.get("Version").and_then(|v| v.as_u64()).unwrap_or(0);
    tracing::debug!(version = client_ver, "embedded DERP decrypted clientInfo");

    Ok((client_pub, crypto))
}

async fn verify_derp_client<W>(
    app: &AppState,
    client_pub: [u8; 32],
    writer: &mut W,
) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if !app.config.embedded_derp.verify_clients {
        return Ok(());
    }
    let node_key_str = format!("nodekey:{}", hex::encode(client_pub));
    let allowed = app
        .db
        .is_node_key_allowed(&node_key_str)
        .await
        .unwrap_or(false);
    if !allowed {
        let mut gone = Vec::with_capacity(33);
        gone.extend_from_slice(&client_pub);
        gone.push(1); // not allowed
        let _ = writer.write_all(&encode_frame(FRAME_PEER_GONE, &gone)).await;
        let _ = writer.flush().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("client denied by embedded DERP: {node_key_str}"),
        ));
    }
    Ok(())
}

async fn send_server_info<W>(writer: &mut W, crypto: &SalsaBox) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let server_info_json =
        serde_json::to_vec(&json!({ "Version": 2 })).map_err(io::Error::other)?;
    let server_nonce = SalsaBox::generate_nonce(&mut OsRng);
    let sealed_info = crypto
        .encrypt(&server_nonce, server_info_json.as_slice())
        .map_err(|_| io::Error::other("failed to seal frameServerInfo"))?;
    let mut sinfo_payload = Vec::with_capacity(24 + sealed_info.len());
    sinfo_payload.extend_from_slice(&server_nonce);
    sinfo_payload.extend_from_slice(&sealed_info);
    writer
        .write_all(&encode_frame(FRAME_SERVER_INFO, &sinfo_payload))
        .await?;
    writer.flush().await
}

async fn perform_derp_handshake<R, W>(
    app: &AppState,
    server_pub: [u8; 32],
    reader: &mut R,
    writer: &mut W,
) -> io::Result<[u8; 32]>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    send_server_key(writer, server_pub).await?;
    let (client_pub, crypto) =
        recv_and_decrypt_client_info(reader, app.embedded_derp.secret_key).await?;
    verify_derp_client(app, client_pub, writer).await?;
    send_server_info(writer, &crypto).await?;
    Ok(client_pub)
}

fn spawn_derp_writer_task<W>(
    mut writer: W,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> tokio::task::JoinHandle<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(Duration::from_secs(30));
        keepalive.tick().await;
        loop {
            tokio::select! {
                Some(frame) = rx.recv() => {
                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                _ = keepalive.tick() => {
                    let ka = encode_frame(FRAME_KEEP_ALIVE, &[]);
                    if writer.write_all(&ka).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    })
}

async fn run_derp_read_loop<R>(
    app: &AppState,
    client_pub: [u8; 32],
    reader: &mut R,
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        match read_frame(reader).await {
            Ok((FRAME_SEND_PACKET, data)) if data.len() >= 32 => {
                let mut dst = [0u8; 32];
                dst.copy_from_slice(&data[..32]);
                let _ = app
                    .embedded_derp
                    .relay_packet(client_pub, dst, &data[32..])
                    .await;
            }
            Ok((FRAME_PING, data)) => {
                let pong = encode_frame(FRAME_PONG, &data);
                if let Some(self_tx) = app.embedded_derp.clients.read().await.get(&client_pub).cloned() {
                    let _ = self_tx.try_send(pong);
                }
            }
            Ok((FRAME_KEEP_ALIVE, _)) | Ok((FRAME_NOTE_PREFERRED, _)) => {}
            Ok((_, _)) => {}
            Err(err) => return Err(err),
        }
    }
}

async fn handle_derp_connection<S>(
    app: Arc<AppState>,
    server_pub: [u8; 32],
    stream: S,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let client_pub = perform_derp_handshake(&app, server_pub, &mut reader, &mut writer).await?;

    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
    {
        let mut clients = app.embedded_derp.clients.write().await;
        clients.insert(client_pub, tx);
    }

    let writer_task = spawn_derp_writer_task(writer, rx);
    let read_res = run_derp_read_loop(&app, client_pub, &mut reader).await;

    {
        let mut clients = app.embedded_derp.clients.write().await;
        clients.remove(&client_pub);
    }
    writer_task.abort();
    read_res
}

/// Builds an RFC 5389 STUN Binding Success Response with XOR-MAPPED-ADDRESS.
pub fn build_stun_response(req: &[u8], client_addr: SocketAddr) -> Option<Vec<u8>> {
    if req.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([req[0], req[1]]);
    let magic = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
    if msg_type != 0x0001 || magic != 0x2112_A442 {
        return None;
    }
    let tx_id = &req[8..20];
    let mut resp = Vec::with_capacity(32);
    // Header: type=0x0101 (Binding Success), length=12, magic, tx_id
    resp.extend_from_slice(&0x0101u16.to_be_bytes());
    let attr_len: u16 = match client_addr.ip() {
        std::net::IpAddr::V4(_) => 12,
        std::net::IpAddr::V6(_) => 24,
    };
    resp.extend_from_slice(&attr_len.to_be_bytes());
    resp.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    resp.extend_from_slice(tx_id);

    // XOR-MAPPED-ADDRESS (0x0020)
    resp.extend_from_slice(&0x0020u16.to_be_bytes());
    let xport = client_addr.port() ^ 0x2112;
    match client_addr.ip() {
        std::net::IpAddr::V4(v4) => {
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.push(0);
            resp.push(0x01); // IPv4
            resp.extend_from_slice(&xport.to_be_bytes());
            let ip_xor = u32::from_be_bytes(v4.octets()) ^ 0x2112_A442;
            resp.extend_from_slice(&ip_xor.to_be_bytes());
        }
        std::net::IpAddr::V6(v6) => {
            resp.extend_from_slice(&20u16.to_be_bytes());
            resp.push(0);
            resp.push(0x02); // IPv6
            resp.extend_from_slice(&xport.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&0x2112_A442u32.to_be_bytes());
            key[4..].copy_from_slice(tx_id);
            for (b, k) in v6.octets().iter().zip(key.iter()) {
                resp.push(b ^ k);
            }
        }
    }
    Some(resp)
}

pub fn spawn_stun_server(port: u16) {
    tokio::spawn(async move {
        let bind_addr = format!("0.0.0.0:{port}");
        let socket = match UdpSocket::bind(&bind_addr).await {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(addr = %bind_addr, error = %err, "failed to bind embedded STUN server");
                return;
            }
        };
        tracing::info!(addr = %bind_addr, "embedded STUN server listening");
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, addr)) => {
                    if let Some(resp) = build_stun_response(&buf[..n], addr) {
                        let _ = socket.send_to(&resp, addr).await;
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "embedded STUN recv error");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stun_binding_response() {
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        req[8..20].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let client: SocketAddr = "203.0.113.10:41641".parse().unwrap();
        let resp = build_stun_response(&req, client).expect("valid stun response");
        assert_eq!(&resp[0..2], &0x0101u16.to_be_bytes());
        assert_eq!(&resp[4..8], &0x2112_A442u32.to_be_bytes());
        assert_eq!(&resp[8..20], &req[8..20]);
        assert_eq!(&resp[20..22], &0x0020u16.to_be_bytes());
        let xport = u16::from_be_bytes([resp[26], resp[27]]) ^ 0x2112;
        assert_eq!(xport, 41641);
    }

    #[tokio::test]
    async fn test_embedded_derp_relay_packet() {
        let kp = NoiseKeypair::generate();
        let state = EmbeddedDerpState::from_noise_key(&kp);
        let (tx, mut rx) = mpsc::channel(4);
        let from = [1u8; 32];
        let to = [2u8; 32];
        state.clients.write().await.insert(to, tx);
        assert!(state.relay_packet(from, to, b"wg-hello").await);
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame[0], FRAME_RECV_PACKET);
        assert_eq!(&frame[5..37], &from);
        assert_eq!(&frame[37..], b"wg-hello");
    }

    #[test]
    fn test_nacl_box_client_server_info_roundtrip() {
        let server_kp = NoiseKeypair::generate();
        let client_kp = NoiseKeypair::generate();
        let client_box = SalsaBox::new(
            &BoxPublicKey::from(server_kp.public),
            &BoxSecretKey::from(client_kp.secret),
        );
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let msg = br#"{"Version":2}"#;
        let ct = client_box.encrypt(&nonce, msg.as_slice()).unwrap();

        let server_box = SalsaBox::new(
            &BoxPublicKey::from(client_kp.public),
            &BoxSecretKey::from(server_kp.secret),
        );
        let pt = server_box.decrypt(&nonce, ct.as_slice()).unwrap();
        assert_eq!(pt, msg);
    }
}
