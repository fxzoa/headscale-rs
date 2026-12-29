use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn test_user_and_node_lifecycle() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    let user = db.create_user("alice").await?;
    assert_eq!(user.name, "alice");

    let node = db
        .upsert_node("mkey:1111", "nkey:2222", "dkey:3333", "laptop", user.id)
        .await?;
    assert_eq!(node.ipv4, "100.64.0.2");
    assert_eq!(node.hostname, "laptop");

    let nodes = db.list_nodes().await?;
    assert_eq!(nodes.len(), 1);
    Ok(())
}

fn test_app_state(
    config: Config,
    db: Database,
    noise_key: NoiseKeypair,
    pending_auths: Arc<auth::PendingAuthStore>,
    map_updates_tx: broadcast::Sender<()>,
) -> Arc<AppState> {
    Arc::new(AppState {
        config,
        db,
        noise_key,
        derp_map: Arc::new(RwLock::new(None)),
        acl: Arc::new(RwLock::new(acl::AclEngine::allow_all())),
        pending_auths,
        online_nodes: Arc::new(RwLock::new(std::collections::HashMap::new())),
        embedded_derp: derp_server::EmbeddedDerpState::from_noise_key(&NoiseKeypair::generate()),
        map_updates_tx,
    })
}

#[tokio::test]
async fn test_ts2021_e2e_register_and_map() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    let user = db.create_user("alice").await?;
    let pak = db
        .create_preauth_key(user.id, "hskey-auth-test1234", true, false, None)
        .await?;

    let server_key = NoiseKeypair::generate();
    let (map_updates_tx, _) = broadcast::channel(16);
    let state = test_app_state(
        Config::default(),
        db.clone(),
        server_key.clone(),
        Arc::new(auth::PendingAuthStore::new()),
        map_updates_tx,
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    // 1. Check /key?v=106 returns camelCase publicKey
    let mut key_conn = tokio::net::TcpStream::connect(addr).await?;
    key_conn
        .write_all(b"GET /key?v=106 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw_key_resp = Vec::new();
    key_conn.read_to_end(&mut raw_key_resp).await?;
    let key_resp_str = String::from_utf8(raw_key_resp)?;
    assert!(key_resp_str.contains(&server_key.public_key_hex()));
    assert!(key_resp_str.contains("\"publicKey\""));

    // 2. Perform POST /ts2021 HTTP/1.1 Upgrade + Noise_IK handshake
    let client_key = NoiseKeypair::generate();
    let (init_bytes, client_eph, sym_state) =
        noise::test_client::build_client_init(&client_key, &server_key.public, 106)?;
    let init_b64 = BASE64.encode(&init_bytes);

    let mut tcp = tokio::net::TcpStream::connect(addr).await?;
    let req_raw = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: {}\r\n{}: {}\r\nContent-Length: 0\r\n\r\n",
        ts2021::UPGRADE_HEADER_VALUE,
        ts2021::HANDSHAKE_HEADER_NAME,
        init_b64
    );
    tcp.write_all(req_raw.as_bytes()).await?;
    tcp.flush().await?;

    // Read HTTP 101 headers byte-by-byte until \r\n\r\n so we don't over-read Noise bytes
    let mut header_buf = Vec::new();
    while !header_buf.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        tcp.read_exact(&mut b).await?;
        header_buf.push(b[0]);
    }
    let header_str = String::from_utf8(header_buf)?;
    assert!(header_str.starts_with("HTTP/1.1 101"));

    let noise_conn = noise::test_client::finish_client_handshake(
        tcp,
        &client_key,
        &client_eph,
        &server_key.public,
        106,
        sym_state,
    )
    .await?;

    // 3. Establish HTTP/2 over NoiseStream
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(noise_conn))
            .await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 4. POST /machine/register with PreAuthKey
    let reg_body = serde_json::json!({
        "Version": 106,
        "NodeKey": "nodekey:11223344",
        "Auth": { "AuthKey": pak.key },
        "Hostinfo": { "Hostname": "workstation-01", "OS": "linux" }
    });
    let reg_req = hyper::Request::builder()
        .method("POST")
        .uri("http://unused/machine/register")
        .body(Full::new(Bytes::from(serde_json::to_vec(&reg_body)?)))?;
    let reg_resp = sender.send_request(reg_req).await?;
    assert_eq!(reg_resp.status(), 200);
    let reg_bytes = reg_resp.into_body().collect().await?.to_bytes();
    let reg_json: serde_json::Value = serde_json::from_slice(&reg_bytes)?;
    assert_eq!(reg_json["MachineAuthorized"], true);
    assert_eq!(reg_json["User"]["DisplayName"], "alice");

    // 5. POST /machine/map (advertise exit-node + subnet routes, approve them, verify MapResponse)
    let map_body = serde_json::json!({
        "Version": 106,
        "Compress": "zstd",
        "NodeKey": "nodekey:11223344",
        "DiscoKey": "discokey:aabbccdd",
        "Endpoints": ["192.168.0.10:41641"],
        "Stream": false,
        "OmitPeers": false,
        "Hostinfo": {
            "Hostname": "workstation-01",
            "OS": "linux",
            "RoutableIPs": ["0.0.0.0/0", "::/0", "192.168.0.0/24"]
        }
    });
    let map_req = hyper::Request::builder()
        .method("POST")
        .uri("http://unused/machine/map")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&map_body)?)))?;
    let map_resp = sender.send_request(map_req).await?;
    assert_eq!(map_resp.status(), 200);

    // Approve all advertised routes on node 1, then request MapResponse again
    let routes = db.list_routes().await?;
    assert_eq!(routes.len(), 3);
    let enabled_count = db.set_node_routes_enabled(routes[0].node_id, true).await?;
    assert_eq!(enabled_count, 3);

    let map_req2 = hyper::Request::builder()
        .method("POST")
        .uri("http://unused/machine/map")
        .body(Full::new(Bytes::from(serde_json::to_vec(&map_body)?)))?;
    let map_resp2 = sender.send_request(map_req2).await?;
    assert_eq!(map_resp2.status(), 200);
    let framed = map_resp2.into_body().collect().await?.to_bytes();
    assert!(framed.len() > 4);
    let frame_len = u32::from_le_bytes(framed[..4].try_into()?) as usize;
    assert_eq!(frame_len, framed.len() - 4);
    let decompressed = zstd::stream::decode_all(&framed[4..])?;
    let map_json: serde_json::Value = serde_json::from_slice(&decompressed)?;
    assert_eq!(map_json["Node"]["ComputedName"], "workstation-01");
    assert_eq!(map_json["Node"]["Addresses"][0], "100.64.0.2/32");
    let allowed_ips = map_json["Node"]["AllowedIPs"].as_array().expect("AllowedIPs array");
    assert!(allowed_ips.iter().any(|v| v == "0.0.0.0/0"));
    assert!(allowed_ips.iter().any(|v| v == "::/0"));
    assert!(allowed_ips.iter().any(|v| v == "192.168.0.0/24"));
    let primary = map_json["Node"]["PrimaryRoutes"].as_array().expect("PrimaryRoutes array");
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0], "192.168.0.0/24");
    assert!(map_json["PacketFilter"].as_array().is_some_and(|a| !a.is_empty()));

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_ts2021_web_login_followup() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    db.create_user("alice").await?;

    let server_key = NoiseKeypair::generate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let mut cfg = Config {
        server_url: format!("http://{addr}"),
        ..Default::default()
    };
    cfg.web_login.enabled = true;
    cfg.web_login.admin_token = Some("test-secret-token-123".to_string());
    cfg.web_login.allow_user_creation = false;

    let (map_updates_tx, _) = broadcast::channel(16);
    let state = test_app_state(
        cfg,
        db.clone(),
        server_key.clone(),
        Arc::new(auth::PendingAuthStore::new()),
        map_updates_tx,
    );

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    // Upgrade to Noise + HTTP/2
    let client_key = NoiseKeypair::generate();
    let (init_bytes, client_eph, sym_state) =
        noise::test_client::build_client_init(&client_key, &server_key.public, 152)?;
    let mut tcp = tokio::net::TcpStream::connect(addr).await?;
    let req_raw = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: {}\r\n{}: {}\r\nContent-Length: 0\r\n\r\n",
        ts2021::UPGRADE_HEADER_VALUE,
        ts2021::HANDSHAKE_HEADER_NAME,
        BASE64.encode(&init_bytes)
    );
    tcp.write_all(req_raw.as_bytes()).await?;
    let mut hdr = Vec::new();
    while !hdr.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        tcp.read_exact(&mut b).await?;
        hdr.push(b[0]);
    }
    let noise_conn = noise::test_client::finish_client_handshake(
        tcp,
        &client_key,
        &client_eph,
        &server_key.public,
        152,
        sym_state,
    )
    .await?;
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(noise_conn))
            .await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 1. Register WITHOUT authkey -> receive AuthURL
    let reg1 = serde_json::json!({
        "Version": 152,
        "NodeKey": "nodekey:web00001",
        "Hostinfo": { "Hostname": "web-client", "OS": "windows" }
    });
    let resp1 = sender
        .send_request(
            hyper::Request::builder()
                .method("POST")
                .uri("http://unused/machine/register")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reg1)?)))?,
        )
        .await?;
    assert_eq!(resp1.status(), 200);
    let j1: serde_json::Value =
        serde_json::from_slice(&resp1.into_body().collect().await?.to_bytes())?;
    assert_eq!(j1["MachineAuthorized"], false);
    let auth_url = j1["AuthURL"].as_str().expect("AuthURL must be set").to_string();
    assert!(auth_url.contains("/register/"));

    // 2. Start Followup long-poll in background
    let reg2 = serde_json::json!({
        "Version": 152,
        "NodeKey": "nodekey:web00001",
        "Followup": auth_url,
        "Hostinfo": { "Hostname": "web-client", "OS": "windows" }
    });
    let followup_fut = sender.send_request(
        hyper::Request::builder()
            .method("POST")
            .uri("http://unused/machine/register")
            .body(Full::new(Bytes::from(serde_json::to_vec(&reg2)?)))?,
    );

    // 3. GET /register/{auth_id} must NOT leak existing usernames (<select>)
    let http_client = reqwest::Client::new();
    let page = http_client.get(&auth_url).send().await?;
    assert_eq!(page.status(), 200);
    let page_html = page.text().await?;
    assert!(page_html.contains("web-client"));
    assert!(!page_html.contains("<select"));
    assert!(!page_html.contains("<option"));

    // 3a. Missing or wrong admin_token -> 401 Unauthorized, no node created
    let bad_no_tok = http_client
        .post(&auth_url)
        .form(&[("user", "alice")])
        .send()
        .await?;
    assert_eq!(bad_no_tok.status(), 401);

    let bad_wrong_tok = http_client
        .post(&auth_url)
        .form(&[("user", "alice"), ("admin_token", "wrong-token")])
        .send()
        .await?;
    assert_eq!(bad_wrong_tok.status(), 401);
    assert!(db.list_nodes().await?.is_empty());

    // 3b. Unknown user with valid token when allow_user_creation=false -> 400 Bad Request
    let bad_user = http_client
        .post(&auth_url)
        .form(&[("user", "intruder"), ("admin_token", "test-secret-token-123")])
        .send()
        .await?;
    assert_eq!(bad_user.status(), 400);
    assert!(db.get_user_by_name("intruder").await?.is_none());
    assert!(db.list_nodes().await?.is_empty());

    // 3c. Valid admin_token + existing user -> 200 OK
    let approve = http_client
        .post(&auth_url)
        .form(&[("user", "alice"), ("admin_token", "test-secret-token-123")])
        .send()
        .await?;
    assert_eq!(approve.status(), 200);
    assert!(approve.text().await?.contains("ログインを承認しました"));

    // 4. Followup immediately returns MachineAuthorized: true
    let resp2 = followup_fut.await?;
    assert_eq!(resp2.status(), 200);
    let j2: serde_json::Value =
        serde_json::from_slice(&resp2.into_body().collect().await?.to_bytes())?;
    assert_eq!(j2["MachineAuthorized"], true);
    assert_eq!(j2["User"]["DisplayName"], "alice");

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_web_login_disabled_by_default_fail_closed() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    db.create_user("alice").await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let cfg = Config::default(); // web_login.enabled == false
    let pending_auths = Arc::new(auth::PendingAuthStore::new());
    let auth_id = pending_auths
        .create_or_reuse("mkey:deadbeef", "nodekey:deadbeef", "unauth-box", vec![])
        .await;

    let (map_updates_tx, _) = broadcast::channel(4);
    let state = test_app_state(
        cfg,
        db.clone(),
        NoiseKeypair::generate(),
        pending_auths,
        map_updates_tx,
    );

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    let url = format!("http://{addr}/register/{auth_id}");
    let http_client = reqwest::Client::new();

    let get_resp = http_client.get(&url).send().await?;
    assert_eq!(get_resp.status(), 403);

    let post_resp = http_client
        .post(&url)
        .form(&[("user", "alice"), ("admin_token", "anything")])
        .send()
        .await?;
    assert_eq!(post_resp.status(), 403);
    assert!(db.list_nodes().await?.is_empty());

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_ts2021_reauth_required_on_node_key_change() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    let user = db.create_user("alice").await?;
    let pak1 = db
        .create_preauth_key(user.id, "hskey-auth-reauth-1", false, false, None)
        .await?;
    let pak2 = db
        .create_preauth_key(user.id, "hskey-auth-reauth-2", false, false, None)
        .await?;

    let server_key = NoiseKeypair::generate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let cfg = Config {
        server_url: format!("http://{addr}"),
        ..Default::default()
    };

    let (map_updates_tx, _) = broadcast::channel(8);
    let state = test_app_state(
        cfg,
        db.clone(),
        server_key.clone(),
        Arc::new(auth::PendingAuthStore::new()),
        map_updates_tx,
    );

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    let client_key = NoiseKeypair::generate();
    let (init_bytes, client_eph, sym_state) =
        noise::test_client::build_client_init(&client_key, &server_key.public, 106)?;
    let init_b64 = BASE64.encode(&init_bytes);

    let mut tcp = tokio::net::TcpStream::connect(addr).await?;
    let req_raw = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: {}\r\n{}: {}\r\nContent-Length: 0\r\n\r\n",
        ts2021::UPGRADE_HEADER_VALUE,
        ts2021::HANDSHAKE_HEADER_NAME,
        init_b64
    );
    tcp.write_all(req_raw.as_bytes()).await?;
    tcp.flush().await?;

    let mut header_buf = Vec::new();
    while !header_buf.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        tcp.read_exact(&mut b).await?;
        header_buf.push(b[0]);
    }
    let header_str = String::from_utf8(header_buf)?;
    assert!(header_str.starts_with("HTTP/1.1 101"));

    let noise_conn = noise::test_client::finish_client_handshake(
        tcp,
        &client_key,
        &client_eph,
        &server_key.public,
        106,
        sym_state,
    )
    .await?;

    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(noise_conn))
            .await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 1. Initial registration with PreAuthKey succeeds
    let reg1 = serde_json::json!({
        "Version": 106,
        "NodeKey": "nodekey:initial111",
        "Auth": { "AuthKey": pak1.key },
        "Hostinfo": { "Hostname": "reauth-box", "OS": "linux" }
    });
    let resp1 = sender
        .send_request(
            hyper::Request::builder()
                .method("POST")
                .uri("http://unused/machine/register")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reg1)?)))?,
        )
        .await?;
    let j1: serde_json::Value =
        serde_json::from_slice(&resp1.into_body().collect().await?.to_bytes())?;
    assert_eq!(j1["MachineAuthorized"], true);

    // 2. Reconnect with SAME machine_key + SAME node_key (no AuthKey) succeeds
    let reg2 = serde_json::json!({
        "Version": 106,
        "NodeKey": "nodekey:initial111",
        "Hostinfo": { "Hostname": "reauth-box", "OS": "linux" }
    });
    let resp2 = sender
        .send_request(
            hyper::Request::builder()
                .method("POST")
                .uri("http://unused/machine/register")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reg2)?)))?,
        )
        .await?;
    let j2: serde_json::Value =
        serde_json::from_slice(&resp2.into_body().collect().await?.to_bytes())?;
    assert_eq!(j2["MachineAuthorized"], true);

    // 3. Re-register with SAME machine_key + NEW node_key (no AuthKey) requires re-auth
    let reg3 = serde_json::json!({
        "Version": 106,
        "NodeKey": "nodekey:rotated222",
        "Hostinfo": { "Hostname": "reauth-box", "OS": "linux" }
    });
    let resp3 = sender
        .send_request(
            hyper::Request::builder()
                .method("POST")
                .uri("http://unused/machine/register")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reg3)?)))?,
        )
        .await?;
    let j3: serde_json::Value =
        serde_json::from_slice(&resp3.into_body().collect().await?.to_bytes())?;
    assert_eq!(j3["MachineAuthorized"], false);
    assert!(j3["AuthURL"].as_str().is_some_and(|u| u.contains("/register/")));

    // 4. Re-register with SAME machine_key + NEW node_key + valid PreAuthKey succeeds
    let reg4 = serde_json::json!({
        "Version": 106,
        "NodeKey": "nodekey:rotated222",
        "Auth": { "AuthKey": pak2.key },
        "Hostinfo": { "Hostname": "reauth-box", "OS": "linux" }
    });
    let resp4 = sender
        .send_request(
            hyper::Request::builder()
                .method("POST")
                .uri("http://unused/machine/register")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reg4)?)))?,
        )
        .await?;
    let j4: serde_json::Value =
        serde_json::from_slice(&resp4.into_body().collect().await?.to_bytes())?;
    assert_eq!(j4["MachineAuthorized"], true);
    let nodes = db.list_nodes().await?;
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node_key, "nodekey:rotated222");

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_delete_node_api_and_routes() -> Result<()> {
    let db = Database::connect(":memory:").await?;
    let user = db.create_user("alice").await?;
    let n1 = db
        .upsert_node("mkey:del1", "nodekey:del1", "", "box-1", user.id)
        .await?;
    let _n2 = db
        .upsert_node("mkey:del2", "nodekey:del2", "", "box-2", user.id)
        .await?;
    db.sync_advertised_routes(n1.id, &["192.168.10.0/24".to_string()])
        .await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (map_updates_tx, mut map_rx) = broadcast::channel(4);
    let state = test_app_state(
        Config::default(),
        db.clone(),
        NoiseKeypair::generate(),
        Arc::new(auth::PendingAuthStore::new()),
        map_updates_tx,
    );
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/node/{}", n1.id);

    // First DELETE removes node and its routes and notifies subscribers
    let r1 = client.delete(&url).send().await?;
    assert_eq!(r1.status(), 200);
    let body: serde_json::Value = r1.json().await?;
    assert_eq!(body["deleted"], true);
    assert_eq!(body["id"], n1.id);
    assert!(map_rx.try_recv().is_ok());
    assert!(db.list_routes().await?.is_empty());
    assert_eq!(db.list_nodes().await?.len(), 1);

    // Second DELETE returns 404
    let r2 = client.delete(&url).send().await?;
    assert_eq!(r2.status(), 404);

    // Creating a new node after deleting an earlier one must not collide on IPv4/IPv6
    let n3 = db
        .upsert_node("mkey:del3", "nodekey:del3", "", "box-3", user.id)
        .await?;
    assert_ne!(n3.ipv4, _n2.ipv4);
    assert_ne!(n3.ipv6, _n2.ipv6);

    server_task.abort();
    Ok(())
}

#[test]
fn test_constant_time_secret_eq() {
    assert!(api::constant_time_secret_eq("abc123", "abc123"));
    assert!(!api::constant_time_secret_eq("abc123", "abc124"));
    assert!(!api::constant_time_secret_eq("abc", "abc123"));
    assert!(!api::constant_time_secret_eq("", ""));
    assert!(!api::constant_time_secret_eq("", "abc"));
}

#[tokio::test]
async fn test_api_key_auth_and_lifecycle_ops() -> Result<()> {
    let mut cfg = Config {
        db_path: ":memory:".to_string(),
        ..Default::default()
    };
    cfg.api_auth.required = true;
    let db = Database::connect(&cfg.db_path).await?;
    let alice = db.create_user("alice").await?;
    let bob = db.create_user("bob").await?;
    let node = db
        .upsert_node_with_options(crate::db::UpsertNodeParams {
            machine_key: "mkey:lifecycle1",
            node_key: "nodekey:lifecycle1",
            disco_key: "",
            hostname: "box-1",
            user_id: alice.id,
            ephemeral: true,
        })
        .await?;
    assert!(node.ephemeral);

    let (prefix, plaintext, hash) = api::generate_api_key_pair();
    db.create_api_key(&prefix, &hash, None).await?;

    let (map_updates_tx, _) = broadcast::channel(16);
    let state = test_app_state(
        cfg,
        db.clone(),
        NoiseKeypair::generate(),
        Arc::new(auth::PendingAuthStore::new()),
        map_updates_tx,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, api::router(state)).await;
    });

    let client = reqwest::Client::new();
    let unauth = client
        .get(format!("http://{addr}/api/v1/user"))
        .send()
        .await?;
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let authed = client
        .get(format!("http://{addr}/api/v1/user"))
        .bearer_auth(&plaintext)
        .send()
        .await?;
    assert_eq!(authed.status(), reqwest::StatusCode::OK);

    let renamed = db.rename_node(node.id, "box-renamed").await?.unwrap();
    assert_eq!(renamed.given_name, "box-renamed");
    let moved = db.move_node(node.id, bob.id).await?.unwrap();
    assert_eq!(moved.user_id, bob.id);
    let expired = db
        .set_node_expiry(node.id, Some(chrono::Utc::now()))
        .await?
        .unwrap();
    assert!(expired.expiry.is_some());
    assert!(db.delete_ephemeral_node(node.id).await?);

    let renamed_bob = db.rename_user(bob.id, "bobby").await?.unwrap();
    assert_eq!(renamed_bob.name, "bobby");
    assert!(db.delete_user(bob.id).await?);

    let pak = db
        .create_preauth_key(alice.id, "hskey-auth-exp-test", true, false, None)
        .await?;
    assert_eq!(db.list_preauth_keys(Some(alice.id)).await?.len(), 1);
    assert!(db.expire_preauth_key(&pak.key).await?.is_some());
    assert!(
        db.validate_and_consume_preauth_key(&pak.key)
            .await?
            .is_none()
    );

    assert!(db.expire_api_key(&prefix).await?.is_some());
    let after_expire = client
        .get(format!("http://{addr}/api/v1/user"))
        .bearer_auth(&plaintext)
        .send()
        .await?;
    assert_eq!(after_expire.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Verify derper --verify-client-url endpoint
    let verify_node = db
        .upsert_node(
            "mkey:derpverify1",
            "nodekey:derpverify1",
            "",
            "derp-box",
            alice.id,
        )
        .await?;
    let allow_resp: serde_json::Value = client
        .post(format!("http://{addr}/verify"))
        .json(&serde_json::json!({ "NodePublic": "nodekey:derpverify1", "Source": "1.2.3.4:1234" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(allow_resp["Allow"], true);

    let deny_unknown: serde_json::Value = client
        .post(format!("http://{addr}/verify"))
        .json(&serde_json::json!({ "NodePublic": "nodekey:unknown", "Source": "1.2.3.4:1234" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(deny_unknown["Allow"], false);

    db.set_node_expiry(verify_node.id, Some(chrono::Utc::now()))
        .await?;
    let deny_expired: serde_json::Value = client
        .post(format!("http://{addr}/verify"))
        .json(&serde_json::json!({ "NodePublic": "nodekey:derpverify1", "Source": "1.2.3.4:1234" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(deny_expired["Allow"], false);

    server.abort();
    Ok(())
}

#[tokio::test]
async fn test_advanced_acl_and_split_dns() -> Result<()> {
    let hujson = r#"
    {
      "groups": { "group:admin": ["alice"] },
      "tagOwners": { "tag:server": ["group:admin"] },
      "grants": [
        { "src": ["alice"], "dst": ["tag:server"], "ip": ["tcp:443"] }
      ],
      "ssh": [
        { "action": "accept", "src": ["alice"], "dst": ["tag:server"], "users": ["autogroup:nonroot"] }
      ],
      "autoApprovers": {
        "exitNode": ["tag:server"],
        "routes": { "192.168.10.0/24": ["tag:server"] }
      },
      "nodeAttrs": [
        { "target": ["bob"], "attr": ["disable-file-sharing"] }
      ],
      "tests": [
        { "src": "alice", "accept": ["tag:server:443"], "deny": ["bob:443"] }
      ]
    }
    "#;
    let engine = acl::AclEngine::from_hujson(hujson, None)?;
    assert!(engine.can_own_tag("alice", "tag:server"));
    assert!(!engine.can_own_tag("bob", "tag:server"));

    let db = Database::connect(":memory:").await?;
    let alice = db.create_user("alice").await?;
    let bob = db.create_user("bob").await?;
    let n_alice = db.upsert_node("mkey:a", "nkey:a", "", "alice-pc", alice.id).await?;
    let n_bob = db.upsert_node("mkey:b", "nkey:b", "", "bob-pc", bob.id).await?;
    let n_srv = db.upsert_node("mkey:s", "nkey:s", "", "srv-1", alice.id).await?;
    let n_srv = db
        .set_node_tags(n_srv.id, &["tag:server".to_string()])
        .await?
        .unwrap();
    let all_nodes = vec![n_alice.clone(), n_bob.clone(), n_srv.clone()];
    let all_users = [alice, bob];
    let user_map: std::collections::HashMap<i64, &db::User> =
        all_users.iter().map(|u| (u.id, u)).collect();

    assert!(engine.allows_file_sharing(&n_alice, &user_map));
    assert!(!engine.allows_file_sharing(&n_bob, &user_map));
    assert!(engine.should_auto_approve_route(&n_srv, "0.0.0.0/0", &user_map));
    assert!(engine.should_auto_approve_route(&n_srv, "192.168.10.0/24", &user_map));
    assert!(!engine.should_auto_approve_route(&n_bob, "0.0.0.0/0", &user_map));
    assert!(engine.compile_ssh_policy(&n_srv, &all_nodes, &user_map).is_some());
    engine.run_tests(&all_nodes, &user_map)?;

    let mut cfg = Config::default();
    cfg.dns.split_dns.insert("corp.local".to_string(), vec!["10.0.0.53".to_string()]);
    cfg.dns.extra_records.push(config::ExtraDnsRecord {
        name: "api.corp.local".to_string(),
        record_type: "A".to_string(),
        value: "100.64.0.99".to_string(),
    });
    assert_eq!(cfg.dns.split_dns.len(), 1);
    assert_eq!(cfg.dns.extra_records.len(), 1);
    Ok(())
}
