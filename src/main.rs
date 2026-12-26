mod acl;
mod api;
mod auth;
mod config;
mod crypto;
mod db;
mod derp;
mod noise;
mod ts2021;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{RwLock, broadcast};
use tracing_subscriber::EnvFilter;

use crate::{api::AppState, config::Config, crypto::NoiseKeypair, db::Database};

#[derive(Parser)]
#[command(
    name = "headscale-rs",
    version,
    about = "Tailscale-compatible control plane in Rust"
)]
struct Cli {
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the headscale-rs control plane server
    Serve,
    /// Manage users
    Users {
        #[command(subcommand)]
        action: UserCommands,
    },
    /// Manage nodes
    Nodes {
        #[command(subcommand)]
        action: NodeCommands,
    },
    /// Generate a pre-authentication key
    Preauthkeys {
        #[command(subcommand)]
        action: PreAuthCommands,
    },
    /// Manage advertised subnet and exit-node routes
    Routes {
        #[command(subcommand)]
        action: RouteCommands,
    },
}

#[derive(Subcommand)]
enum UserCommands {
    Create { name: String },
    List,
}

#[derive(Subcommand)]
enum NodeCommands {
    List,
}

#[derive(Subcommand)]
enum PreAuthCommands {
    Create {
        #[arg(short, long)]
        user: String,
        #[arg(long)]
        reusable: bool,
        #[arg(long)]
        ephemeral: bool,
    },
}

#[derive(Subcommand)]
enum RouteCommands {
    List,
    Enable { id: i64 },
    Disable { id: i64 },
    EnableNode { node_id: i64 },
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        };
        let backtrace = std::backtrace::Backtrace::force_capture();
        tracing::error!(
            location = %location,
            panic = %payload,
            backtrace = %backtrace,
            "unhandled panic caught by global panic hook"
        );
    }));
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    install_panic_hook();

    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)?;
    let db = Database::connect(&cfg.db_path).await?;

    match cli.command {
        Commands::Serve => {
            let noise_key =
                NoiseKeypair::load_or_generate(std::path::Path::new(&cfg.noise_private_key_path))?;
            let initial_derp = derp::load_merged_derp_map(&cfg.derp).await;
            let acl_engine = acl::AclEngine::load_optional(cfg.acl_policy_path.as_deref())?;
            let addr = cfg.listen_addr.clone();
            let derp_cfg = cfg.derp.clone();
            let (map_updates_tx, _) = broadcast::channel(64);
            let derp_map = Arc::new(RwLock::new(initial_derp));
            derp::spawn_derp_updater(derp_cfg, derp_map.clone(), map_updates_tx.clone());
            let state = Arc::new(AppState {
                config: cfg,
                db,
                noise_key,
                derp_map,
                acl: Arc::new(RwLock::new(acl_engine)),
                pending_auths: Arc::new(auth::PendingAuthStore::new()),
                map_updates_tx,
            });
            let app = api::router(state);
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            tracing::info!("headscale-rs listening on {}", addr);
            axum::serve(listener, app).await?;
        }
        Commands::Users { action } => match action {
            UserCommands::Create { name } => {
                let user = db.create_user(&name).await?;
                println!("User created: {} (id={})", user.name, user.id);
            }
            UserCommands::List => {
                for u in db.list_users().await? {
                    println!("{}\t{}\t{}", u.id, u.name, u.created_at);
                }
            }
        },
        Commands::Nodes { action } => match action {
            NodeCommands::List => {
                for n in db.list_nodes().await? {
                    println!("{}\t{}\t{}\t{}", n.id, n.hostname, n.ipv4, n.ipv6);
                }
            }
        },
        Commands::Preauthkeys { action } => match action {
            PreAuthCommands::Create {
                user,
                reusable,
                ephemeral,
            } => {
                let u = db
                    .get_user_by_name(&user)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("user not found: {user}"))?;
                let mut raw = [0u8; 24];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
                let key = format!("hskey-auth-{}", hex::encode(raw));
                let pak = db
                    .create_preauth_key(u.id, &key, reusable, ephemeral)
                    .await?;
                println!("{}", pak.key);
            }
        },
        Commands::Routes { action } => match action {
            RouteCommands::List => {
                for r in db.list_routes().await? {
                    println!(
                        "{}\tnode={}\t{}\tadvertised={}\tenabled={}",
                        r.id, r.node_id, r.prefix, r.advertised, r.enabled
                    );
                }
            }
            RouteCommands::Enable { id } => {
                match db.set_route_enabled(id, true).await? {
                    Some(r) => println!("Route enabled: id={} node={} {}", r.id, r.node_id, r.prefix),
                    None => anyhow::bail!("route not found: {id}"),
                }
            }
            RouteCommands::Disable { id } => {
                match db.set_route_enabled(id, false).await? {
                    Some(r) => println!("Route disabled: id={} node={} {}", r.id, r.node_id, r.prefix),
                    None => anyhow::bail!("route not found: {id}"),
                }
            }
            RouteCommands::EnableNode { node_id } => {
                let count = db.set_node_routes_enabled(node_id, true).await?;
                println!("Enabled {count} advertised route(s) for node {node_id}");
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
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

    #[tokio::test]
    async fn test_ts2021_e2e_register_and_map() -> Result<()> {
        let db = Database::connect(":memory:").await?;
        let user = db.create_user("alice").await?;
        let pak = db
            .create_preauth_key(user.id, "hskey-auth-test1234", true, false)
            .await?;

        let server_key = NoiseKeypair::generate();
        let (map_updates_tx, _) = broadcast::channel(16);
        let state = Arc::new(AppState {
            config: Config::default(),
            db: db.clone(),
            noise_key: server_key.clone(),
            derp_map: Arc::new(RwLock::new(None)),
            acl: Arc::new(RwLock::new(acl::AclEngine::allow_all())),
            pending_auths: Arc::new(auth::PendingAuthStore::new()),
            map_updates_tx,
        });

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

        let mut cfg = Config::default();
        cfg.server_url = format!("http://{addr}");

        let (map_updates_tx, _) = broadcast::channel(16);
        let state = Arc::new(AppState {
            config: cfg,
            db: db.clone(),
            noise_key: server_key.clone(),
            derp_map: Arc::new(RwLock::new(None)),
            acl: Arc::new(RwLock::new(acl::AclEngine::allow_all())),
            pending_auths: Arc::new(auth::PendingAuthStore::new()),
            map_updates_tx,
        });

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

        // 3. Approve via browser GET + POST /register/{auth_id}
        let http_client = reqwest::Client::new();
        let page = http_client.get(&auth_url).send().await?;
        assert_eq!(page.status(), 200);
        assert!(page.text().await?.contains("web-client"));

        let approve = http_client
            .post(&auth_url)
            .form(&[("user", "alice")])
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
}
