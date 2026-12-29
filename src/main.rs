mod acl;
mod api;
mod auth;
mod config;
mod crypto;
mod db;
mod derp;
mod derp_server;
mod noise;
mod ts2021;
mod web_login;
mod webui;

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
    /// Manage pre-authentication keys
    Preauthkeys {
        #[command(subcommand)]
        action: PreAuthCommands,
    },
    /// Manage REST API keys
    Apikeys {
        #[command(subcommand)]
        action: ApiKeyCommands,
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
    Rename { id: i64, name: String },
    Delete { id: i64 },
}

#[derive(Subcommand)]
enum NodeCommands {
    List,
    Delete { id: i64 },
    Rename { id: i64, name: String },
    Move { id: i64, user: String },
    Expire { id: i64 },
    Tag { id: i64, tags: Vec<String> },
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
        #[arg(long)]
        expiration_secs: Option<i64>,
    },
    List {
        #[arg(short, long)]
        user: Option<String>,
    },
    Expire {
        id_or_key: String,
    },
}

#[derive(Subcommand)]
enum ApiKeyCommands {
    Create {
        #[arg(long)]
        expiration_secs: Option<i64>,
    },
    List,
    Expire {
        id_or_prefix: String,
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
    let db = Database::connect(&cfg.db_path)
        .await?
        .with_ip_prefixes(cfg.ip_prefixes.clone());

    match cli.command {
        Commands::Serve => run_serve(cfg, db).await?,
        Commands::Users { action } => handle_users_cmd(&db, action).await?,
        Commands::Nodes { action } => handle_nodes_cmd(&cfg, &db, action).await?,
        Commands::Preauthkeys { action } => handle_preauthkeys_cmd(&db, action).await?,
        Commands::Apikeys { action } => handle_apikeys_cmd(&db, action).await?,
        Commands::Routes { action } => handle_routes_cmd(&db, action).await?,
    }

    Ok(())
}

async fn run_serve(cfg: Config, db: Database) -> Result<()> {
    let noise_key =
        NoiseKeypair::load_or_generate(std::path::Path::new(&cfg.noise_private_key_path))?;
    let initial_derp = derp::load_merged_derp_map(&cfg.derp).await;
    let initial_derp = derp_server::inject_embedded_derp_region(
        initial_derp,
        &cfg.embedded_derp,
        &cfg.server_url,
    );
    let embedded_derp = derp_server::EmbeddedDerpState::from_noise_key(&noise_key);
    if cfg.embedded_derp.enabled && cfg.embedded_derp.stun_enabled {
        derp_server::spawn_stun_server(cfg.embedded_derp.stun_port);
    }
    let acl_engine = acl::AclEngine::load_optional(cfg.acl_policy_path.as_deref())?;
    let addr = cfg.listen_addr.clone();
    let derp_cfg = cfg.derp.clone();
    let (map_updates_tx, _) = broadcast::channel(64);
    let derp_map = Arc::new(RwLock::new(initial_derp));
    derp::spawn_derp_updater(derp_cfg, derp_map.clone(), map_updates_tx.clone());
    let cfg_web_login_active = cfg.web_login.is_active();
    let state = Arc::new(AppState {
        config: cfg,
        db,
        noise_key,
        derp_map,
        acl: Arc::new(RwLock::new(acl_engine)),
        pending_auths: Arc::new(auth::PendingAuthStore::new()),
        online_nodes: Arc::new(RwLock::new(std::collections::HashMap::new())),
        embedded_derp,
        map_updates_tx,
    });
    let app = api::router(state);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(
        listen_addr = %addr,
        web_login_active = cfg_web_login_active,
        "headscale-rs listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}

async fn handle_users_cmd(db: &Database, action: UserCommands) -> Result<()> {
    match action {
        UserCommands::Create { name } => {
            let user = db.create_user(&name).await?;
            println!("User created: {} (id={})", user.name, user.id);
        }
        UserCommands::List => {
            for u in db.list_users().await? {
                println!("{}\t{}\t{}", u.id, u.name, u.created_at);
            }
        }
        UserCommands::Rename { id, name } => match db.rename_user(id, &name).await? {
            Some(u) => println!("User renamed: id={} name={}", u.id, u.name),
            None => anyhow::bail!("user not found: {id}"),
        },
        UserCommands::Delete { id } => {
            if db.delete_user(id).await? {
                println!("User deleted: id={id}");
            } else {
                anyhow::bail!("user not found: {id}");
            }
        }
    }
    Ok(())
}

async fn handle_nodes_cmd(cfg: &Config, db: &Database, action: NodeCommands) -> Result<()> {
    match action {
        NodeCommands::List => {
            for n in db.list_nodes().await? {
                let exp = n
                    .expiry
                    .map(|e| e.to_rfc3339())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{}\t{}\t{}\t{}\tuser={}\tephemeral={}\texpiry={}",
                    n.id, n.given_name, n.ipv4, n.ipv6, n.user_id, n.ephemeral, exp
                );
            }
        }
        NodeCommands::Delete { id } => {
            if db.delete_node(id).await? {
                println!("Node deleted: id={id}");
            } else {
                anyhow::bail!("node not found: {id}");
            }
        }
        NodeCommands::Rename { id, name } => match db.rename_node(id, &name).await? {
            Some(n) => println!("Node renamed: id={} given_name={}", n.id, n.given_name),
            None => anyhow::bail!("node not found: {id}"),
        },
        NodeCommands::Move { id, user } => {
            let u = db
                .get_user_by_name(&user)
                .await?
                .ok_or_else(|| anyhow::anyhow!("user not found: {user}"))?;
            match db.move_node(id, u.id).await? {
                Some(_) => println!("Node moved: id={id} user={} (id={})", u.name, u.id),
                None => anyhow::bail!("node not found: {id}"),
            }
        }
        NodeCommands::Expire { id } => {
            match db.set_node_expiry(id, Some(chrono::Utc::now())).await? {
                Some(n) => println!("Node expired: id={} hostname={}", n.id, n.hostname),
                None => anyhow::bail!("node not found: {id}"),
            }
        }
        NodeCommands::Tag { id, tags } => {
            let Some(node) = db.get_node_by_id(id).await? else {
                anyhow::bail!("node not found: {id}");
            };
            let user = db.get_user_by_id(node.user_id).await?;
            let user_name = user.as_ref().map(|u| u.name.as_str()).unwrap_or("");
            let acl_engine = acl::AclEngine::load_optional(cfg.acl_policy_path.as_deref())?;
            if let Err(err) = api::validate_node_tags(&acl_engine, user_name, &tags) {
                anyhow::bail!("{err}");
            }
            if let Some(n) = db.set_node_tags(id, &tags).await? {
                println!("Node tagged: id={} tags={}", n.id, n.tags);
            }
        }
    }
    Ok(())
}

async fn handle_preauthkeys_cmd(db: &Database, action: PreAuthCommands) -> Result<()> {
    match action {
        PreAuthCommands::Create {
            user,
            reusable,
            ephemeral,
            expiration_secs,
        } => {
            let u = db
                .get_user_by_name(&user)
                .await?
                .ok_or_else(|| anyhow::anyhow!("user not found: {user}"))?;
            let key = api::generate_preauth_key();
            let expiration =
                expiration_secs.map(|s| chrono::Utc::now() + chrono::Duration::seconds(s));
            let pak = db
                .create_preauth_key(u.id, &key, reusable, ephemeral, expiration)
                .await?;
            println!("{}", pak.key);
        }
        PreAuthCommands::List { user } => {
            let uid = if let Some(uname) = user {
                Some(
                    db.get_user_by_name(&uname)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("user not found: {uname}"))?
                        .id,
                )
            } else {
                None
            };
            for p in db.list_preauth_keys(uid).await? {
                let exp = p
                    .expiration
                    .map(|e| e.to_rfc3339())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{}\t{}\tuser={}\treusable={}\tephemeral={}\tused={}\texpiry={}",
                    p.id, p.key, p.user_id, p.reusable, p.ephemeral, p.used, exp
                );
            }
        }
        PreAuthCommands::Expire { id_or_key } => match db.expire_preauth_key(&id_or_key).await? {
            Some(p) => println!("PreAuthKey expired: id={} key={}", p.id, p.key),
            None => anyhow::bail!("preauth key not found: {id_or_key}"),
        },
    }
    Ok(())
}

async fn handle_apikeys_cmd(db: &Database, action: ApiKeyCommands) -> Result<()> {
    match action {
        ApiKeyCommands::Create { expiration_secs } => {
            let expiration =
                expiration_secs.map(|s| chrono::Utc::now() + chrono::Duration::seconds(s));
            let (prefix, plaintext, hash) = api::generate_api_key_pair();
            let ak = db.create_api_key(&prefix, &hash, expiration).await?;
            println!("prefix={}\tid={}", ak.prefix, ak.id);
            println!("{plaintext}");
        }
        ApiKeyCommands::List => {
            for ak in db.list_api_keys().await? {
                let exp = ak
                    .expiration
                    .map(|e| e.to_rfc3339())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{}\t{}\texpiry={}\tcreated={}",
                    ak.id, ak.prefix, exp, ak.created_at
                );
            }
        }
        ApiKeyCommands::Expire { id_or_prefix } => match db.expire_api_key(&id_or_prefix).await? {
            Some(ak) => println!("API key expired: id={} prefix={}", ak.id, ak.prefix),
            None => anyhow::bail!("api key not found: {id_or_prefix}"),
        },
    }
    Ok(())
}

async fn handle_routes_cmd(db: &Database, action: RouteCommands) -> Result<()> {
    match action {
        RouteCommands::List => {
            for r in db.list_routes().await? {
                println!(
                    "{}\tnode={}\t{}\tadvertised={}\tenabled={}",
                    r.id, r.node_id, r.prefix, r.advertised, r.enabled
                );
            }
        }
        RouteCommands::Enable { id } => match db.set_route_enabled(id, true).await? {
            Some(r) => println!("Route enabled: id={} node={} {}", r.id, r.node_id, r.prefix),
            None => anyhow::bail!("route not found: {id}"),
        },
        RouteCommands::Disable { id } => match db.set_route_enabled(id, false).await? {
            Some(r) => println!("Route disabled: id={} node={} {}", r.id, r.node_id, r.prefix),
            None => anyhow::bail!("route not found: {id}"),
        },
        RouteCommands::EnableNode { node_id } => {
            let count = db.set_node_routes_enabled(node_id, true).await?;
            println!("Enabled {count} advertised route(s) for node {node_id}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
