mod acl;
mod api_acl;
mod derp;
mod derp_server;
pub(super) mod noise_client;
mod ts2021;

pub(super) use crate::*;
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

pub(super) fn test_app_state(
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
        acl: Arc::new(RwLock::new(crate::acl::AclEngine::allow_all())),
        pending_auths,
        online_nodes: Arc::new(RwLock::new(std::collections::HashMap::new())),
        embedded_derp: crate::derp_server::EmbeddedDerpState::from_noise_key(&NoiseKeypair::generate()),
        map_updates_tx,
    })
}
