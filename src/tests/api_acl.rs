use super::*;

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

    let api_key = api::generate_api_key_pair();
    let prefix = api_key.prefix;
    let plaintext = api_key.plaintext;
    let hash = api_key.hash;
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
    let engine = crate::acl::AclEngine::from_hujson(hujson, None)?;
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
