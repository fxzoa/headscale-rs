use anyhow::Result;
use std::collections::HashMap;

use crate::{
    acl::*,
    db::{Node, User},
};
use chrono::Utc;

fn sample_node(id: i64, name: &str, user_id: i64, ipv4: &str, ipv6: &str) -> Node {
    let now = Utc::now();
    Node {
        id,
        machine_key: format!("mkey:{id:064x}"),
        node_key: format!("nodekey:{id:064x}"),
        disco_key: String::new(),
        hostname: name.to_string(),
        given_name: name.to_string(),
        user_id,
        ipv4: ipv4.to_string(),
        ipv6: ipv6.to_string(),
        endpoints: "[]".to_string(),
        os: String::new(),
        services: "[]".to_string(),
        tags: "[]".to_string(),
        ephemeral: false,
        expiry: None,
        last_seen: now,
        created_at: now,
    }
}

#[test]
fn test_hujson_policy_and_peer_filtering() -> Result<()> {
    let hujson = r#"
    // Headscale-compatible HuJSON policy
    {
      "groups": {
        "group:ops": ["alice"],
        "group:dev": ["bob"],
      },
      "acls": [
        /* ops -> dev on SSH & HTTPS only */
        {
          "action": "accept",
          "proto": "tcp",
          "src": ["group:ops"],
          "dst": ["group:dev:22,443"],
        },
      ],
    }
    "#;

    let engine = AclEngine::from_hujson(hujson, None)?;
    let now = Utc::now();
    let alice = User {
        id: 1,
        name: "alice".to_string(),
        created_at: now,
    };
    let bob = User {
        id: 2,
        name: "bob".to_string(),
        created_at: now,
    };
    let charlie = User {
        id: 3,
        name: "charlie".to_string(),
        created_at: now,
    };

    let mut users = HashMap::new();
    users.insert(1, &alice);
    users.insert(2, &bob);
    users.insert(3, &charlie);

    let n_alice = sample_node(1, "alice-pc", 1, "100.64.0.1", "fd7a:115c:a1e0::1");
    let n_bob = sample_node(2, "bob-srv", 2, "100.64.0.2", "fd7a:115c:a1e0::2");
    let n_charlie = sample_node(3, "charlie-pc", 3, "100.64.0.3", "fd7a:115c:a1e0::3");
    let all = vec![n_alice.clone(), n_bob.clone(), n_charlie.clone()];

    // Bob should receive an incoming TCP 22/443 filter from Alice, and see only Alice (not Charlie)
    let (bob_filters, bob_peers) = engine.compile_for_node(&n_bob, &all, &users);
    assert_eq!(bob_filters.len(), 1);
    assert_eq!(bob_filters[0].ip_proto, vec![6]);
    assert!(bob_filters[0].src_ips.contains(&"100.64.0.1".to_string()));
    assert!(bob_peers.contains(&1));
    assert!(!bob_peers.contains(&3));

    // Alice should see Bob (outbound allowed) and not Charlie
    let (alice_filters, alice_peers) = engine.compile_for_node(&n_alice, &all, &users);
    assert!(alice_filters.is_empty());
    assert!(alice_peers.contains(&2));
    assert!(!alice_peers.contains(&3));

    // Charlie has no rules at all -> empty filter and zero visible peers
    let (charlie_filters, charlie_peers) = engine.compile_for_node(&n_charlie, &all, &users);
    assert!(charlie_filters.is_empty());
    assert!(charlie_peers.is_empty());
    Ok(())
}
