use rand::RngCore;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::{RwLock, watch};

const PENDING_AUTH_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct PendingAuthSnapshot {
    pub auth_id: String,
    pub machine_key: String,
    pub node_key: String,
    pub hostname: String,
    pub routable_ips: Vec<String>,
}

struct PendingAuthEntry {
    snapshot: PendingAuthSnapshot,
    created_at: Instant,
    tx: watch::Sender<Option<i64>>,
}

#[derive(Default)]
pub struct PendingAuthStore {
    entries: RwLock<HashMap<String, PendingAuthEntry>>,
}

impl PendingAuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn create_or_reuse(
        &self,
        machine_key: &str,
        node_key: &str,
        hostname: &str,
        routable_ips: Vec<String>,
    ) -> String {
        let mut guard = self.entries.write().await;
        let now = Instant::now();
        guard.retain(|_, v| now.duration_since(v.created_at) < PENDING_AUTH_TTL);

        if let Some((existing_id, entry)) = guard
            .iter_mut()
            .find(|(_, v)| v.snapshot.machine_key == machine_key && v.tx.borrow().is_none())
        {
            entry.snapshot.node_key = node_key.to_string();
            entry.snapshot.hostname = hostname.to_string();
            entry.snapshot.routable_ips = routable_ips;
            entry.created_at = now;
            return existing_id.clone();
        }

        let mut raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut raw);
        let auth_id = hex::encode(raw);
        let (tx, _) = watch::channel(None);
        let snapshot = PendingAuthSnapshot {
            auth_id: auth_id.clone(),
            machine_key: machine_key.to_string(),
            node_key: node_key.to_string(),
            hostname: hostname.to_string(),
            routable_ips,
        };
        guard.insert(
            auth_id.clone(),
            PendingAuthEntry {
                snapshot,
                created_at: now,
                tx,
            },
        );
        auth_id
    }

    pub async fn get(&self, auth_id: &str) -> Option<PendingAuthSnapshot> {
        let guard = self.entries.read().await;
        let entry = guard.get(auth_id)?;
        if Instant::now().duration_since(entry.created_at) >= PENDING_AUTH_TTL {
            return None;
        }
        Some(entry.snapshot.clone())
    }

    pub async fn subscribe(&self, auth_id: &str) -> Option<watch::Receiver<Option<i64>>> {
        let guard = self.entries.read().await;
        let entry = guard.get(auth_id)?;
        if Instant::now().duration_since(entry.created_at) >= PENDING_AUTH_TTL {
            return None;
        }
        Some(entry.tx.subscribe())
    }

    pub async fn complete(&self, auth_id: &str, user_id: i64) -> Option<PendingAuthSnapshot> {
        let mut guard = self.entries.write().await;
        let entry = guard.remove(auth_id)?;
        if Instant::now().duration_since(entry.created_at) >= PENDING_AUTH_TTL {
            return None;
        }
        let _ = entry.tx.send(Some(user_id));
        Some(entry.snapshot)
    }
}
