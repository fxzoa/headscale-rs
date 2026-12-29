use anyhow::Result;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{Database, NODE_COLUMNS, Node, NodeRuntimeUpdate, UpsertNodeParams};

impl Database {
    pub async fn list_nodes(&self) -> Result<Vec<Node>> {
        let query = format!("SELECT {NODE_COLUMNS} FROM nodes ORDER BY id");
        let rows = sqlx::query_as::<_, Node>(&query)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn get_node_by_id(&self, node_id: i64) -> Result<Option<Node>> {
        let query = format!("SELECT {NODE_COLUMNS} FROM nodes WHERE id = ?");
        let row = sqlx::query_as::<_, Node>(&query)
            .bind(node_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_node_by_machine_key(&self, machine_key: &str) -> Result<Option<Node>> {
        let query = format!("SELECT {NODE_COLUMNS} FROM nodes WHERE machine_key = ?");
        let row = sqlx::query_as::<_, Node>(&query)
            .bind(machine_key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn is_node_key_allowed(&self, node_key: &str) -> Result<bool> {
        let trimmed = node_key.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let query = format!("SELECT {NODE_COLUMNS} FROM nodes WHERE node_key = ?");
        let row = sqlx::query_as::<_, Node>(&query)
            .bind(trimmed)
            .fetch_optional(&self.pool)
            .await?;
        let Some(node) = row else {
            return Ok(false);
        };
        if let Some(exp) = node.expiry
            && exp <= Utc::now()
        {
            return Ok(false);
        }
        Ok(true)
    }

    pub async fn allocate_next_ips(&self) -> Result<(String, String)> {
        let max_id: (i64,) = sqlx::query_as("SELECT COALESCE(MAX(id), 0) FROM nodes")
            .fetch_one(&self.pool)
            .await?;
        let offset = (max_id.0 + 1) as u128;

        let v4_net = self
            .ip_prefixes
            .iter()
            .find_map(|p| match p {
                IpNet::V4(net) => Some(*net),
                IpNet::V6(_) => None,
            })
            .ok_or_else(|| anyhow::anyhow!("no IPv4 prefix configured in ip_prefixes"))?;
        let v6_net = self
            .ip_prefixes
            .iter()
            .find_map(|p| match p {
                IpNet::V6(net) => Some(*net),
                IpNet::V4(_) => None,
            })
            .ok_or_else(|| anyhow::anyhow!("no IPv6 prefix configured in ip_prefixes"))?;

        let v4_base = u32::from(v4_net.network());
        let v4_broadcast = u32::from(v4_net.broadcast());
        // Preserve legacy first-node offset (.2) while staying derived from the configured prefix.
        let v4_step = u32::try_from(offset)
            .ok()
            .and_then(|o| o.checked_add(1))
            .ok_or_else(|| anyhow::anyhow!("IPv4 prefix {} exhausted", v4_net))?;
        let v4_addr = v4_base
            .checked_add(v4_step)
            .filter(|&a| a < v4_broadcast)
            .map(Ipv4Addr::from)
            .ok_or_else(|| anyhow::anyhow!("IPv4 prefix {} exhausted", v4_net))?;

        let v6_base = u128::from(v6_net.network());
        let v6_max = u128::from(v6_net.broadcast());
        let v6_addr = v6_base
            .checked_add(offset)
            .filter(|&a| a <= v6_max)
            .map(Ipv6Addr::from)
            .ok_or_else(|| anyhow::anyhow!("IPv6 prefix {} exhausted", v6_net))?;

        Ok((v4_addr.to_string(), v6_addr.to_string()))
    }

    pub async fn delete_node(&self, node_id: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM routes WHERE node_id = ?")
            .bind(node_id)
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM nodes WHERE id = ?")
            .bind(node_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn delete_ephemeral_node(&self, node_id: i64) -> Result<bool> {
        let Some(node) = self.get_node_by_id(node_id).await? else {
            return Ok(false);
        };
        if !node.ephemeral {
            return Ok(false);
        }
        self.delete_node(node_id).await
    }

    async fn fetch_if_updated(&self, node_id: i64, rows_affected: u64) -> Result<Option<Node>> {
        if rows_affected == 0 {
            return Ok(None);
        }
        self.get_node_by_id(node_id).await
    }

    pub async fn rename_node(&self, node_id: i64, new_name: &str) -> Result<Option<Node>> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("node name cannot be empty");
        }
        let res = sqlx::query("UPDATE nodes SET given_name = ? WHERE id = ?")
            .bind(trimmed)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        self.fetch_if_updated(node_id, res.rows_affected()).await
    }

    pub async fn move_node(&self, node_id: i64, new_user_id: i64) -> Result<Option<Node>> {
        let res = sqlx::query("UPDATE nodes SET user_id = ? WHERE id = ?")
            .bind(new_user_id)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        self.fetch_if_updated(node_id, res.rows_affected()).await
    }

    pub async fn set_node_expiry(
        &self,
        node_id: i64,
        expiry: Option<DateTime<Utc>>,
    ) -> Result<Option<Node>> {
        let res = sqlx::query("UPDATE nodes SET expiry = ? WHERE id = ?")
            .bind(expiry)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        self.fetch_if_updated(node_id, res.rows_affected()).await
    }

    pub async fn set_node_tags(&self, node_id: i64, tags: &[String]) -> Result<Option<Node>> {
        let json = serde_json::to_string(tags)?;
        let res = sqlx::query("UPDATE nodes SET tags = ? WHERE id = ?")
            .bind(&json)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        self.fetch_if_updated(node_id, res.rows_affected()).await
    }

    pub async fn upsert_node(
        &self,
        machine_key: &str,
        node_key: &str,
        disco_key: &str,
        hostname: &str,
        user_id: i64,
    ) -> Result<Node> {
        self.upsert_node_with_options(UpsertNodeParams {
            machine_key,
            node_key,
            disco_key,
            hostname,
            user_id,
            ephemeral: false,
        })
        .await
    }

    pub async fn upsert_node_with_options(&self, params: UpsertNodeParams<'_>) -> Result<Node> {
        let clean_hostname = if params.hostname.trim().is_empty() {
            "node"
        } else {
            params.hostname.trim()
        };

        if let Some(existing) = self.get_node_by_machine_key(params.machine_key).await? {
            return self
                .update_existing_node(existing, clean_hostname, &params)
                .await;
        }
        self.insert_new_node(clean_hostname, &params).await
    }

    async fn update_existing_node(
        &self,
        existing: Node,
        clean_hostname: &str,
        params: &UpsertNodeParams<'_>,
    ) -> Result<Node> {
        let now = Utc::now();
        sqlx::query(
            "UPDATE nodes SET node_key = ?, disco_key = CASE WHEN ? != '' THEN ? ELSE disco_key END, hostname = ?, user_id = ?, ephemeral = ?, expiry = NULL, last_seen = ? WHERE id = ?",
        )
        .bind(params.node_key)
        .bind(params.disco_key)
        .bind(params.disco_key)
        .bind(clean_hostname)
        .bind(params.user_id)
        .bind(params.ephemeral)
        .bind(now)
        .bind(existing.id)
        .execute(&self.pool)
        .await?;
        Ok(Node {
            node_key: params.node_key.to_string(),
            disco_key: if params.disco_key.is_empty() {
                existing.disco_key
            } else {
                params.disco_key.to_string()
            },
            hostname: clean_hostname.to_string(),
            user_id: params.user_id,
            ephemeral: params.ephemeral,
            expiry: None,
            last_seen: now,
            ..existing
        })
    }

    async fn insert_new_node(
        &self,
        clean_hostname: &str,
        params: &UpsertNodeParams<'_>,
    ) -> Result<Node> {
        let (ipv4, ipv6) = self.allocate_next_ips().await?;
        let now = Utc::now();
        let res = sqlx::query(
            "INSERT INTO nodes (machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, os, services, tags, ephemeral, expiry, last_seen, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', '', '[]', '[]', ?, NULL, ?, ?)",
        )
        .bind(params.machine_key)
        .bind(params.node_key)
        .bind(params.disco_key)
        .bind(clean_hostname)
        .bind(clean_hostname)
        .bind(params.user_id)
        .bind(&ipv4)
        .bind(&ipv6)
        .bind(params.ephemeral)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(Node {
            id: res.last_insert_rowid(),
            machine_key: params.machine_key.to_string(),
            node_key: params.node_key.to_string(),
            disco_key: params.disco_key.to_string(),
            hostname: clean_hostname.to_string(),
            given_name: clean_hostname.to_string(),
            user_id: params.user_id,
            ipv4,
            ipv6,
            endpoints: "[]".to_string(),
            os: String::new(),
            services: "[]".to_string(),
            tags: "[]".to_string(),
            ephemeral: params.ephemeral,
            expiry: None,
            last_seen: now,
            created_at: now,
        })
    }

    pub async fn update_node_runtime(
        &self,
        node_id: i64,
        update: NodeRuntimeUpdate<'_>,
    ) -> Result<Option<Node>> {
        let query = format!("SELECT {NODE_COLUMNS} FROM nodes WHERE id = ?");
        let Some(existing) = sqlx::query_as::<_, Node>(&query)
            .bind(node_id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };

        let new_node_key = update
            .node_key
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.node_key);
        let new_disco_key = update
            .disco_key
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.disco_key);
        let new_hostname = update
            .hostname
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.hostname);
        let new_endpoints = update.endpoints_json.unwrap_or(&existing.endpoints);
        let new_os = update
            .os
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.os);
        let new_services = update.services_json.unwrap_or(&existing.services);
        let now = Utc::now();

        sqlx::query(
            "UPDATE nodes SET node_key = ?, disco_key = ?, hostname = ?, endpoints = ?, os = ?, services = ?, last_seen = ? WHERE id = ?",
        )
        .bind(new_node_key)
        .bind(new_disco_key)
        .bind(new_hostname)
        .bind(new_endpoints)
        .bind(new_os)
        .bind(new_services)
        .bind(now)
        .bind(node_id)
        .execute(&self.pool)
        .await?;

        Ok(Some(Node {
            node_key: new_node_key.to_string(),
            disco_key: new_disco_key.to_string(),
            hostname: new_hostname.to_string(),
            endpoints: new_endpoints.to_string(),
            os: new_os.to_string(),
            services: new_services.to_string(),
            last_seen: now,
            ..existing
        }))
    }
}
