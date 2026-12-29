use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqlitePool, sqlite::SqlitePoolOptions};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct PreAuthKey {
    pub id: i64,
    pub key: String,
    pub user_id: i64,
    pub reusable: bool,
    pub ephemeral: bool,
    pub used: bool,
    pub expiration: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Node {
    pub id: i64,
    pub machine_key: String,
    pub node_key: String,
    pub disco_key: String,
    pub hostname: String,
    pub given_name: String,
    pub user_id: i64,
    pub ipv4: String,
    pub ipv6: String,
    pub endpoints: String,
    pub os: String,
    pub services: String,
    pub tags: String,
    pub ephemeral: bool,
    pub expiry: Option<DateTime<Utc>>,
    pub last_seen: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl Node {
    pub fn parsed_tags(&self) -> Vec<String> {
        serde_json::from_str(&self.tags).unwrap_or_default()
    }

    pub fn parsed_endpoints(&self) -> Vec<String> {
        serde_json::from_str(&self.endpoints).unwrap_or_default()
    }

    pub fn parsed_services(&self) -> Vec<serde_json::Value> {
        serde_json::from_str(&self.services).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApiKey {
    pub id: i64,
    pub prefix: String,
    #[serde(skip_serializing)]
    #[allow(dead_code)]
    pub hash: String,
    pub expiration: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Route {
    pub id: i64,
    pub node_id: i64,
    pub prefix: String,
    pub advertised: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

const NODE_COLUMNS: &str = "id, machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, os, services, tags, ephemeral, expiry, last_seen, created_at";

const DEFAULT_IPV4_PREFIX: &str = "100.64.0.0/10";
const DEFAULT_IPV6_PREFIX: &str = "fd7a:115c:a1e0::/48";

pub struct UpsertNodeParams<'a> {
    pub machine_key: &'a str,
    pub node_key: &'a str,
    pub disco_key: &'a str,
    pub hostname: &'a str,
    pub user_id: i64,
    pub ephemeral: bool,
}

pub struct NodeRuntimeUpdate<'a> {
    pub node_key: Option<&'a str>,
    pub disco_key: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub endpoints_json: Option<&'a str>,
    pub os: Option<&'a str>,
    pub services_json: Option<&'a str>,
}

#[derive(Clone)]
pub struct Database {
    pool: SqlitePool,
    ip_prefixes: Vec<IpNet>,
}

impl Database {
    pub async fn connect(db_path: &str) -> Result<Self> {
        let url = if db_path == ":memory:" {
            "sqlite::memory:".to_string()
        } else {
            format!("sqlite://{db_path}?mode=rwc")
        };
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .with_context(|| format!("failed to connect sqlite: {url}"))?;
        let ip_prefixes = vec![
            DEFAULT_IPV4_PREFIX.parse().expect("valid default v4 prefix"),
            DEFAULT_IPV6_PREFIX.parse().expect("valid default v6 prefix"),
        ];
        let db = Self { pool, ip_prefixes };
        db.migrate().await?;
        Ok(db)
    }

    pub fn with_ip_prefixes(mut self, prefixes: Vec<IpNet>) -> Self {
        if !prefixes.is_empty() {
            self.ip_prefixes = prefixes;
        }
        self
    }

    async fn migrate(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pre_auth_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                reusable INTEGER NOT NULL DEFAULT 0,
                ephemeral INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                expiration TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_key TEXT NOT NULL UNIQUE,
                node_key TEXT NOT NULL,
                disco_key TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL,
                given_name TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                ipv4 TEXT NOT NULL UNIQUE,
                ipv6 TEXT NOT NULL UNIQUE,
                endpoints TEXT NOT NULL DEFAULT '[]',
                os TEXT NOT NULL DEFAULT '',
                services TEXT NOT NULL DEFAULT '[]',
                tags TEXT NOT NULL DEFAULT '[]',
                ephemeral INTEGER NOT NULL DEFAULT 0,
                expiry TEXT,
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prefix TEXT NOT NULL UNIQUE,
                hash TEXT NOT NULL,
                expiration TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS routes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL,
                prefix TEXT NOT NULL,
                advertised INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE(node_id, prefix),
                FOREIGN KEY(node_id) REFERENCES nodes(id)
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        let existing_cols: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('nodes')")
            .fetch_all(&self.pool)
            .await?;
        if !existing_cols.iter().any(|c| c == "os") {
            sqlx::query("ALTER TABLE nodes ADD COLUMN os TEXT NOT NULL DEFAULT ''")
                .execute(&self.pool)
                .await?;
        }
        if !existing_cols.iter().any(|c| c == "services") {
            sqlx::query("ALTER TABLE nodes ADD COLUMN services TEXT NOT NULL DEFAULT '[]'")
                .execute(&self.pool)
                .await?;
        }
        if !existing_cols.iter().any(|c| c == "tags") {
            sqlx::query("ALTER TABLE nodes ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'")
                .execute(&self.pool)
                .await?;
        }
        if !existing_cols.iter().any(|c| c == "ephemeral") {
            sqlx::query("ALTER TABLE nodes ADD COLUMN ephemeral INTEGER NOT NULL DEFAULT 0")
                .execute(&self.pool)
                .await?;
        }
        if !existing_cols.iter().any(|c| c == "expiry") {
            sqlx::query("ALTER TABLE nodes ADD COLUMN expiry TEXT")
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    pub async fn create_user(&self, name: &str) -> Result<User> {
        let now = Utc::now();
        let res = sqlx::query("INSERT INTO users (name, created_at) VALUES (?, ?)")
            .bind(name)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(User {
            id: res.last_insert_rowid(),
            name: name.to_string(),
            created_at: now,
        })
    }

    pub async fn list_users(&self) -> Result<Vec<User>> {
        let rows = sqlx::query_as::<_, User>("SELECT id, name, created_at FROM users ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn get_user_by_name(&self, name: &str) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, User>("SELECT id, name, created_at FROM users WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_user_by_id(&self, id: i64) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, User>("SELECT id, name, created_at FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn rename_user(&self, id: i64, new_name: &str) -> Result<Option<User>> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            anyhow::bail!("user name cannot be empty");
        }
        let res = sqlx::query("UPDATE users SET name = ? WHERE id = ?")
            .bind(trimmed)
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_user_by_id(id).await
    }

    pub async fn delete_user(&self, id: i64) -> Result<bool> {
        let node_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM nodes WHERE user_id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if node_count.0 > 0 {
            anyhow::bail!(
                "cannot delete user id={id}: user still has {} node(s)",
                node_count.0
            );
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM pre_auth_keys WHERE user_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn create_preauth_key(
        &self,
        user_id: i64,
        key: &str,
        reusable: bool,
        ephemeral: bool,
        expiration: Option<DateTime<Utc>>,
    ) -> Result<PreAuthKey> {
        let now = Utc::now();
        let res = sqlx::query(
            "INSERT INTO pre_auth_keys (key, user_id, reusable, ephemeral, used, expiration, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(key)
        .bind(user_id)
        .bind(reusable)
        .bind(ephemeral)
        .bind(expiration)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(PreAuthKey {
            id: res.last_insert_rowid(),
            key: key.to_string(),
            user_id,
            reusable,
            ephemeral,
            used: false,
            expiration,
            created_at: now,
        })
    }

    pub async fn list_preauth_keys(&self, user_id: Option<i64>) -> Result<Vec<PreAuthKey>> {
        let rows = if let Some(uid) = user_id {
            sqlx::query_as::<_, PreAuthKey>(
                "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys WHERE user_id = ? ORDER BY id",
            )
            .bind(uid)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as::<_, PreAuthKey>(
                "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys ORDER BY id",
            )
            .fetch_all(&self.pool)
            .await?
        };
        Ok(rows)
    }

    pub async fn expire_preauth_key(&self, id_or_key: &str) -> Result<Option<PreAuthKey>> {
        let now = Utc::now();
        let existing = if let Ok(id) = id_or_key.parse::<i64>() {
            sqlx::query_as::<_, PreAuthKey>(
                "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        } else {
            sqlx::query_as::<_, PreAuthKey>(
                "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys WHERE key = ?",
            )
            .bind(id_or_key)
            .fetch_optional(&self.pool)
            .await?
        };
        let Some(pak) = existing else {
            return Ok(None);
        };
        sqlx::query("UPDATE pre_auth_keys SET expiration = ? WHERE id = ?")
            .bind(now)
            .bind(pak.id)
            .execute(&self.pool)
            .await?;
        Ok(Some(PreAuthKey {
            expiration: Some(now),
            ..pak
        }))
    }

    pub async fn validate_and_consume_preauth_key(&self, key: &str) -> Result<Option<PreAuthKey>> {
        let now = Utc::now();
        let mut tx = self.pool.begin().await?;
        let Some(pak) = sqlx::query_as::<_, PreAuthKey>(
            "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys WHERE key = ?",
        )
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };

        if let Some(exp) = pak.expiration
            && exp < now
        {
            return Ok(None);
        }
        if !pak.reusable && pak.used {
            return Ok(None);
        }

        let res = sqlx::query(
            "UPDATE pre_auth_keys SET used = 1 WHERE id = ? AND (reusable = 1 OR used = 0)",
        )
        .bind(pak.id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(pak))
    }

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
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_node_by_id(node_id).await
    }

    pub async fn move_node(&self, node_id: i64, new_user_id: i64) -> Result<Option<Node>> {
        let res = sqlx::query("UPDATE nodes SET user_id = ? WHERE id = ?")
            .bind(new_user_id)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_node_by_id(node_id).await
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
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_node_by_id(node_id).await
    }

    pub async fn set_node_tags(&self, node_id: i64, tags: &[String]) -> Result<Option<Node>> {
        let json = serde_json::to_string(tags)?;
        let res = sqlx::query("UPDATE nodes SET tags = ? WHERE id = ?")
            .bind(&json)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_node_by_id(node_id).await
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
            return Ok(Node {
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
            });
        }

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

    pub async fn create_api_key(
        &self,
        prefix: &str,
        hash: &str,
        expiration: Option<DateTime<Utc>>,
    ) -> Result<ApiKey> {
        let now = Utc::now();
        let res = sqlx::query(
            "INSERT INTO api_keys (prefix, hash, expiration, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(prefix)
        .bind(hash)
        .bind(expiration)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(ApiKey {
            id: res.last_insert_rowid(),
            prefix: prefix.to_string(),
            hash: hash.to_string(),
            expiration,
            created_at: now,
        })
    }

    pub async fn list_api_keys(&self) -> Result<Vec<ApiKey>> {
        let rows = sqlx::query_as::<_, ApiKey>(
            "SELECT id, prefix, hash, expiration, created_at FROM api_keys ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn expire_api_key(&self, id_or_prefix: &str) -> Result<Option<ApiKey>> {
        let now = Utc::now();
        let existing = if let Ok(id) = id_or_prefix.parse::<i64>() {
            sqlx::query_as::<_, ApiKey>(
                "SELECT id, prefix, hash, expiration, created_at FROM api_keys WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        } else {
            sqlx::query_as::<_, ApiKey>(
                "SELECT id, prefix, hash, expiration, created_at FROM api_keys WHERE prefix = ?",
            )
            .bind(id_or_prefix)
            .fetch_optional(&self.pool)
            .await?
        };
        let Some(ak) = existing else {
            return Ok(None);
        };
        sqlx::query("UPDATE api_keys SET expiration = ? WHERE id = ?")
            .bind(now)
            .bind(ak.id)
            .execute(&self.pool)
            .await?;
        Ok(Some(ApiKey {
            expiration: Some(now),
            ..ak
        }))
    }

    pub async fn validate_api_key_hash(&self, hash_hex: &str) -> Result<bool> {
        let now = Utc::now();
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM api_keys WHERE hash = ? AND (expiration IS NULL OR expiration > ?) LIMIT 1",
        )
        .bind(hash_hex)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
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

    pub async fn sync_advertised_routes(&self, node_id: i64, prefixes: &[String]) -> Result<bool> {
        let existing = self.list_routes_for_node(node_id).await?;
        let mut changed = false;

        let mut desired = std::collections::HashSet::new();
        for p in prefixes {
            let trimmed = p.trim();
            if trimmed.parse::<ipnet::IpNet>().is_ok() {
                desired.insert(trimmed.to_string());
            }
        }

        // Unmark routes no longer advertised
        for r in &existing {
            if r.advertised && !desired.contains(&r.prefix) {
                sqlx::query("UPDATE routes SET advertised = 0 WHERE id = ?")
                    .bind(r.id)
                    .execute(&self.pool)
                    .await?;
                changed = true;
            }
        }

        // Insert or re-mark advertised routes (preserving `enabled` approval state)
        let now = Utc::now();
        for prefix in &desired {
            if let Some(found) = existing.iter().find(|r| &r.prefix == prefix) {
                if !found.advertised {
                    sqlx::query("UPDATE routes SET advertised = 1 WHERE id = ?")
                        .bind(found.id)
                        .execute(&self.pool)
                        .await?;
                    changed = true;
                }
            } else {
                sqlx::query(
                    "INSERT INTO routes (node_id, prefix, advertised, enabled, created_at) VALUES (?, ?, 1, 0, ?)",
                )
                .bind(node_id)
                .bind(prefix)
                .bind(now)
                .execute(&self.pool)
                .await?;
                changed = true;
            }
        }

        Ok(changed)
    }

    pub async fn list_routes(&self) -> Result<Vec<Route>> {
        let rows = sqlx::query_as::<_, Route>(
            "SELECT id, node_id, prefix, advertised, enabled, created_at FROM routes ORDER BY node_id, id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_routes_for_node(&self, node_id: i64) -> Result<Vec<Route>> {
        let rows = sqlx::query_as::<_, Route>(
            "SELECT id, node_id, prefix, advertised, enabled, created_at FROM routes WHERE node_id = ? ORDER BY id",
        )
        .bind(node_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn set_route_enabled(&self, route_id: i64, enabled: bool) -> Result<Option<Route>> {
        let res = sqlx::query("UPDATE routes SET enabled = ? WHERE id = ?")
            .bind(enabled)
            .bind(route_id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        let row = sqlx::query_as::<_, Route>(
            "SELECT id, node_id, prefix, advertised, enabled, created_at FROM routes WHERE id = ?",
        )
        .bind(route_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn set_node_routes_enabled(&self, node_id: i64, enabled: bool) -> Result<u64> {
        let res = sqlx::query("UPDATE routes SET enabled = ? WHERE node_id = ? AND advertised = 1")
            .bind(enabled)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}
