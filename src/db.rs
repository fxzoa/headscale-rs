use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqlitePool, sqlite::SqlitePoolOptions};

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
    pub last_seen: DateTime<Utc>,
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

#[derive(Clone)]
pub struct Database {
    pool: SqlitePool,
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
        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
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
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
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

    pub async fn create_preauth_key(
        &self,
        user_id: i64,
        key: &str,
        reusable: bool,
        ephemeral: bool,
    ) -> Result<PreAuthKey> {
        let now = Utc::now();
        let res = sqlx::query(
            "INSERT INTO pre_auth_keys (key, user_id, reusable, ephemeral, used, created_at) VALUES (?, ?, ?, ?, 0, ?)",
        )
        .bind(key)
        .bind(user_id)
        .bind(reusable)
        .bind(ephemeral)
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
            expiration: None,
            created_at: now,
        })
    }

    pub async fn validate_and_consume_preauth_key(&self, key: &str) -> Result<Option<PreAuthKey>> {
        let Some(pak) = sqlx::query_as::<_, PreAuthKey>(
            "SELECT id, key, user_id, reusable, ephemeral, used, expiration, created_at FROM pre_auth_keys WHERE key = ?",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        if let Some(exp) = pak.expiration
            && exp < Utc::now()
        {
            return Ok(None);
        }
        if !pak.reusable && pak.used {
            return Ok(None);
        }

        if !pak.used {
            sqlx::query("UPDATE pre_auth_keys SET used = 1 WHERE id = ?")
                .bind(pak.id)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(pak))
    }

    pub async fn list_nodes(&self) -> Result<Vec<Node>> {
        let rows = sqlx::query_as::<_, Node>(
            "SELECT id, machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, last_seen, created_at FROM nodes ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn get_node_by_machine_key(&self, machine_key: &str) -> Result<Option<Node>> {
        let row = sqlx::query_as::<_, Node>(
            "SELECT id, machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, last_seen, created_at FROM nodes WHERE machine_key = ?",
        )
        .bind(machine_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn allocate_next_ips(&self) -> Result<(String, String)> {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM nodes")
            .fetch_one(&self.pool)
            .await?;
        let offset = count.0 + 1;
        let third = (offset / 254) % 255;
        let fourth = (offset % 254) + 1;
        let ipv4 = format!("100.64.{third}.{fourth}");
        let ipv6 = format!("fd7a:115c:a1e0::{offset:x}");
        Ok((ipv4, ipv6))
    }

    pub async fn upsert_node(
        &self,
        machine_key: &str,
        node_key: &str,
        disco_key: &str,
        hostname: &str,
        user_id: i64,
    ) -> Result<Node> {
        let clean_hostname = if hostname.trim().is_empty() {
            "node"
        } else {
            hostname.trim()
        };

        if let Some(existing) = self.get_node_by_machine_key(machine_key).await? {
            let now = Utc::now();
            sqlx::query(
                "UPDATE nodes SET node_key = ?, disco_key = CASE WHEN ? != '' THEN ? ELSE disco_key END, hostname = ?, last_seen = ? WHERE id = ?",
            )
            .bind(node_key)
            .bind(disco_key)
            .bind(disco_key)
            .bind(clean_hostname)
            .bind(now)
            .bind(existing.id)
            .execute(&self.pool)
            .await?;
            return Ok(Node {
                node_key: node_key.to_string(),
                disco_key: if disco_key.is_empty() {
                    existing.disco_key
                } else {
                    disco_key.to_string()
                },
                hostname: clean_hostname.to_string(),
                last_seen: now,
                ..existing
            });
        }

        let (ipv4, ipv6) = self.allocate_next_ips().await?;
        let now = Utc::now();
        let res = sqlx::query(
            "INSERT INTO nodes (machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, last_seen, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)",
        )
        .bind(machine_key)
        .bind(node_key)
        .bind(disco_key)
        .bind(clean_hostname)
        .bind(clean_hostname)
        .bind(user_id)
        .bind(&ipv4)
        .bind(&ipv6)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(Node {
            id: res.last_insert_rowid(),
            machine_key: machine_key.to_string(),
            node_key: node_key.to_string(),
            disco_key: disco_key.to_string(),
            hostname: clean_hostname.to_string(),
            given_name: clean_hostname.to_string(),
            user_id,
            ipv4,
            ipv6,
            endpoints: "[]".to_string(),
            last_seen: now,
            created_at: now,
        })
    }

    pub async fn update_node_runtime(
        &self,
        node_id: i64,
        node_key: Option<&str>,
        disco_key: Option<&str>,
        hostname: Option<&str>,
        endpoints_json: Option<&str>,
    ) -> Result<Option<Node>> {
        let Some(existing) = sqlx::query_as::<_, Node>(
            "SELECT id, machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, last_seen, created_at FROM nodes WHERE id = ?",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        let new_node_key = node_key.filter(|s| !s.is_empty()).unwrap_or(&existing.node_key);
        let new_disco_key = disco_key.filter(|s| !s.is_empty()).unwrap_or(&existing.disco_key);
        let new_hostname = hostname.filter(|s| !s.is_empty()).unwrap_or(&existing.hostname);
        let new_endpoints = endpoints_json.unwrap_or(&existing.endpoints);
        let now = Utc::now();

        sqlx::query(
            "UPDATE nodes SET node_key = ?, disco_key = ?, hostname = ?, endpoints = ?, last_seen = ? WHERE id = ?",
        )
        .bind(new_node_key)
        .bind(new_disco_key)
        .bind(new_hostname)
        .bind(new_endpoints)
        .bind(now)
        .bind(node_id)
        .execute(&self.pool)
        .await?;

        Ok(Some(Node {
            node_key: new_node_key.to_string(),
            disco_key: new_disco_key.to_string(),
            hostname: new_hostname.to_string(),
            endpoints: new_endpoints.to_string(),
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
