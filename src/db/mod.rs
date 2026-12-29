mod keys;
mod nodes;
mod routes;
mod users;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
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

pub(super) const NODE_COLUMNS: &str = "id, machine_key, node_key, disco_key, hostname, given_name, user_id, ipv4, ipv6, endpoints, os, services, tags, ephemeral, expiry, last_seen, created_at";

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
    pub(super) pool: SqlitePool,
    pub(super) ip_prefixes: Vec<IpNet>,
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

        let existing_cols: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('nodes')")
                .fetch_all(&self.pool)
                .await?;
        for (col, ddl) in [
            ("os", "ALTER TABLE nodes ADD COLUMN os TEXT NOT NULL DEFAULT ''"),
            (
                "services",
                "ALTER TABLE nodes ADD COLUMN services TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "tags",
                "ALTER TABLE nodes ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'",
            ),
            (
                "ephemeral",
                "ALTER TABLE nodes ADD COLUMN ephemeral INTEGER NOT NULL DEFAULT 0",
            ),
            ("expiry", "ALTER TABLE nodes ADD COLUMN expiry TEXT"),
        ] {
            self.ensure_node_column(&existing_cols, col, ddl).await?;
        }
        Ok(())
    }

    async fn ensure_node_column(
        &self,
        existing_cols: &[String],
        name: &str,
        ddl: &str,
    ) -> Result<()> {
        if !existing_cols.iter().any(|c| c == name) {
            sqlx::query(ddl).execute(&self.pool).await?;
        }
        Ok(())
    }
}
