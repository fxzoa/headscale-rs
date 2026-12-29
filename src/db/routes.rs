use anyhow::Result;
use chrono::Utc;

use super::{Database, Route};

impl Database {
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
