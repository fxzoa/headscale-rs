use anyhow::Result;
use chrono::Utc;

use super::{Database, User};

impl Database {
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
}
