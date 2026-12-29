use anyhow::Result;
use chrono::{DateTime, Utc};

use super::{ApiKey, Database, PreAuthKey};

const PREAUTH_KEY_COLUMNS: &str =
    "id, key, user_id, reusable, ephemeral, used, expiration, created_at";
const API_KEY_COLUMNS: &str = "id, prefix, hash, expiration, created_at";

impl Database {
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
            let query = format!(
                "SELECT {PREAUTH_KEY_COLUMNS} FROM pre_auth_keys WHERE user_id = ? ORDER BY id"
            );
            sqlx::query_as::<_, PreAuthKey>(&query)
                .bind(uid)
                .fetch_all(&self.pool)
                .await?
        } else {
            let query = format!("SELECT {PREAUTH_KEY_COLUMNS} FROM pre_auth_keys ORDER BY id");
            sqlx::query_as::<_, PreAuthKey>(&query)
                .fetch_all(&self.pool)
                .await?
        };
        Ok(rows)
    }

    pub async fn expire_preauth_key(&self, id_or_key: &str) -> Result<Option<PreAuthKey>> {
        let now = Utc::now();
        let existing = if let Ok(id) = id_or_key.parse::<i64>() {
            let query = format!("SELECT {PREAUTH_KEY_COLUMNS} FROM pre_auth_keys WHERE id = ?");
            sqlx::query_as::<_, PreAuthKey>(&query)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
        } else {
            let query = format!("SELECT {PREAUTH_KEY_COLUMNS} FROM pre_auth_keys WHERE key = ?");
            sqlx::query_as::<_, PreAuthKey>(&query)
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
        let query = format!("SELECT {PREAUTH_KEY_COLUMNS} FROM pre_auth_keys WHERE key = ?");
        let Some(pak) = sqlx::query_as::<_, PreAuthKey>(&query)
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
        let query = format!("SELECT {API_KEY_COLUMNS} FROM api_keys ORDER BY id");
        let rows = sqlx::query_as::<_, ApiKey>(&query)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn expire_api_key(&self, id_or_prefix: &str) -> Result<Option<ApiKey>> {
        let now = Utc::now();
        let existing = if let Ok(id) = id_or_prefix.parse::<i64>() {
            let query = format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE id = ?");
            sqlx::query_as::<_, ApiKey>(&query)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
        } else {
            let query = format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE prefix = ?");
            sqlx::query_as::<_, ApiKey>(&query)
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
}
