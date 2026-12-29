use serde_json::{Map, Value};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::{RwLock, broadcast};

use crate::config::DerpConfig;

/// Loads and merges DERP maps from remote URLs (`derp.urls`) and local YAML/JSON files (`derp.paths`).
/// Local paths override remote regions that share the same RegionID.
pub async fn load_merged_derp_map(cfg: &DerpConfig) -> Option<Value> {
    let mut merged_regions = Map::new();

    if !cfg.urls.is_empty()
        && let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
    {
        for url in &cfg.urls {
            match client.get(url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                    Ok(doc) => {
                        let count = merge_regions(&mut merged_regions, &doc);
                        tracing::info!(url = %url, regions = count, "loaded remote DERP map");
                    }
                    Err(err) => {
                        tracing::warn!(url = %url, error = %err, "failed to parse remote DERP map JSON");
                    }
                },
                Ok(resp) => {
                    tracing::warn!(url = %url, status = %resp.status(), "remote DERP map HTTP error");
                }
                Err(err) => {
                    tracing::warn!(url = %url, error = %err, "failed to fetch remote DERP map");
                }
            }
        }
    }

    for path_str in &cfg.paths {
        match load_local_derp_file(Path::new(path_str)).await {
            Ok(doc) => {
                let count = merge_regions(&mut merged_regions, &doc);
                tracing::info!(path = %path_str, regions = count, "loaded local custom DERP map");
            }
            Err(err) => {
                tracing::warn!(path = %path_str, error = %err, "failed to load local DERP map");
            }
        }
    }

    if merged_regions.is_empty() {
        return None;
    }

    let mut root = Map::new();
    root.insert("Regions".to_string(), Value::Object(merged_regions));
    Some(Value::Object(root))
}

async fn load_local_derp_file(path: &Path) -> anyhow::Result<Value> {
    let raw = tokio::fs::read_to_string(path).await?;
    // YAML 1.2 is a superset of JSON, so serde_yaml handles both .yaml and .json DERP maps.
    let val: Value = serde_yaml::from_str(&raw)?;
    Ok(val)
}

pub fn merge_regions(target: &mut Map<String, Value>, source: &Value) -> usize {
    let regions_opt = source
        .get("Regions")
        .or_else(|| source.get("regions"))
        .and_then(|v| v.as_object());
    let Some(regions) = regions_opt else {
        return 0;
    };
    let mut count = 0;
    for (region_id, region_val) in regions {
        target.insert(region_id.clone(), region_val.clone());
        count += 1;
    }
    count
}

pub fn default_home_derp(derp_map: Option<&Value>) -> u16 {
    derp_map
        .and_then(|m| m.get("Regions"))
        .and_then(|r| r.as_object())
        .and_then(|map| map.keys().filter_map(|k| k.parse::<u16>().ok()).min())
        .unwrap_or(1)
}

/// Spawns a background task that periodically refreshes the merged DERP map
/// and notifies connected TS2021 map sessions whenever the map changes.
pub fn spawn_derp_updater(
    cfg: DerpConfig,
    derp_map: Arc<RwLock<Option<Value>>>,
    map_updates_tx: broadcast::Sender<()>,
) {
    if !cfg.auto_update_enabled
        || cfg.update_frequency_secs == 0
        || (cfg.urls.is_empty() && cfg.paths.is_empty())
    {
        return;
    }

    let period = Duration::from_secs(cfg.update_frequency_secs.max(30));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.tick().await;
        loop {
            interval.tick().await;
            let latest = load_merged_derp_map(&cfg).await;
            if latest.is_none() {
                continue;
            }
            let changed = {
                let mut guard = derp_map.write().await;
                if *guard != latest {
                    *guard = latest;
                    true
                } else {
                    false
                }
            };
            if changed {
                tracing::info!("DERP map updated; broadcasting MapResponse refresh to peers");
                let _ = map_updates_tx.send(());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_remote_and_local_derp_regions() {
        let mut target = Map::new();
        let remote = serde_json::json!({
            "Regions": {
                "1": { "RegionID": 1, "RegionCode": "nyc", "RegionName": "New York" },
                "900": { "RegionID": 900, "RegionCode": "old", "RegionName": "Old Custom" }
            }
        });
        let local = serde_json::json!({
            "regions": {
                "900": { "RegionID": 900, "RegionCode": "tokyo-custom", "RegionName": "Tokyo Private DERP" }
            }
        });

        assert_eq!(merge_regions(&mut target, &remote), 2);
        assert_eq!(merge_regions(&mut target, &local), 1);
        assert_eq!(target.len(), 2);
        assert_eq!(target["900"]["RegionCode"], "tokyo-custom");

        let mut root = Map::new();
        root.insert("Regions".to_string(), Value::Object(target));
        assert_eq!(default_home_derp(Some(&Value::Object(root))), 1);
    }
}
