use serde_json::{Map, Value};

use crate::derp::{default_home_derp, merge_regions};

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
