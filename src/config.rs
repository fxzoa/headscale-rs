use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server_url: String,
    pub listen_addr: String,
    pub db_path: String,
    pub noise_private_key_path: String,
    #[serde(default)]
    pub acl_policy_path: Option<String>,
    pub ip_prefixes: Vec<IpNet>,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub derp: DerpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    pub base_domain: String,
    #[serde(default = "default_true")]
    pub magic_dns: bool,
    #[serde(default)]
    pub nameservers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerpConfig {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_update_enabled: bool,
    #[serde(default = "default_derp_update_secs")]
    pub update_frequency_secs: u64,
}

impl Default for DerpConfig {
    fn default() -> Self {
        Self {
            urls: vec!["https://controlplane.tailscale.com/derpmap/default".to_string()],
            paths: Vec::new(),
            auto_update_enabled: true,
            update_frequency_secs: default_derp_update_secs(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_derp_update_secs() -> u64 {
    86_400
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: "http://127.0.0.1:8080".to_string(),
            listen_addr: "0.0.0.0:8080".to_string(),
            db_path: "./headscale.db".to_string(),
            noise_private_key_path: "./noise_private.key".to_string(),
            acl_policy_path: None,
            ip_prefixes: vec![
                "100.64.0.0/10".parse().expect("valid v4 prefix"),
                "fd7a:115c:a1e0::/48".parse().expect("valid v6 prefix"),
            ],
            dns: DnsConfig {
                base_domain: "example.ts.net".to_string(),
                magic_dns: true,
                nameservers: vec!["1.1.1.1".to_string()],
            },
            derp: DerpConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config: {}", path.display()))?;
        let cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse yaml config: {}", path.display()))?;
        Ok(cfg)
    }
}
