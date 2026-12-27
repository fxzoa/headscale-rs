use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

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
    #[serde(default)]
    pub web_login: WebLoginConfig,
    #[serde(default)]
    pub api_auth: ApiAuthConfig,
    #[serde(default)]
    pub embedded_derp: EmbeddedDerpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedDerpConfig {
    /// Disabled by default when using an external `derper` process.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub stun_enabled: bool,
    #[serde(default = "default_stun_port")]
    pub stun_port: u16,
    #[serde(default = "default_true")]
    pub verify_clients: bool,
    #[serde(default = "default_embedded_derp_region_id")]
    pub region_id: u16,
    #[serde(default = "default_embedded_derp_region_code")]
    pub region_code: String,
    #[serde(default = "default_embedded_derp_region_name")]
    pub region_name: String,
    /// Public hostname advertised in DERPMap (defaults to host of server_url).
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default = "default_embedded_derp_port")]
    pub derp_port: u16,
}

impl Default for EmbeddedDerpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stun_enabled: false,
            stun_port: default_stun_port(),
            verify_clients: true,
            region_id: default_embedded_derp_region_id(),
            region_code: default_embedded_derp_region_code(),
            region_name: default_embedded_derp_region_name(),
            hostname: None,
            derp_port: default_embedded_derp_port(),
        }
    }
}

fn default_stun_port() -> u16 {
    3478
}
fn default_embedded_derp_region_id() -> u16 {
    900
}
fn default_embedded_derp_region_code() -> String {
    "embedded".to_string()
}
fn default_embedded_derp_region_name() -> String {
    "Embedded DERP (headscale-rs)".to_string()
}
fn default_embedded_derp_port() -> u16 {
    443
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiAuthConfig {
    /// When true, /api/v1/* requires a valid Bearer API key created via `apikeys create`.
    /// Default false preserves backward compatibility for localhost/Caddy IP-restricted setups.
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebLoginConfig {
    /// Disabled by default (fail-closed). Must be explicitly enabled with an admin token.
    #[serde(default)]
    pub enabled: bool,
    /// Admin approval token for /register/{auth_id}. Can be overridden via HEADSCALE_WEB_ADMIN_TOKEN.
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Whether POST /register/{auth_id} may auto-create unknown users (default: false).
    #[serde(default)]
    pub allow_user_creation: bool,
}

impl WebLoginConfig {
    pub fn effective_admin_token(&self) -> Option<String> {
        if let Ok(env_tok) = std::env::var("HEADSCALE_WEB_ADMIN_TOKEN") {
            let trimmed = env_tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        self.admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    pub fn is_active(&self) -> bool {
        self.enabled && self.effective_admin_token().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtraDnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    pub base_domain: String,
    #[serde(default = "default_true")]
    pub magic_dns: bool,
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Split DNS: domain suffix -> upstream nameserver list.
    #[serde(default)]
    pub split_dns: BTreeMap<String, Vec<String>>,
    /// Custom static DNS A/AAAA records distributed via MagicDNS ExtraRecords.
    #[serde(default)]
    pub extra_records: Vec<ExtraDnsRecord>,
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
                split_dns: BTreeMap::new(),
                extra_records: Vec::new(),
            },
            derp: DerpConfig::default(),
            web_login: WebLoginConfig::default(),
            api_auth: ApiAuthConfig::default(),
            embedded_derp: EmbeddedDerpConfig::default(),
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
