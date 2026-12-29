use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::acl::FilterRule;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct Hostinfo {
    pub(super) hostname: String,
    #[serde(rename = "OS")]
    pub(super) os: String,
    #[serde(rename = "RoutableIPs", default)]
    pub(super) routable_ips: Vec<String>,
    #[serde(rename = "Services", default)]
    pub(super) services: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgHostinfo {
    pub(super) hostname: String,
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty")]
    pub(super) os: String,
    #[serde(rename = "RoutableIPs", skip_serializing_if = "Vec::is_empty")]
    pub(super) routable_ips: Vec<String>,
    #[serde(rename = "Services", skip_serializing_if = "Vec::is_empty")]
    pub(super) services: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct RegisterAuth {
    pub(super) auth_key: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct RegisterRequest {
    pub(super) node_key: String,
    pub(super) auth: Option<RegisterAuth>,
    pub(super) followup: String,
    pub(super) hostinfo: Option<Hostinfo>,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgUser {
    #[serde(rename = "ID")]
    pub(super) id: i64,
    pub(super) display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) created: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgLogin {
    #[serde(rename = "ID")]
    pub(super) id: i64,
    pub(super) provider: String,
    pub(super) login_name: String,
    pub(super) display_name: String,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
pub(super) struct RegisterResponse {
    pub(super) user: TailcfgUser,
    pub(super) login: TailcfgLogin,
    pub(super) node_key_expired: bool,
    pub(super) machine_authorized: bool,
    #[serde(rename = "AuthURL", skip_serializing_if = "String::is_empty")]
    pub(super) auth_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) error: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(super) struct MapRequest {
    pub(super) compress: String,
    pub(super) node_key: String,
    pub(super) disco_key: String,
    pub(super) endpoints: Vec<String>,
    pub(super) stream: bool,
    pub(super) omit_peers: bool,
    pub(super) hostinfo: Option<Hostinfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgNode {
    #[serde(rename = "ID")]
    pub(super) id: i64,
    #[serde(rename = "StableID")]
    pub(super) stable_id: String,
    pub(super) name: String,
    pub(super) user: i64,
    pub(super) key: String,
    pub(super) machine: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(super) disco_key: String,
    pub(super) addresses: Vec<String>,
    #[serde(rename = "AllowedIPs")]
    pub(super) allowed_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) endpoints: Vec<String>,
    #[serde(rename = "DERP", skip_serializing_if = "String::is_empty")]
    pub(super) legacy_derp: String,
    #[serde(rename = "HomeDERP", skip_serializing_if = "is_zero_u16")]
    pub(super) home_derp: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) primary_routes: Vec<String>,
    pub(super) hostinfo: TailcfgHostinfo,
    pub(super) created: DateTime<Utc>,
    pub(super) last_seen: DateTime<Utc>,
    pub(super) online: bool,
    pub(super) machine_authorized: bool,
    pub(super) computed_name: String,
    #[serde(rename = "KeyExpiry", skip_serializing_if = "Option::is_none")]
    pub(super) key_expiry: Option<DateTime<Utc>>,
    #[serde(rename = "Expired", skip_serializing_if = "is_false")]
    pub(super) expired: bool,
    #[serde(rename = "Capabilities", skip_serializing_if = "Vec::is_empty")]
    pub(super) capabilities: Vec<String>,
    #[serde(rename = "CapMap", skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) cap_map: BTreeMap<String, Vec<serde_json::Value>>,
}

pub(super) fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct UserProfile {
    #[serde(rename = "ID")]
    pub(super) id: i64,
    pub(super) login_name: String,
    pub(super) display_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct DnsResolver {
    pub(super) addr: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgExtraRecord {
    pub(super) name: String,
    #[serde(rename = "Type")]
    pub(super) record_type: String,
    pub(super) value: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct TailcfgDnsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) resolvers: Vec<DnsResolver>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) routes: BTreeMap<String, Vec<DnsResolver>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) extra_records: Vec<TailcfgExtraRecord>,
    pub(super) proxied: bool,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
pub(super) struct MapResponse {
    #[serde(skip_serializing_if = "is_false")]
    pub(super) keep_alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) node: Option<TailcfgNode>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub(super) derp_map: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) peers: Option<Vec<TailcfgNode>>,
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub(super) dns_config: Option<TailcfgDnsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) packet_filter: Option<Vec<FilterRule>>,
    #[serde(rename = "SSHPolicy", skip_serializing_if = "Option::is_none")]
    pub(super) ssh_policy: Option<crate::acl::TailcfgSshPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) user_profiles: Option<Vec<UserProfile>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) control_time: Option<DateTime<Utc>>,
}

pub(super) fn is_false(b: &bool) -> bool {
    !*b
}
