use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct NetPortRange {
    #[serde(rename = "IP")]
    pub ip: String,
    pub ports: PortRange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct FilterRule {
    #[serde(rename = "SrcIPs")]
    pub src_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<NetPortRange>,
    #[serde(rename = "IPProto", skip_serializing_if = "Vec::is_empty")]
    pub ip_proto: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AclPolicy {
    #[serde(default)]
    pub groups: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub hosts: HashMap<String, String>,
    #[serde(rename = "tagOwners", default)]
    pub tag_owners: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub acls: Vec<AclRule>,
    #[serde(default)]
    pub grants: Vec<GrantRule>,
    #[serde(default)]
    pub ssh: Vec<SshRule>,
    #[serde(rename = "autoApprovers", default)]
    pub auto_approvers: AutoApprovers,
    #[serde(rename = "nodeAttrs", default)]
    pub node_attrs: Vec<NodeAttrGrant>,
    #[serde(default)]
    pub tests: Vec<AclTest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRule {
    #[serde(default)]
    pub src: Vec<String>,
    #[serde(default)]
    pub dst: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub app: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshRule {
    pub action: String,
    #[serde(default)]
    pub src: Vec<String>,
    #[serde(default)]
    pub dst: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutoApprovers {
    #[serde(default)]
    pub routes: HashMap<String, Vec<String>>,
    #[serde(rename = "exitNode", default)]
    pub exit_node: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAttrGrant {
    #[serde(default)]
    pub target: Vec<String>,
    #[serde(default)]
    pub attr: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclTest {
    pub src: String,
    #[serde(default)]
    pub accept: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TailcfgSshPolicy {
    pub rules: Vec<TailcfgSshRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TailcfgSshRule {
    pub principals: Vec<TailcfgSshPrincipal>,
    #[serde(rename = "SSHUsers")]
    pub ssh_users: HashMap<String, String>,
    pub action: TailcfgSshAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TailcfgSshPrincipal {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_ip: String,
    #[serde(default)]
    pub any: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TailcfgSshAction {
    pub accept: bool,
    pub allow_agent_forwarding: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    pub action: String,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub src: Vec<String>,
    #[serde(default)]
    pub dst: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicySummary {
    pub mode: &'static str,
    pub source_path: Option<String>,
    pub group_count: usize,
    pub host_count: usize,
    pub tag_owner_count: usize,
    pub rule_count: usize,
    pub grant_count: usize,
    pub ssh_rule_count: usize,
    pub node_attr_count: usize,
    pub test_count: usize,
}
