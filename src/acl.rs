use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
};

use crate::db::{Node, User};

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

#[derive(Debug, Clone)]
pub struct AclEngine {
    policy: Option<AclPolicy>,
    source_path: Option<String>,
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

impl AclEngine {
    pub fn allow_all() -> Self {
        Self {
            policy: None,
            source_path: None,
        }
    }

    pub fn from_hujson(raw: &str, source_path: Option<String>) -> Result<Self> {
        let clean = strip_hujson(raw);
        let policy: AclPolicy =
            serde_json::from_str(&clean).context("failed to parse ACL policy JSON/HuJSON")?;
        Ok(Self {
            policy: Some(policy),
            source_path,
        })
    }

    pub fn load_optional(path: Option<&str>) -> Result<Self> {
        let Some(p) = path.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::allow_all());
        };
        let raw = std::fs::read_to_string(Path::new(p))
            .with_context(|| format!("failed to read ACL policy file: {p}"))?;
        let engine = Self::from_hujson(&raw, Some(p.to_string()))?;
        tracing::info!(
            path = %p,
            rules = engine.summary().rule_count,
            "loaded ACL policy"
        );
        Ok(engine)
    }

    pub fn summary(&self) -> PolicySummary {
        match &self.policy {
            None => PolicySummary {
                mode: "allow-all",
                source_path: self.source_path.clone(),
                group_count: 0,
                host_count: 0,
                tag_owner_count: 0,
                rule_count: 0,
                grant_count: 0,
                ssh_rule_count: 0,
                node_attr_count: 0,
                test_count: 0,
            },
            Some(p) => PolicySummary {
                mode: "policy",
                source_path: self.source_path.clone(),
                group_count: p.groups.len(),
                host_count: p.hosts.len(),
                tag_owner_count: p.tag_owners.len(),
                rule_count: p.acls.len(),
                grant_count: p.grants.len(),
                ssh_rule_count: p.ssh.len(),
                node_attr_count: p.node_attrs.len(),
                test_count: p.tests.len(),
            },
        }
    }

    pub fn node_tags(node: &Node) -> Vec<String> {
        serde_json::from_str(&node.tags).unwrap_or_default()
    }

    pub fn can_own_tag(&self, user_name: &str, tag: &str) -> bool {
        let Some(policy) = &self.policy else {
            return true;
        };
        let Some(owners) = policy.tag_owners.get(tag) else {
            return false;
        };
        for owner in owners {
            let token = owner.trim();
            if token == "*" || token == user_name || token.starts_with(&format!("{user_name}@")) {
                return true;
            }
            if let Some(members) = policy.groups.get(token)
                && members.iter().any(|m| {
                    m.trim() == user_name || m.trim().starts_with(&format!("{user_name}@"))
                })
            {
                return true;
            }
        }
        false
    }

    pub fn should_auto_approve_route(
        &self,
        node: &Node,
        prefix: &str,
        users: &HashMap<i64, &User>,
    ) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        let aliases = if prefix == "0.0.0.0/0" || prefix == "::/0" {
            policy.auto_approvers.exit_node.as_slice()
        } else {
            match policy.auto_approvers.routes.get(prefix) {
                Some(v) => v.as_slice(),
                None => return false,
            }
        };
        let single = [node.clone()];
        aliases.iter().any(|a| {
            let r = resolve_alias(a, policy, &single, users);
            r.wildcard || r.node_ids.contains(&node.id)
        })
    }

    pub fn allows_file_sharing(&self, target: &Node, users: &HashMap<i64, &User>) -> bool {
        let Some(policy) = &self.policy else {
            return true;
        };
        let mut explicit_allow = false;
        let mut saw_file_sharing_attr = false;
        let single = [target.clone()];
        for attr_grant in &policy.node_attrs {
            let matched = attr_grant.target.iter().any(|t| {
                let r = resolve_alias(t, policy, &single, users);
                r.wildcard || r.node_ids.contains(&target.id)
            });
            if !matched {
                continue;
            }
            for attr in &attr_grant.attr {
                let a = attr.trim().to_ascii_lowercase();
                if a == "disable-file-sharing" || a == "no-taildrop" {
                    return false;
                }
                if a == "file-sharing" || a == "taildrop" {
                    saw_file_sharing_attr = true;
                    explicit_allow = true;
                }
            }
        }
        if saw_file_sharing_attr {
            return explicit_allow;
        }
        let global_restrict = policy.node_attrs.iter().any(|g| {
            g.attr.iter().any(|a| {
                let l = a.trim().to_ascii_lowercase();
                l == "file-sharing" || l == "taildrop"
            })
        });
        !global_restrict
    }

    pub fn compile_ssh_policy(
        &self,
        target: &Node,
        all_nodes: &[Node],
        users: &HashMap<i64, &User>,
    ) -> Option<TailcfgSshPolicy> {
        let policy = self.policy.as_ref()?;
        if policy.ssh.is_empty() {
            return None;
        }
        let mut rules = Vec::new();
        for rule in &policy.ssh {
            if !rule.action.eq_ignore_ascii_case("accept") {
                continue;
            }
            let dst_matches = rule.dst.iter().any(|d| {
                let r = resolve_alias(d, policy, all_nodes, users);
                r.wildcard || r.node_ids.contains(&target.id)
            });
            if !dst_matches {
                continue;
            }
            let mut principals = Vec::new();
            for s in &rule.src {
                let r = resolve_alias(s, policy, all_nodes, users);
                if r.wildcard {
                    principals.push(TailcfgSshPrincipal {
                        node_ip: String::new(),
                        any: true,
                    });
                } else {
                    for ip in r.ips {
                        principals.push(TailcfgSshPrincipal {
                            node_ip: ip,
                            any: false,
                        });
                    }
                }
            }
            if principals.is_empty() {
                continue;
            }
            let mut ssh_users = HashMap::new();
            for u in &rule.users {
                let trimmed = u.trim();
                if trimmed == "autogroup:nonroot" {
                    ssh_users.insert("*".to_string(), "=".to_string());
                } else {
                    ssh_users.insert(trimmed.to_string(), trimmed.to_string());
                }
            }
            rules.push(TailcfgSshRule {
                principals,
                ssh_users,
                action: TailcfgSshAction {
                    accept: true,
                    allow_agent_forwarding: true,
                },
            });
        }
        if rules.is_empty() {
            None
        } else {
            Some(TailcfgSshPolicy { rules })
        }
    }

    pub fn run_tests(&self, all_nodes: &[Node], users: &HashMap<i64, &User>) -> Result<()> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        for test in &policy.tests {
            let src_res = resolve_alias(&test.src, policy, all_nodes, users);
            if src_res.node_ids.is_empty() {
                bail!("ACL test src not found: {}", test.src);
            }
            let src_nodes: Vec<&Node> = all_nodes
                .iter()
                .filter(|n| src_res.node_ids.contains(&n.id))
                .collect();
            for acc in &test.accept {
                let (host, _) = parse_dst_spec(acc)?;
                let dst_res = resolve_alias(&host, policy, all_nodes, users);
                if dst_res.node_ids.is_empty() {
                    bail!("ACL test accept dst not found: {acc}");
                }
                let ok = src_nodes.iter().any(|src_node| {
                    let (_, allowed) = self.compile_for_node(src_node, all_nodes, users);
                    dst_res.node_ids.iter().any(|dst_id| allowed.contains(dst_id))
                });
                if !ok {
                    bail!(
                        "ACL test FAILED: expected {} -> {acc} to be accepted",
                        test.src
                    );
                }
            }
            for den in &test.deny {
                let (host, _) = parse_dst_spec(den)?;
                let dst_res = resolve_alias(&host, policy, all_nodes, users);
                for src_node in &src_nodes {
                    let (_, allowed) = self.compile_for_node(src_node, all_nodes, users);
                    if dst_res.node_ids.iter().any(|dst_id| allowed.contains(dst_id)) {
                        bail!("ACL test FAILED: expected {} -> {den} to be denied", test.src);
                    }
                }
            }
        }
        Ok(())
    }

    /// Compiles incoming `PacketFilter` rules for `target` and returns the set of peer node IDs
    /// that `target` is permitted to communicate with in either direction.
    pub fn compile_for_node(
        &self,
        target: &Node,
        all_nodes: &[Node],
        users: &HashMap<i64, &User>,
    ) -> (Vec<FilterRule>, HashSet<i64>) {
        let Some(policy) = &self.policy else {
            let allow_all = vec![FilterRule {
                src_ips: vec!["*".to_string()],
                dst_ports: vec![NetPortRange {
                    ip: "*".to_string(),
                    ports: PortRange {
                        first: 0,
                        last: 65535,
                    },
                }],
                ip_proto: Vec::new(),
            }];
            let peers = all_nodes
                .iter()
                .filter(|n| n.id != target.id)
                .map(|n| n.id)
                .collect();
            return (allow_all, peers);
        };

        let mut filters = Vec::new();
        let mut allowed_peers = HashSet::new();

        for rule in &policy.acls {
            if !rule.action.eq_ignore_ascii_case("accept") {
                continue;
            }

            let ip_proto = parse_proto(rule.proto.as_deref());

            let mut src_ips = Vec::new();
            let mut src_node_ids = HashSet::new();
            let mut src_wildcard = false;

            for src_alias in &rule.src {
                let resolved = resolve_alias(src_alias, policy, all_nodes, users);
                if resolved.wildcard {
                    src_wildcard = true;
                }
                for ip in resolved.ips {
                    if !src_ips.contains(&ip) {
                        src_ips.push(ip);
                    }
                }
                src_node_ids.extend(resolved.node_ids);
            }

            if src_wildcard {
                src_ips = vec!["*".to_string()];
            }
            if src_ips.is_empty() {
                continue;
            }

            let target_is_src = src_wildcard || src_node_ids.contains(&target.id);
            let mut dst_ports_for_target = Vec::new();

            for dst_spec in &rule.dst {
                let Ok((dst_alias, ports)) = parse_dst_spec(dst_spec) else {
                    tracing::warn!(dst = %dst_spec, "skipping malformed ACL dst entry");
                    continue;
                };
                let resolved = resolve_alias(&dst_alias, policy, all_nodes, users);
                let target_is_dst = resolved.wildcard || resolved.node_ids.contains(&target.id);

                if target_is_src {
                    if resolved.wildcard {
                        for n in all_nodes {
                            if n.id != target.id {
                                allowed_peers.insert(n.id);
                            }
                        }
                    } else {
                        for id in &resolved.node_ids {
                            if *id != target.id {
                                allowed_peers.insert(*id);
                            }
                        }
                    }
                }

                if target_is_dst {
                    if src_wildcard {
                        for n in all_nodes {
                            if n.id != target.id {
                                allowed_peers.insert(n.id);
                            }
                        }
                    } else {
                        for id in &src_node_ids {
                            if *id != target.id {
                                allowed_peers.insert(*id);
                            }
                        }
                    }

                    let target_ips = if resolved.wildcard {
                        vec!["*".to_string()]
                    } else {
                        vec![target.ipv4.clone(), target.ipv6.clone()]
                    };
                    for tip in target_ips {
                        for pr in &ports {
                            dst_ports_for_target.push(NetPortRange {
                                ip: tip.clone(),
                                ports: pr.clone(),
                            });
                        }
                    }
                }
            }

            if !dst_ports_for_target.is_empty() {
                filters.push(FilterRule {
                    src_ips,
                    dst_ports: dst_ports_for_target,
                    ip_proto,
                });
            }
        }

        // Evaluate grants (Tailscale v2 grant rules)
        for grant in &policy.grants {
            let mut src_ips = Vec::new();
            let mut src_node_ids = HashSet::new();
            let mut src_is_wild = false;
            for s in &grant.src {
                let r = resolve_alias(s, policy, all_nodes, users);
                if r.wildcard {
                    src_is_wild = true;
                }
                src_ips.extend(r.ips);
                src_node_ids.extend(r.node_ids);
            }
            let src_includes_target = src_is_wild || src_node_ids.contains(&target.id);
            let mut dst_matches_target = false;
            let mut dst_ports = Vec::new();
            for d in &grant.dst {
                let r = resolve_alias(d, policy, all_nodes, users);
                if r.wildcard || r.node_ids.contains(&target.id) {
                    dst_matches_target = true;
                }
                if src_includes_target {
                    allowed_peers.extend(r.node_ids.iter().copied());
                }
            }
            if dst_matches_target {
                allowed_peers.extend(src_node_ids.iter().copied());
                let ports = if grant.ip.is_empty() {
                    vec![PortRange {
                        first: 0,
                        last: 65535,
                    }]
                } else {
                    grant
                        .ip
                        .iter()
                        .flat_map(|spec| {
                            let port_part = spec.split(':').nth(1).unwrap_or("*");
                            parse_ports(port_part).unwrap_or_else(|_| {
                                vec![PortRange {
                                    first: 0,
                                    last: 65535,
                                }]
                            })
                        })
                        .collect()
                };
                for p in ports {
                    dst_ports.push(NetPortRange {
                        ip: "*".to_string(),
                        ports: p,
                    });
                }
                filters.push(FilterRule {
                    src_ips,
                    dst_ports,
                    ip_proto: Vec::new(),
                });
            }
        }

        allowed_peers.remove(&target.id);
        (filters, allowed_peers)
    }
}

struct ResolvedAlias {
    wildcard: bool,
    ips: Vec<String>,
    node_ids: HashSet<i64>,
}

fn resolve_alias(
    alias: &str,
    policy: &AclPolicy,
    all_nodes: &[Node],
    users: &HashMap<i64, &User>,
) -> ResolvedAlias {
    let token = alias.trim();
    if token == "*" || token.eq_ignore_ascii_case("autogroup:internet") {
        return ResolvedAlias {
            wildcard: true,
            ips: vec!["*".to_string()],
            node_ids: all_nodes.iter().map(|n| n.id).collect(),
        };
    }

    if let Some(members) = policy.groups.get(token) {
        let mut out = ResolvedAlias {
            wildcard: false,
            ips: Vec::new(),
            node_ids: HashSet::new(),
        };
        for m in members {
            let sub = resolve_alias(m, policy, all_nodes, users);
            out.wildcard |= sub.wildcard;
            for ip in sub.ips {
                if !out.ips.contains(&ip) {
                    out.ips.push(ip);
                }
            }
            out.node_ids.extend(sub.node_ids);
        }
        return out;
    }

    if token.starts_with("tag:") {
        let mut ips = Vec::new();
        let mut node_ids = HashSet::new();
        for node in all_nodes {
            if AclEngine::node_tags(node).iter().any(|t| t == token) {
                ips.push(node.ipv4.clone());
                ips.push(node.ipv6.clone());
                node_ids.insert(node.id);
            }
        }
        return ResolvedAlias {
            wildcard: false,
            ips,
            node_ids,
        };
    }

    if let Some(host_target) = policy.hosts.get(token) {
        return resolve_ip_or_cidr(host_target, all_nodes);
    }

    if token.parse::<IpAddr>().is_ok() || token.parse::<IpNet>().is_ok() {
        return resolve_ip_or_cidr(token, all_nodes);
    }

    // Match user name (either exact `alice` or prefix before `@` in `alice@example.ts.net`)
    let user_prefix = token.split('@').next().unwrap_or(token);
    let mut ips = Vec::new();
    let mut node_ids = HashSet::new();
    for node in all_nodes {
        let matched_user = users
            .get(&node.user_id)
            .is_some_and(|u| u.name == token || u.name == user_prefix);
        let matched_host = node.hostname == token || node.given_name == token;
        if matched_user || matched_host {
            ips.push(node.ipv4.clone());
            ips.push(node.ipv6.clone());
            node_ids.insert(node.id);
        }
    }

    ResolvedAlias {
        wildcard: false,
        ips,
        node_ids,
    }
}

fn resolve_ip_or_cidr(spec: &str, all_nodes: &[Node]) -> ResolvedAlias {
    let mut node_ids = HashSet::new();
    if let Ok(ip) = spec.parse::<IpAddr>() {
        for n in all_nodes {
            if n.ipv4.parse::<IpAddr>().ok() == Some(ip)
                || n.ipv6.parse::<IpAddr>().ok() == Some(ip)
            {
                node_ids.insert(n.id);
            }
        }
        return ResolvedAlias {
            wildcard: false,
            ips: vec![ip.to_string()],
            node_ids,
        };
    }

    if let Ok(net) = spec.parse::<IpNet>() {
        for n in all_nodes {
            let hit_v4 = n.ipv4.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip));
            let hit_v6 = n.ipv6.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip));
            if hit_v4 || hit_v6 {
                node_ids.insert(n.id);
            }
        }
        return ResolvedAlias {
            wildcard: false,
            ips: vec![net.to_string()],
            node_ids,
        };
    }

    ResolvedAlias {
        wildcard: false,
        ips: Vec::new(),
        node_ids,
    }
}

fn parse_dst_spec(spec: &str) -> Result<(String, Vec<PortRange>)> {
    let Some((target, ports_str)) = spec.rsplit_once(':') else {
        bail!("missing port separator ':' in dst: {spec}");
    };
    let clean_target = target
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let ports = parse_ports(ports_str.trim())?;
    Ok((clean_target, ports))
}

fn parse_ports(raw: &str) -> Result<Vec<PortRange>> {
    if raw == "*" {
        return Ok(vec![PortRange {
            first: 0,
            last: 65535,
        }]);
    }
    let mut ranges = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if let Some((start, end)) = p.split_once('-') {
            let first: u16 = start.trim().parse()?;
            let last: u16 = end.trim().parse()?;
            if first > last {
                bail!("invalid port range {first}-{last}");
            }
            ranges.push(PortRange { first, last });
        } else {
            let port: u16 = p.parse()?;
            ranges.push(PortRange {
                first: port,
                last: port,
            });
        }
    }
    Ok(ranges)
}

fn parse_proto(proto: Option<&str>) -> Vec<u8> {
    let Some(p) = proto.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    match p.to_ascii_lowercase().as_str() {
        "icmp" | "ipv4-icmp" => vec![1],
        "igmp" => vec![2],
        "tcp" => vec![6],
        "udp" => vec![17],
        "gre" => vec![47],
        "esp" => vec![50],
        "icmpv6" | "ipv6-icmp" => vec![58],
        "sctp" => vec![132],
        other => other.parse::<u8>().map(|n| vec![n]).unwrap_or_default(),
    }
}

/// Strips `//` line comments, `/* ... */` block comments, and trailing commas
/// outside JSON string literals so Tailscale HuJSON policies parse cleanly.
pub fn strip_hujson(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut no_comments = Vec::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if c == '\\' && i + 1 < len {
                i += 1;
                no_comments.push(chars[i]);
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
        } else if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(len);
        } else {
            no_comments.push(c);
            i += 1;
        }
    }

    // Second pass: remove trailing commas before '}' or ']' outside strings
    let nlen = no_comments.len();
    let mut out = String::with_capacity(input.len());
    let mut j = 0;
    in_string = false;

    while j < nlen {
        let c = no_comments[j];
        if in_string {
            out.push(c);
            if c == '\\' && j + 1 < nlen {
                j += 1;
                out.push(no_comments[j]);
            } else if c == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push('"');
            j += 1;
        } else if c == ',' {
            let mut look = j + 1;
            while look < nlen && no_comments[look].is_whitespace() {
                look += 1;
            }
            if look < nlen && (no_comments[look] == '}' || no_comments[look] == ']') {
                j += 1;
            } else {
                out.push(',');
                j += 1;
            }
        } else {
            out.push(c);
            j += 1;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn sample_node(id: i64, name: &str, user_id: i64, ipv4: &str, ipv6: &str) -> Node {
        let now = Utc::now();
        Node {
            id,
            machine_key: format!("mkey:{id:064x}"),
            node_key: format!("nodekey:{id:064x}"),
            disco_key: String::new(),
            hostname: name.to_string(),
            given_name: name.to_string(),
            user_id,
            ipv4: ipv4.to_string(),
            ipv6: ipv6.to_string(),
            endpoints: "[]".to_string(),
            os: String::new(),
            services: "[]".to_string(),
            tags: "[]".to_string(),
            ephemeral: false,
            expiry: None,
            last_seen: now,
            created_at: now,
        }
    }

    #[test]
    fn test_hujson_policy_and_peer_filtering() -> Result<()> {
        let hujson = r#"
        // Headscale-compatible HuJSON policy
        {
          "groups": {
            "group:ops": ["alice"],
            "group:dev": ["bob"],
          },
          "acls": [
            /* ops -> dev on SSH & HTTPS only */
            {
              "action": "accept",
              "proto": "tcp",
              "src": ["group:ops"],
              "dst": ["group:dev:22,443"],
            },
          ],
        }
        "#;

        let engine = AclEngine::from_hujson(hujson, None)?;
        let now = Utc::now();
        let alice = User {
            id: 1,
            name: "alice".to_string(),
            created_at: now,
        };
        let bob = User {
            id: 2,
            name: "bob".to_string(),
            created_at: now,
        };
        let charlie = User {
            id: 3,
            name: "charlie".to_string(),
            created_at: now,
        };

        let mut users = HashMap::new();
        users.insert(1, &alice);
        users.insert(2, &bob);
        users.insert(3, &charlie);

        let n_alice = sample_node(1, "alice-pc", 1, "100.64.0.1", "fd7a:115c:a1e0::1");
        let n_bob = sample_node(2, "bob-srv", 2, "100.64.0.2", "fd7a:115c:a1e0::2");
        let n_charlie = sample_node(3, "charlie-pc", 3, "100.64.0.3", "fd7a:115c:a1e0::3");
        let all = vec![n_alice.clone(), n_bob.clone(), n_charlie.clone()];

        // Bob should receive an incoming TCP 22/443 filter from Alice, and see only Alice (not Charlie)
        let (bob_filters, bob_peers) = engine.compile_for_node(&n_bob, &all, &users);
        assert_eq!(bob_filters.len(), 1);
        assert_eq!(bob_filters[0].ip_proto, vec![6]);
        assert!(bob_filters[0].src_ips.contains(&"100.64.0.1".to_string()));
        assert!(bob_peers.contains(&1));
        assert!(!bob_peers.contains(&3));

        // Alice should see Bob (outbound allowed) and not Charlie
        let (alice_filters, alice_peers) = engine.compile_for_node(&n_alice, &all, &users);
        assert!(alice_filters.is_empty());
        assert!(alice_peers.contains(&2));
        assert!(!alice_peers.contains(&3));

        // Charlie has no rules at all -> empty filter and zero visible peers
        let (charlie_filters, charlie_peers) = engine.compile_for_node(&n_charlie, &all, &users);
        assert!(charlie_filters.is_empty());
        assert!(charlie_peers.is_empty());
        Ok(())
    }
}
