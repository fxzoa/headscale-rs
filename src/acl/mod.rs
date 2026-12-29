mod eval;
mod hujson;
mod types;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
#[cfg(test)]
use anyhow::bail;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use crate::db::{Node, User};
#[cfg(test)]
use eval::parse_dst_spec;
use eval::{EvalContext, compile_acl_rule, compile_grant_rule, resolve_alias};
pub use hujson::strip_hujson;
pub use types::{
    AclPolicy, FilterRule, NetPortRange, PolicySummary, PortRange, TailcfgSshAction,
    TailcfgSshPolicy, TailcfgSshPrincipal, TailcfgSshRule,
};

#[derive(Debug, Clone)]
pub struct AclEngine {
    policy: Option<AclPolicy>,
    source_path: Option<String>,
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
        node.parsed_tags()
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
        let single = std::slice::from_ref(node);
        let ctx = EvalContext {
            policy,
            all_nodes: single,
            users,
        };
        aliases.iter().any(|a| {
            let r = resolve_alias(a, &ctx);
            r.wildcard || r.node_ids.contains(&node.id)
        })
    }

    pub fn allows_file_sharing(&self, target: &Node, users: &HashMap<i64, &User>) -> bool {
        let Some(policy) = &self.policy else {
            return true;
        };
        let mut explicit_allow = false;
        let mut saw_file_sharing_attr = false;
        let single = std::slice::from_ref(target);
        let ctx = EvalContext {
            policy,
            all_nodes: single,
            users,
        };
        for attr_grant in &policy.node_attrs {
            let matched = attr_grant.target.iter().any(|t| {
                let r = resolve_alias(t, &ctx);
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
        let ctx = EvalContext {
            policy,
            all_nodes,
            users,
        };
        let mut rules = Vec::new();
        for rule in &policy.ssh {
            if !rule.action.eq_ignore_ascii_case("accept") {
                continue;
            }
            let dst_matches = rule.dst.iter().any(|d| {
                let r = resolve_alias(d, &ctx);
                r.wildcard || r.node_ids.contains(&target.id)
            });
            if !dst_matches {
                continue;
            }
            let mut principals = Vec::new();
            for s in &rule.src {
                let r = resolve_alias(s, &ctx);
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

    #[cfg(test)]
    pub fn run_tests(&self, all_nodes: &[Node], users: &HashMap<i64, &User>) -> Result<()> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let ctx = EvalContext {
            policy,
            all_nodes,
            users,
        };
        for test in &policy.tests {
            let src_res = resolve_alias(&test.src, &ctx);
            if src_res.node_ids.is_empty() {
                bail!("ACL test src not found: {}", test.src);
            }
            let src_nodes: Vec<&Node> = all_nodes
                .iter()
                .filter(|n| src_res.node_ids.contains(&n.id))
                .collect();
            for acc in &test.accept {
                let (host, _) = parse_dst_spec(acc)?;
                let dst_res = resolve_alias(&host, &ctx);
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
                let dst_res = resolve_alias(&host, &ctx);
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

        let ctx = EvalContext {
            policy,
            all_nodes,
            users,
        };
        let mut filters = Vec::new();
        let mut allowed_peers = HashSet::new();

        for rule in &policy.acls {
            if let Some(filter) = compile_acl_rule(rule, &ctx, target, &mut allowed_peers) {
                filters.push(filter);
            }
        }

        // Evaluate grants (Tailscale v2 grant rules)
        for grant in &policy.grants {
            if let Some(filter) = compile_grant_rule(grant, &ctx, target, &mut allowed_peers) {
                filters.push(filter);
            }
        }

        allowed_peers.remove(&target.id);
        (filters, allowed_peers)
    }
}
