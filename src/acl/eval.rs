use anyhow::{Result, bail};
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use super::{
    AclEngine,
    types::{AclPolicy, AclRule, FilterRule, GrantRule, NetPortRange, PortRange},
};
use crate::db::{Node, User};

fn collect_other_node_ids(
    allowed_peers: &mut HashSet<i64>,
    target_id: i64,
    wildcard: bool,
    node_ids: &HashSet<i64>,
    all_nodes: &[Node],
) {
    if wildcard {
        for n in all_nodes {
            if n.id != target_id {
                allowed_peers.insert(n.id);
            }
        }
    } else {
        for id in node_ids {
            if *id != target_id {
                allowed_peers.insert(*id);
            }
        }
    }
}

pub(super) struct EvalContext<'a> {
    pub(super) policy: &'a AclPolicy,
    pub(super) all_nodes: &'a [Node],
    pub(super) users: &'a HashMap<i64, &'a User>,
}

pub(super) fn compile_acl_rule(
    rule: &AclRule,
    ctx: &EvalContext<'_>,
    target: &Node,
    allowed_peers: &mut HashSet<i64>,
) -> Option<FilterRule> {
    if !rule.action.eq_ignore_ascii_case("accept") {
        return None;
    }

    let ip_proto = parse_proto(rule.proto.as_deref());
    let src = resolve_alias_list(&rule.src, ctx);
    let src_ips = if src.wildcard {
        vec!["*".to_string()]
    } else {
        src.ips
    };
    if src_ips.is_empty() {
        return None;
    }

    let target_is_src = src.wildcard || src.node_ids.contains(&target.id);
    let mut dst_ports_for_target = Vec::new();

    for dst_spec in &rule.dst {
        let Ok((dst_alias, ports)) = parse_dst_spec(dst_spec) else {
            tracing::warn!(dst = %dst_spec, "skipping malformed ACL dst entry");
            continue;
        };
        let resolved = resolve_alias(&dst_alias, ctx);
        let target_is_dst = resolved.wildcard || resolved.node_ids.contains(&target.id);

        if target_is_src {
            collect_other_node_ids(
                allowed_peers,
                target.id,
                resolved.wildcard,
                &resolved.node_ids,
                ctx.all_nodes,
            );
        }

        if target_is_dst {
            collect_other_node_ids(
                allowed_peers,
                target.id,
                src.wildcard,
                &src.node_ids,
                ctx.all_nodes,
            );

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

    if dst_ports_for_target.is_empty() {
        None
    } else {
        Some(FilterRule {
            src_ips,
            dst_ports: dst_ports_for_target,
            ip_proto,
        })
    }
}

pub(super) fn compile_grant_rule(
    grant: &GrantRule,
    ctx: &EvalContext<'_>,
    target: &Node,
    allowed_peers: &mut HashSet<i64>,
) -> Option<FilterRule> {
    let src = resolve_alias_list(&grant.src, ctx);
    let src_includes_target = src.wildcard || src.node_ids.contains(&target.id);
    let mut dst_matches_target = false;
    let mut dst_ports = Vec::new();
    for d in &grant.dst {
        let r = resolve_alias(d, ctx);
        if r.wildcard || r.node_ids.contains(&target.id) {
            dst_matches_target = true;
        }
        if src_includes_target {
            allowed_peers.extend(r.node_ids.iter().copied());
        }
    }
    if !dst_matches_target {
        return None;
    }
    allowed_peers.extend(src.node_ids.iter().copied());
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
    Some(FilterRule {
        src_ips: if src.wildcard {
            vec!["*".to_string()]
        } else {
            src.ips
        },
        dst_ports,
        ip_proto: Vec::new(),
    })
}

pub(super) struct ResolvedAlias {
    pub(super) wildcard: bool,
    pub(super) ips: Vec<String>,
    pub(super) node_ids: HashSet<i64>,
}

pub(super) fn resolve_alias_list(aliases: &[String], ctx: &EvalContext<'_>) -> ResolvedAlias {
    let mut out = ResolvedAlias {
        wildcard: false,
        ips: Vec::new(),
        node_ids: HashSet::new(),
    };
    for alias in aliases {
        let sub = resolve_alias(alias, ctx);
        out.wildcard |= sub.wildcard;
        for ip in sub.ips {
            if !out.ips.contains(&ip) {
                out.ips.push(ip);
            }
        }
        out.node_ids.extend(sub.node_ids);
    }
    out
}

pub(super) fn resolve_alias(alias: &str, ctx: &EvalContext<'_>) -> ResolvedAlias {
    let policy = ctx.policy;
    let all_nodes = ctx.all_nodes;
    let users = ctx.users;
    let token = alias.trim();
    if token == "*" || token.eq_ignore_ascii_case("autogroup:internet") {
        return ResolvedAlias {
            wildcard: true,
            ips: vec!["*".to_string()],
            node_ids: all_nodes.iter().map(|n| n.id).collect(),
        };
    }

    if let Some(members) = policy.groups.get(token) {
        return resolve_alias_list(members, ctx);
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

pub(super) fn parse_dst_spec(spec: &str) -> Result<(String, Vec<PortRange>)> {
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
