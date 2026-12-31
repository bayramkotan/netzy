//! Shared gateways (VRRP) and BGP of Juniper, Nokia and MikroTik: from their text and into it.
use crate::bgp::{Bgp, Peer};
use crate::gate::Group;
use crate::ios::Reply;
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;

type Row = (usize, &'static str, Vec<String>);
type Bad = Vec<(usize, String)>;

pub(crate) fn group(n: &mut Device, i: usize, id: u8) -> &mut Group {
    n.ifaces[i].gates.entry(id).or_insert(Group { ip: None, prio: None, preempt: None, hsrp: false })
}

/// The interface a session comes from, by its address.
fn at_address(n: &Device, ip: Ip) -> Option<String> {
    n.ifaces.iter().find(|f| f.ips.iter().any(|x| x.ip == ip)).map(|f| f.name.clone())
}
fn address_of(d: &Device, name: &str) -> Option<Ip> {
    d.ifaces.iter().find(|f| f.name == name)?.ips.first().map(|n| n.ip)
}

/// What a policy lets out: protocols, networks, and whether the own address is put in front.
#[derive(Default)]
struct Policy {
    from: Vec<&'static str>,
    nets: Vec<Net>,
    own: bool,
}

/// Reads the statements of Junos and SR Linux.
pub(crate) fn read(n: &mut Device, rows: &[Row], behind: &dyn Fn(&Device, &str) -> Option<usize>, bad: &mut Bad) {
    let net = |s: &String| Net::parse(s).unwrap_or(Net::new(Ip::UNSPECIFIED, 0));
    for (k, id, a) in rows.iter().filter(|r| r.1.starts_with("g-") && r.2.len() >= 4 && r.2[2].contains('/')) {
        let Some(i) = behind(n, &format!("{}.{}", a[0], a[1])) else { continue };
        let mine = net(&a[2]);
        let g = group(n, i, a[3].parse().unwrap_or(1));
        match *id {
            "g-ip" => {
                let ip = a[4].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
                if mine.contains(ip) {
                    g.ip = Some(ip);
                } else {
                    bad.push((*k, format!("{ip} is not in the network of {}", a[2])));
                }
            }
            "g-prio" => g.prio = a[4].parse().ok().filter(|p| *p != 100),
            "g-stay" => g.preempt = Some(false),
            _ => {}
        }
    }
    let srl = n.vendor == Vendor::Nokia;
    // Policies, by name.
    let mut policies: BTreeMap<&String, Policy> = BTreeMap::new();
    if srl {
        for (_, _, a) in rows.iter().filter(|r| r.1 == "y-accept") {
            let of = |id: &str| rows.iter().any(|r| r.1 == id && r.2[..2] == a[..2]);
            let p = policies.entry(&a[0]).or_default();
            for (id, w) in [("y-static", "static"), ("y-local", "direct"), ("y-ospf", "ospf")] {
                if of(id) {
                    p.from.push(w);
                }
            }
            for s in rows.iter().filter(|r| r.1 == "y-use" && r.2[..2] == a[..2]) {
                p.nets.extend(rows.iter().filter(|r| r.1 == "y-set" && r.2[0] == s.2[2]).map(|r| net(&r.2[1])));
            }
        }
    } else {
        for (_, id, a) in rows.iter().filter(|r| matches!(r.1, "p-accept" | "pt-accept" | "p-self" | "pt-self")) {
            let (head, n) = if id.starts_with("pt") { ("pt", 2) } else { ("p", 1) };
            let of = |w: &str| rows.iter().filter(|r| r.1 == format!("{head}-{w}") && r.2[..n] == a[..n]).collect::<Vec<_>>();
            let p = policies.entry(&a[0]).or_default();
            if id.ends_with("self") {
                p.own = true;
                continue;
            }
            let nets: Vec<Net> = of("filter").iter().map(|r| net(&r.2[n])).collect();
            if nets.is_empty() {
                p.from.extend(["static", "direct", "ospf"].into_iter().filter(|w| !of(w).is_empty()));
            }
            p.nets.extend(nets);
        }
    }
    let last = |id: &str| rows.iter().rev().find(|r| r.1 == id);
    let peers: Vec<&Row> = rows.iter().filter(|r| r.1 == "b-peer" || r.1.starts_with("bp-")).collect();
    let mine = last("b-as");
    if peers.is_empty() && mine.is_none() || last("b-stop").is_some() {
        return;
    }
    let Some(asn) = mine.and_then(|r| r.2.last()?.parse::<u32>().ok()) else {
        bad.push((peers[0].0, if srl { "BGP needs the number of its own network: autonomous-system" } else { "BGP needs the number of its own network: routing-options autonomous-system" }.into()));
        return;
    };
    if peers.is_empty() && !srl {
        return;
    }
    let mut b = Bgp { asn, id: last("b-rid").or(last("rid")).and_then(|r| r.2.last()?.parse().ok()), ..Default::default() };
    // Which group a neighbour is in: Junos writes it inside, SR Linux names it.
    let mut within: BTreeMap<Ip, String> = BTreeMap::new();
    let split = |a: &[String]| -> (Option<String>, Ip) {
        if srl { (None, a[1].parse().unwrap_or(Ip::UNSPECIFIED)) } else { (Some(a[0].clone()), a[1].parse().unwrap_or(Ip::UNSPECIFIED)) }
    };
    for (_, id, a) in &peers {
        let (g, ip) = split(a);
        within.extend(g.map(|g| (ip, g)));
        b.peers.entry(ip).or_default();
        if *id == "bp-group" {
            within.insert(ip, a[2].clone());
        }
    }
    let mut late: Bad = vec![];
    let mut out = |b: &mut Bgp, ip: Ip, k: usize, name: &String| {
        let Some(p) = policies.get(name) else {
            if !rows.iter().any(|r| (r.1.starts_with("y-") || r.1.starts_with('p')) && r.2.first() == Some(name)) {
                late.push((k, format!("policy {name} is not defined")));
            }
            return;
        };
        b.connected |= p.from.contains(&"direct");
        b.statics |= p.from.contains(&"static");
        b.ospf |= p.from.contains(&"ospf");
        let x = b.peers.get_mut(&ip).unwrap();
        x.next_self |= p.own;
        for n in &p.nets {
            if n.len == 0 {
                x.default = true;
            } else if !b.nets.contains(n) {
                b.nets.push(*n);
            }
        }
    };
    let all: Vec<Ip> = b.peers.keys().copied().collect();
    for ip in all {
        let group = within.get(&ip).cloned();
        let of = |id: &str| rows.iter().filter(|r| r.1 == id && split(&r.2).1 == ip).collect::<Vec<_>>();
        let ofg = |id: &str| rows.iter().filter(|r| r.1 == id && group.as_ref().is_some_and(|g| r.2[if srl { 1 } else { 0 }] == *g)).collect::<Vec<_>>();
        let inner = !ofg("bg-inner").is_empty();
        let number = of("bp-as").first().or(ofg("bg-as").first()).and_then(|r| r.2.last()?.parse().ok()).or(inner.then_some(asn));
        let Some(number) = number else {
            bad.push((of("b-peer").first().map(|r| r.0).unwrap_or(peers[0].0), format!("neighbor {ip} needs the number of its network: peer-as")));
            b.peers.remove(&ip);
            continue;
        };
        *b.peers.get_mut(&ip).unwrap() = Peer {
            asn: number,
            source: of("bp-from").first().and_then(|r| at_address(n, r.2[2].parse().ok()?)),
            hops: of("bp-hops").first().map(|r| r.2.get(2).and_then(|x| x.parse().ok()).unwrap_or(255)),
            next_self: !of("bp-self").is_empty(),
            off: !of("bp-off").is_empty(),
            desc: of("bp-desc").first().map(|r| crate::tree::unquote(&r.2[2])).unwrap_or_default(),
            weight: None,
            default: !of("bp-default").is_empty(),
            ..Default::default()
        };
        let own = of("bp-out");
        for r in if own.is_empty() { ofg("bg-out") } else { own } {
            out(&mut b, ip, r.0, r.2.last().unwrap());
        }
    }
    bad.extend(late);
    b.nets.sort();
    n.bgp = Some(b);
}

fn sorts(d: &Device, asn: u32) -> &'static str {
    if d.bgp.as_ref().is_some_and(|b| b.asn == asn) { "ibgp" } else { "ebgp" }
}

pub(crate) fn junos(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    for f in &d.ifaces {
        let u = unit(f);
        let (i, k) = u.rsplit_once('.').unwrap_or((&u, "0"));
        for (g, x) in &f.gates {
            let Some((ip, n)) = x.ip.and_then(|ip| Some((ip, f.ips.iter().find(|n| n.contains(ip))?))) else { continue };
            let head = format!("set interfaces {i} unit {k} family inet address {n} vrrp-group {g}");
            t.push(format!("{head} virtual-address {ip}"));
            t.extend(x.prio.map(|p| format!("{head} priority {p}")));
            if !x.preempts() {
                t.push(format!("{head} no-preempt"));
            }
            // Without this the shared address does not answer a ping.
            t.push(format!("{head} accept-data"));
        }
    }
    let Some(b) = &d.bgp else { return };
    let rid = format!("set routing-options router-id {}", b.id.unwrap_or(Ip::UNSPECIFIED));
    if b.id.is_some() && !t.iter().any(|l| l.starts_with("set routing-options router-id ")) {
        t.push(rid);
    }
    t.push(format!("set routing-options autonomous-system {}", b.asn));
    let p = "set policy-options policy-statement";
    let mut said = false;
    for (k, n) in b.nets.iter().enumerate() {
        t.push(format!("{p} bgp-out term net{} from route-filter {n} exact", k + 1));
        t.push(format!("{p} bgp-out term net{} then accept", k + 1));
        said = true;
    }
    for (on, w) in [(b.connected, "direct"), (b.statics, "static"), (b.ospf, "ospf")] {
        if on {
            t.push(format!("{p} bgp-out term {w} from protocol {w}"));
            t.push(format!("{p} bgp-out term {w} then accept"));
            said = true;
        }
    }
    if b.peers.values().any(|x| x.default) {
        t.push(format!("{p} bgp-default term 1 from route-filter 0.0.0.0/0 exact"));
        t.push(format!("{p} bgp-default term 1 then accept"));
    }
    if b.peers.values().any(|x| x.next_self) {
        t.push(format!("{p} bgp-self term 1 then next-hop self"));
    }
    for (ip, x) in &b.peers {
        let g = sorts(d, x.asn);
        let kind = format!("set protocols bgp group {g} type {}", if g == "ibgp" { "internal" } else { "external" });
        if !t.contains(&kind) {
            t.push(kind);
        }
        let head = format!("set protocols bgp group {g} neighbor {ip}");
        t.push(format!("{head} peer-as {}", x.asn));
        if !x.desc.is_empty() {
            t.push(format!("{head} description \"{}\"", x.desc.replace('"', "'")));
        }
        t.extend(x.hops.map(|h| format!("{head} multihop ttl {h}")));
        t.extend(x.source.as_ref().and_then(|s| address_of(d, s)).map(|a| format!("{head} local-address {a}")));
        if x.off {
            t.push(format!("{head} shutdown"));
        }
        for (on, w) in [(x.next_self, "bgp-self"), (x.default, "bgp-default"), (said, "bgp-out")] {
            if on {
                t.push(format!("{head} export {w}"));
            }
        }
    }
}

pub(crate) fn srl(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    for f in &d.ifaces {
        let u = unit(f);
        let (i, k) = u.rsplit_once('.').unwrap_or((&u, "0"));
        for (g, x) in &f.gates {
            let Some((ip, n)) = x.ip.and_then(|ip| Some((ip, f.ips.iter().find(|n| n.contains(ip))?))) else { continue };
            let head = format!("set / interface {i} subinterface {k} ipv4 address {n} vrrp vrrp-group {g}");
            t.push(format!("{head} virtual-address {ip}"));
            t.extend(x.prio.map(|p| format!("{head} priority {p}")));
            if !x.preempts() {
                t.push(format!("{head} preempt false"));
            }
        }
    }
    let Some(b) = &d.bgp else { return };
    let main = "set / network-instance default protocols bgp";
    t.push(format!("{main} admin-state enable"));
    t.push(format!("{main} autonomous-system {}", b.asn));
    t.extend(b.id.map(|i| format!("{main} router-id {i}")));
    t.push(format!("{main} afi-safi ipv4-unicast admin-state enable"));
    // Otherwise SR Linux takes nothing from other networks and tells them nothing.
    t.push(format!("{main} ebgp-default-policy import-reject-all false"));
    t.push(format!("{main} ebgp-default-policy export-reject-all false"));
    let y = "set / routing-policy policy bgp-out";
    let said = !b.nets.is_empty() || b.connected || b.statics || b.ospf;
    if said {
        t.push(format!("{y} default-action policy-result accept"));
        for n in &b.nets {
            t.push(format!("set / routing-policy prefix-set bgp-nets prefix {n} mask-length-range exact"));
        }
        if !b.nets.is_empty() {
            t.push(format!("{y} statement 10 match prefix-set bgp-nets"));
            t.push(format!("{y} statement 10 action policy-result accept"));
        }
        for (on, k, w) in [(b.connected, 20, "local"), (b.statics, 30, "static"), (b.ospf, 40, "ospfv2")] {
            if on {
                t.push(format!("{y} statement {k} match protocol {w}"));
                t.push(format!("{y} statement {k} action policy-result accept"));
            }
        }
    }
    for (ip, x) in &b.peers {
        let g = sorts(d, x.asn);
        let has = format!("{main} group {g}");
        if !t.contains(&has) {
            t.push(has);
        }
        let head = format!("{main} neighbor {ip}");
        t.push(format!("{head} peer-group {g}"));
        t.push(format!("{head} peer-as {}", x.asn));
        if !x.desc.is_empty() {
            t.push(format!("{head} description \"{}\"", x.desc.replace('"', "'")));
        }
        if x.off {
            t.push(format!("{head} admin-state disable"));
        }
        if let Some(h) = x.hops {
            t.push(format!("{head} multihop admin-state enable"));
            t.push(format!("{head} multihop maximum-hops {h}"));
        }
        t.extend(x.source.as_ref().and_then(|s| address_of(d, s)).map(|a| format!("{head} transport local-address {a}")));
        if x.next_self {
            t.push(format!("{head} next-hop-self true"));
        }
        if x.default {
            t.push(format!("{head} send-default-route ipv4-unicast true"));
        }
        if said {
            t.push(format!("{head} export-policy bgp-out"));
        }
    }
}

pub(crate) fn ros(d: &Device, t: &mut Vec<String>, notes: &mut Vec<String>) {
    let mut n = 0;
    for f in &d.ifaces {
        for (g, x) in f.gates.iter().filter(|x| x.1.ip.is_some()) {
            n += 1;
            t.push(format!("/interface vrrp add name=vrrp{n} interface={} vrid={g}{}{}", f.name, x.prio.map(|p| format!(" priority={p}")).unwrap_or_default(), if x.preempts() { "" } else { " preemption-mode=no" }));
            t.push(format!("/ip address add address={}/32 interface=vrrp{n}", x.ip.unwrap()));
        }
    }
    let Some(b) = &d.bgp else { return };
    if b.peers.is_empty() {
        notes.push("BGP without a neighbour was left out: RouterOS writes the number of its own network at the neighbours".into());
        return;
    }
    t.extend(b.nets.iter().map(|n| format!("/ip firewall address-list add list=bgp-networks address={n}")));
    let share: Vec<&str> = [(b.connected, "connected"), (b.statics, "static"), (b.ospf, "ospf")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
    for (k, (ip, x)) in b.peers.iter().enumerate() {
        let mut l = format!("/routing bgp connection add name=peer{} remote.address={ip} remote.as={} as={} local.role={}", k + 1, x.asn, b.asn, sorts(d, x.asn));
        let mut p = |k: &str, v: String| l += &format!(" {k}={v}");
        b.id.into_iter().for_each(|i| p("router-id", i.to_string()));
        if let Some(a) = x.source.as_ref().and_then(|s| address_of(d, s)) {
            p("local.address", a.to_string());
        }
        if x.hops.is_some() {
            p("multihop", "yes".into());
        }
        if !b.nets.is_empty() {
            p("output.network", "bgp-networks".into());
        }
        if !share.is_empty() {
            p("output.redistribute", share.join(","));
        }
        if x.default {
            p("output.default-originate", "always".into());
        }
        if x.next_self {
            p("nexthop-choice", "force-self".into());
        }
        if !x.desc.is_empty() {
            p("comment", format!("\"{}\"", x.desc.replace('"', "'")));
        }
        if x.off {
            p("disabled", "yes".into());
        }
        t.push(l);
    }
}

impl Lab {
    /// What these three show of both.
    pub(crate) fn peers_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let mut t: Vec<String> = vec![];
        let st = self.bgp();
        let none = vec![];
        let paths = st.paths.get(&d).unwrap_or(&none);
        let talks: Vec<crate::bgp::Talk> = st.talks.get(&d).cloned().unwrap_or_default();
        let count = |x: &crate::bgp::Talk, best: bool| paths.iter().filter(|p| p.from.is_some_and(|f| f.0 == x.peer) && (!best || p.best)).count();
        let s = self.now.saturating_sub(dev.booted) / 1_000_000;
        let clock = format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
        if id.starts_with("pv-") {
            let gates = self.gates();
            let mine: Vec<_> = gates.iter().filter(|x| x.0 .0 == d).collect();
            if mine.is_empty() {
                return Reply { out: "VRRP is not running".into(), ..Default::default() };
            }
            t.push(format!("{:<14}{:<12}{:<8}{:<11}{:<10}{:<9}{:<5}{}", "Interface", "State", "Group", "VR state", "VR Mode", "Timer", "Type", "Address"));
            for ((_, i, n), x) in mine {
                let up = self.up(d, *i);
                let name = if dev.ifaces[*i].name.contains('.') { dev.ifaces[*i].name.clone() } else { format!("{}.0", dev.ifaces[*i].name) };
                let me = dev.ifaces[*i].ips.iter().find(|a| a.contains(x.ip)).map(|a| a.ip.to_string()).unwrap_or_default();
                t.push(format!("{name:<14}{:<12}{n:<8}{:<11}{:<10}{:<9}{:<5}{me}", if up { "up" } else { "down" }, if !up { "init" } else if x.active { "master" } else { "backup" }, "Active", "A  0.500", "lcl"));
                t.push(format!("{:<64}{:<5}{}", "", "vip", x.ip));
                t.extend(x.problem.iter().map(|p| format!("% netzy: {name}: {p}")));
            }
            return Reply { out: t.join("\n"), ..Default::default() };
        }
        let Some(b) = &dev.bgp else { return Reply { out: "BGP is not running".into(), ..Default::default() } };
        if dev.vendor == Vendor::Juniper {
            let up = talks.iter().filter(|x| x.why.is_none()).count();
            let learned = paths.iter().filter(|p| p.from.is_some()).count();
            t.push(format!("Groups: {} Peers: {} Down peers: {}\nTable          Tot Paths  Act Paths Suppressed    History Damp State    Pending\ninet.0       {learned:>11}{:>11}          0          0          0          0", talks.iter().map(|x| x.external).collect::<std::collections::BTreeSet<_>>().len(), talks.len(), talks.len() - up, paths.iter().filter(|p| p.from.is_some() && p.best).count()));
            t.push(format!("{:<22}{:>10}{:>11}{:>11}{:>8}{:>8}{:>12} {}", "Peer", "AS", "InPkt", "OutPkt", "OutQ", "Flaps", "Last Up/Dwn", "State|#Active/Received/Accepted/Damped..."));
            for x in &talks {
                let m = if x.why.is_none() { s / 60 + 4 } else { 0 };
                t.push(format!("{:<22}{:>10}{m:>11}{m:>11}{:>8}{:>8}{clock:>12} {}", x.peer.to_string(), x.asn, 0, 0, if x.why.is_none() { "Establ" } else if x.dev.is_none() { "Connect" } else { "Active" }));
                if x.why.is_none() {
                    t.push(format!("  inet.0: {}/{}/{}/0", count(x, true), count(x, false), count(x, false)));
                }
            }
        } else {
            let line = "-".repeat(110);
            t.push(format!("{line}\nBGP neighbor summary for network-instance \"default\"\n{line}\n{:<18}{:<12}{:<12}{:<14}{:<14}{}", "Peer", "Group", "Peer-AS", "State", "Uptime", "[Rx/Active/Tx]"));
            let out = paths.iter().filter(|p| p.best).count();
            for x in &talks {
                t.push(format!("{:<18}{:<12}{:<12}{:<14}{:<14}{}", x.peer.to_string(), sorts(dev, x.asn), x.asn, if x.why.is_none() { "established" } else { "active" }, if x.why.is_none() { &clock } else { "-" }, if x.why.is_none() { format!("[{}/{}/{out}]", count(x, false), count(x, true)) } else { String::new() }));
            }
            t.push(format!("{line}\nSummary:\n{} configured neighbors, {} configured sessions are established", talks.len(), talks.iter().filter(|x| x.why.is_none()).count()));
        }
        t.extend(self.bgp_hints(&st, d));
        t.extend(b.nets.iter().filter(|n| !paths.iter().any(|p| p.from.is_none() && p.net == **n)).map(|n| format!("% netzy: {n} is not announced: exactly this network is not in the routing table")));
        Reply { out: t.join("\n"), ..Default::default() }
    }
}
