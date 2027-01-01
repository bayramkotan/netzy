//! MikroTik RouterOS 7: menus with items. Every change works at once and is kept.
//! The device keeps its items as text, in the form `/export` writes, and is worked out anew from it.
use crate::ios::{Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::proto::{area_text, ospf_cost, passive, stp_cost, Role};
use crate::sim::*;
use crate::tree::unquote;
use std::collections::BTreeMap;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}

/// A menu: its place, its properties, and whether it holds items (or is one item itself).
struct Menu {
    path: &'static str,
    keys: &'static str,
    list: bool,
}
const fn m(path: &'static str, keys: &'static str, list: bool) -> Menu {
    Menu { path, keys, list }
}
static MENUS: &[Menu] = &[
    m("system identity", "name", false),
    m("system note", "show-at-login note", false),
    m("interface ethernet", "name disabled comment", true),
    m("interface bonding", "name slaves mode transmit-hash-policy lacp-rate comment disabled", true),
    m("interface bridge", "name protocol-mode priority vlan-filtering disabled comment", true),
    m("interface bridge port", "bridge interface pvid edge path-cost priority frame-types comment disabled", true),
    m("interface bridge vlan", "bridge tagged untagged vlan-ids comment disabled", true),
    m("interface vlan", "interface name vlan-id comment disabled", true),
    m("interface vrrp", "name interface vrid priority preemption-mode version comment disabled", true),
    m("interface gre", "name local-address remote-address ipsec-secret allow-fast-path keepalive mtu comment disabled", true),
    m("ip ipsec profile", "name dh-group enc-algorithm hash-algorithm", false),
    m("ip ipsec proposal", "name auth-algorithms enc-algorithms pfs-group", false),
    m("ip address", "address interface network comment disabled", true),
    m("ip route", "dst-address gateway distance blackhole comment disabled", true),
    m("ipv6 address", "address interface advertise comment disabled", true),
    m("ipv6 route", "dst-address gateway distance blackhole comment disabled", true),
    m("ip firewall filter", "chain in-interface out-interface src-address dst-address protocol src-port dst-port action log log-prefix comment disabled", true),
    m("ipv6 firewall filter", "chain in-interface out-interface src-address dst-address protocol src-port dst-port action comment disabled", true),
    m("ip pool", "name ranges comment", true),
    m("ip dhcp-server", "name interface relay address-pool lease-time comment disabled", true),
    m("ip dhcp-server network", "address gateway dns-server netmask domain comment", true),
    m("ip dhcp-relay", "name interface dhcp-server local-address comment disabled", true),
    m("ip firewall nat", "chain in-interface out-interface src-address dst-address protocol src-port dst-port action to-addresses to-ports comment disabled", true),
    m("ip firewall address-list", "list address comment disabled", true),
    m("routing filter rule", "chain rule comment disabled", true),
    m("routing bgp connection", "name remote.address remote.as as router-id local.role local.address multihop output.network output.redistribute output.default-originate nexthop-choice input.filter output.filter-chain tcp-md5-key hold-time keepalive-time comment disabled", true),
    m("routing ospf instance", "name version router-id originate-default redistribute comment disabled", true),
    m("routing rip instance", "name afi originate-default redistribute route-timeout update-interval comment disabled", true),
    m("routing rip interface-template", "instance interfaces mode comment disabled", true),
    m("routing isis instance", "name afi areas system-id metric-type l1.originate-default l1.redistribute l2.originate-default l2.redistribute comment disabled", true),
    m("routing isis interface-template", "instance interfaces levels passive ptp bcast.l1.metric bcast.l2.metric ptp.l1.metric ptp.l2.metric comment disabled", true),
    m("routing ospf area", "name area-id instance type comment disabled", true),
    m("routing ospf interface-template", "area interfaces networks cost priority passive type comment disabled", true),
];
/// Menus that only show something.
static VIEWS: &[&str] = &["interface", "interface bridge host", "ip arp", "log", "ip dhcp-server lease", "ip firewall connection", "ip neighbor", "ip ipsec active-peers", "ip ipsec installed-sa", "ipv6 neighbor", "routing bgp session", "routing ospf neighbor", "routing ospf interface", "routing rip neighbor", "routing isis neighbor", "system resource"];
const LATER: &str = "caps-man certificate console disk dude file mpls partitions port ppp queue radius snmp special-login tool user zerotier wifi container ipv6/firewall/nat ipv6/firewall/mangle ipv6/firewall/address-list ipv6/nd ipv6/dhcp-server ipv6/dhcp-client ipv6/pool ipv6/settings \
    ip/firewall/mangle ip/firewall/raw ip/dhcp-client ip/dns ip/service ip/settings ip/ssh interface/list interface/wireguard interface/eoip system/ntp system/clock system/package system/scheduler system/script system/user system/logging system/routerboard";

#[derive(Clone, PartialEq, Debug)]
struct Item {
    path: &'static str,
    kv: Vec<(String, String)>,
}
impl Item {
    fn get(&self, k: &str) -> &str {
        self.kv.iter().find(|x| x.0 == k).map(|x| x.1.as_str()).unwrap_or("")
    }
    fn yes(&self, k: &str) -> bool {
        self.get(k) == "yes"
    }
    fn set(&mut self, k: &str, v: &str) {
        // What is so anyway is not written down.
        let usual = matches!((k, v), ("originate-default" | "l1.originate-default" | "l2.originate-default", "never") | ("l1.redistribute" | "l2.redistribute", "") | ("ptp", "no") | ("note", "") | ("show-at-login", "no") | ("redistribute" | "tagged" | "untagged", "") | ("edge" | "vlan-filtering" | "blackhole" | "passive", "no") | ("pvid", "1") | ("frame-types", "admit-all") | ("comment", "") | ("edge", "auto") | ("multihop", "no") | ("preemption-mode", "yes") | ("output.default-originate", "never") | ("nexthop-choice", "default") | ("output.redistribute" | "output.network", ""))
            || self.path == "interface vrrp" && (k, v) == ("priority", "100")
            || (k, v) == ("disabled", "no") && !self.path.starts_with("ip dhcp-")
            || self.path == "ip route" && (k, v) == ("distance", "1")
            || self.path == "interface bridge" && matches!((k, v), ("protocol-mode", "rstp") | ("priority", "0x8000"));
        match self.kv.iter_mut().find(|x| x.0 == k) {
            Some(x) if !usual => x.1 = v.into(),
            Some(_) => self.kv.retain(|x| x.0 != k),
            None if !usual => self.kv.push((k.into(), v.into())),
            None => {}
        }
    }
    fn line(&self) -> String {
        let one = MENUS.iter().any(|m| m.path == self.path && !m.list);
        let mut t = format!("/{}{}", self.path, if one || self.path == "interface ethernet" { " set" } else { " add" });
        if self.path == "interface ethernet" {
            t += &format!(" [ find default-name={} ]", self.get("default-name"));
        }
        if self.path.starts_with("ip ipsec") {
            t += " [ find default=yes ]";
        }
        for (k, v) in self.kv.iter().filter(|x| x.0 != "default-name") {
            if matches!(k.as_str(), "passive" | "blackhole" | "ptp") {
                t += &format!(" {k}");
            } else {
                t += &format!(" {k}={}", quote(v));
            }
        }
        t
    }
}

fn quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:,%*".contains(c)) {
        return s.into();
    }
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('\n', "\\n"))
}

/// Words of a command: quotes and `[ find ... ]` hold together.
fn split(line: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = vec![];
    let (mut inside, mut quoted, mut depth, mut skip) = (false, false, 0, false);
    for (at, c) in line.char_indices() {
        let sep = c.is_whitespace() && !quoted && depth == 0;
        if sep {
            inside = false;
            continue;
        }
        if !inside {
            out.push((at, String::new()));
            inside = true;
        }
        out.last_mut().unwrap().1.push(c);
        if skip {
            skip = false;
            continue;
        }
        match c {
            '\\' => skip = true,
            '"' => quoted = !quoted,
            '[' if !quoted => depth += 1,
            ']' if !quoted && depth > 0 => depth -= 1,
            _ => {}
        }
    }
    out
}

fn paths() -> impl Iterator<Item = &'static str> {
    MENUS.iter().map(|m| m.path).chain(VIEWS.iter().copied())
}

enum What {
    /// Only a place.
    Go(String),
    Do(String, String, Vec<(usize, String)>),
    Wrong(usize, String),
    Later,
}

const VERBS: &[&str] = &["add", "set", "remove", "print", "enable", "disable", "export", "find", "comment", "reboot", "reset-configuration", "reset-counters", "monitor"];

/// Where a command goes and what it does there. `here`: the menu one stands in.
fn aim(line: &str, here: &str) -> What {
    let top = line.starts_with('/');
    let mut words: Vec<(usize, String)> = vec![];
    // /ip/address/print is the same as /ip address print
    let mut head = true;
    for (at, w) in split(line) {
        if head && !w.contains(['=', '[', '"']) && w.contains('/') && !w.starts_with(|c: char| c.is_ascii_digit()) {
            let mut k = at;
            for x in w.split('/') {
                if !x.is_empty() {
                    words.push((k, x.into()));
                }
                k += x.len() + 1;
            }
        } else {
            words.push((at, w));
        }
        head &= !words.last().is_some_and(|x| VERBS.contains(&x.1.as_str()));
    }
    let mut at: Vec<String> = if top { vec![] } else { here.split_whitespace().map(String::from).collect() };
    let mut i = 0;
    while i < words.len() {
        let w = words[i].1.to_lowercase();
        if w == ".." {
            at.pop();
            i += 1;
            continue;
        }
        let depth = at.len();
        let mut next: Vec<&str> = paths().map(|p| p.split(' ').collect::<Vec<_>>()).filter(|p| p.len() > depth && p[..depth].iter().zip(&at).all(|(a, b)| a == b)).map(|p| p[depth]).collect();
        next.sort();
        next.dedup();
        let hit: Vec<&str> = next.iter().copied().filter(|n| n.starts_with(&w)).collect();
        let exact = next.contains(&w.as_str());
        let verb: Vec<&str> = VERBS.iter().copied().filter(|v| v.starts_with(&w)).collect();
        if exact || hit.len() == 1 && !VERBS.contains(&w.as_str()) {
            at.push(if exact { w } else { hit[0].into() });
            i += 1;
            continue;
        }
        let path = at.join(" ");
        if VERBS.contains(&w.as_str()) || verb.len() == 1 && hit.is_empty() {
            let v = if VERBS.contains(&w.as_str()) { w } else { verb[0].into() };
            return What::Do(path, v, words[i + 1..].to_vec());
        }
        let full = if at.is_empty() { w.clone() } else { format!("{}/{w}", at.join("/")) };
        if LATER.split_whitespace().any(|l| l == full || l == w && at.is_empty()) {
            return What::Later;
        }
        // Properties without a verb: "/system identity name=X" is no command.
        return What::Wrong(words[i].0, words[i].1.clone());
    }
    What::Go(at.join(" "))
}

/// Reads one line of the text a device keeps.
fn item(line: &str) -> Option<Item> {
    let What::Do(path, verb, args) = aim(line, "") else { return None };
    let menu = MENUS.iter().find(|m| m.path == path)?;
    if !matches!(verb.as_str(), "add" | "set") {
        return None;
    }
    let mut x = Item { path: menu.path, kv: vec![] };
    for (_, w) in args {
        if w.starts_with('[') && menu.path.starts_with("ip ipsec") {
            // The one item that is always there.
        } else if let Some(f) = w.strip_prefix('[') {
            let n = f.trim_end_matches(']').split_whitespace().find_map(|p| p.strip_prefix("default-name="))?;
            x.kv.push(("default-name".into(), n.trim_matches('"').into()));
        } else if let Some((k, v)) = w.split_once('=') {
            x.set(k, &unquote(v));
        } else {
            x.set(&w, "yes");
        }
    }
    Some(x)
}

fn items(text: &[String]) -> Vec<Item> {
    text.iter().filter_map(|l| item(l)).collect()
}

/// The text without what is usual, each item in the order of the menus.
pub(crate) fn tidy(text: &[String]) -> Vec<String> {
    let mut all = items(text);
    // "/interface bridge set bridge1 vlan-filtering=yes" is a change of an item that is already there.
    for l in text {
        if let What::Do(p, v, a) = aim(l, "") {
            if v == "set" && a.first().is_some_and(|x| !x.1.contains(['=', '['])) && p == "interface bridge" {
                all.retain(|x| x.path != "interface bridge" || !x.get("name").is_empty());
                if let Some(b) = all.iter_mut().find(|x| x.path == "interface bridge" && x.get("name") == a[0].1) {
                    a[1..].iter().filter_map(|x| x.1.split_once('=')).for_each(|(k, v)| b.set(k, &unquote(v)));
                }
            }
        }
    }
    let rank = |x: &Item| MENUS.iter().position(|m| m.path == x.path);
    all.sort_by_key(rank);
    for x in all.iter_mut() {
        let keys: Vec<&str> = MENUS.iter().find(|m| m.path == x.path).map(|m| m.keys.split(' ').collect()).unwrap_or_default();
        x.kv.sort_by_key(|k| keys.iter().position(|y| *y == k.0));
    }
    all.iter().filter(|x| !x.kv.is_empty() && (x.path != "interface ethernet" || x.kv.len() > 1)).map(Item::line).collect()
}

fn ros_proto(s: &str) -> Option<crate::acl::Proto> {
    crate::acl::Proto::read(if s == "ipsec-esp" { "esp" } else { s })
}

fn list_get(list: &[Item], path: &str, k: &str) -> String {
    list.iter().rev().filter(|x| x.path == path).map(|x| x.get(k)).find(|v| !v.is_empty()).unwrap_or("").to_string()
}

type Bad = Vec<(usize, String)>;

pub(crate) fn settle(d: &Device, text: &[String]) -> (Device, Bad) {
    let mut n = d.bare();
    let mut bad: Bad = vec![];
    let list: Vec<Item> = text.iter().map(|l| item(l).unwrap_or(Item { path: "", kv: vec![] })).collect();
    let of = |p: &'static str| list.iter().enumerate().filter(move |(_, x)| x.path == p && !x.yes("disabled"));
    let all = |p: &'static str| list.iter().enumerate().filter(move |(_, x)| x.path == p);
    for (_, x) in all("system identity") {
        n.hostname = x.get("name").into();
    }
    for (_, x) in all("system note").filter(|x| x.1.get("show-at-login") != "no") {
        n.banner = x.get("note").into();
    }
    for (k, x) in all("interface ethernet") {
        let Some(i) = n.ifaces.iter().position(|f| f.name == x.get("default-name")) else {
            bad.push((k, format!("there is no port {}", x.get("default-name"))));
            continue;
        };
        n.ifaces[i].shutdown = x.yes("disabled");
        n.ifaces[i].desc = x.get("comment").into();
        if !x.get("name").is_empty() {
            n.ifaces[i].name = x.get("name").into();
        }
    }
    // ---- cables as one ----
    for (k, x) in all("interface bonding") {
        use crate::lag::Bond;
        let name = x.get("name");
        let mut m = name.trim_start_matches(|c: char| !c.is_ascii_digit()).parse::<u16>().ok().filter(|m| (1..=128).contains(m)).unwrap_or(1);
        while n.lag(m).is_some() {
            m += 1;
        }
        let how = if x.get("mode") == "802.3ad" { Bond::Active } else { Bond::On };
        let mut f = n.blank(name.into(), PortKind::Lag(m));
        f.mac = Mac(f.mac.0 + 0x80 + m as u64);
        (f.desc, f.shutdown, f.bundle, f.mode) = (x.get("comment").into(), x.yes("disabled"), Some((m, how)), Mode::Routed);
        n.ifaces.push(f);
        for s in x.get("slaves").split(',').filter(|s| !s.is_empty()) {
            match n.iface(s).filter(|i| *i < n.ports) {
                Some(i) if n.ifaces[i].bundle.is_none() => n.ifaces[i].bundle = Some((m, how)),
                Some(_) => bad.push((k, format!("{s} is in another bundle already"))),
                None => bad.push((k, format!("there is no port {s}"))),
            }
        }
    }
    // ---- bridges ----
    let ports: Vec<(usize, &Item)> = of("interface bridge port").collect();
    let mut main: Option<&Item> = None;
    for (k, x) in all("interface bridge") {
        let name = x.get("name");
        if !ports.iter().any(|p| p.1.get("bridge") == name) {
            // A bridge without ports is what others call a loopback.
            let mut f = n.blank(name.into(), PortKind::Loopback);
            (f.desc, f.shutdown) = (x.get("comment").into(), x.yes("disabled"));
            n.ifaces.push(f);
        } else if !n.kind.switches() {
            bad.push((k, format!("{name}: netzy's router does not switch between its ports; take a layer 3 switch")));
        } else if main.is_some() {
            bad.push((k, format!("{name}: one bridge with ports is simulated")));
        } else {
            main = Some(x);
        }
    }
    let bridge = main.map(|x| x.get("name").to_string()).unwrap_or_default();
    let filter = main.is_some_and(|x| x.yes("vlan-filtering"));
    let vlans: Vec<(usize, &Item)> = of("interface bridge vlan").filter(|x| x.1.get("bridge") == bridge).collect();
    let ids = |x: &Item| Vlans::parse(x.get("vlan-ids")).unwrap_or(Vlans::none());
    let named = |x: &Item, k: &str, p: &str| x.get(k).split(',').any(|y| y == p);
    let tagged_on: Vec<u16> = of("interface vlan").filter(|x| x.1.get("interface") == bridge).filter_map(|x| x.1.get("vlan-id").parse().ok()).collect();
    if let Some(b) = main {
        n.stp.mode = match b.get("protocol-mode") {
            "mstp" => "mstp",
            "stp" => "stp",
            _ => "rstp",
        };
        n.stp.off = if b.get("protocol-mode") == "none" { Vlans::all() } else { Vlans::none() };
        let p = b.get("priority");
        let p = p.strip_prefix("0x").map(|h| u32::from_str_radix(h, 16).ok()).unwrap_or(p.parse().ok());
        if let Some(p) = p {
            n.stp.prio.insert(0, p.min(61440) as u16);
        }
        for (_, x) in &vlans {
            ids(x).iter().for_each(|v| {
                let c = x.get("comment").replace(' ', "-");
                n.vlans.insert(v, if c.is_empty() || v == 1 { vlan_name(v) } else { c });
            });
        }
        tagged_on.iter().for_each(|v| {
            n.vlans.entry(*v).or_insert(vlan_name(*v));
        });
    }
    for (k, x) in ports.iter().filter(|x| !bridge.is_empty() && x.1.get("bridge") == bridge) {
        let name = x.get("interface");
        let Some(i) = n.iface(name).filter(|i| *i < n.ports || matches!(n.ifaces[*i].kind, PortKind::Lag(_))) else {
            bad.push((*k, format!("there is no port {name}")));
            continue;
        };
        let pvid: u16 = x.get("pvid").parse().unwrap_or(1);
        let mut tags = Vlans::none();
        vlans.iter().filter(|v| named(v.1, "tagged", name)).for_each(|v| ids(v.1).iter().for_each(|v| tags.set(v, true)));
        let f = &mut n.ifaces[i];
        f.edge = x.yes("edge");
        f.stp_cost = x.get("path-cost").parse().ok();
        let p = x.get("priority");
        f.stp_prio = p.strip_prefix("0x").map(|h| u16::from_str_radix(h, 16).ok()).unwrap_or(p.parse().ok());
        if !filter {
            // Every frame passes, with its tag or without.
            f.mode = if tagged_on.is_empty() { Mode::Access } else { Mode::Trunk };
        } else if tags != Vlans::none() {
            f.mode = Mode::Trunk;
            f.native = pvid;
            f.allowed = tags;
            f.allowed.set(pvid, x.get("frame-types") != "admit-only-vlan-tagged");
        } else {
            f.mode = Mode::Access;
            f.access = pvid;
        }
        if filter {
            n.vlans.entry(pvid).or_insert(vlan_name(pvid));
        }
    }
    for (k, x) in all("interface vlan") {
        let (name, on) = (x.get("name"), x.get("interface"));
        let Some(id) = x.get("vlan-id").parse::<u16>().ok() else {
            bad.push((k, format!("{name}: vlan-id is missing")));
            continue;
        };
        let mut f = if on == bridge && !bridge.is_empty() {
            if filter && !vlans.iter().any(|v| ids(v.1).has(id) && named(v.1, "tagged", &bridge)) {
                bad.push((k, format!("{name} gets nothing: {bridge} itself is not tagged in VLAN {id}")));
                continue;
            }
            n.blank(name.into(), PortKind::Svi(id))
        } else if let Some(p) = n.iface(on).filter(|i| *i < n.ports) {
            let mut f = n.blank(name.into(), PortKind::Sub { parent: p });
            f.mac = n.ifaces[p].mac;
            f.tag = Some((id, false));
            f
        } else {
            bad.push((k, format!("{name}: there is no interface {on}")));
            continue;
        };
        (f.desc, f.shutdown) = (x.get("comment").into(), x.yes("disabled"));
        n.ifaces.push(f);
    }
    // ---- tunnels ----
    let gre: Vec<(usize, BTreeMap<String, String>)> = all("interface gre").map(|(k, x)| (k, x.kv.iter().cloned().collect())).collect();
    let (profile, proposal) = (|k: &str| list_get(&list, "ip ipsec profile", k), |k: &str| list_get(&list, "ip ipsec proposal", k));
    crate::tunnel::ros_read(&mut n, &gre, &profile, &proposal, &mut bad);
    // ---- addresses and routes ----
    // The shared address of a VRRP interface belongs to the group and not to this device alone.
    let shared: Vec<(usize, &Item)> = of("interface vrrp").collect();
    for (k, x) in of("ip address") {
        let on = x.get("interface");
        if shared.iter().any(|s| s.1.get("name") == on) {
            continue;
        }
        let Some(a) = Net::parse(x.get("address")) else {
            bad.push((k, format!("{} is not an address", x.get("address"))));
            continue;
        };
        if on == bridge && !bridge.is_empty() && n.iface(on).is_none() {
            // The bridge itself is a member of VLAN 1.
            let f = n.blank(bridge.clone(), PortKind::Svi(1));
            n.ifaces.push(f);
        }
        let Some(i) = n.iface(on) else {
            bad.push((k, format!("{a}: there is no interface {on}")));
            continue;
        };
        if n.is_switchport(i) {
            bad.push((k, format!("{a}: {on} belongs to a bridge; the address goes to the bridge or to a VLAN on it")));
        } else if !usable(a.ip) || !a.is_host() {
            bad.push((k, format!("{a} is not an address a device can have")));
        } else if n.ifaces.iter().any(|f| f.ips.iter().any(|y| y.ip == a.ip)) {
            bad.push((k, "failure: already have such address".into()));
        } else {
            n.ifaces[i].ips.push(a);
        }
    }
    for (k, x) in shared {
        let on = x.get("interface");
        let Some(i) = n.iface(on).filter(|i| !n.is_switchport(*i)) else {
            bad.push((k, format!("{}: there is no interface {on} with addresses", x.get("name"))));
            continue;
        };
        let ip = of("ip address").find(|a| a.1.get("interface") == x.get("name")).and_then(|a| Net::parse(a.1.get("address"))).map(|n| n.ip);
        let inside = ip.is_some_and(|ip| n.ifaces[i].ips.iter().any(|n| n.contains(ip)));
        let g = crate::peers::group(&mut n, i, x.get("vrid").parse().unwrap_or(1));
        g.ip = ip.filter(|_| inside);
        g.prio = x.get("priority").parse().ok().filter(|p| *p != 100);
        g.preempt = (x.get("preemption-mode") == "no").then_some(false);
        if let Some(ip) = ip.filter(|_| !inside) {
            bad.push((k, format!("{ip} is not in the network of {on}")));
        }
    }
    let peers: Vec<(usize, &Item)> = all("routing bgp connection").collect();
    if let Some((_, first)) = peers.first().filter(|_| n.kind != Kind::Switch) {
        let mut b = crate::bgp::Bgp { asn: first.get("as").parse().unwrap_or(0), id: peers.iter().find_map(|x| x.1.get("router-id").parse().ok()), ..Default::default() };
        for (k, x) in &peers {
            let (Ok(ip), Ok(asn)) = (x.get("remote.address").split('/').next().unwrap_or("").parse::<Ip>(), x.get("remote.as").parse::<u32>()) else {
                bad.push((*k, format!("{}: remote.address and remote.as are missing", x.get("name"))));
                continue;
            };
            if x.get("as").parse() != Ok(b.asn) {
                bad.push((*k, format!("{}: netzy runs one BGP with one number, here {}", x.get("name"), b.asn)));
            }
            let source = x.get("local.address").parse::<Ip>().ok().and_then(|a| n.ifaces.iter().find(|f| f.ips.iter().any(|i| i.ip == a)).map(|f| f.name.clone()));
            b.peers.insert(ip, crate::bgp::Peer { asn, source, hops: x.yes("multihop").then_some(255), next_self: x.get("nexthop-choice") == "force-self", off: x.yes("disabled"), desc: x.get("comment").into(), weight: None, default: matches!(x.get("output.default-originate"), "always" | "if-installed"), ..Default::default() });
            for a in of("ip firewall address-list").filter(|a| a.1.get("list") == x.get("output.network")) {
                b.nets.extend(Net::parse(a.1.get("address")).filter(|n| !b.nets.contains(n)));
            }
            let share: Vec<&str> = x.get("output.redistribute").split(',').collect();
            b.connected |= share.contains(&"connected");
            b.statics |= share.contains(&"static");
            b.ospf |= share.contains(&"ospf");
            b.share.extend([crate::igp::Src::Rip, crate::igp::Src::Isis].into_iter().filter(|s| share.contains(&s.name())));
        }
        b.nets.sort();
        n.bgp = Some(b);
    }
    {
        let rules: Vec<(usize, String, String, String)> = of("routing filter rule").filter(|x| !x.1.yes("disabled")).map(|(k, x)| (k, x.get("chain").to_string(), x.get("rule").to_string(), x.get("comment").to_string())).collect();
        let known = crate::policy::ros_read(&rules, n.bgp.as_ref().map(|b| b.asn).unwrap_or(0), &mut bad);
        if let Some(b) = &mut n.bgp {
            for (k, x) in &peers {
                let Some(p) = x.get("remote.address").split('/').next().and_then(|a| a.parse::<Ip>().ok()).and_then(|a| b.peers.get_mut(&a)) else { continue };
                for (key, map, list) in [("input.filter", &mut p.map_in, &mut p.prefix_in), ("output.filter-chain", &mut p.map_out, &mut p.prefix_out)] {
                    let c = x.get(key).to_string();
                    if known.maps.contains_key(&c) {
                        *map = c;
                    } else if known.lists.contains_key(&c) {
                        *list = c;
                    } else if !c.is_empty() {
                        bad.push((*k, format!("{key}: there is no chain {c}")));
                    }
                }
                p.key = Some(x.get("tcp-md5-key").to_string()).filter(|k| !k.is_empty());
                p.client = x.get("local.role") == "ibgp-rr";
                let time = |k: &str| crate::policy::seconds(x.get(k));
                p.timers = match (time("keepalive-time"), time("hold-time")) {
                    (None, None) => None,
                    (a, h) => {
                        let h = h.unwrap_or(180);
                        Some((a.unwrap_or(h / 3), h))
                    }
                };
            }
        }
        (n.policies, n.prefixes, n.communities) = (known.maps, known.lists, known.marks);
    }
    for (k, x) in of("ipv6 address") {
        let on = x.get("interface");
        let Some(a) = crate::six::Net6::parse(x.get("address")) else { continue };
        if on == bridge && !bridge.is_empty() && n.iface(on).is_none() {
            let f = n.blank(bridge.clone(), PortKind::Svi(1));
            n.ifaces.push(f);
        }
        let Some(i) = n.iface(on) else {
            bad.push((k, format!("{a}: there is no interface {on}")));
            continue;
        };
        if n.is_switchport(i) {
            bad.push((k, format!("{a}: {on} belongs to a bridge; the address goes to the bridge or to a VLAN on it")));
        } else if n.ifaces.iter().any(|f| f.six.nets.iter().any(|y| y.ip == a.ip)) {
            bad.push((k, "failure: already have such address".into()));
        } else {
            n.ifaces[i].six.nets.push(a);
            if x.get("advertise") == "no" {
                n.ifaces[i].six.ra = Some(false);
            }
        }
    }
    for (k, x) in of("ipv6 route") {
        use crate::six::*;
        let Some(to) = Net6::parse(x.get("dst-address")) else { continue };
        let distance = x.get("distance").parse().unwrap_or(1);
        if x.yes("blackhole") {
            n.routes6.push(Static6 { net: to.network(), via: None, out: Some("blackhole".into()), distance });
            continue;
        }
        for g in x.get("gateway").split(',') {
            let (ip, on) = g.split_once('%').map(|(a, b)| (a, Some(b.to_string()))).unwrap_or((g, None));
            match ip.parse::<Ip6>() {
                Ok(ip) if is_local(ip) && on.is_none() => bad.push((k, format!("{ip} needs its interface: {ip}%ether1"))),
                Ok(ip) => n.routes6.push(Static6 { net: to.network(), via: Some(ip), out: on, distance }),
                Err(_) if !ip.is_empty() => n.routes6.push(Static6 { net: to.network(), via: None, out: Some(ip.into()), distance }),
                _ => bad.push((k, "a route needs a gateway".into())),
            }
        }
    }
    for (k, x) in of("ip route") {
        let Some(to) = Net::parse(x.get("dst-address")) else { continue };
        let distance = x.get("distance").parse().unwrap_or(1);
        let mut push = |via, out| n.routes.push(Static { net: Net::new(to.network(), to.len), via, out, distance, name: x.get("comment").into() });
        if x.yes("blackhole") {
            push(None, Some("blackhole".into()));
            continue;
        }
        for g in x.get("gateway").split(',') {
            let (ip, on) = g.split_once('%').map(|(a, b)| (a, Some(b.to_string()))).unwrap_or((g, None));
            match ip.parse::<Ip>() {
                Ok(ip) => push(Some(ip), on),
                Err(_) if !ip.is_empty() => push(None, Some(ip.into())),
                _ => bad.push((k, "a route needs a gateway".into())),
            }
        }
    }
    // ---- filter ----
    let mut shared: BTreeMap<String, std::collections::BTreeSet<usize>> = BTreeMap::new();
    let names: Vec<String> = n.ifaces.iter().filter(|f| !f.ips.is_empty()).map(|f| f.name.clone()).collect();
    for (k, x) in of("ip firewall filter") {
        use crate::acl::*;
        let (from, to) = (x.get("in-interface"), x.get("out-interface"));
        if x.get("chain") != "forward" {
            bad.push((k, format!("chain {}: netzy filters what is routed, chain forward", x.get("chain"))));
            continue;
        }
        if !from.is_empty() && !to.is_empty() {
            bad.push((k, "netzy checks one interface in a rule, in-interface or out-interface".into()));
            continue;
        }
        let part = |s: &str| if s.is_empty() { ANY } else { Net::parse(s).map(|n| Net::new(n.network(), n.len)).or(s.parse().ok().map(|i| Net::new(i, 32))).unwrap_or(ANY) };
        if (!x.get("src-port").is_empty() || !x.get("dst-port").is_empty()) && !matches!(x.get("protocol"), "tcp" | "udp") {
            bad.push((k, "ports need protocol=tcp or protocol=udp".into()));
            continue;
        }
        let rule = Rule { seq: 0, permit: matches!(x.get("action"), "" | "accept"), proto: ros_proto(x.get("protocol")).unwrap_or(Proto::Any), src: part(x.get("src-address")), dst: part(x.get("dst-address")), sport: ports(x.get("src-port")), dport: ports(x.get("dst-port")), log: x.yes("log") };
        // Without an interface it counts for all of them.
        let on: Vec<&String> = names.iter().filter(|i| from.is_empty() && to.is_empty() || **i == from || **i == to).collect();
        if on.is_empty() {
            bad.push((k, format!("{from}{to} has no address")));
        }
        for i in on {
            let i = n.iface(i).unwrap();
            let f = &mut n.ifaces[i];
            let label = x.get("comment");
            let used = if to.is_empty() { &mut f.acl_in } else { &mut f.acl_out };
            let name = used.get_or_insert_with(|| {
                let good = !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
                if good { label.to_string() } else { format!("{}-{}", if to.is_empty() { "IN" } else { "OUT" }, f.name) }
            });
            n.acls.entry(name.clone()).or_default();
            shared.entry(name.clone()).or_default().insert(i);
            let name = name.clone();
            let list = n.acls.get_mut(&name).unwrap();
            // The same list at a second interface is written a second time here.
            if shared[&name].iter().next() == Some(&i) || !list.rules.iter().any(|r| Rule { seq: 0, ..r.clone() } == rule) {
                list.add(None, rule.clone(), 10);
            }
        }
    }
    let rules6: Vec<(usize, Item)> = of("ipv6 firewall filter").map(|(k, x)| (k, x.clone())).collect();
    for (k, x) in rules6 {
        if let Err(w) = crate::fence::ros_read(&mut n, &|w| x.get(w).to_string()) {
            bad.push((k, w));
        }
    }
    // ---- addresses to give away, translation ----
    let ips = |s: &str| -> Vec<Ip> { s.split(',').filter_map(|x| x.parse().ok()).collect() };
    for (k, x) in of("ip dhcp-server") {
        let (Some(i), Some((_, p))) = (n.iface(x.get("interface")), all("ip pool").find(|p| p.1.get("name") == x.get("address-pool"))) else {
            bad.push((k, format!("DHCP server {} needs an interface and an address-pool that exist", x.get("name"))));
            continue;
        };
        let ranges: Vec<(Ip, Ip)> = p.get("ranges").split(',').filter_map(|r| r.split('-').next()?.parse().ok().zip(r.rsplit('-').next()?.parse().ok())).collect();
        let Some(first) = ranges.first().map(|r| r.0) else { continue };
        let net = of("ip dhcp-server network").find_map(|w| Net::parse(w.1.get("address")).filter(|a| a.contains(first)).map(|a| (a, w.1)));
        let pool = crate::services::Pool {
            net: net.map(|a| a.0).or(n.ifaces[i].ips.iter().find(|a| a.contains(first)).map(|a| Net::new(a.network(), a.len))),
            gateway: net.and_then(|w| ips(w.1.get("gateway")).first().copied()),
            dns: net.map(|w| ips(w.1.get("dns-server"))).unwrap_or_default(),
            ranges,
            skip: vec![],
        };
        n.pools.insert(p.get("name").into(), pool);
        n.ifaces[i].serve = true;
        n.dhcp_on = true;
    }
    for (k, x) in of("ip dhcp-relay") {
        match n.iface(x.get("interface")) {
            Some(i) => n.ifaces[i].relay = ips(x.get("dhcp-server")),
            None => bad.push((k, format!("there is no interface {}", x.get("interface")))),
        }
    }
    for (k, x) in of("ip firewall nat") {
        use crate::acl::*;
        let out = x.get("out-interface");
        if x.get("chain") == "dstnat" {
            let (proto, port) = (Proto::read(x.get("protocol")).filter(|p| matches!(p, Proto::Tcp | Proto::Udp)), ports(x.get("dst-port")));
            let outside: Option<Ip> = x.get("dst-address").parse().ok();
            let at = x.get("in-interface");
            let (Some(inside), true, true) = (x.get("to-addresses").parse::<Ip>().ok(), x.get("action") == "dst-nat", outside.is_some() || n.iface(at).is_some()) else {
                bad.push((k, "netzy needs action=dst-nat, to-addresses, and dst-address or in-interface".into()));
                continue;
            };
            if proto.is_some() != port.is_some() || port.is_some_and(|p| p.0 != p.1) {
                bad.push((k, "netzy needs protocol=tcp or udp together with one dst-port".into()));
                continue;
            }
            let (o, i) = (port.map(|p| p.0).unwrap_or(0), ports(x.get("to-ports")).map(|p| p.0));
            let mut door = crate::door::Door { proto, outside, oport: o, inside, iport: i.unwrap_or(o), at: at.into() };
            if let Some(i) = n.door_iface(&door) {
                door.at = n.ifaces[i].name.clone();
            }
            n.doors.push(door);
            continue;
        }
        if x.get("action") == "src-nat" {
            // The way back of a device with an address of its own.
            if !n.doors.iter().any(|d| d.proto.is_none() && d.inside.to_string() == x.get("src-address") && d.outside.map(|o| o.to_string()).as_deref() == Some(x.get("to-addresses"))) {
                bad.push((k, "netzy knows src-nat only as the way back of a dst-nat rule without ports".into()));
            }
            continue;
        }
        if x.get("chain") != "srcnat" || !matches!(x.get("action"), "masquerade" | "accept") {
            bad.push((k, "netzy simulates chain srcnat with action masquerade or accept".into()));
            continue;
        }
        if n.iface(out).is_none() {
            bad.push((k, "netzy needs the out-interface of a srcnat rule".into()));
            continue;
        }
        let part = |s: &str| if s.is_empty() { ANY } else { Net::parse(s).map(|n| Net::new(n.network(), n.len)).or(s.parse().ok().map(|i| Net::new(i, 32))).unwrap_or(ANY) };
        let rule = Rule { seq: 0, permit: x.get("action") == "masquerade", proto: ros_proto(x.get("protocol")).unwrap_or(Proto::Any), src: part(x.get("src-address")), dst: part(x.get("dst-address")), sport: ports(x.get("src-port")), dport: ports(x.get("dst-port")), log: false };
        let label = x.get("comment");
        let good = !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
        // Rules of one interface that carry the same comment, or none, are one list.
        let name = if good && !n.nat.iter().any(|r| r.list == label && r.out != out) { label.to_string() } else { format!("NAT-{out}") };
        let mine = n.nat.iter().any(|r| r.list == name);
        if !mine {
            n.nat.push(crate::services::Nat { list: name.clone(), out: out.into(), map: String::new() });
        }
        let filter = [&n.ifaces].into_iter().flatten().any(|f| f.acl_in.as_deref() == Some(&name) || f.acl_out.as_deref() == Some(&name));
        if !filter {
            let l = n.acls.entry(name).or_default();
            l.add(None, rule, 10);
            l.basic = l.rules.iter().all(|r| r.dst.len == 0 && r.proto == Proto::Any);
        }
    }
    // ---- OSPF ----
    let area = |a: &Item| u32::from(a.get("area-id").parse::<Ip>().unwrap_or(Ip::UNSPECIFIED));
    let shares = |x: &Item, w: &str| x.get("redistribute").split(',').any(|y| y == w);
    let six = of("routing ospf instance").find(|x| x.1.get("version") == "3").map(|x| x.1.clone()).filter(|_| n.kind != Kind::Switch);
    if let Some(x) = &six {
        let mut o = crate::six::Ospf6::new(1);
        o.id = x.get("router-id").parse().ok();
        o.default = match x.get("originate-default") {
            "always" => Some(true),
            "if-installed" => Some(false),
            _ => None,
        };
        (o.statics, o.connected) = (shares(x, "static"), shares(x, "connected"));
        for (_, t) in of("routing ospf interface-template") {
            let Some(a) = of("routing ospf area").find(|a| a.1.get("instance") == x.get("name") && a.1.get("name") == t.get("area")).map(|a| area(a.1)) else { continue };
            let names: Vec<&str> = t.get("interfaces").split(',').filter(|x| !x.is_empty()).collect();
            for f in n.ifaces.iter_mut().filter(|f| f.six.area.is_none() && (names.contains(&f.name.as_str()) || names.contains(&"all"))) {
                (f.six.area, f.six.quiet, f.six.cost) = (Some(a), t.yes("passive"), t.get("cost").parse().ok());
            }
        }
        n.ospf6 = Some(o);
    }
    let sixth = |t: &Item| six.as_ref().is_some_and(|x| of("routing ospf area").any(|a| a.1.get("instance") == x.get("name") && a.1.get("name") == t.get("area")));
    if let Some((_, x)) = of("routing ospf instance").find(|x| x.1.get("version") != "3").filter(|_| n.kind != Kind::Switch) {
        let mut o = crate::proto::Ospf::new(1);
        o.id = x.get("router-id").parse().ok();
        o.default = match x.get("originate-default") {
            "always" => Some(true),
            "if-installed" => Some(false),
            _ => None,
        };
        let share: Vec<&str> = x.get("redistribute").split(',').collect();
        (o.statics, o.connected) = (share.contains(&"static"), share.contains(&"connected"));
        o.share.extend([crate::igp::Src::Rip, crate::igp::Src::Isis].into_iter().filter(|s| share.contains(&s.name())));
        let areas: BTreeMap<&str, u32> = of("routing ospf area").filter(|a| a.1.get("instance") == x.get("name")).map(|a| (a.1.get("name"), u32::from(a.1.get("area-id").parse::<Ip>().unwrap_or(Ip::UNSPECIFIED)))).collect();
        for (k, t) in of("routing ospf interface-template").filter(|t| !sixth(t.1)) {
            let Some(area) = areas.get(t.get("area")).copied() else {
                bad.push((k, format!("there is no OSPF area {}", t.get("area"))));
                continue;
            };
            let nets: Vec<Net> = t.get("networks").split(',').filter_map(Net::parse).collect();
            let names: Vec<&str> = t.get("interfaces").split(',').filter(|x| !x.is_empty()).collect();
            for f in n.ifaces.iter_mut().filter(|f| !f.ips.is_empty()) {
                let hit = (names.is_empty() || names.contains(&f.name.as_str()) || names.contains(&"all")) && (nets.is_empty() || nets.iter().any(|x| x.contains(f.ips[0].ip)));
                // The first template that fits decides.
                if hit && f.ospf_area.is_none() {
                    f.ospf_area = Some(area);
                    f.ospf_passive = t.yes("passive").then_some(true);
                    f.ospf_cost = t.get("cost").parse().ok();
                    f.ospf_prio = t.get("priority").parse().ok();
                }
            }
        }
        n.ospf = Some(o);
    }
    use crate::igp::{Igp, Src, P};
    for (p, path, at) in [(P::Rip, "routing rip instance", "routing rip interface-template"), (P::Isis, "routing isis instance", "routing isis interface-template")] {
        let Some((_, x)) = of(path).find(|x| !x.1.yes("disabled")).filter(|_| n.kind != Kind::Switch) else { continue };
        let mut o = Igp::new(Vendor::Mikrotik, p, if p == P::Isis { x.get("name") } else { "" });
        for k in ["", "l1.", "l2."] {
            o.default |= !matches!(x.get(&format!("{k}originate-default")), "" | "never");
            o.share.extend(x.get(&format!("{k}redistribute")).split(',').filter_map(Src::read).filter(|s| s.name() != p.name()).map(|s| (s, None)));
        }
        if p == P::Isis {
            o.net = format!("{}.{}.00", x.get("areas").split(',').next().unwrap_or(""), x.get("system-id"));
            if o.split_net().is_none() {
                o.net.clear();
            }
            o.wide = x.get("metric-type") == "wide";
        }
        let (mut one, mut two) = (false, false);
        for (_, t) in of(at).filter(|t| t.1.get("instance") == x.get("name") && !t.1.yes("disabled")) {
            let names: Vec<&str> = t.get("interfaces").split(',').filter(|x| !x.is_empty()).collect();
            one |= t.get("levels").contains("l1");
            two |= t.get("levels").contains("l2");
            for f in n.ifaces.iter_mut().filter(|f| !f.ips.is_empty() && !f.igp.contains_key(&p) && (names.is_empty() || names.contains(&f.name.as_str()) || names.contains(&"all"))) {
                let quiet = (t.yes("passive") || t.get("mode") == "passive") && f.kind != PortKind::Loopback;
                let cost = ["bcast.l1.metric", "bcast.l2.metric", "ptp.l1.metric", "ptp.l2.metric"].iter().find_map(|k| t.get(k).parse().ok());
                f.igp.insert(p, crate::igp::On { on: true, quiet: quiet.then_some(true), cost });
            }
        }
        o.level = match (one, two) { (true, false) => 1, (false, true) => 2, _ => 0 };
        n.igp.insert(p, o);
    }
    bad.sort();
    (n, bad)
}

pub(crate) fn prompt(d: &Device, s: &Session) -> String {
    let p = s.path.join("/");
    format!("[admin@{}] {}> ", d.hostname, if p.is_empty() { String::new() } else { format!("/{p}") })
}

fn is_yes(v: &str) -> Option<&'static str> {
    match v {
        "yes" | "true" => Some("yes"),
        "no" | "false" => Some("no"),
        _ => None,
    }
}

/// Is this a value the property can have? Gives it back in the usual form.
fn value(path: &str, k: &str, v: &str) -> Result<String, String> {
    let fail = || Err(format!("input does not match any value of {k}"));
    let ok = |v: &str| Ok(v.to_string());
    match (path, k) {
        ("routing filter rule", "chain") => ok(v),
        (_, "disabled" | "vlan-filtering" | "blackhole" | "passive" | "ptp" | "show-at-login") => is_yes(v).map(String::from).ok_or(format!("input does not match any value of {k}")),
        (_, "edge") if matches!(v, "auto" | "yes" | "no" | "yes-discover" | "no-discover") => ok(v),
        (_, "edge") => fail(),
        (_, "pvid" | "vlan-id") => v.parse::<u16>().ok().filter(|v| (1..=4094).contains(v)).map(|v| v.to_string()).ok_or(format!("value of {k} out of range (1..4094)")),
        (_, "vlan-ids") => Vlans::parse(v).map(|_| v.to_string()).ok_or(format!("input does not match any value of {k}")),
        (_, "advertise") => is_yes(v).map(String::from).ok_or(format!("input does not match any value of {k}")),
        ("ipv6 address", "address") => {
            let n = if v.contains('/') { crate::six::Net6::parse(v) } else { v.parse().ok().map(|i| crate::six::Net6::new(i, 64)) };
            n.filter(|n| crate::six::usable6(n.ip) && n.len > 0).map(|n| n.to_string()).ok_or("invalid value for argument address".into())
        }
        ("ipv6 route", "dst-address") => crate::six::Net6::parse(v).map(|n| n.network().to_string()).ok_or("invalid value for argument dst-address".into()),
        ("ip dhcp-server network", "address") => Net::parse(v).map(|n| Net::new(n.network(), n.len).to_string()).ok_or("invalid value for argument address".into()),
        (_, "ranges") if v.split(',').all(|r| r.split('-').count() <= 2 && r.split('-').all(|x| x.parse::<Ip>().is_ok())) => ok(v),
        (_, "ranges") => Err("invalid value for argument ranges".into()),
        (_, "gateway" | "dns-server" | "dhcp-server") if path.starts_with("ip dhcp") => if v.split(',').all(|x| x.parse::<Ip>().is_ok()) { ok(v) } else { Err(format!("invalid value for argument {k}")) },
        (_, "enc-algorithm" | "enc-algorithms" | "hash-algorithm" | "auth-algorithms" | "dh-group" | "pfs-group") => if crate::tunnel::ros_value(k, v) { ok(v) } else { fail() },
        (_, "allow-fast-path") => is_yes(v).map(String::from).ok_or(format!("input does not match any value of {k}")),
        (_, "local-address" | "relay" | "remote-address") => v.parse::<Ip>().map(|i| i.to_string()).map_err(|_| format!("invalid value for argument {k}")),
        ("ip firewall nat", "chain") if matches!(v, "srcnat" | "dstnat") => ok(v),
        ("ip firewall nat", "action") if matches!(v, "accept" | "masquerade" | "dst-nat" | "src-nat") => ok(v),
        ("ip firewall nat", "chain" | "action") => fail(),
        ("ip firewall address-list", "address") => Net::parse(v).map(|n| Net::new(n.network(), n.len).to_string()).ok_or("invalid value for argument address".into()),
        ("routing bgp connection", "remote.address" | "local.address") => v.split('/').next().unwrap_or("").parse::<Ip>().map(|i| i.to_string()).map_err(|_| format!("invalid value for argument {k}")),
        (_, "remote.as" | "as") => v.parse::<u32>().ok().filter(|n| *n > 0).map(|n| n.to_string()).ok_or(format!("value of {k} out of range (1..4294967295)")),
        (_, "local.role") if matches!(v, "ebgp" | "ibgp" | "ibgp-rr") => ok(v),
        (_, "hold-time" | "keepalive-time") => crate::policy::seconds(v).map(|s| format!("{s}s")).ok_or(format!("invalid value of {k}, time expected")),
        ("routing filter rule", "rule") => crate::policy::ros_rule(v, 0).map(|_| v.to_string()),
        (_, "multihop" | "preemption-mode") => is_yes(v).map(String::from).ok_or(format!("input does not match any value of {k}")),
        (_, "output.default-originate") if matches!(v, "never" | "always" | "if-installed") => ok(v),
        (_, "nexthop-choice") if matches!(v, "default" | "force-self") => ok(v),
        (_, "output.redistribute") if v.split(',').all(|x| matches!(x, "" | "connected" | "static" | "ospf" | "rip" | "isis")) => ok(v),
        (_, "redistribute" | "l1.redistribute" | "l2.redistribute") => if v.split(',').all(|x| matches!(x, "" | "connected" | "static" | "ospf" | "rip" | "isis" | "bgp")) { ok(v) } else { fail() },
        (_, "levels") => if v.split(',').all(|x| matches!(x, "l1" | "l2")) { ok(v) } else { fail() },
        (_, "metric-type") => if matches!(v, "old" | "wide" | "both") { ok(v) } else { fail() },
        ("routing rip interface-template", "mode") => if matches!(v, "passive" | "strict") { ok(v) } else { fail() },
        (_, "bcast.l1.metric" | "bcast.l2.metric" | "ptp.l1.metric" | "ptp.l2.metric") => v.parse::<u32>().ok().filter(|v| (1..16_777_215).contains(v)).map(|v| v.to_string()).ok_or(format!("value of {k} out of range")),
        ("routing isis instance", "areas" | "system-id") => { let mut o = crate::igp::Igp::default(); o.net = if k == "areas" { format!("{v}.0000.0000.0001.00") } else { format!("49.{v}.00") }; o.split_net().map(|_| v.to_lowercase()).ok_or(format!("invalid value for argument {k}")) }
        (_, "local.role" | "output.default-originate" | "nexthop-choice" | "output.redistribute") => fail(),
        (_, "vrid") => v.parse::<u8>().ok().filter(|v| *v > 0).map(|v| v.to_string()).ok_or("value of vrid out of range (1..255)".into()),
        ("interface vrrp", "priority") => v.parse::<u8>().ok().filter(|v| (1..=254).contains(v)).map(|v| v.to_string()).ok_or("value of priority out of range (1..254)".into()),
        (_, "address") => match Net::parse(v) {
            Some(n) if usable(n.ip) => Ok(if v.contains('/') { n.to_string() } else { format!("{}/32", n.ip) }),
            _ => Err("invalid value for argument address".into()),
        },
        ("ip route", "dst-address") => Net::parse(v).map(|n| Net::new(n.network(), n.len).to_string()).ok_or("invalid value for argument dst-address".into()),
        (_, "router-id" | "area-id") => v.parse::<Ip>().map(|i| i.to_string()).map_err(|_| format!("invalid value for argument {k}")),
        (_, "to-addresses") => v.parse::<Ip>().map(|i| i.to_string()).map_err(|_| "netzy takes one address for to-addresses".into()),
        (_, "src-port" | "dst-port" | "to-ports") => crate::acl::ports(v).map(|p| crate::acl::ports_text(p)).ok_or(format!("invalid value for argument {k}")),
        ("ipv6 firewall filter", "src-address" | "dst-address") => crate::six::Net6::parse(v).map(|n| n.network()).or(v.parse().ok().map(|i| crate::six::Net6::new(i, 128))).map(|n| n.to_string()).ok_or(format!("invalid value for argument {k}")),
        ("ipv6 firewall filter", "protocol") if v == "icmpv6" => ok(v),
        (_, "src-address" | "dst-address") => Net::parse(v).map(|n| Net::new(n.network(), n.len).to_string()).or(v.parse::<Ip>().ok().map(|i| i.to_string())).ok_or(format!("invalid value for argument {k}")),
        (_, "chain") if matches!(v, "forward" | "input" | "output") => ok(v),
        (_, "action") if matches!(v, "accept" | "drop" | "reject") => ok(v),
        (_, "protocol") if matches!(v, "icmp" | "tcp" | "udp" | "gre" | "ipsec-esp") => ok(v),
        (_, "chain" | "action" | "protocol") => fail(),
        (_, "distance") => v.parse::<u8>().ok().filter(|v| *v > 0).map(|v| v.to_string()).ok_or("value of distance out of range (1..255)".into()),
        (_, "cost") => v.parse::<u16>().ok().filter(|v| *v > 0).map(|v| v.to_string()).ok_or("value of cost out of range (1..65535)".into()),
        ("routing ospf interface-template", "priority") => v.parse::<u8>().map(|v| v.to_string()).map_err(|_| "value of priority out of range (0..255)".into()),
        (_, "path-cost") => v.parse::<u32>().map(|v| v.to_string()).map_err(|_| "value of path-cost out of range (1..200000000)".into()),
        ("interface bridge", "priority") => {
            let n = v.strip_prefix("0x").map(|h| u32::from_str_radix(h, 16).ok()).unwrap_or(v.parse().ok());
            n.filter(|n| n % 4096 == 0 && *n <= 61440).map(|n| format!("0x{n:X}")).ok_or("value of priority must be a multiple of 4096 (0..0xF000)".into())
        }
        (_, "protocol-mode") if matches!(v, "none" | "rstp" | "stp" | "mstp") => ok(v),
        (_, "protocol-mode") => fail(),
        (_, "originate-default" | "l1.originate-default" | "l2.originate-default") if matches!(v, "never" | "always" | "if-installed") => ok(v),
        (_, "originate-default" | "l1.originate-default" | "l2.originate-default") => fail(),
        ("interface bonding", "mode") if matches!(v, "802.3ad" | "balance-xor" | "balance-rr" | "active-backup" | "broadcast" | "balance-tlb" | "balance-alb") => ok(v),
        ("interface bonding", "mode") => fail(),
        (_, "transmit-hash-policy") if matches!(v, "layer-2" | "layer-2-and-3" | "layer-3-and-4") => ok(v),
        (_, "transmit-hash-policy") => fail(),
        (_, "version") if matches!(v, "2" | "3") => ok(v),
        (_, "version") => fail(),
        _ => ok(v),
    }
}

impl Lab {
    /// Works the device out from its items. An error leaves everything as it was.
    fn ros_apply(&mut self, d: usize, list: Vec<Item>, touched: &str) -> Reply {
        let text: Vec<String> = tidy(&list.iter().map(Item::line).collect::<Vec<_>>());
        let (_, bad) = settle(&self.devices[d], &text);
        let old = settle(&self.devices[d], &self.devices[d].text).1;
        if let Some((_, m)) = bad.iter().find(|b| !old.iter().any(|o| o.1 == b.1)) {
            // RouterOS takes these and shows the item as invalid; the address twice is a failure there too.
            if m.starts_with("failure") {
                return err("rejected", m.clone());
            }
            crate::dialect::settle(&mut self.devices[d], text);
            return if touched.is_empty() { ok("") } else { err("rejected", format!("netzy: {m} (the entry is kept, but has no effect)")) };
        }
        crate::dialect::settle(&mut self.devices[d], text);
        ok("")
    }

    pub(crate) fn ros_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        let body = line.trim();
        if body.is_empty() || body.starts_with('#') {
            return ok("");
        }
        if s.history.last().map(String::as_str) != Some(body) {
            s.history.push(body.into());
            if s.history.len() > 200 {
                s.history.remove(0);
            }
        }
        let here = s.path.join(" ");
        let mut w = body.split_whitespace();
        let first = w.next().unwrap_or("").trim_start_matches('/');
        if matches!(first, "ping" | "tool" | "tool/traceroute" | "traceroute") {
            let six = split(body).into_iter().find_map(|x| x.1.trim_start_matches("address=").parse::<crate::six::Ip6>().ok());
            if let Some(to) = six {
                let count = split(body).into_iter().find_map(|x| x.1.strip_prefix("count=")?.parse::<u16>().ok()).unwrap_or(5);
                return if first == "ping" { self.ping_six(d, to, count.clamp(1, 1000), 104) } else { self.trace_six(d, to) };
            }
        }
        match (first, body) {
            ("quit", _) => {
                s.path.clear();
                return Reply { closed: true, ..Default::default() };
            }
            (_, "/") => {
                s.path.clear();
                return ok("");
            }
            ("ping", _) => return self.ros_ping(d, body),
            ("tool" | "tool/traceroute" | "traceroute", b) if b.contains("traceroute") => {
                let Some(dst) = split(b).into_iter().rev().find_map(|x| x.1.trim_start_matches("address=").parse::<Ip>().ok()) else { return err("incomplete", "missing value(s) of argument(s) address") };
                let hops = self.traceroute(d, ProbeSpec { udp: false, timeout: 1_000_000, size: 56, ..ProbeSpec::to(dst) }, 3, 30);
                let mut t = vec!["Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST\n#  ADDRESS          LOSS  SENT  LAST     AVG   BEST  WORST".to_string()];
                for (n, h) in hops.iter().enumerate() {
                    let us: Vec<f64> = h.iter().filter(|p| p.from.is_some()).map(|p| p.us as f64 / 1000.0).collect();
                    match h.iter().find_map(|p| p.from) {
                        Some(ip) => {
                            let (lo, hi) = us.iter().fold((f64::MAX, 0f64), |m, x| (m.0.min(*x), m.1.max(*x)));
                            t.push(format!("{:<3}{:<17}{:<6}{:<6}{:<9}{:<6.1}{lo:<6.1}{hi:.1}", n + 1, ip.to_string(), format!("{}%", (h.len() - us.len()) * 100 / h.len()), h.len(), format!("{:.1}ms", us.last().unwrap_or(&0.0)), us.iter().sum::<f64>() / us.len() as f64));
                        }
                        None => t.push(format!("{:<3}{:<17}100%  {:<6}timeout", n + 1, "", h.len())),
                    }
                }
                return ok(t.join("\n"));
            }
            _ => {}
        }
        match aim(body, &here) {
            What::Go(p) => {
                s.path = p.split_whitespace().map(String::from).collect();
                ok("")
            }
            What::Later => err("unsupported", "netzy does not simulate this yet."),
            What::Wrong(at, w) => {
                let what = if here.is_empty() && at <= 1 { "bad command name" } else { "bad command name" };
                err("invalid", format!("{what} {w} (line 1 column {})", at + 1))
            }
            What::Do(p, v, a) => self.ros_do(d, s, &p, &v, &a),
        }
    }

    /// Which items a command means: `0`, `0,2`, a name, `[find interface=ether1]`.
    fn ros_pick(&self, d: usize, path: &str, w: &str) -> Result<Vec<usize>, String> {
        let list = self.ros_items(d, path);
        if let Some(f) = w.strip_prefix('[') {
            let f = f.trim_end_matches(']').trim();
            let Some(f) = f.strip_prefix("find") else { return Err("expected command name".into()) };
            let want: Vec<(String, String)> = split(f.trim().trim_start_matches("where ")).into_iter().map(|x| x.1.split_once('=').map(|(k, v)| (k.to_string(), unquote(v))).unwrap_or((x.1.clone(), "yes".into()))).collect();
            return Ok(list.iter().enumerate().filter(|(_, x)| want.iter().all(|(k, v)| x.get(k) == v || x.get(k).is_empty() && matches!((k.as_str(), v.as_str()), ("disabled" | "blackhole", "no") | ("pvid", "1")))).map(|x| x.0).collect());
        }
        let mut out = vec![];
        for x in w.trim_matches('"').split(',') {
            let i = match x.trim_start_matches('*').parse::<usize>() {
                Ok(n) if n < list.len() => Some(n),
                _ => list.iter().position(|i| i.get("name") == x || i.get("default-name") == x && !x.is_empty()),
            };
            out.push(i.ok_or("no such item")?);
        }
        Ok(out)
    }

    /// The items of a menu. Ports are there even when nothing is said about them.
    fn ros_items(&self, d: usize, path: &str) -> Vec<Item> {
        let dev = &self.devices[d];
        let list: Vec<Item> = items(&dev.text).into_iter().filter(|x| x.path == path).collect();
        if path != "interface ethernet" {
            return list;
        }
        (0..dev.ports)
            .map(|i| {
                let usual = dev.names.get(i).cloned().unwrap_or(dev.kind.port_name(dev.vendor, i));
                list.iter().find(|x| x.get("default-name") == usual).cloned().unwrap_or(Item { path: "interface ethernet", kv: vec![("default-name".into(), usual)] })
            })
            .collect()
    }

    fn ros_do(&mut self, d: usize, s: &mut Session, path: &str, verb: &str, args: &[(usize, String)]) -> Reply {
        let menu = MENUS.iter().find(|m| m.path == path);
        match verb {
            "export" => return ok(self.ros_export(d, path)),
            "print" => return self.ros_print(d, path, args),
            "monitor" if path == "interface bonding" => {
                let dev = &self.devices[d];
                let m = self.members();
                let mut t = vec![];
                for (n, l) in dev.ifaces.iter().enumerate().filter_map(|(l, f)| if let PortKind::Lag(n) = f.kind { Some((n, l)) } else { None }) {
                    if args.first().is_some_and(|x| !dev.ifaces[l].name.eq_ignore_ascii_case(&unquote(&x.1)) && !x.1.contains('=') && x.1 != "once") {
                        continue;
                    }
                    let all = dev.lag_members(n);
                    let works = |i: &usize| m.get(&(d, *i)).is_some_and(|x| x.works);
                    let names = |on: bool| all.iter().filter(|i| works(i) == on).map(|i| dev.ifaces[*i].name.clone()).collect::<Vec<_>>().join(",");
                    let lacp = dev.ifaces[l].bundle.is_some_and(|b| b.1 != crate::lag::Bond::On);
                    t.push(format!("                    mode: {}\n            active-ports: {}\n          inactive-ports: {}", if lacp { "802.3ad" } else { "balance-xor" }, names(true), names(false)));
                    if lacp {
                        let far = all.iter().find(|i| works(i)).and_then(|i| dev.ifaces[*i].peer).map(|p| self.devices[p.0].base_mac().to_string().to_uppercase()).unwrap_or_default();
                        t.push(format!("          lacp-system-id: {}\n    lacp-system-priority: 65535\n  lacp-partner-system-id: {far}", dev.base_mac().to_string().to_uppercase()));
                    }
                    t.extend(all.iter().filter_map(|i| m.get(&(d, *i))?.why.clone().map(|w| format!("# netzy: {}: {w}", dev.ifaces[*i].name))));
                }
                return if t.is_empty() { err("invalid", "no such item") } else { ok(t.join("\n")) };
            }
            "reboot" if path == "system" => {
                self.reload(d);
                *s = Session::default();
                return ok("Reboot, yes? [y/N]: \ny\nsystem will reboot shortly");
            }
            "reset-configuration" if path == "system" => {
                self.devices[d].startup = None;
                self.reload(d);
                *s = Session::default();
                return ok("Dangerous! Reset anyway? [y/N]: \ny\nsystem configuration will be reset");
            }
            _ => {}
        }
        match (path, verb) {
            ("ip arp", "remove") => {
                self.devices[d].arp.clear();
                return ok("");
            }
            ("ip dhcp-server lease", "remove") => {
                self.devices[d].leases.clear();
                return ok("");
            }
            ("ip firewall connection", "remove") => {
                self.devices[d].nat_table.clear();
                return ok("");
            }
            ("interface" | "interface ethernet", "reset-counters") => {
                self.devices[d].ifaces.iter_mut().for_each(|f| f.count = Counters::default());
                return ok("");
            }
            _ => {}
        }
        let Some(menu) = menu else { return err("invalid", format!("bad command name {verb} (line 1 column 1)")) };
        let mut rest = args;
        let mut pick: Option<Vec<usize>> = None;
        let mut list = self.ros_items(d, path);
        if matches!(verb, "set" | "remove" | "enable" | "disable" | "comment" | "find") && menu.list {
            if verb == "find" {
                return ok(self.ros_pick(d, path, &format!("[find {}]", args.iter().map(|a| a.1.as_str()).collect::<Vec<_>>().join(" "))).map(|v| v.iter().map(|i| format!("*{:X}", i + 1)).collect::<Vec<_>>().join(";")).unwrap_or_default());
            }
            let Some((_, w)) = args.first().filter(|a| a.1.starts_with('[') || !a.1.contains('=')).or(args.iter().find(|a| a.1.starts_with("numbers="))) else {
                return err("incomplete", "missing value(s) of argument(s) numbers");
            };
            match self.ros_pick(d, path, w.trim_start_matches("numbers=")) {
                Ok(v) => pick = Some(v),
                Err(e) => return err("rejected", e),
            }
            rest = &args[args.iter().position(|a| a.1 == *w).unwrap_or(0) + 1..];
        } else if path.starts_with("ip ipsec") && args.first().is_some_and(|a| a.1.starts_with('[') || matches!(a.1.as_str(), "default" | "0" | "*0")) {
            rest = &args[1..];
        }
        let mut new: Vec<(String, String)> = vec![];
        for (at, w) in rest {
            let (k, v) = match w.split_once('=') {
                Some((k, v)) => (k, unquote(v)),
                None => (w.as_str(), "yes".to_string()),
            };
            let keys: Vec<&str> = menu.keys.split(' ').collect();
            let hit: Vec<&&str> = keys.iter().filter(|x| x.starts_with(k)).collect();
            // "!passive" takes a property back.
            let (k, v) = match (keys.contains(&k), hit.len(), k.strip_prefix('!')) {
                (_, _, Some(x)) if keys.contains(&x) => (x, "no".to_string()),
                (true, ..) => (k, v),
                (_, 1, _) => (*hit[0], v),
                _ => return err("invalid", format!("expected end of command (line 1 column {})", at + 1)),
            };
            if !w.contains('=') && !matches!(k, "passive" | "blackhole" | "disabled") {
                return err("incomplete", format!("missing value(s) of argument(s) {k}"));
            }
            match value(path, k, &v) {
                Ok(v) => new.push((k.into(), v)),
                Err(e) => return err("invalid", e),
            }
        }
        // Names of interfaces have to exist.
        let dev = &self.devices[d];
        for (k, v) in &new {
            let known = |x: &str| dev.iface(x).is_some() || items(&dev.text).iter().any(|i| matches!(i.path, "interface bridge" | "interface vrrp" | "interface gre") && i.get("name") == x);
            let names: Vec<&str> = match (path, k.as_str()) {
                ("interface bridge port" | "interface vlan" | "interface vrrp" | "ip address" | "ipv6 address", "interface") | ("ip dhcp-server" | "ip dhcp-relay", "interface") | ("ip firewall filter" | "ipv6 firewall filter" | "ip firewall nat", "in-interface" | "out-interface") | ("interface bridge port" | "interface bridge vlan", "bridge") => vec![v],
                ("interface bridge vlan", "tagged" | "untagged") => v.split(',').filter(|x| !x.is_empty()).collect(),
                _ => vec![],
            };
            if names.iter().any(|x| !known(x)) {
                return err("rejected", format!("input does not match any value of {k}"));
            }
        }
        match verb {
            "add" if menu.list && path != "interface ethernet" => {
                let need: &[&str] = match path {
                    "interface bridge port" => &["bridge", "interface"],
                    "interface bridge vlan" => &["bridge", "vlan-ids"],
                    "interface vlan" => &["interface", "vlan-id"],
                    "ip address" | "ipv6 address" => &["address", "interface"],
                    "ip firewall filter" | "ipv6 firewall filter" | "ip firewall nat" => &["chain"],
                    "ip pool" => &["ranges"],
                    "ip dhcp-server" => &["interface"],
                    "ip dhcp-server network" => &["address"],
                    "ip dhcp-relay" => &["interface", "dhcp-server"],
                    "routing ospf area" => &["instance", "name"],
                    "interface vrrp" => &["interface"],
                    "interface gre" => &["remote-address"],
                    "ip firewall address-list" => &["list", "address"],
                    "routing bgp connection" => &["remote.address", "remote.as", "as"],
                    "routing ospf interface-template" => &["area"],
                    "routing rip interface-template" => &["instance"],
                    "routing isis interface-template" => &["instance", "levels"],
                    _ => &[],
                };
                if let Some(k) = need.iter().find(|k| !new.iter().any(|n| n.0 == **k)) {
                    return err("incomplete", format!("failure: missing value of {k}"));
                }
                let mut x = Item { path: menu.path, kv: vec![] };
                if menu.keys.split(' ').any(|k| k == "name") && !new.iter().any(|n| n.0 == "name") {
                    let stem = path.rsplit(' ').next().unwrap_or("item");
                    let n = (1..).find(|n| !list.iter().any(|i| i.get("name") == format!("{stem}{n}"))).unwrap_or(1);
                    x.set("name", &format!("{stem}{n}"));
                }
                if path == "ip route" && !new.iter().any(|n| n.0 == "dst-address") {
                    x.set("dst-address", "0.0.0.0/0");
                }
                new.iter().for_each(|(k, v)| x.set(k, v));
                let name = x.get("name");
                if !name.is_empty() && (list.iter().any(|i| i.get("name") == name) || path.starts_with("interface") && self.devices[d].iface(name).is_some()) {
                    return err("rejected", "failure: already have interface with such name".replace(" interface", if path.starts_with("interface") { " interface" } else { "" }));
                }
                if path == "interface bridge port" && list.iter().any(|i| i.get("interface") == x.get("interface")) {
                    return err("rejected", "failure: device already added as bridge port");
                }
                list.push(x);
            }
            "set" | "enable" | "disable" | "comment" => {
                if !menu.list {
                    if list.is_empty() {
                        list.push(Item { path: menu.path, kv: vec![] });
                    }
                    pick = Some(vec![0]);
                }
                let mut moved: Vec<(String, String)> = vec![];
                for i in pick.unwrap_or_default() {
                    let old = list[i].get("name").to_string();
                    match verb {
                        "enable" => list[i].set("disabled", "no"),
                        "disable" => list[i].set("disabled", "yes"),
                        _ => new.iter().for_each(|(k, v)| list[i].set(k, v)),
                    }
                    let usual = if old.is_empty() { list[i].get("default-name").to_string() } else { old };
                    let now = list[i].get("name");
                    if !usual.is_empty() && !now.is_empty() && usual != now {
                        moved.push((usual, now.into()));
                    }
                }
                if !moved.is_empty() {
                    // Everything that mentions the old name follows, as on a device.
                    let mut all: Vec<Item> = items(&self.devices[d].text).into_iter().filter(|x| x.path != path).collect();
                    for x in all.iter_mut() {
                        for (k, v) in x.kv.iter_mut().filter(|x| matches!(x.0.as_str(), "interface" | "in-interface" | "out-interface" | "bridge" | "tagged" | "untagged" | "interfaces" | "gateway" | "area" | "instance" | "slaves")) {
                            for (a, b) in &moved {
                                let _ = &k;
                                *v = v.split(',').map(|p| if p == a { b.clone() } else { p.replace(&format!("%{a}"), &format!("%{b}")) }).collect::<Vec<_>>().join(",");
                            }
                        }
                    }
                    all.extend(list);
                    return self.ros_apply(d, all, path);
                }
            }
            "remove" if path != "interface ethernet" => {
                let gone = pick.unwrap_or_default();
                let mut k = 0;
                list.retain(|_| {
                    k += 1;
                    !gone.contains(&(k - 1))
                });
            }
            _ => return err("invalid", format!("bad command name {verb} (line 1 column 1)")),
        }
        let mut all: Vec<Item> = items(&self.devices[d].text).into_iter().filter(|x| x.path != path).collect();
        all.extend(list);
        // Taking something away may leave others without it; that is not a mistake of this command.
        self.ros_apply(d, all, if verb == "remove" { "" } else { path })
    }

    fn ros_export(&self, d: usize, path: &str) -> String {
        let dev = &self.devices[d];
        let mut t = vec![format!("# simulated by netzy {}, MikroTik RouterOS 7 command dialect; this is not MikroTik software", env!("CARGO_PKG_VERSION"))];
        let mut last = "";
        for x in items(&dev.text).iter().filter(|x| x.path == path || path.is_empty() || x.path.starts_with(&format!("{path} "))) {
            if x.path != last {
                t.push(format!("/{}", x.path));
                last = x.path;
            }
            t.push(x.line()[x.path.len() + 2..].to_string());
        }
        t.join("\n")
    }

    fn ros_print(&self, d: usize, path: &str, args: &[(usize, String)]) -> Reply {
        if path == "ipv6 neighbor" {
            return self.six_show(d, "s6-near", &[]);
        }
        if path == "ipv6 route" && self.devices[d].kind != Kind::Switch {
            return self.six_show(d, "s6-route", &[]);
        }
        let dev = &self.devices[d];
        let up = |i: usize| self.up(d, i);
        let mut t: Vec<String> = vec![];
        // Column by column, as wide as needed.
        let table = |head: &[&str], rows: Vec<Vec<String>>| -> String {
            let w: Vec<usize> = (0..head.len()).map(|c| rows.iter().map(|r| r[c].chars().count()).chain([head[c].len()]).max().unwrap_or(0) + 2).collect();
            let line = |r: Vec<String>| r.iter().zip(&w).map(|(t, n)| format!("{t:<n$}")).collect::<String>().trim_end().to_string();
            std::iter::once(line(head.iter().map(|h| h.to_string()).collect())).chain(rows.into_iter().map(line)).collect::<Vec<_>>().join("\n")
        };
        let detail = args.iter().any(|a| a.1 == "detail");
        if let Some(m) = MENUS.iter().find(|m| m.path == path) {
            if !m.list {
                let list = self.ros_items(d, path);
                return ok(list.first().map(|x| x.kv.iter().map(|(k, v)| format!("  {k}: {v}")).collect::<Vec<_>>().join("\n")).unwrap_or_default());
            }
            if detail {
                t.push("Flags: X - disabled".into());
                t.extend(self.ros_items(d, path).iter().enumerate().map(|(n, x)| format!("{n:>2} {} {}", if x.yes("disabled") { "X" } else { " " }, x.kv.iter().filter(|x| x.0 != "disabled").map(|(k, v)| format!("{k}={}", quote(v))).collect::<Vec<_>>().join(" "))));
                return ok(t.join("\n"));
            }
        }
        let flag = |x: &Item| if x.yes("disabled") { "X" } else { "" }.to_string();
        match path {
            "interface" | "interface ethernet" => {
                t.push("Flags: R - RUNNING; S - SLAVE; X - DISABLED".into());
                let rows = dev
                    .ordered()
                    .into_iter()
                    .filter(|&i| path == "interface" || i < dev.ports)
                    .enumerate()
                    .map(|(n, i)| {
                        let f = &dev.ifaces[i];
                        let kind = match f.kind {
                            PortKind::Physical => "ether",
                            PortKind::Loopback => "bridge",
                            PortKind::Tunnel(_) => "gre-tunnel",
                            PortKind::Lag(_) => "bond",
                            PortKind::Svi(1) if items(&dev.text).iter().any(|x| x.path == "interface bridge" && x.get("name") == f.name) => "bridge",
                            _ => "vlan",
                        };
                        let fl = if f.shutdown { "X".into() } else { format!("{}{}", if up(i) { "R" } else { "" }, if dev.is_switchport(i) || f.bundle.is_some() && f.kind == PortKind::Physical { "S" } else { "" }) };
                        vec![n.to_string(), fl, f.name.clone(), kind.into(), "1500".into(), f.mac.to_string().to_uppercase(), f.desc.clone()]
                    })
                    .collect();
                t.push(table(&["#", "", "NAME", "TYPE", "ACTUAL-MTU", "MAC-ADDRESS", "COMMENT"], rows));
            }
            "interface bridge" => t.push(table(&["#", "", "NAME", "PROTOCOL-MODE", "PRIORITY", "VLAN-FILTERING"], self.ros_items(d, path).iter().enumerate().map(|(n, x)| vec![n.to_string(), if x.yes("disabled") { "X".into() } else { "R".into() }, x.get("name").into(), if x.get("protocol-mode").is_empty() { "rstp".into() } else { x.get("protocol-mode").into() }, if x.get("priority").is_empty() { "0x8000".into() } else { x.get("priority").into() }, if x.yes("vlan-filtering") { "yes".into() } else { "no".into() }]).collect())),
            "interface bridge port" => {
                let tree = self.tree(1);
                t.push("Flags: I - INACTIVE; X - DISABLED".into());
                let rows = self
                    .ros_items(d, path)
                    .iter()
                    .enumerate()
                    .map(|(n, x)| {
                        let i = dev.iface(x.get("interface")).unwrap_or(0);
                        let role = match tree.role.get(&(d, i)) {
                            Some(Role::Root) => "root-port",
                            Some(Role::Designated) => "designated-port",
                            Some(Role::Alternate) => "alternate-port",
                            None => "disabled-port",
                        };
                        vec![n.to_string(), if x.yes("disabled") { "X".into() } else if up(i) { String::new() } else { "I".into() }, x.get("interface").into(), x.get("bridge").into(), if x.get("pvid").is_empty() { "1".into() } else { x.get("pvid").into() }, stp_cost(dev, i).to_string(), role.into()]
                    })
                    .collect();
                t.push(table(&["#", "", "INTERFACE", "BRIDGE", "PVID", "PATH-COST", "ROLE"], rows));
            }
            "interface bridge vlan" => t.push(table(&["#", "BRIDGE", "VLAN-IDS", "CURRENT-TAGGED", "CURRENT-UNTAGGED", "COMMENT"], self.ros_items(d, path).iter().enumerate().map(|(n, x)| vec![n.to_string(), x.get("bridge").into(), x.get("vlan-ids").into(), x.get("tagged").into(), x.get("untagged").into(), x.get("comment").into()]).collect())),
            "interface vlan" => t.push(table(&["#", "", "NAME", "MTU", "VLAN-ID", "INTERFACE"], self.ros_items(d, path).iter().enumerate().map(|(n, x)| vec![n.to_string(), if x.yes("disabled") { "X".into() } else if dev.iface(x.get("name")).is_some_and(&up) { "R".into() } else { String::new() }, x.get("name").into(), "1500".into(), x.get("vlan-id").into(), x.get("interface").into()]).collect())),
            "ip address" => {
                t.push("Flags: X - DISABLED, I - INVALID\nColumns: ADDRESS, NETWORK, INTERFACE".into());
                t.push(table(&["#", "", "ADDRESS", "NETWORK", "INTERFACE", "COMMENT"], self.ros_items(d, path).iter().enumerate().map(|(n, x)| vec![n.to_string(), if x.yes("disabled") { "X".into() } else if dev.ifaces.iter().any(|f| f.ips.iter().any(|i| i.to_string() == x.get("address")) || f.gates.values().any(|g| g.ip.is_some_and(|i| format!("{i}/32") == x.get("address")))) { String::new() } else { "I".into() }, x.get("address").into(), Net::parse(x.get("address")).map(|n| n.network().to_string()).unwrap_or_default(), x.get("interface").into(), x.get("comment").into()]).collect()));
            }
            "ip route" => {
                t.push("Flags: D - DYNAMIC; A - ACTIVE; c - CONNECT, s - STATIC, r - RIP, b - BGP, o - OSPF, i - IS-IS; + - ECMP\nColumns: DST-ADDRESS, GATEWAY, DISTANCE".into());
                let all = self.table(d);
                let mut rows: Vec<Vec<String>> = vec![];
                let st = self.ros_items(d, path);
                for r in all.iter().filter(|r| r.code != 'L') {
                    let n = if r.code == 'S' { st.iter().position(|x| Net::parse(x.get("dst-address")).is_some_and(|n| n == r.net) && (r.via.is_none_or(|v| x.get("gateway").contains(&v.to_string())))).map(|n| n.to_string()).unwrap_or_default() } else { String::new() };
                    let twice = all.iter().filter(|x| x.net == r.net && x.code == r.code).count() > 1;
                    let out = r.hop.map(|h| dev.ifaces[h.0].name.clone()).unwrap_or("blackhole".into());
                    rows.push(vec![n, format!("{}A{}{}", if r.code == 'S' { " " } else { "D" }, match r.code { 'S' => "s", 'O' => "o", 'B' => "b", 'R' => "r", 'i' => "i", _ => "c" }, if twice { "+" } else { "" }), r.net.to_string(), match r.via { Some(v) if matches!(r.code, 'O' | 'R' | 'i') => format!("{v}%{out}"), Some(v) => v.to_string(), None => out }, r.distance.to_string()]);
                }
                for (n, x) in st.iter().enumerate().filter(|(n, _)| !rows.iter().any(|r| r[0] == n.to_string())).map(|(n, x)| (n, x.clone())).collect::<Vec<_>>() {
                    rows.push(vec![n.to_string(), if x.yes("disabled") { " X".into() } else { "  s".into() }, x.get("dst-address").into(), x.get("gateway").into(), if x.get("distance").is_empty() { "1".into() } else { x.get("distance").into() }]);
                }
                t.push(table(&["#", "", "DST-ADDRESS", "GATEWAY", "DISTANCE"], rows));
            }
            "log" => t.extend(self.devices[d].journal.iter().cloned()),
            "ip arp" => {
                t.push("Flags: D - DYNAMIC; C - COMPLETE".into());
                t.push(table(&["#", "", "ADDRESS", "MAC-ADDRESS", "INTERFACE", "STATUS"], dev.arp.iter().enumerate().map(|(n, (ip, l))| vec![n.to_string(), "DC".into(), ip.to_string(), l.mac.to_string().to_uppercase(), dev.ifaces[l.iface].name.clone(), "reachable".into()]).collect()));
            }
            "ip neighbor" => t.push(table(&["#", "INTERFACE", "MAC-ADDRESS", "IDENTITY", "INTERFACE-NAME"], self.near_all(d).into_iter().enumerate().map(|(n, (i, p, q))| vec![n.to_string(), dev.ifaces[i].name.clone(), self.devices[p].ifaces[q].mac.to_string().to_uppercase(), self.devices[p].hostname.clone(), self.devices[p].ifaces[q].name.clone()]).collect())),
            "interface bridge host" => {
                t.push("Flags: D - DYNAMIC".into());
                t.push(table(&["#", "", "MAC-ADDRESS", "VID", "ON-INTERFACE"], dev.macs.iter().filter(|(_, l)| self.now - l.at < MAC_AGE && up(l.iface)).enumerate().map(|(n, ((v, m), l))| vec![n.to_string(), "D".into(), m.to_string().to_uppercase(), v.to_string(), dev.ifaces[l.iface].name.clone()]).collect()));
            }
            "ip dhcp-server lease" => t.push(table(&["#", "", "ADDRESS", "MAC-ADDRESS", "SERVER", "STATUS"], dev.leases.iter().enumerate().map(|(n, (ip, l))| vec![n.to_string(), "D".into(), ip.to_string(), l.0.to_string().to_uppercase(), l.1.clone(), "bound".into()]).collect())),
            "ip firewall connection" => t.push(table(&["#", "", "PROTOCOL", "SRC-ADDRESS", "DST-ADDRESS", "REPLY-DST-ADDRESS"], dev.nat_table.iter().enumerate().map(|(n, x)| vec![n.to_string(), "s".into(), x.l4.into(), x.inside.to_string(), x.to.to_string(), x.outside.to_string()]).collect())),
            "ipv6 address" | "ipv6 route" | "ip pool" | "ip dhcp-server" | "ip dhcp-server network" | "ip dhcp-relay" | "ip firewall nat" | "ip firewall filter" | "ipv6 firewall filter" | "ip firewall address-list" | "interface bonding" | "routing filter rule" | "routing bgp connection" | "routing rip instance" | "routing rip interface-template" | "routing isis instance" | "routing isis interface-template" | "routing ospf instance" | "routing ospf area" | "routing ospf interface-template" => {
                t.push("Flags: X - disabled".into());
                t.extend(self.ros_items(d, path).iter().enumerate().map(|(n, x)| format!("{n:>2} {} {}", flag(x), x.kv.iter().filter(|x| x.0 != "disabled").map(|(k, v)| format!("{k}={}", quote(v))).collect::<Vec<_>>().join(" "))));
            }
            "ip ipsec active-peers" | "ip ipsec installed-sa" => {
                let st = self.tunnels();
                let rows = st.iter().filter(|x| x.0 .0 == d && x.1.deal.is_some()).enumerate().map(|(n, (k, s))| {
                    let deal = s.deal.clone().unwrap_or_default();
                    vec![n.to_string(), s.dst.map(|x| x.to_string()).unwrap_or_default(), "established".into(), if path.ends_with("peers") { deal.0 } else { deal.1 }, dev.ifaces[k.1].count.tx.to_string(), dev.ifaces[k.1].count.rx.to_string()]
                }).collect();
                t.push(table(&["#", "REMOTE-ADDRESS", "STATE", "AGREED", "TX-PACKETS", "RX-PACKETS"], rows));
                t.extend(st.iter().filter(|x| x.0 .0 == d && dev.ifaces[x.0 .1].tunnel.as_ref().is_some_and(|t| t.guard.is_some())).filter_map(|x| x.1.problem.as_ref().map(|p| format!("% netzy: {}: {p}", dev.ifaces[x.0 .1].name))));
            }
            "interface gre" => {
                let st = self.tunnels();
                t.push("Flags: X - DISABLED; R - RUNNING".into());
                let rows = self.ros_items(d, path).iter().enumerate().map(|(n, x)| {
                    let up = dev.iface(x.get("name")).is_some_and(up);
                    vec![n.to_string(), if x.yes("disabled") { "X" } else if up { "R" } else { "" }.into(), x.get("name").into(), x.get("local-address").into(), x.get("remote-address").into(), if x.get("ipsec-secret").is_empty() { "no" } else { "yes" }.into()]
                }).collect();
                t.push(table(&["#", "", "NAME", "LOCAL-ADDRESS", "REMOTE-ADDRESS", "IPSEC"], rows));
                t.extend(st.iter().filter(|x| x.0 .0 == d).filter_map(|x| x.1.problem.as_ref().map(|p| format!("% netzy: {}: {p}", dev.ifaces[x.0 .1].name))));
            }
            "interface vrrp" => {
                t.push("Flags: X - DISABLED, I - INVALID; R - RUNNING; M - MASTER, B - BACKUP".into());
                let gates = self.gates();
                let rows = self.ros_items(d, path).iter().enumerate().map(|(n, x)| {
                    let id: u8 = x.get("vrid").parse().unwrap_or(1);
                    let s = dev.iface(x.get("interface")).and_then(|i| Some((i, gates.get(&(d, i, id))?)));
                    let word = match s { _ if x.yes("disabled") => "X", Some((i, s)) if up(i) => if s.active { "RM" } else { " B" }, _ => "I" };
                    vec![n.to_string(), word.into(), x.get("name").into(), x.get("interface").into(), id.to_string(), if x.get("priority").is_empty() { "100".into() } else { x.get("priority").into() }, if x.get("preemption-mode").is_empty() { "yes".into() } else { "no".into() }]
                }).collect();
                t.push(table(&["#", "", "NAME", "INTERFACE", "VRID", "PRIORITY", "PREEMPTION-MODE"], rows));
                t.extend(gates.iter().filter(|x| x.0 .0 == d).filter_map(|x| x.1.problem.as_ref().map(|p| format!("% netzy: {}: {p}", dev.ifaces[x.0 .1].name))));
            }
            "routing bgp session" => {
                let st = self.bgp();
                t.push("Flags: E - established".into());
                for (n, x) in st.talks.get(&d).into_iter().flatten().enumerate() {
                    let got = st.paths.get(&d).into_iter().flatten().filter(|p| p.from.is_some_and(|f| f.0 == x.peer)).count();
                    t.push(format!("{n:>2} {} remote.address={} .as={} local.address={} .role={} prefix-count={got}", if x.why.is_none() { "E" } else { " " }, x.peer, x.asn, x.mine.map(|i| i.to_string()).unwrap_or_default(), if x.external { "ebgp" } else { "ibgp" }));
                }
                t.extend(self.bgp_hints(&st, d));
            }
            "routing rip neighbor" => t.push(self.igp_show(d, "gs-near-rip").out),
            "routing isis neighbor" => t.push(self.igp_show(d, "gs-near-isis").out),
            "routing ospf neighbor" => {
                let st = self.ospf();
                t.push("Flags: V - virtual; D - dynamic".into());
                for (n, x) in st.neighbors.get(&d).into_iter().flatten().enumerate() {
                    t.push(format!("{n:>2}  D instance=ospf1 area={} address={} router-id={} state=\"{}\" interface={}", area_text(x.area), x.ip, x.id, if self.state_word(&st, d, x) == "FULL" { "Full" } else { "TwoWay" }, dev.ifaces[x.iface].name));
                }
                t.extend(self.hints(&st, d));
                if dev.ospf6.is_some() {
                    t.extend(self.six_show(d, "s6-ospf-near", &[]).out.lines().map(String::from));
                }
            }
            "routing ospf interface" => {
                let st = self.ospf();
                t.push("Flags: D - dynamic".into());
                for (n, (k, area)) in st.active.iter().filter(|(k, _)| k.0 == d).enumerate() {
                    t.push(format!("{n:>2} D address={}%{} area={} state={} cost={} priority={}{}", dev.ifaces[k.1].ips[0].ip, dev.ifaces[k.1].name, area_text(*area), st.roles.get(k).copied().unwrap_or("passive").to_lowercase(), ospf_cost(dev, k.1), dev.ifaces[k.1].ospf_prio.unwrap_or(128), if passive(dev, k.1) { " passive" } else { "" }));
                }
            }
            "system resource" => {
                let s = (self.now - dev.booted) / 1_000_000;
                t.push(format!("                   uptime: {}h{}m{}s (simulated time)", s / 3600, s / 60 % 60, s % 60));
                t.push(format!("                  version: netzy {} simulated device, MikroTik RouterOS 7 command dialect", env!("CARGO_PKG_VERSION")));
                t.push("               board-name: netzy\n                           This is not MikroTik software.".into());
            }
            _ => return err("invalid", "bad command name print (line 1 column 1)"),
        }
        ok(t.join("\n"))
    }

    fn ros_ping(&mut self, d: usize, line: &str) -> Reply {
        let w: Vec<String> = split(line).into_iter().skip(1).map(|x| x.1).collect();
        let get = |k: &str| w.iter().find_map(|x| x.strip_prefix(&format!("{k}=")).map(String::from));
        let Some(dst) = get("address").or(w.first().cloned()).and_then(|x| x.parse::<Ip>().ok()) else { return err("incomplete", "missing value(s) of argument(s) address") };
        let count: u16 = get("count").and_then(|c| c.parse().ok()).filter(|c| (1..=1000).contains(c)).unwrap_or(5);
        let probes = self.ping(d, ProbeSpec { size: 56, ..ProbeSpec::to(dst) }, count);
        let mut t = vec!["  SEQ HOST                                     SIZE TTL TIME       STATUS".to_string()];
        for (n, p) in probes.iter().enumerate() {
            let ms = p.us as f64 / 1000.0;
            let time = if ms >= 1.0 { format!("{}ms{}us", p.us / 1000, p.us % 1000) } else { format!("{}us", p.us) };
            t.push(match p.answer {
                Answer::Reply => format!("{n:>5} {:<40}{:>5}{:>4} {time}", dst.to_string(), 56, p.ttl),
                Answer::Unreachable(_) => format!("{n:>5} {:<40}{:>5}{:>4} {time:<11}net unreachable", p.from.unwrap_or(dst).to_string(), 84, 64),
                Answer::Exceeded => format!("{n:>5} {:<40}{:>5}{:>4} {time:<11}TTL exceeded", p.from.unwrap_or(dst).to_string(), 84, 64),
                Answer::NoRoute => format!("{n:>5} {:<61}no route to host", ""),
                _ => format!("{n:>5} {:<61}timeout", dst.to_string()),
            });
        }
        let good: Vec<u64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| p.us).collect();
        t.push(format!("    sent={count} received={} packet-loss={}%{}", good.len(), (count as usize - good.len()) * 100 / count as usize, match (good.iter().min(), good.iter().max()) { (Some(a), Some(b)) => format!(" min-rtt={}ms{}us avg-rtt={}ms{}us max-rtt={}ms{}us", a / 1000, a % 1000, good.iter().sum::<u64>() / good.len() as u64 / 1000, good.iter().sum::<u64>() / good.len() as u64 % 1000, b / 1000, b % 1000), _ => String::new() }));
        if self.sim.storm {
            t.push("netzy: the switches form a loop and spanning tree is off".into());
        }
        ok(t.join("\n"))
    }

    /// Words that can come next.
    fn ros_next(&self, d: usize, s: &Session, line: &str) -> Vec<String> {
        let here = s.path.join(" ");
        let open = !line.is_empty() && !line.ends_with(' ');
        let cut = if open { line.rfind([' ', '/']).map(|i| i + 1).unwrap_or(0) } else { line.len() };
        let (head, last) = (&line[..cut], line[cut..].to_lowercase());
        let dev = &self.devices[d];
        let mut w: Vec<String> = vec![];
        if matches!(head.trim().trim_start_matches('/'), "tool" | "tool/") {
            w.push("traceroute".into());
        }
        match aim(head.trim_end(), &here) {
            What::Go(p) => {
                let p = if head.trim() == "/" { String::new() } else { p };
                let at: Vec<&str> = p.split_whitespace().collect();
                w.extend(paths().map(|x| x.split(' ').collect::<Vec<_>>()).filter(|x| x.len() > at.len() && x[..at.len()] == at[..]).map(|x| x[at.len()].to_string()));
                if at.is_empty() {
                    w.extend(["ping", "tool", "export", "quit"].map(String::from));
                }
                if at == ["system"] {
                    w.extend(["reboot", "reset-configuration"].map(String::from));
                }
                if let Some(m) = MENUS.iter().find(|m| m.path == p) {
                    w.extend((if m.list { &["add", "set", "remove", "print", "enable", "disable", "export"][..] } else { &["set", "print", "export"][..] }).iter().map(|x| x.to_string()));
                } else if VIEWS.contains(&p.as_str()) {
                    w.push("print".into());
                }
            }
            What::Do(p, v, _) if matches!(v.as_str(), "add" | "set") => {
                if let Some(m) = MENUS.iter().find(|m| m.path == p) {
                    match last.split_once('=') {
                        Some((k, _)) => {
                            let names: Vec<String> = match k {
                                "interface" | "in-interface" | "out-interface" | "interfaces" | "tagged" | "untagged" => dev.ifaces.iter().map(|f| f.name.clone()).chain(items(&dev.text).iter().filter(|x| x.path == "interface bridge").map(|x| x.get("name").to_string())).collect(),
                                "bridge" => items(&dev.text).iter().filter(|x| x.path == "interface bridge").map(|x| x.get("name").to_string()).collect(),
                                "area" => items(&dev.text).iter().filter(|x| x.path == "routing ospf area").map(|x| x.get("name").to_string()).collect(),
                                "instance" => items(&dev.text).iter().filter(|x| x.path.strip_suffix(" instance").is_some_and(|w| p.starts_with(w))).map(|x| x.get("name").to_string()).collect(),
                                "disabled" | "vlan-filtering" | "edge" => vec!["yes".into(), "no".into()],
                                "chain" if p == "ip firewall nat" => vec!["srcnat".into()],
                                "action" if p == "ip firewall nat" => ["masquerade", "accept"].map(String::from).to_vec(),
                                "address-pool" => items(&dev.text).iter().filter(|x| x.path == "ip pool").map(|x| x.get("name").to_string()).collect(),
                                "chain" => ["forward", "input", "output"].map(String::from).to_vec(),
                                "action" => ["accept", "drop", "reject"].map(String::from).to_vec(),
                                "protocol" => ["icmp", "tcp", "udp"].map(String::from).to_vec(),
                                "protocol-mode" => ["none", "rstp", "stp", "mstp"].map(String::from).to_vec(),
                                _ => vec![],
                            };
                            w.extend(names.into_iter().map(|n| format!("{k}={n}")));
                        }
                        None => w.extend(m.keys.split(' ').filter(|k| !head.contains(&format!(" {k}="))).map(|k| if k == "passive" || k == "blackhole" { k.into() } else { format!("{k}=") })),
                    }
                }
            }
            What::Do(_, v, _) if v == "print" => w.push("detail".into()),
            _ => {}
        }
        w.retain(|x| x.to_lowercase().starts_with(&last));
        w.sort();
        w.dedup();
        w
    }

    pub(crate) fn ros_help(&self, d: usize, s: &Session, line: &str) -> String {
        self.ros_next(d, s, line).join("  ")
    }

    pub(crate) fn ros_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        if line.is_empty() || line.ends_with(' ') {
            return None;
        }
        let words = self.ros_next(d, s, line);
        let [one] = words.as_slice() else { return None };
        let cut = line.rfind([' ', '/']).map(|i| i + 1).unwrap_or(0);
        Some(format!("{}{one}{}", &line[..cut], if one.ends_with('=') { "" } else { " " }))
    }

    /// A whole configuration, as `/export` writes it: menus on lines of their own, long lines continued with `\`.
    pub(crate) fn ros_load(&mut self, d: usize, text: &str, boot: bool) -> Vec<(usize, String, &'static str, String)> {
        if boot {
            crate::dialect::settle(&mut self.devices[d], vec![]);
        }
        let mut s = Session::default();
        let mut bad = vec![];
        let mut held = String::new();
        for (n, l) in text.lines().enumerate() {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some(x) = t.strip_suffix('\\') {
                held += x;
                continue;
            }
            let line = std::mem::take(&mut held) + t;
            // Order does not matter in a saved text: a port may be named before what it needs.
            let r = self.ros_exec(d, &mut s, &line);
            if let Some(e) = r.error {
                bad.push((n + 1, line, e, r.out));
            }
        }
        if boot {
            let left = settle(&self.devices[d], &self.devices[d].text).1;
            // What was only missing for a while is not a problem.
            bad.retain(|b| !b.3.starts_with("netzy: ") || left.iter().any(|l| b.3.contains(&l.1)));
        }
        bad
    }
}

/// Commands this version knows, for a list.
pub(crate) fn commands(kind: Kind) -> Vec<String> {
    let mut t: Vec<String> = vec![];
    for m in MENUS.iter().filter(|m| (kind.switches() || !matches!(m.path, "interface bridge port" | "interface bridge vlan")) && (kind != Kind::Switch || !["ospf", "routing rip", "isis"].iter().any(|w| m.path.contains(w)))) {
        let keys = m.keys.split(' ').map(|k| if matches!(k, "passive" | "blackhole") { k.to_string() } else { format!("{k}=") }).collect::<Vec<_>>().join(" ");
        if m.list && m.path != "interface ethernet" {
            t.push(format!("/{} add {keys}", m.path));
            t.push(format!("/{} remove ITEM", m.path));
        }
        t.push(format!("/{} set {}{keys}", m.path, if m.list { "ITEM " } else { "" }));
        if m.list {
            t.push(format!("/{} enable ITEM", m.path));
            t.push(format!("/{} disable ITEM", m.path));
        }
        t.push(format!("/{} print", m.path));
    }
    t.extend(VIEWS.iter().filter(|v| kind != Kind::Switch || !["ospf", "routing rip", "isis"].iter().any(|w| v.contains(w))).map(|v| format!("/{v} print")));
    t.extend(["/export", "/ping A.B.C.D count=N", "/tool traceroute A.B.C.D", "/system reboot", "/system reset-configuration", "/interface reset-counters", "quit"].map(String::from));
    t
}

/// What tells an item from the others of its menu.
fn key(x: &Item) -> Vec<(String, String)> {
    let k: &[&str] = match x.path {
        "system identity" | "system note" => &[],
        "interface ethernet" => &["default-name"],
        "interface bridge port" => &["interface"],
        "interface bridge vlan" => &["bridge", "vlan-ids"],
        "ip address" | "ipv6 address" => &["address"],
        "ip route" | "ipv6 route" => &["dst-address", "gateway"],
        "routing ospf interface-template" => &["interfaces", "networks", "area"],
        "routing rip interface-template" | "routing isis interface-template" => &["instance", "interfaces"],
        "routing bgp connection" => &["remote.address"],
        "interface vrrp" => &["interface", "vrid"],
        "ip firewall address-list" => &["list", "address"],
        "ip firewall nat" => &["chain", "in-interface", "out-interface", "src-address", "dst-address", "protocol", "src-port", "dst-port", "action", "to-addresses", "to-ports", "comment"],
        "ip dhcp-server network" => &["address"],
        "routing filter rule" => &["chain", "rule", "comment"],
        "ip firewall filter" | "ipv6 firewall filter" => &["chain", "in-interface", "out-interface", "src-address", "dst-address", "protocol", "src-port", "dst-port", "action", "comment"],
        _ => &["name"],
    };
    k.iter().map(|k| (k.to_string(), x.get(k).to_string())).filter(|x| !x.1.is_empty()).collect()
}

/// What one types to get from one text to another. Only what `gone` names is taken away.
pub(crate) fn between(old: &[String], goal: &[String], gone: &[String]) -> Vec<String> {
    let (now, want, gone) = (items(old), items(goal), items(gone));
    let mut out = vec![];
    let find = |x: &Item| format!("[find {}]", key(x).iter().map(|(k, v)| format!("{k}={}", quote(v))).collect::<Vec<_>>().join(" "));
    let twin = |x: &Item, list: &[Item]| list.iter().find(|y| y.path == x.path && key(y) == key(x)).cloned();
    let mut late = vec![];
    // What there is once cannot be removed, only emptied.
    if now.iter().any(|x| x.path == "system note" && gone.contains(x)) && !want.iter().any(|x| x.path == "system note") {
        out.push("/system note set show-at-login=no note=\"\"".into());
    }
    // Filter rules are asked one after the other: when the order changes, all of them are written anew.
    let (mut now, mut gone) = (now, gone);
    for path in ["ip firewall filter", "ipv6 firewall filter", "ip firewall nat"] {
        let rules = |t: &[Item]| -> Vec<Item> { t.iter().filter(|x| x.path == path).cloned().collect() };
        let left: Vec<Item> = rules(&now).into_iter().filter(|x| !gone.contains(x) || want.contains(x)).chain(rules(&want).into_iter().filter(|x| !now.contains(x))).collect();
        if !rules(&want).is_empty() && left != rules(&want) && rules(&now).iter().all(|x| gone.contains(x) || want.contains(x)) {
            out.push(format!("/{path} remove [find]"));
            now.retain(|x| x.path != path);
            gone.retain(|x| x.path != path);
        }
    }
    // One number for all: with a new one every connection is written anew.
    let number = |t: &[Item]| t.iter().find(|x| x.path == "routing bgp connection").map(|x| x.get("as").to_string());
    if number(&now).is_some() && number(&want).is_some() && number(&now) != number(&want) {
        out.push("/routing bgp connection remove [find]".into());
        now.retain(|x| x.path != "routing bgp connection");
        gone.retain(|x| x.path != "routing bgp connection");
    }
    // Rules are asked in their order, and new ones come last: a chain that changes is written anew.
    let chain = |t: &[Item], c: &str| -> Vec<Item> { t.iter().filter(|x| x.path == "routing filter rule" && x.get("chain") == c).cloned().collect() };
    let mut chains: Vec<String> = want.iter().filter(|x| x.path == "routing filter rule").map(|x| x.get("chain").to_string()).collect();
    chains.dedup();
    for c in chains {
        let (a, b) = (chain(&now, &c), chain(&want, &c));
        if !a.is_empty() && !b.starts_with(&a) {
            out.push(format!("/routing filter rule remove [find chain={}]", quote(&c)));
            now.retain(|x| x.path != "routing filter rule" || x.get("chain") != c);
            gone.retain(|x| x.path != "routing filter rule" || x.get("chain") != c);
        }
    }
    // Backwards: what stands on something else goes first.
    for x in now.iter().rev().filter(|x| gone.contains(x) && !want.contains(x)) {
        if twin(x, &want).is_none() && MENUS.iter().any(|m| m.path == x.path && m.list) {
            if x.path == "interface ethernet" {
                for (k, _) in x.kv.iter().filter(|k| k.0 != "default-name") {
                    out.push(format!("/interface ethernet set {} {k}={}", find(x), if k == "disabled" { "no".into() } else if k == "name" { x.get("default-name").to_string() } else { "\"\"".into() }));
                }
            } else {
                out.push(format!("/{} remove {}", x.path, find(x)));
            }
        }
    }
    for x in want.iter().filter(|x| !now.contains(x)) {
        let one = MENUS.iter().any(|m| m.path == x.path && !m.list);
        match twin(x, &now) {
            None if x.path != "interface ethernet" => out.push(x.line()),
            old => {
                let empty = Item { path: x.path, kv: vec![] };
                let old = old.unwrap_or(empty);
                let mut set: Vec<String> = x.kv.iter().filter(|k| k.0 != "default-name" && !old.kv.contains(k)).map(|(k, v)| format!("{k}={}", quote(v))).collect();
                let mut again = false;
                for (k, _) in old.kv.iter().filter(|o| !x.kv.iter().any(|k| k.0 == o.0)) {
                    match k.as_str() {
                        "disabled" | "edge" | "vlan-filtering" | "blackhole" | "passive" => set.push(format!("{k}=no")),
                        "advertise" => set.push("advertise=yes".into()),
                        "pvid" | "distance" => set.push(format!("{k}=1")),
                        "frame-types" => set.push("frame-types=admit-all".into()),
                        "protocol-mode" => set.push("protocol-mode=rstp".into()),
                        "output.default-originate" => set.push("output.default-originate=never".into()),
                        "nexthop-choice" => set.push("nexthop-choice=default".into()),
                        "multihop" => set.push("multihop=no".into()),
                        "preemption-mode" => set.push("preemption-mode=yes".into()),
                        "priority" if x.path == "interface vrrp" => set.push("priority=100".into()),
                        "output.redistribute" | "output.network" | "input.filter" | "output.filter-chain" | "tcp-md5-key" => set.push(format!("{k}=\"\"")),
                        "originate-default" => set.push("originate-default=never".into()),
                        "comment" | "redistribute" | "tagged" | "untagged" | "note" => set.push(format!("{k}=\"\"")),
                        "priority" if x.path == "interface bridge" => set.push("priority=0x8000".into()),
                        _ => again = true,
                    }
                }
                if set.is_empty() && !again {
                    continue;
                }
                let line = format!("/{} set {}{}", x.path, if x.path.starts_with("ip ipsec") { "[ find default=yes ] ".into() } else if one { String::new() } else { find(x) + " " }, set.join(" "));
                if again && !one {
                    out.push(format!("/{} remove {}", x.path, find(x)));
                    out.push(x.line());
                } else if set.iter().any(|s| s == "vlan-filtering=yes") {
                    // Last, so that nobody is locked out in between.
                    late.push(line);
                } else {
                    out.push(line);
                }
            }
        }
    }
    out.extend(late);
    out
}

/// Every command with its menu in front, long lines joined. `/export` leaves both out.
fn full(text: &str) -> Vec<(usize, String)> {
    let (mut out, mut here, mut held, mut at) = (vec![], String::new(), String::new(), 0);
    for (n, l) in text.lines().enumerate() {
        let t = l.trim();
        if held.is_empty() {
            at = n + 1;
        }
        if t.is_empty() && held.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(x) = t.strip_suffix('\\') {
            held += x;
            continue;
        }
        let line = std::mem::take(&mut held) + t;
        match aim(&line, &here) {
            What::Go(p) => here = p,
            What::Do(p, v, a) => out.push((at, format!("/{p} {v} {}", a.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join(" ")).trim_end().to_string())),
            _ if line.starts_with('/') && !line.contains(' ') => {
                // A menu that is not simulated: its lines follow.
                here = line.trim_start_matches('/').replace('/', " ");
            }
            _ if line.starts_with('/') || here.is_empty() => {
                // "/ip dns" with its lines after it, or a whole command.
                let whole = split(&line).iter().any(|w| VERBS.contains(&w.1.as_str()));
                if whole { out.push((at, line)) } else { here = line.trim_start_matches('/').into() }
            }
            _ => out.push((at, format!("/{here} {line}"))),
        }
    }
    out
}

/// The commands that bring a device that has `have` to what `want` says.
pub(crate) fn fit(have: &str, want: &str) -> Vec<String> {
    let have = tidy(&full(have).into_iter().map(|x| x.1).collect::<Vec<_>>());
    let (mut known, mut first, mut other) = (vec![], vec![], vec![]);
    for (_, l) in full(want) {
        match aim(&l, "") {
            // "set bridge1 vlan-filtering=yes" belongs to the bridge of the text.
            What::Do(p, v, a) if MENUS.iter().any(|m| m.path == p) && (v == "add" || v == "set") => {
                let picks = a.first().is_some_and(|x| !x.1.contains('=') && !x.1.starts_with('[')) || a.first().is_some_and(|x| x.1.starts_with('[') && p != "interface ethernet");
                if !picks || p == "interface bridge" && !a[0].1.starts_with('[') {
                    known.push(l);
                } else {
                    other.push(l);
                }
            }
            // What is taken away goes first.
            What::Do(_, v, _) if v == "remove" => first.push(l),
            _ => other.push(l),
        }
    }
    let goal = tidy(&known);
    // One interface has one job: an address and a place in a bridge exclude each other, and a new address takes the place of the old one.
    let (now, want) = (items(&have), items(&goal));
    let on = |list: &[Item], p: &str, i: &str| list.iter().any(|x| x.path == p && x.get("interface") == i);
    let mut gone = vec![];
    for x in now.iter().filter(|x| !want.iter().any(|w| w.path == x.path && key(w) == key(x))) {
        let i = x.get("interface");
        let away = match x.path {
            "ip address" => {
                on(&want, "ip address", i) || on(&want, "interface bridge port", i) || Net::parse(x.get("address")).is_some_and(|a| want.iter().any(|w| w.path == x.path && Net::parse(w.get("address")).is_some_and(|b| b.overlaps(a))))
            }
            "interface bridge port" => on(&want, "ip address", i) || on(&want, "interface vlan", i),
            "ip route" => want.iter().any(|w| w.path == x.path && w.get("dst-address") == x.get("dst-address")),
            _ => false,
        };
        if away {
            gone.push(format!("/{} remove [find {}]", x.path, key(x).iter().map(|(k, v)| format!("{k}={}", quote(v))).collect::<Vec<_>>().join(" ")));
        }
    }
    // A neighbour of BGP that loses a setting, a filter for example, is written anew.
    let have: Vec<String> = have
        .into_iter()
        .filter(|l| {
            let one = items(std::slice::from_ref(l));
            let loses = |x: &Item| x.path == "routing bgp connection" && want.iter().any(|w| w.path == x.path && key(w) == key(x) && x.kv.iter().any(|k| !w.kv.iter().any(|y| y.0 == k.0)));
            match one.first().filter(|x| loses(x)) {
                Some(x) => {
                    gone.push(format!("/{} remove [find {}]", x.path, key(x).iter().map(|(k, v)| format!("{k}={}", quote(v))).collect::<Vec<_>>().join(" ")));
                    false
                }
                None => true,
            }
        })
        .collect();
    first.extend(gone);
    first.into_iter().chain(between(&have, &goal, &[])).chain(other).collect()
}

/// Each entry on a line of its own, always in the same form, so that two texts can be compared.
pub(crate) fn entries(text: &str) -> Vec<String> {
    let (known, other): (Vec<String>, Vec<String>) = full(text).into_iter().map(|x| x.1).partition(|l| match aim(l, "") {
        What::Do(p, v, _) => MENUS.iter().any(|m| m.path == p) && matches!(v.as_str(), "add" | "set"),
        _ => false,
    });
    tidy(&known).into_iter().chain(other).collect()
}
