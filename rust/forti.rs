//! Fortinet FortiGate: FortiOS keeps its configuration as tables of entries (`config`, `edit`, `set`, `next`, `end`).
//! The text is the configuration; the device is worked out from it.
use crate::acl::Proto;
use crate::ios::{Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::sim::{Answer, ProbeSpec};
use crate::wall::{Policy, Service, Wall, Zone, EVERY};
use std::collections::BTreeMap;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn err(kind: &'static str, out: impl Into<String>, code: i32) -> Reply {
    Reply { out: format!("{}\nCommand fail. Return code {code}", out.into()), error: Some(kind), closed: false }
}

/// One entry of a table, or the only one of a table without entries.
#[derive(Clone, PartialEq, Debug, Default)]
pub(crate) struct Row {
    key: String,
    sets: Vec<(String, Vec<String>)>,
    subs: Vec<Table>,
}
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Table {
    path: String,
    rows: Vec<Row>,
}

/// What a value is: s text, p one interface or zone, P several, a addresses, v services, i address, m address and mask,
/// n number, w words as they are, or the words that are possible.
struct Shape {
    path: &'static str,
    /// Entries: none, numbers or names.
    list: char,
    keys: &'static str,
    /// Settings of real devices that change nothing here.
    more: &'static str,
}
const fn t(path: &'static str, list: char, keys: &'static str, more: &'static str) -> Shape {
    Shape { path, list, keys, more }
}
static SHAPES: &[Shape] = &[
    t("system global", ' ', "hostname:s alias:s", "timezone admintimeout admin-sport admin-port admin-ssh-port gui-theme gui-device-latitude gui-device-longitude language pre-login-banner post-login-banner switch-controller vdom-mode admin-https-redirect daily-restart cfg-save proxy-and-explicit-proxy revision-image-auto-backup gui-auto-upgrade-setup-warning"),
    t("system interface", 's', "vdom:s ip:m allowaccess:w status:up|down type:physical|vlan|loopback|aggregate|tunnel|hard-switch description:s alias:s interface:p vlanid:n secondary-IP:enable|disable",
        "mode role device-identification lldp-transmission lldp-reception snmp-index speed mtu mtu-override estimated-upstream-bandwidth estimated-downstream-bandwidth monitor-bandwidth distance fortilink color dhcp-relay-service dhcp-relay-ip explicit-web-proxy member macaddr defaultgw dns-server-override stp lacp-mode auto-auth-extension-device switch-controller-access-vlan remote-ip"),
    t("system zone", 's', "intrazone:allow|deny interface:P description:s", "tagging"),
    t("firewall address", 's', "subnet:m type:ipmask|iprange start-ip:i end-ip:i associated-interface:p comment:s", "uuid color fqdn country allow-routing interface sub-type clearpass-spt macaddr"),
    t("firewall addrgrp", 's', "member:a comment:s", "uuid color allow-routing category exclude exclude-member"),
    t("firewall service custom", 's', "protocol:TCP/UDP/SCTP|TCP/UDP/UDP-Lite/SCTP|ICMP|IP tcp-portrange:w udp-portrange:w protocol-number:n comment:s", "category color visibility icmptype icmpcode session-ttl helper iprange fqdn uuid proxy"),
    t("firewall service group", 's', "member:v comment:s", "color uuid proxy"),
    t("firewall vip", 's', "extip:w mappedip:w extintf:p portforward:enable|disable protocol:tcp|udp extport:w mappedport:w comment:s", "uuid type color arp-reply id src-filter nat-source-vip"),
    t("firewall policy", 'n', "name:s srcintf:P dstintf:P action:accept|deny srcaddr:a dstaddr:a schedule:s service:v nat:enable|disable status:enable|disable comments:s",
        "uuid logtraffic logtraffic-start utm-status inspection-mode ssl-ssh-profile av-profile webfilter-profile dnsfilter-profile ips-sensor application-list ippool poolname groups users profile-type profile-group profile-protocol-options tcp-mss-sender tcp-mss-receiver internet-service internet-service-name match-vip srcaddr6 dstaddr6 srcaddr-negate dstaddr-negate service-negate fixedport traffic-shaper traffic-shaper-reverse global-label label auto-asic-offload captive-portal-exempt waf-profile wccp file-filter-profile geoip-anycast"),
    t("system dhcp server", 'n', "default-gateway:i netmask:i interface:p dns-server1:i dns-server2:i dns-server3:i status:enable|disable", "lease-time dns-service ntp-service timezone-option domain forticlient-on-net-status server-type"),
    t("router static", 'n', "dst:m gateway:i device:p distance:n blackhole:enable|disable status:enable|disable comment:s", "priority weight dynamic-gateway sdwan-zone link-monitor-exempt bfd internet-service"),
    t("router ospf", ' ', "router-id:i default-information-originate:enable|disable|always passive-interface:P", "auto-cost-ref-bandwidth default-metric distance abr-type spf-timers log-neighbour-changes restart-mode"),
    t("router bgp", ' ', "as:n router-id:i ebgp-multipath:enable|disable", "keepalive-timer holdtime-timer log-neighbour-changes graceful-restart ibgp-multipath network-import-check bestpath-med-missing-as-worst additional-path"),
];
/// Tables inside an entry.
static INNER: &[Shape] = &[
    t("system interface/secondaryip", 'n', "ip:m allowaccess:w", "detectserver detectprotocol ha-priority"),
    t("system dhcp server/ip-range", 'n', "start-ip:i end-ip:i", ""),
    t("router ospf/area", 'i', "", "type authentication default-cost shortcut"),
    t("router ospf/ospf-interface", 's', "interface:p cost:n priority:n", "network-type hello-interval dead-interval authentication bfd mtu-ignore ip"),
    t("router ospf/network", 'n', "prefix:m area:i", ""),
    t("router ospf/redistribute", 's', "status:enable|disable", "metric metric-type routemap tag"),
    t("router bgp/neighbor", 'i', "remote-as:n update-source:p ebgp-enforce-multihop:enable|disable next-hop-self:enable|disable password:s shutdown:enable|disable capability-default-originate:enable|disable route-reflector-client:enable|disable weight:n description:s", "soft-reconfiguration advertisement-interval keep-alive-timer holdtime-timer link-down-failover bfd send-community route-map-in route-map-out prefix-list-in prefix-list-out ebgp-multihop-ttl activate capability-graceful-restart"),
    t("router bgp/network", 'n', "prefix:m", "route-map backdoor"),
    t("router bgp/redistribute", 's', "status:enable|disable", "route-map"),
];
/// First words of tables a FortiGate has and netzy only keeps.
const KEPT: &[&str] = &["system", "firewall", "router", "user", "vpn", "log", "switch-controller", "wireless-controller", "webfilter", "antivirus", "ips", "application", "dnsfilter", "emailfilter", "endpoint-control", "web-proxy", "wanopt", "report", "voip", "waf", "dlp", "file-filter", "certificate", "authentication", "automation", "icap", "extension-controller", "casb", "videofilter", "monitoring", "sctp-filter", "ssh-filter", "cifs", "ztna", "virtual-patch", "ethernet-oam", "alertemail", "credential-store", "dpdk", "nsxt", "rule", "diameter-filter", "telemetry-controller"];

fn shape(path: &str) -> Option<&'static Shape> {
    SHAPES.iter().chain(INNER).find(|s| s.path == path)
}
fn key_type(path: &str, k: &str) -> Option<&'static str> {
    shape(path)?.keys.split(' ').find_map(|x| x.split_once(':').filter(|x| x.0 == k).map(|x| x.1))
}

static SERVICES: &[(&str, &[(Proto, u16, u16)])] = {
    use Proto::*;
    &[
        ("ALL", &[(Any, 0, 0)]), ("ALL_TCP", &[(Tcp, 1, 65535)]), ("ALL_UDP", &[(Udp, 1, 65535)]), ("ALL_ICMP", &[(Icmp, 0, 0)]), ("PING", &[(Icmp, 0, 0)]), ("TRACEROUTE", &[(Udp, 33434, 33535)]),
        ("HTTP", &[(Tcp, 80, 80)]), ("HTTPS", &[(Tcp, 443, 443)]), ("SSH", &[(Tcp, 22, 22)]), ("TELNET", &[(Tcp, 23, 23)]), ("FTP", &[(Tcp, 21, 21)]), ("TFTP", &[(Udp, 69, 69)]),
        ("DNS", &[(Tcp, 53, 53), (Udp, 53, 53)]), ("DHCP", &[(Udp, 67, 68)]), ("NTP", &[(Tcp, 123, 123), (Udp, 123, 123)]), ("SNMP", &[(Tcp, 161, 162), (Udp, 161, 162)]), ("SYSLOG", &[(Udp, 514, 514)]),
        ("SMTP", &[(Tcp, 25, 25)]), ("SMTPS", &[(Tcp, 465, 465)]), ("IMAP", &[(Tcp, 143, 143)]), ("IMAPS", &[(Tcp, 993, 993)]), ("POP3", &[(Tcp, 110, 110)]), ("RDP", &[(Tcp, 3389, 3389)]), ("SMB", &[(Tcp, 445, 445)]),
        ("LDAP", &[(Tcp, 389, 389), (Udp, 389, 389)]), ("RADIUS", &[(Udp, 1812, 1813)]), ("SIP", &[(Tcp, 5060, 5060), (Udp, 5060, 5060)]), ("BGP", &[(Tcp, 179, 179)]), ("GRE", &[(Gre, 0, 0)]), ("ESP", &[(Esp, 0, 0)]), ("IKE", &[(Udp, 500, 500), (Udp, 4500, 4500)]),
    ]
};

/// Words of a line; what stands in quotes is one word.
fn words(l: &str) -> Vec<String> {
    let (mut out, mut cur, mut open, mut any) = (vec![], String::new(), false, false);
    let mut c = l.chars().peekable();
    while let Some(x) = c.next() {
        match x {
            '\\' if open => cur.extend(c.next()),
            '"' => (open, any) = (!open, true),
            x if x.is_whitespace() && !open => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            x => cur.push(x),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Row {
    fn get(&self, k: &str) -> &[String] {
        self.sets.iter().find(|s| s.0 == k).map(|s| &s.1[..]).unwrap_or(&[])
    }
    fn one(&self, k: &str) -> &str {
        self.get(k).first().map(String::as_str).unwrap_or("")
    }
    fn put(&mut self, k: &str, v: Vec<String>) {
        match self.sets.iter_mut().find(|s| s.0 == k) {
            Some(s) => s.1 = v,
            None => self.sets.push((k.into(), v)),
        }
    }
    fn with(mut self, k: &str, v: &[&str]) -> Row {
        self.put(k, v.iter().map(|x| x.to_string()).collect());
        self
    }
    fn new(key: impl ToString) -> Row {
        Row { key: key.to_string(), ..Default::default() }
    }
    fn sub(&self, name: &str) -> &[Row] {
        self.subs.iter().find(|t| t.path.ends_with(&format!("/{name}"))).map(|t| &t.rows[..]).unwrap_or(&[])
    }
    fn ip(&self, k: &str) -> Option<Ip> {
        self.one(k).parse().ok()
    }
    /// "10.0.0.1 255.255.255.0" or 10.0.0.1/24.
    fn net(&self, k: &str) -> Option<Net> {
        pair(self.get(k))
    }
}

fn pair(w: &[String]) -> Option<Net> {
    match w {
        [a] => if a.contains('/') { Net::parse(a) } else { Some(Net::new(a.parse().ok()?, 32)) },
        [a, m] => Some(Net::new(a.parse().ok()?, len_of(m.parse().ok()?)?)),
        _ => None,
    }
}

/// A place in the tables: path of the table, key of the entry, and so on inwards.
type At = Vec<(String, Option<String>)>;

fn parse(text: &[String]) -> Vec<Table> {
    let mut all: Vec<Table> = vec![];
    let mut at: At = vec![];
    for l in text {
        let w = words(l);
        match w.first().map(String::as_str) {
            Some("config") => {
                let name = w[1..].join(" ");
                let path = at.last().map(|p| format!("{}/{name}", p.0)).unwrap_or(name);
                at.push((path, None));
                open(&mut all, &at);
            }
            Some("edit") if !at.is_empty() && w.len() > 1 => {
                at.last_mut().unwrap().1 = Some(w[1].clone());
                open(&mut all, &at);
            }
            Some("set") if w.len() > 1 && !at.is_empty() => open(&mut all, &at).unwrap().put(&w[1], w[2..].to_vec()),
            Some("next") if !at.is_empty() => at.last_mut().unwrap().1 = None,
            Some("end") => {
                at.pop();
            }
            _ => {}
        }
    }
    all
}

/// The entry at a place; it and what is around it are made when they are missing. None: a table with entries, and no entry is meant.
fn open<'a>(all: &'a mut Vec<Table>, at: &[(String, Option<String>)]) -> Option<&'a mut Row> {
    let (path, key) = at.first()?;
    let k = all.iter().position(|t| t.path == *path).unwrap_or_else(|| {
        all.push(Table { path: path.clone(), rows: vec![] });
        all.len() - 1
    });
    let single = shape(path).is_some_and(|s| s.list == ' ');
    let key = match key {
        Some(k) => k.clone(),
        None if single || shape(path).is_none() => String::new(),
        None => return None,
    };
    let rows = &mut all[k].rows;
    let n = rows.iter().position(|r| r.key == key).unwrap_or_else(|| {
        rows.push(Row::new(&key));
        rows.len() - 1
    });
    if at.len() == 1 { Some(&mut rows[n]) } else { open(&mut rows[n].subs, &at[1..]) }
}

fn value(path: &str, k: &str, v: &[String]) -> String {
    match key_type(path, k) {
        Some("s" | "p" | "P" | "a" | "v") => v.iter().map(|x| quoted(x)).collect::<Vec<_>>().join(" "),
        Some(_) => v.join(" "),
        None => v.iter().map(|x| if x.is_empty() || !x.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c)) { quoted(x) } else { x.clone() }).collect::<Vec<_>>().join(" "),
    }
}

fn write_rows(t: &Table, deep: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(deep);
    out.push(format!("{pad}config {}", t.path.rsplit('/').next().unwrap()));
    for r in &t.rows {
        write_row(&t.path, r, deep, out);
    }
    out.push(format!("{pad}end"));
}
fn write_row(path: &str, r: &Row, deep: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(deep);
    let inner = if r.key.is_empty() { format!("{pad}    ") } else { format!("{pad}        ") };
    if !r.key.is_empty() {
        let number = r.key.parse::<u32>().is_ok() && shape(path).is_some_and(|s| s.list == 'n') || shape(path).is_some_and(|s| s.list == 'i' && path.contains("area"));
        out.push(format!("{pad}    edit {}", if number { r.key.clone() } else { quoted(&r.key) }));
    }
    for (k, v) in &r.sets {
        out.push(format!("{inner}set {k} {}", value(path, k, v)).trim_end().to_string());
    }
    for s in &r.subs {
        write_rows(s, inner.len() / 4, out);
    }
    if !r.key.is_empty() {
        out.push(format!("{pad}    next"));
    }
}
fn lines(all: &[Table]) -> Vec<String> {
    let mut out = vec![];
    all.iter().for_each(|t| write_rows(t, 0, &mut out));
    out
}

/// What FortiOS does not show, because it is so without being said.
fn usual(path: &str, k: &str, v: &[String]) -> bool {
    let one = v.first().map(String::as_str).unwrap_or("");
    v.is_empty()
        || matches!((path, k, one), ("system interface", "status", "up") | ("system interface", "secondary-IP", "disable") | ("system interface", "vdom", _) | ("system interface", "type", "physical" | "vlan") | ("system zone", "intrazone", "deny") | ("firewall address", "type", "ipmask") | ("firewall policy", "action", "deny") | ("firewall policy", "nat" , "disable") | ("firewall policy", "status", "enable")
            | ("router static", "status", "enable") | ("router static", "blackhole", "disable") | ("router static", "distance", "10") | ("system dhcp server", "status", "enable") | ("router ospf", "default-information-originate", "disable") | ("firewall vip", "portforward", "disable") | ("firewall service custom", "protocol", "TCP/UDP/SCTP" | "TCP/UDP/UDP-Lite/SCTP"))
        || matches!((path, k), ("router static", "dst")) && pair(v).is_some_and(|n| n.len == 0)
        || path.starts_with("router ") && path.contains('/') && one == "disable"
}

/// The tables in their order, each entry with its settings in the order of the device.
pub(crate) fn tidy(text: &[String]) -> Vec<String> {
    let mut all = parse(text);
    fn order(t: &mut Table) {
        if shape(&t.path).is_none() {
            for r in &mut t.rows {
                r.subs.iter_mut().for_each(order);
                r.subs.retain(|t| !t.rows.is_empty());
            }
            t.rows.retain(|r| !r.key.is_empty() || !r.sets.is_empty() || !r.subs.is_empty());
        }
        if let Some(s) = shape(&t.path) {
            let keys: Vec<&str> = s.keys.split(' ').filter_map(|x| x.split_once(':')).map(|x| x.0).collect();
            for r in &mut t.rows {
                r.sets.retain(|(k, v)| !usual(&t.path, k, v));
                r.sets.sort_by_key(|(k, _)| keys.iter().position(|x| x == k).unwrap_or(99));
                r.subs.iter_mut().for_each(order);
                r.subs.retain(|t| !t.rows.is_empty());
                let rank = |t: &Table| INNER.iter().position(|s| s.path == t.path).unwrap_or(99);
                r.subs.sort_by_key(rank);
            }
        }
    }
    all.iter_mut().for_each(order);
    // A table that is there but says nothing, and a port nobody touched.
    for t in &mut all {
        if t.path == "system interface" {
            t.rows.retain(|r| !r.sets.is_empty() || !r.subs.is_empty());
        }
        if t.path == "system global" {
            t.rows.retain(|r| !r.sets.is_empty());
        }
    }
    all.retain(|t| !t.rows.is_empty());
    all.sort_by_key(|t| SHAPES.iter().position(|s| s.path == t.path).unwrap_or(99));
    lines(&all)
}

fn rows<'a>(all: &'a [Table], path: &str) -> &'a [Row] {
    all.iter().find(|t| t.path == path).map(|t| &t.rows[..]).unwrap_or(&[])
}

fn port_spans(w: &[String]) -> Option<Vec<(u16, u16)>> {
    w.iter().map(|x| {
        // What stands after a colon is about the port of the one who asks.
        let x = x.split(':').next().unwrap();
        let (a, b) = x.split_once('-').unwrap_or((x, x));
        let (a, b) = (a.parse().ok()?, b.parse().ok()?);
        (a <= b && a > 0).then_some((a, b))
    }).collect()
}

fn services(all: &[Table], names: &[String], deep: u8) -> Vec<Service> {
    let mut out = vec![];
    for n in names {
        if let Some(r) = rows(all, "firewall service custom").iter().find(|r| r.key == *n) {
            match r.one("protocol") {
                "ICMP" => out.push(Service { proto: Proto::Icmp, ports: None }),
                "IP" => out.push(Service { proto: match r.one("protocol-number") { "" | "0" => Proto::Any, "1" => Proto::Icmp, "6" => Proto::Tcp, "17" => Proto::Udp, "47" => Proto::Gre, "50" => Proto::Esp, _ => continue }, ports: None }),
                _ => for (k, proto) in [("tcp-portrange", Proto::Tcp), ("udp-portrange", Proto::Udp)] {
                    out.extend(port_spans(r.get(k)).unwrap_or_default().into_iter().map(|p| Service { proto, ports: Some(p) }));
                },
            }
        } else if let Some(r) = rows(all, "firewall service group").iter().find(|r| r.key == *n).filter(|_| deep < 5) {
            out.extend(services(all, r.get("member"), deep + 1));
        } else if let Some(s) = SERVICES.iter().find(|s| s.0 == n) {
            out.extend(s.1.iter().map(|(p, a, b)| Service { proto: *p, ports: (*a > 0).then_some((*a, *b)) }));
        }
    }
    out
}

fn spans(all: &[Table], names: &[String], deep: u8) -> Vec<(Ip, Ip)> {
    let mut out = vec![];
    for n in names {
        if n == "all" {
            out.push(EVERY);
        } else if let Some(r) = rows(all, "firewall address").iter().find(|r| r.key == *n) {
            if r.one("type") == "iprange" {
                out.extend(r.ip("start-ip").zip(r.ip("end-ip")));
            } else if r.get("subnet").is_empty() && !r.sets.iter().any(|s| matches!(s.0.as_str(), "fqdn" | "country")) {
                out.push(EVERY);
            } else {
                out.extend(r.net("subnet").map(|n| (n.network(), Ip::from(u32::from(n.network()) | !u32::from(n.mask())))));
            }
        } else if let Some(r) = rows(all, "firewall addrgrp").iter().find(|r| r.key == *n).filter(|_| deep < 5) {
            out.extend(spans(all, r.get("member"), deep + 1));
        } else if let Some(r) = rows(all, "firewall vip").iter().find(|r| r.key == *n) {
            // Who comes through this door stands before the inside address already.
            out.extend(r.one("mappedip").split('-').next().and_then(|x| x.parse().ok()).map(|x: Ip| (x, x)));
        }
    }
    out
}

pub(crate) type Bad = Vec<String>;

pub(crate) fn settle(d: &Device, text: &[String]) -> (Device, Bad) {
    let mut n = d.bare();
    let all = parse(text);
    let mut bad: Bad = vec![];
    let mut wall = Wall::default();
    if let Some(r) = rows(&all, "system global").first() {
        if !r.one("hostname").is_empty() {
            n.hostname = r.one("hostname").into();
        }
    }
    // Ports first: what lies on them needs them.
    for own in [true, false] {
        for r in rows(&all, "system interface") {
            let port = n.ifaces[..n.ports].iter().position(|f| f.name == r.key);
            if port.is_some() != own {
                continue;
            }
            let i = match port {
                Some(i) => i,
                None => {
                    let mut f;
                    if r.one("type") == "loopback" {
                        f = n.blank(r.key.clone(), PortKind::Loopback);
                    } else if !r.one("vlanid").is_empty() {
                        let Some(p) = n.iface(r.one("interface")).filter(|p| *p < n.ports) else {
                            bad.push(format!("{}: a VLAN needs the port it is on (set interface)", r.key));
                            continue;
                        };
                        f = n.blank(r.key.clone(), PortKind::Sub { parent: p });
                        f.mac = n.ifaces[p].mac;
                        f.tag = Some((r.one("vlanid").parse().unwrap_or(1), false));
                        if n.ifaces.iter().any(|x| x.kind == f.kind && x.tag == f.tag) {
                            bad.push(format!("{}: VLAN {} is on that port already", r.key, r.one("vlanid")));
                            continue;
                        }
                    } else {
                        if r.one("type").is_empty() {
                            bad.push(format!("there is no port {}", r.key));
                        }
                        continue;
                    }
                    n.ifaces.push(f);
                    n.ifaces.len() - 1
                }
            };
            n.ifaces[i].shutdown = r.one("status") == "down";
            n.ifaces[i].desc = if r.one("alias").is_empty() { r.one("description") } else { r.one("alias") }.into();
            if r.get("allowaccess").iter().any(|x| x == "ping") {
                wall.answers.insert(r.key.clone());
            }
            let second = if r.one("secondary-IP") == "enable" { r.sub("secondaryip") } else { &[] };
            for net in [Some(r)].into_iter().flatten().chain(second).filter_map(|r| r.net("ip")).filter(|x| !x.ip.is_unspecified()) {
            if let Some(o) = n.ifaces.iter().find(|f| f.ips.iter().any(|x| x.overlaps(net))) {
                bad.push(format!("{}: {net} overlaps with an address of {}", r.key, o.name));
                continue;
            }
            n.ifaces[i].ips.push(net);
            }
        }
    }
    let known = |n: &Device, x: &str| n.iface(x).is_some();
    for r in rows(&all, "system zone") {
        for p in r.get("interface").iter().filter(|p| !known(&n, p)) {
            bad.push(format!("zone {}: there is no interface {p}", r.key));
        }
        wall.zones.insert(r.key.clone(), Zone { ports: r.get("interface").to_vec(), open: r.one("intrazone") == "allow" });
    }
    for r in rows(&all, "firewall vip") {
        let (Some(out), Some(inside)) = (r.one("extip").split('-').next().and_then(|x| x.parse::<Ip>().ok()), r.one("mappedip").split('-').next().and_then(|x| x.parse().ok())) else {
            bad.push(format!("vip {}: extip and mappedip are needed", r.key));
            continue;
        };
        let forward = r.one("portforward") == "enable";
        let port = |k: &str| r.one(k).split('-').next().and_then(|x| x.parse::<u16>().ok());
        let o = port("extport").unwrap_or(0);
        if forward && o == 0 {
            bad.push(format!("vip {}: extport is needed with portforward", r.key));
            continue;
        }
        let at = match r.one("extintf") { "any" => "", x => x };
        n.doors.push(crate::door::Door { proto: forward.then_some(if r.one("protocol") == "udp" { Proto::Udp } else { Proto::Tcp }), outside: (!out.is_unspecified()).then_some(out), oport: o, inside, iport: port("mappedport").unwrap_or(o), at: at.into() });
    }
    for r in rows(&all, "firewall policy") {
        let p = Policy {
            id: r.key.parse().unwrap_or(0),
            name: r.one("name").into(),
            from: r.get("srcintf").to_vec(),
            to: r.get("dstintf").to_vec(),
            src: spans(&all, r.get("srcaddr"), 0),
            dst: spans(&all, r.get("dstaddr"), 0),
            services: services(&all, r.get("service"), 0),
            allow: r.one("action") == "accept",
            nat: r.one("nat") == "enable",
            off: r.one("status") == "disable",
        };
        wall.policies.push(p);
    }
    for r in rows(&all, "router static").iter().filter(|r| r.one("status") != "disable") {
        let net = if r.get("dst").is_empty() { Net::new(Ip::UNSPECIFIED, 0) } else { r.net("dst").map(|n| Net::new(n.network(), n.len)).unwrap_or(Net::new(Ip::UNSPECIFIED, 0)) };
        let hole = r.one("blackhole") == "enable";
        let (via, out) = (r.ip("gateway").filter(|g| !g.is_unspecified()), if hole { "blackhole" } else { r.one("device") });
        if !hole && !known(&n, out) {
            bad.push(format!("route {}: there is no interface {out}", r.key));
            continue;
        }
        n.routes.push(Static { net, via: if hole { None } else { via }, out: (!out.is_empty()).then(|| out.to_string()), distance: r.one("distance").parse().unwrap_or(10), name: r.one("comment").into() });
    }
    for r in rows(&all, "system dhcp server").iter().filter(|r| r.one("status") != "disable") {
        let Some(i) = n.iface(r.one("interface")) else {
            bad.push(format!("dhcp server {}: there is no interface {}", r.key, r.one("interface")));
            continue;
        };
        let ranges: Vec<(Ip, Ip)> = r.sub("ip-range").iter().filter_map(|x| x.ip("start-ip").zip(x.ip("end-ip"))).collect();
        let first = ranges.first().map(|x| x.0);
        let mask = r.ip("netmask").and_then(len_of);
        let net = first.zip(mask).map(|(a, m)| { let n = Net::new(a, m); Net::new(n.network(), m) });
        let dns: Vec<Ip> = ["dns-server1", "dns-server2", "dns-server3"].iter().filter_map(|k| r.ip(k)).collect();
        if ranges.is_empty() {
            bad.push(format!("dhcp server {}: it has no addresses to give away (config ip-range)", r.key));
            continue;
        }
        n.pools.insert(r.key.clone(), crate::services::Pool { net, gateway: r.ip("default-gateway"), dns, ranges, skip: vec![] });
        n.ifaces[i].serve = true;
        n.dhcp_on = true;
    }
    if let Some(r) = rows(&all, "router ospf").first().filter(|r| r.ip("router-id").is_some()) {
        let mut o = crate::proto::Ospf::new(0);
        o.id = r.ip("router-id");
        o.default = match r.one("default-information-originate") { "always" => Some(true), "enable" => Some(false), _ => None };
        let area = |s: &str| s.parse::<Ip>().ok().map(u32::from);
        for x in r.sub("network") {
            match (x.net("prefix"), area(x.one("area"))) {
                (Some(p), Some(a)) if r.sub("area").iter().any(|y| area(&y.key) == Some(a)) => o.nets.push((p.network(), Ip::from(!u32::from(p.mask())), a)),
                _ => bad.push(format!("ospf network {}: it needs a prefix and an area that exists (config area)", x.key)),
            }
        }
        for x in r.sub("redistribute").iter().filter(|x| x.one("status") == "enable") {
            match x.key.as_str() {
                "connected" => o.connected = true,
                "static" => o.statics = true,
                _ => {}
            }
        }
        for x in r.sub("ospf-interface") {
            if let Some(i) = n.iface(x.one("interface")) {
                n.ifaces[i].ospf_cost = x.one("cost").parse().ok().filter(|c| *c > 0);
                n.ifaces[i].ospf_prio = x.one("priority").parse().ok();
            }
        }
        for p in r.get("passive-interface") {
            if let Some(i) = n.iface(p) {
                n.ifaces[i].ospf_passive = Some(true);
            }
        }
        n.ospf = Some(o);
    }
    if let Some(r) = rows(&all, "router bgp").first().filter(|r| r.one("as").parse::<u32>().is_ok_and(|a| a > 0)) {
        let mut b = crate::bgp::Bgp { asn: r.one("as").parse().unwrap(), id: r.ip("router-id"), ..Default::default() };
        if r.one("ebgp-multipath") == "enable" {
            b.multi.0 = 8;
        }
        b.nets = r.sub("network").iter().filter_map(|x| x.net("prefix")).map(|n| Net::new(n.network(), n.len)).collect();
        for x in r.sub("redistribute").iter().filter(|x| x.one("status") == "enable") {
            match x.key.as_str() {
                "connected" => b.connected = true,
                "static" => b.statics = true,
                "ospf" => b.ospf = true,
                _ => {}
            }
        }
        for x in r.sub("neighbor") {
            let (Ok(ip), Ok(asn)) = (x.key.parse::<Ip>(), x.one("remote-as").parse::<u32>()) else {
                bad.push(format!("bgp neighbor {}: remote-as is needed", x.key));
                continue;
            };
            let on = |k: &str| x.one(k) == "enable";
            b.peers.insert(ip, crate::bgp::Peer {
                asn,
                source: Some(x.one("update-source").to_string()).filter(|s| !s.is_empty()),
                hops: on("ebgp-enforce-multihop").then_some(255),
                next_self: on("next-hop-self"),
                off: on("shutdown"),
                desc: x.one("description").into(),
                weight: x.one("weight").parse().ok(),
                default: on("capability-default-originate"),
                key: Some(x.one("password").to_string()).filter(|s| !s.is_empty()),
                client: on("route-reflector-client"),
                community: true,
                ..Default::default()
            });
        }
        n.bgp = Some(b);
    }
    n.wall = Some(wall);
    (n, bad)
}

pub(crate) fn prompt(d: &Device, s: &Session) -> String {
    let place = s.path.last().map(|p| {
        let w = words(p);
        format!(" ({})", w.last().cloned().unwrap_or_default())
    });
    format!("{}{} # ", d.hostname, place.unwrap_or_default())
}

/// The place a session stands at, out of its path of `config …` and `edit …`.
fn place(s: &Session) -> At {
    let mut at: At = vec![];
    for p in &s.path {
        let w = words(p);
        if w[0] == "config" {
            let name = w[1..].join(" ");
            let path = at.last().map(|p| format!("{}/{name}", p.0)).unwrap_or(name);
            at.push((path, None));
        } else {
            at.last_mut().unwrap().1 = Some(w[1].clone());
        }
    }
    at
}

fn table<'a>(all: &'a mut Vec<Table>, at: &[(String, Option<String>)]) -> &'a mut Table {
    open(all, at);
    let (path, key) = &at[0];
    let t = all.iter().position(|t| t.path == *path).unwrap();
    if at.len() == 1 {
        return &mut all[t];
    }
    let key = key.clone().unwrap_or_default();
    let r = all[t].rows.iter().position(|r| r.key == key).unwrap();
    table(&mut all[t].rows[r].subs, &at[1..])
}

fn outside_list(v: &str, x: &str) -> bool {
    !v.split('|').any(|y| y == x)
}

/// Why a value is not taken, or the value as it is kept.
fn checked(d: &Device, all: &[Table], path: &str, k: &str, v: Vec<String>) -> Result<Vec<String>, String> {
    let Some(kind) = key_type(path, k) else { return Ok(v) };
    let first = v.first().cloned().unwrap_or_default();
    let no = |x: &str| Err(format!("value parse error before '{x}'"));
    let missing = |x: &str| Err(format!("entry not found in datasource\n\nvalue parse error before '{x}'"));
    let named = |p: &str, x: &str| rows(all, p).iter().any(|r| r.key == x);
    if v.is_empty() {
        return Err("incomplete command in the end".into());
    }
    match kind {
        "s" | "w" => {
            if k.ends_with("portrange") && port_spans(&v).is_none() {
                return no(&first);
            }
            if matches!(k, "extip" | "mappedip") && first.split('-').any(|x| x.parse::<Ip>().is_err()) {
                return no(&first);
            }
            if k == "allowaccess" {
                if let Some(x) = v.iter().find(|x| !["ping", "https", "ssh", "http", "telnet", "snmp", "fgfm", "radius-acct", "probe-response", "fabric", "ftm", "speed-test", "scim"].contains(&x.as_str())) {
                    return no(x);
                }
            }
            Ok(v)
        }
        "n" => match first.parse::<u32>() {
            Ok(n) if k != "vlanid" || (1..=4094).contains(&n) => Ok(vec![n.to_string()]),
            _ => no(&first),
        },
        "i" => if first.parse::<Ip>().is_ok() { Ok(v) } else { no(&first) },
        "m" => match pair(&v) {
            Some(n) => {
                let ip = if matches!(k, "subnet" | "dst" | "prefix") { n.network() } else { n.ip };
                Ok(vec![ip.to_string(), n.mask().to_string()])
            }
            None => no(v.last().unwrap()),
        },
        "p" | "P" => {
            let zones = matches!(k, "srcintf" | "dstintf");
            for x in &v {
                if !(d.iface(x).is_some() || named("system interface", x) || k.ends_with("intf") && x == "any" || zones && named("system zone", x)) {
                    return missing(x);
                }
                if let Some(z) = rows(all, "system zone").iter().find(|z| zones && z.get("interface").contains(x)) {
                    return Err(format!("netzy: {x} belongs to the zone {}; a policy names the zone\n\nvalue parse error before '{x}'", z.key));
                }
            }
            Ok(v)
        }
        "a" => match v.iter().find(|x| *x != "all" && *x != "none" && !["firewall address", "firewall addrgrp", "firewall vip"].iter().any(|p| named(p, x))) {
            Some(x) => missing(x),
            None => Ok(v),
        },
        "v" => match v.iter().find(|x| !SERVICES.iter().any(|s| s.0 == *x) && !["firewall service custom", "firewall service group"].iter().any(|p| named(p, x))) {
            Some(x) => missing(x),
            None => Ok(v),
        },
        words => if outside_list(words, &first) { no(&first) } else { Ok(v) },
    }
}

/// What an entry has to say before it is taken.
fn lacks(path: &str, r: &Row) -> Option<&'static str> {
    let need: &[&str] = match path {
        "firewall policy" => &["srcintf", "dstintf", "srcaddr", "dstaddr", "service"],
        "firewall vip" => &["extip", "mappedip"],
        "system dhcp server" => &["interface", "netmask"],
        "router bgp/neighbor" => &["remote-as"],
        "router ospf/network" | "router bgp/network" => &["prefix"],
        "router static" if r.one("blackhole") != "enable" => &["device"],
        "system dhcp server/ip-range" => &["start-ip", "end-ip"],
        "system interface" if !r.one("vlanid").is_empty() => &["interface"],
        _ => &[],
    };
    need.iter().find(|k| r.get(k).is_empty()).copied()
}

static EXEC: &[&str] = &[
    "config", "show", "show full-configuration", "get system status", "get system interface physical", "get system arp", "get system session list", "get router info routing-table all", "get router info routing-table details",
    "get router info ospf neighbor", "get router info bgp summary", "get router info bgp network", "diagnose ip arp list", "diagnose ip address list", "diagnose sys session clear", "diagnose ip arp flush", "execute ping", "execute traceroute", "execute dhcp lease-list", "execute reboot", "execute factoryreset", "exit",
];

pub(crate) fn commands() -> Vec<(String, String)> {
    let mut t: Vec<(String, String)> = EXEC.iter().skip(1).map(|c| ("terminal".to_string(), c.to_string())).collect();
    for s in SHAPES.iter().chain(INNER) {
        let at = format!("config {}", s.path.replace('/', " > config "));
        t.push(("terminal".into(), at.clone()));
        t.extend(s.keys.split(' ').filter_map(|k| k.split_once(':')).map(|(k, v)| (at.clone(), format!("set {k} {}", match v { "s" => "WORD", "p" => "INTERFACE", "P" => "INTERFACE...", "a" => "ADDRESS...", "v" => "SERVICE...", "i" => "A.B.C.D", "m" => "A.B.C.D MASK", "n" => "NUMBER", "w" => "VALUE", x => x }))));
    }
    t
}

impl Lab {
    fn forti_keep(&mut self, d: usize, all: &[Table]) -> Option<String> {
        let text = tidy(&lines(all));
        let old = settle(&self.devices[d], &self.devices[d].text).1;
        let new = settle(&self.devices[d], &text).1;
        crate::dialect::settle(&mut self.devices[d], text);
        new.into_iter().find(|b| !old.contains(b))
    }

    pub(crate) fn forti_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        let w = words(line);
        let Some(first) = w.first().cloned() else { return ok("") };
        if first.starts_with('#') {
            return ok("");
        }
        if s.history.last().map(String::as_str) != Some(line.trim()) {
            s.history.push(line.trim().into());
            if s.history.len() > 200 {
                s.history.remove(0);
            }
        }
        let wrong = |x: &str| err("invalid", format!("command parse error before '{x}'"), -61);
        let verbs: &[&str] = if s.path.is_empty() { &["config", "show", "get", "diagnose", "execute", "exit"] } else { &["config", "edit", "set", "unset", "append", "next", "end", "abort", "delete", "purge", "move", "rename", "clone", "show", "get"] };
        let fit: Vec<&&str> = verbs.iter().filter(|v| v.starts_with(first.as_str())).collect();
        let verb = match (verbs.iter().find(|v| **v == first), &fit[..]) {
            (Some(v), _) => *v,
            (_, [v]) => **v,
            (_, []) => return if s.path.is_empty() || !["execute", "diagnose"].contains(&first.as_str()) { err("invalid", format!("Unknown action 0\n\ncommand parse error before '{first}'"), -61) } else { err("invalid", format!("command parse error before '{first}'\nnetzy: leave the table first (end)"), -61) },
            _ => return err("ambiguous", format!("ambiguous command before '{first}'"), -61),
        };
        match verb {
            "exit" => return Reply { closed: true, ..Default::default() },
            "show" | "get" if s.path.is_empty() || verb == "show" => return self.forti_show(d, s, verb, &w[1..]),
            "diagnose" | "execute" => return self.forti_do(d, verb, &w[1..]),
            _ => {}
        }
        let mut all = s.work.take().unwrap_or_else(|| parse(&self.devices[d].text));
        let r = self.forti_edit(d, s, verb, &w, &mut all);
        if !s.path.is_empty() && s.work.is_none() {
            s.work = Some(all);
        }
        if s.path.is_empty() {
            s.work = None;
        }
        r.unwrap_or_else(|| wrong(w.get(1).unwrap_or(&first)))
    }

    fn forti_edit(&mut self, d: usize, s: &mut Session, verb: &str, w: &[String], all: &mut Vec<Table>) -> Option<Reply> {
        let at = place(s);
        let here = at.last().map(|p| p.0.clone()).unwrap_or_default();
        let editing = s.path.last().is_some_and(|p| p.starts_with("edit ")) || shape(&here).is_some_and(|x| x.list == ' ') || !here.is_empty() && shape(&here).is_none();
        match verb {
            "config" => {
                let name = w[1..].join(" ");
                let path = if here.is_empty() { name.clone() } else { format!("{here}/{name}") };
                let known = shape(&path).is_some() || (if here.is_empty() { w.len() > 2 || name == "log" } else { shape(&here).is_none() || here.starts_with("system ") || here.starts_with("firewall ") || here.starts_with("router ") }) && KEPT.contains(&path.split(' ').next().unwrap_or(""));
                // Inside a table that is simulated, only what belongs there.
                if !known || name.is_empty() || !here.is_empty() && !editing {
                    return None;
                }
                s.path.push(format!("config {name}"));
                open(all, &place(s));
                return Some(ok(""));
            }
            "edit" => {
                let Some(shape_here) = Some(shape(&here)).filter(|x| x.is_none_or(|x| x.list != ' ')) else { return None };
                let mut key = w.get(1)?.clone();
                if s.path.last().is_some_and(|p| p.starts_with("edit ")) {
                    return None;
                }
                let t = table(all, &at);
                if shape_here.is_some_and(|x| x.list == 'n') {
                    let n: u32 = key.parse().ok()?;
                    if n == 0 {
                        key = (t.rows.iter().filter_map(|r| r.key.parse::<u32>().ok()).max().unwrap_or(0) + 1).to_string();
                    }
                }
                if shape_here.is_some_and(|x| x.list == 'i') && key.parse::<Ip>().is_err() {
                    return None;
                }
                let new = !t.rows.iter().any(|r| r.key == key);
                if here == "system interface" && new && self.devices[d].iface(&key).is_none() && key.len() > 15 {
                    return Some(err("rejected", "The string contains more than 15 characters", -1));
                }
                let untouched = new && !(here == "system interface" && self.devices[d].iface(&key).is_some());
                s.path.push(format!("edit {}", quoted(&key)));
                open(all, &place(s));
                return Some(ok(if untouched && shape_here.is_some() { format!("new entry '{key}' added") } else { String::new() }));
            }
            "set" | "append" | "unset" if editing => {
                let k = w.get(1)?.as_str();
                if let Some(x) = shape(&here) {
                    if key_type(&here, k).is_none() && !x.more.split(' ').any(|m| m == k) {
                        return None;
                    }
                }
                if verb == "unset" {
                    open(all, &at)?.sets.retain(|x| x.0 != k);
                    return Some(ok(""));
                }
                let mut v = w[2..].to_vec();
                if verb == "append" {
                    let old = open(all, &at)?.get(k).to_vec();
                    v = old.into_iter().chain(v).collect();
                    v.dedup();
                }
                match checked(&self.devices[d], all, &here, k, v) {
                    Ok(v) => open(all, &at)?.put(k, v),
                    Err(m) => return Some(err("rejected", m, if k.ends_with("intf") || key_type(&here, k).is_some_and(|t| matches!(t, "a" | "v" | "p" | "P")) { -3 } else { -61 })),
                }
                return Some(ok(""));
            }
            "delete" | "purge" | "move" | "rename" | "clone" if !editing => {
                let t = table(all, &at);
                let find = |t: &Table, k: &str| t.rows.iter().position(|r| r.key == k);
                let lost = || Some(err("rejected", "entry is not found in table", -3));
                match verb {
                    "purge" => t.rows.clear(),
                    "delete" => match find(t, w.get(1)?) {
                        Some(k) => {
                            let gone = t.rows.remove(k);
                            // What others still name stays.
                            if let Some(user) = used(all, &here, &gone.key) {
                                table(all, &at).rows.insert(k, gone);
                                return Some(err("rejected", format!("The entry is used by other {user} entries"), -23));
                            }
                        }
                        None => return lost(),
                    },
                    "move" => {
                        let (Some(a), Some(how @ ("before" | "after")), Some(b)) = (w.get(1), w.get(2).map(String::as_str), w.get(3)) else { return None };
                        let (Some(x), Some(_)) = (find(t, a), find(t, b)) else { return lost() };
                        let r = t.rows.remove(x);
                        let y = find(t, b).unwrap_or(0);
                        t.rows.insert(y + usize::from(how == "after"), r);
                    }
                    _ => {
                        let (Some(a), Some("to"), Some(b)) = (w.get(1), w.get(2).map(String::as_str), w.get(3)) else { return None };
                        let Some(x) = find(t, a) else { return lost() };
                        if find(t, b).is_some() {
                            return Some(err("rejected", "a duplicate entry already exists", -5));
                        }
                        if verb == "clone" {
                            let mut r = t.rows[x].clone();
                            r.key = b.clone();
                            t.rows.push(r);
                        } else {
                            t.rows[x].key = b.clone();
                        }
                    }
                }
                return Some(ok(""));
            }
            "abort" => {
                s.path.clear();
                return Some(ok(""));
            }
            "next" | "end" => {
                let entry = s.path.last().is_some_and(|p| p.starts_with("edit "));
                if verb == "next" && !entry {
                    return None;
                }
                if entry {
                    let key = at.last().unwrap().1.clone().unwrap_or_default();
                    let r = open(all, &at)?;
                    if let Some(k) = lacks(&here, r) {
                        table(all, &at).rows.retain(|r| r.key != key);
                        s.path.pop();
                        if verb == "end" {
                            s.path.pop();
                        }
                        return Some(err("rejected", format!("object check operator error, -56, discard the setting\nnetzy: the entry {key} needs \"set {k}\""), -56));
                    }
                    s.path.pop();
                }
                if verb == "end" {
                    s.path.pop();
                }
                // What is inside another entry counts when that one is done.
                if place(s).iter().any(|p| p.1.is_some()) || s.path.len() > 1 {
                    return Some(ok(""));
                }
                if let Some(m) = self.forti_keep(d, all) {
                    let m = format!("netzy: {m}");
                    return Some(if m.contains("overlaps") { err("rejected", format!("Subnets overlap between interfaces\n{m} (the entry is kept, but has no effect)"), -54) } else { Reply { out: format!("{m} (the entry is kept, but has no effect)"), error: Some("rejected"), closed: false } });
                }
                return Some(ok(""));
            }
            "get" => {
                let r = open(all, &at)?.clone();
                let x = shape(&here)?;
                return Some(ok(x.keys.split(' ').filter_map(|k| k.split_once(':')).map(|(k, _)| format!("{k:<20}: {}", r.get(k).join(" "))).collect::<Vec<_>>().join("\n")));
            }
            _ => {}
        }
        None
    }

    fn forti_show(&self, d: usize, s: &Session, verb: &str, w: &[String]) -> Reply {
        let dev = &self.devices[d];
        if verb == "show" {
            let w: Vec<&String> = w.iter().filter(|x| !x.starts_with("full")).collect();
            let all = s.work.clone().unwrap_or_else(|| parse(&dev.text));
            let at = place(s);
            let all = parse(&tidy(&lines(&all)));
            if let Some((path, key)) = at.first() {
                let Some(t) = all.iter().find(|t| t.path == *path) else { return ok("") };
                let mut out = vec![];
                match key {
                    Some(k) => t.rows.iter().filter(|r| r.key == *k).for_each(|r| {
                        write_row(path, r, 0, &mut out);
                    }),
                    None => write_rows(t, 0, &mut out),
                }
                return ok(out.join("\n"));
            }
            if w.is_empty() {
                let mut t = vec![format!("#config-version=netzy {} simulated device, FortiOS command dialect", env!("CARGO_PKG_VERSION")), "#This is not Fortinet software.".to_string()];
                t.extend(lines(&all));
                return ok(t.join("\n"));
            }
            // "show system interface port1": a table, or one entry of it.
            let path = w.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(" ");
            let mut out = vec![];
            if let Some(t) = all.iter().find(|t| t.path == path) {
                write_rows(t, 0, &mut out);
            } else if let Some(t) = all.iter().find(|t| path.strip_prefix(&t.path).is_some_and(|k| t.rows.iter().any(|r| r.key == k.trim()))) {
                let k = path[t.path.len()..].trim();
                write_rows(&Table { path: t.path.clone(), rows: t.rows.iter().filter(|r| r.key == k).cloned().collect() }, 0, &mut out);
            } else if shape(&path).is_some() {
                out = vec![format!("config {path}"), "end".into()];
            } else {
                return err("invalid", format!("command parse error before '{}'", w.last().unwrap()), -61);
            }
            return ok(out.join("\n"));
        }
        let what = w.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(" ");
        let mut t: Vec<String> = vec![];
        let dur = (self.now - dev.booted) / 1_000_000;
        match what.as_str() {
            "system status" => {
                t.push(format!("Version: netzy {} simulated FortiGate, FortiOS 7 command dialect\nThis is not Fortinet software.\nHostname: {}\nOperation Mode: NAT\nCurrent virtual domain: root\nSystem time: {}h{}m{}s after the start (simulated)", env!("CARGO_PKG_VERSION"), dev.hostname, dur / 3600, dur / 60 % 60, dur % 60));
            }
            "system interface physical" | "system interface" => {
                t.push("== [onboard]".into());
                for i in dev.ordered().into_iter().filter(|i| what == "system interface" || *i < dev.ports) {
                    let f = &dev.ifaces[i];
                    let ip = f.ips.first().map(|n| format!("{} {}", n.ip, n.mask())).unwrap_or("0.0.0.0 0.0.0.0".into());
                    t.push(format!("\t==[{}]\n\t\tmode: static\n\t\tip: {ip}\n\t\tipv6: ::/0\n\t\tstatus: {}\n\t\tspeed: {}", f.name, if self.up(d, i) { "up" } else { "down" }, if self.up(d, i) { "1000Mbps (Duplex: full)" } else { "n/a" }));
                }
            }
            "system arp" => {
                t.push("Address           Age(min)   Hardware Addr      Interface".into());
                t.extend(dev.arp.iter().map(|(ip, l)| format!("{:<18}{:<11}{:<19}{}", ip.to_string(), (self.now - l.at) / 60_000_000, l.mac.to_string(), dev.ifaces[l.iface].name)));
            }
            "system session list" => {
                t.push("PROTO   EXPIRE SOURCE           SOURCE-NAT       DESTINATION      DESTINATION-NAT".into());
                for (p, (a, b, n)) in &dev.flows {
                    let nat = dev.nat_table.iter().rev().find(|x| x.inside == *a && x.to == *b && x.id == *n).map(|x| x.outside.to_string()).unwrap_or("-".into());
                    t.push(format!("{p:<8}3599   {:<17}{nat:<17}{:<17}-", format!("{a}:{n}"), b.to_string()));
                }
            }
            "router info routing-table all" | "router info routing-table details" | "router info routing-table database" => {
                t.push("Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP\n       O - OSPF, IA - OSPF inter area\n       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n       E1 - OSPF external type 1, E2 - OSPF external type 2\n       i - IS-IS, L1 - IS-IS level-1, L2 - IS-IS level-2, ia - IS-IS inter area\n       * - candidate default\n\nRouting table for VRF=0".into());
                for r in self.table(d).iter().filter(|r| r.code != 'L') {
                    let mark = format!("{}{}{}", r.code, if r.net.len == 0 { "*" } else { "" }, if r.sub.is_empty() { String::new() } else { format!(" {}", r.sub) });
                    let out = r.hop.map(|h| dev.ifaces[h.0].name.clone());
                    t.push(match (r.code, r.via, out) {
                        ('C', _, Some(o)) => format!("{mark:<8}{} is directly connected, {o}", r.net),
                        (_, Some(v), Some(o)) => format!("{mark:<8}{} [{}/{}] via {v}, {o}{}", r.net, r.distance, r.metric, if r.code == 'S' { ", [1/0]" } else { "" }),
                        (_, None, Some(o)) => format!("{mark:<8}{} [{}/{}] is directly connected, {o}, [1/0]", r.net, r.distance, r.metric),
                        _ => format!("{mark:<8}{} [{}/{}] is a summary, Null, [1/0]", r.net, r.distance, r.metric),
                    });
                }
            }
            "router info ospf neighbor" => {
                let st = self.ospf();
                t.push("OSPF process 0, VRF 0:\nNeighbor ID     Pri   State           Dead Time   Address         Interface".into());
                for x in st.neighbors.get(&d).into_iter().flatten() {
                    t.push(format!("{:<16}{:>3}   {:<16}{:<12}{:<16}{}", x.id.to_string(), 1, self.state_word(&st, d, x), "00:00:35", x.ip.to_string(), dev.ifaces[x.iface].name));
                }
                t.extend(self.hints(&st, d));
            }
            "router info bgp summary" | "router info bgp neighbors" => {
                let Some(b) = &dev.bgp else { return ok("") };
                let st = self.bgp();
                t.push(format!("VRF 0 BGP router identifier {}, local AS number {}\n\nNeighbor        V         AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd", st.ids.get(&d).map(|x| x.to_string()).unwrap_or_default(), b.asn));
                for x in st.talks.get(&d).into_iter().flatten() {
                    let got = st.paths.get(&d).into_iter().flatten().filter(|p| p.from.is_some_and(|f| f.0 == x.peer)).count();
                    t.push(format!("{:<16}4 {:>10} {:>7} {:>7} {:>8} {:>4} {:>4} {:<8} {}", x.peer.to_string(), x.asn, 12, 12, 1, 0, 0, if x.why.is_none() { "00:05:00" } else { "never" }, if x.why.is_none() { got.to_string() } else { "Active".into() }));
                }
                t.extend(self.bgp_hints(&st, d));
            }
            "router info bgp network" => {
                let st = self.bgp();
                t.push("   Network          Next Hop            Metric     LocPrf Weight RouteTag Path".into());
                for p in st.paths.get(&d).into_iter().flatten() {
                    t.push(format!("*{} {:<17}{:<20}{:>6} {:>10} {:>6}        0 {}{}", if p.best { ">" } else { " " }, p.net.to_string(), p.next.to_string(), p.med, p.pref, p.weight, p.path.iter().map(|a| format!("{a} ")).collect::<String>(), p.origin));
                }
            }
            _ => return err("invalid", format!("command parse error before '{}'", w.last().map(String::as_str).unwrap_or("get")), -61),
        }
        ok(t.join("\n"))
    }

    fn forti_do(&mut self, d: usize, verb: &str, w: &[String]) -> Reply {
        let what: Vec<&str> = w.iter().map(String::as_str).collect();
        match (verb, &what[..]) {
            ("execute", ["ping", to]) => {
                let Some(dst) = self.named(to) else { return err("invalid", format!("Unable to resolve hostname {to}."), -1) };
                let probes = self.ping(d, ProbeSpec { size: 84, ..ProbeSpec::to(dst) }, 5);
                let mut t = vec![format!("PING {to} ({dst}): 56 data bytes")];
                for (n, p) in probes.iter().enumerate() {
                    match p.answer {
                        Answer::Reply => t.push(format!("64 bytes from {dst}: icmp_seq={n} ttl={} time={:.1} ms", p.ttl, p.us as f64 / 1000.0)),
                        Answer::NoRoute => t.push("sendto failed".into()),
                        _ => {}
                    }
                }
                let good: Vec<f64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| p.us as f64 / 1000.0).collect();
                t.push(format!("\n--- {to} ping statistics ---\n5 packets transmitted, {} packets received, {}% packet loss", good.len(), (5 - good.len()) * 20));
                if !good.is_empty() {
                    let (lo, hi) = good.iter().fold((f64::MAX, 0f64), |m, x| (m.0.min(*x), m.1.max(*x)));
                    t.push(format!("round-trip min/avg/max = {lo:.1}/{:.1}/{hi:.1} ms", good.iter().sum::<f64>() / good.len() as f64));
                }
                ok(t.join("\n"))
            }
            ("execute", ["traceroute", to]) => {
                let Some(dst) = self.named(to) else { return err("invalid", format!("Unable to resolve hostname {to}."), -1) };
                let hops = self.traceroute(d, ProbeSpec { udp: false, timeout: 1_000_000, size: 84, ..ProbeSpec::to(dst) }, 3, 32);
                let mut t = vec![format!("traceroute to {to} ({dst}), 32 hops max, 3 probe packets per hop, 84 byte packets")];
                for (n, h) in hops.iter().enumerate() {
                    t.push(format!("{:>2}  {}", n + 1, match h.iter().find_map(|p| p.from) {
                        Some(ip) => format!("{ip}  {}", h.iter().map(|p| if p.from.is_some() { format!("{:.3} ms", p.us as f64 / 1000.0) } else { "*".into() }).collect::<Vec<_>>().join("  ")),
                        None => "* * *".into(),
                    }));
                }
                ok(t.join("\n"))
            }
            ("execute", ["dhcp", "lease-list"]) => {
                let dev = &self.devices[d];
                let mut t = vec!["  IP\t\t\tMAC-Address\t\tServer-ID".to_string()];
                t.extend(dev.leases.iter().map(|(ip, l)| format!("  {ip}\t\t{}\t{}", l.0, l.1)));
                ok(t.join("\n"))
            }
            ("diagnose", ["ip", "arp", "list"]) => {
                let dev = &self.devices[d];
                ok(dev.arp.iter().map(|(ip, l)| format!("index={} ifname={} {ip} {} state=00000002", l.iface + 1, dev.ifaces[l.iface].name, l.mac)).collect::<Vec<_>>().join("\n"))
            }
            ("diagnose", ["ip", "address", "list"]) => {
                let dev = &self.devices[d];
                ok(dev.ifaces.iter().enumerate().flat_map(|(i, f)| f.ips.iter().map(move |n| format!("IP={}->{}/{} index={} devname={}", n.ip, n.ip, n.mask(), i + 1, f.name))).collect::<Vec<_>>().join("\n"))
            }
            ("diagnose", ["sys", "session", "clear"]) => {
                self.devices[d].flows.clear();
                self.devices[d].nat_table.clear();
                ok("")
            }
            ("diagnose", ["ip", "arp", "flush", ..]) => {
                self.devices[d].arp.clear();
                ok("")
            }
            ("execute", ["reboot" | "factoryreset"]) => {
                if what[0] == "factoryreset" {
                    self.devices[d].startup = None;
                }
                self.reload(d);
                ok(if what[0] == "reboot" { "This operation will reboot the system !\nDo you want to continue? (y/n)y" } else { "This operation will reset the system to factory default!\nDo you want to continue? (y/n)y" })
            }
            (_, x) => {
                let known = ["ping-options", "shutdown", "backup", "restore", "update-now", "ssh", "telnet", "log", "debug", "sniffer", "sys", "hardware", "vpn", "firewall", "test", "ha", "date", "time", "ping6", "formatlogdisk"];
                match x.first() {
                    Some(f) if known.contains(f) => Reply { out: "netzy does not simulate this yet.".into(), error: Some("unsupported"), closed: false },
                    Some(f) => err("invalid", format!("command parse error before '{f}'"), -61),
                    None => err("incomplete", "incomplete command in the end".to_string(), -160),
                }
            }
        }
    }

    fn forti_next(&self, d: usize, s: &Session, line: &str) -> Vec<String> {
        let done = line.ends_with(' ') || line.trim().is_empty();
        let mut w = words(line);
        let part = if done { String::new() } else { w.pop().unwrap_or_default() };
        let here = place(s).last().map(|p| p.0.clone()).unwrap_or_default();
        let editing = s.path.last().is_some_and(|p| p.starts_with("edit ")) || shape(&here).is_some_and(|x| x.list == ' ');
        let dev = &self.devices[d];
        let all = s.work.clone().unwrap_or_else(|| parse(&dev.text));
        let keys = |p: &str| rows(&all, p).iter().map(|r| r.key.clone()).collect::<Vec<_>>();
        let ports = || dev.ifaces.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
        let x: Vec<&str> = w.iter().map(String::as_str).collect();
        let mut out: Vec<String> = match &x[..] {
            [] if s.path.is_empty() => ["config", "diagnose", "execute", "exit", "get", "show"].map(String::from).to_vec(),
            [] if editing => ["abort", "append", "config", "end", "get", "next", "set", "show", "unset"].map(String::from).to_vec(),
            [] => ["abort", "clone", "delete", "edit", "end", "move", "purge", "rename", "show"].map(String::from).to_vec(),
            ["set" | "unset" | "append"] => shape(&here).map(|x| x.keys.split(' ').filter_map(|k| k.split_once(':')).map(|k| k.0.to_string()).collect()).unwrap_or_default(),
            ["edit" | "delete"] if here == "system interface" => ports(),
            ["edit" | "delete" | "move" | "rename" | "clone"] => keys(&here),
            ["set" | "append", k, ..] => match key_type(&here, k) {
                Some("p" | "P") => ports().into_iter().chain(keys("system zone")).chain(k.ends_with("intf").then(|| "any".to_string())).collect(),
                Some("a") => ["all".to_string()].into_iter().chain(["firewall address", "firewall addrgrp", "firewall vip"].iter().flat_map(|p| keys(p))).collect(),
                Some("v") => SERVICES.iter().map(|s| s.0.to_string()).chain(keys("firewall service custom")).chain(keys("firewall service group")).collect(),
                Some("m") => vec!["A.B.C.D".into()],
                Some("w") if *k == "allowaccess" => ["ping", "https", "ssh", "http", "snmp", "fgfm"].map(String::from).to_vec(),
                Some(x) if x.contains('|') => x.split('|').map(String::from).collect(),
                _ => vec![],
            },
            [verb, rest @ ..] => {
                let lists: Vec<String> = match *verb {
                    "config" if here.is_empty() => SHAPES.iter().map(|s| s.path.to_string()).collect(),
                    "config" => INNER.iter().filter_map(|s| s.path.strip_prefix(&format!("{here}/")).map(String::from)).collect(),
                    "show" => SHAPES.iter().map(|s| s.path.to_string()).chain(["full-configuration".into()]).collect(),
                    v => EXEC.iter().filter_map(|e| e.strip_prefix(&format!("{v} ")).map(String::from)).collect(),
                };
                lists.iter().filter_map(|l| {
                    let l: Vec<&str> = l.split(' ').collect();
                    l.starts_with(rest).then(|| l.get(rest.len()).map(|x| x.to_string())).flatten()
                }).collect()
            }
        };
        out.retain(|o| o.starts_with(&part));
        out.sort();
        out.dedup();
        out
    }

    pub(crate) fn forti_help(&self, d: usize, s: &Session, line: &str) -> String {
        self.forti_next(d, s, line.trim_end_matches('?')).join("\n")
    }

    pub(crate) fn forti_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        let l = self.forti_next(d, s, line);
        let [one] = &l[..] else { return None };
        if one == "A.B.C.D" {
            return None;
        }
        let keep = if line.ends_with(' ') { line.len() } else { line.rfind(' ').map_or(0, |k| k + 1) };
        Some(format!("{}{one} ", &line[..keep]))
    }

    pub(crate) fn forti_load(&mut self, d: usize, text: &str, boot: bool) -> Vec<(usize, String, &'static str, String)> {
        if boot {
            crate::dialect::settle(&mut self.devices[d], vec![]);
        }
        let mut s = Session::default();
        let mut bad = vec![];
        for (n, l) in text.lines().enumerate() {
            if l.trim().is_empty() || l.starts_with('#') || l.trim_start().starts_with("set uuid") {
                continue;
            }
            let r = self.forti_exec(d, &mut s, l);
            if let Some(e) = r.error {
                bad.push((n + 1, l.trim().to_string(), e, r.out.lines().find(|x| x.starts_with("netzy: ")).or(r.out.lines().next()).unwrap_or("").trim_start_matches("netzy: ").to_string()));
            }
        }
        while !s.path.is_empty() {
            self.forti_exec(d, &mut s, "end");
        }
        if boot {
            self.devices[d].startup = Some(self.devices[d].text.clone());
        }
        bad
    }
}

/// Which table still names this entry?
fn used(all: &[Table], path: &str, key: &str) -> Option<&'static str> {
    let kinds: &[&str] = match path {
        "system interface" => &["p", "P"],
        "system zone" => &["P"],
        "firewall address" | "firewall addrgrp" | "firewall vip" => &["a"],
        "firewall service custom" | "firewall service group" => &["v"],
        _ => return None,
    };
    SHAPES.iter().find(|s| rows(all, s.path).iter().any(|r| r.sets.iter().any(|(k, v)| key_type(s.path, k).is_some_and(|t| kinds.contains(&t)) && v.iter().any(|x| x == key)))).map(|s| s.path)
}

// ---- from the neutral device ----

/// Zones and policies by the names in the text, for whoever draws them.
pub(crate) fn state(d: &Device) -> Option<serde_json::Value> {
    use serde_json::json;
    let w = d.wall.as_ref().filter(|_| d.vendor == Vendor::Fortinet)?;
    let all = parse(&d.text);
    let on = |r: &Row, k: &str| r.one(k) == "enable";
    let keys = |l: &[&str]| l.iter().flat_map(|p| rows(&all, p)).map(|r| r.key.clone()).collect::<Vec<_>>();
    let places = keys(&["firewall address", "firewall addrgrp", "firewall vip"]);
    let kinds: Vec<String> = SERVICES.iter().map(|s| s.0.to_string()).chain(keys(&["firewall service custom", "firewall service group"])).collect();
    Some(json!({
        "zones": w.zones.iter().map(|(n, z)| json!({"name": n, "ports": z.ports, "open": z.open})).collect::<Vec<_>>(),
        "answers": w.answers,
        "policies": rows(&all, "firewall policy").iter().map(|r| json!({
            "id": r.key.parse::<u32>().unwrap_or(0), "name": r.one("name"), "from": r.get("srcintf"), "to": r.get("dstintf"), "source": r.get("srcaddr"), "destination": r.get("dstaddr"),
            "services": r.get("service"), "allow": r.one("action") == "accept", "nat": on(r, "nat"), "off": r.one("status") == "disable",
        })).collect::<Vec<_>>(),
        "addresses": places, "services": kinds,
    }))
}

/// What the neutral device says, as tables. A device without policies lets everything pass, and so does its text.
pub(crate) fn write(n: &Device, notes: &mut Vec<String>) -> Vec<String> {
    let mut all: Vec<Table> = vec![];
    let mut add = |path: &str, rows: Vec<Row>| if !rows.is_empty() { all.push(Table { path: path.into(), rows }) };
    add("system global", vec![Row::default().with("hostname", &[&n.hostname])]);
    let two = |x: Net| [x.ip.to_string(), x.mask().to_string()];
    let mut ports = vec![];
    for i in n.ordered() {
        let f = &n.ifaces[i];
        let mut r = Row::new(&f.name);
        match f.kind {
            PortKind::Physical => {}
            PortKind::Loopback => r = r.with("type", &["loopback"]),
            PortKind::Sub { parent } => r = r.with("interface", &[&n.ifaces[parent].name]).with("vlanid", &[&f.tag.map(|t| t.0).unwrap_or(1).to_string()]),
            _ => continue,
        }
        if let Some(x) = f.ips.first() {
            let x = two(*x);
            r = r.with("ip", &[&x[0], &x[1]]).with("allowaccess", &["ping"]);
        }
        if f.ips.len() > 1 {
            r = r.with("secondary-IP", &["enable"]);
            r.subs.push(Table { path: "system interface/secondaryip".into(), rows: f.ips[1..].iter().enumerate().map(|(k, x)| { let x = two(*x); Row::new(k + 1).with("ip", &[&x[0], &x[1]]).with("allowaccess", &["ping"]) }).collect() });
        }
        if f.shutdown {
            r = r.with("status", &["down"]);
        }
        if !f.desc.is_empty() {
            if f.desc.len() <= 25 { r = r.with("alias", &[&f.desc]) } else { r = r.with("description", &[&f.desc]) }
        }
        ports.push(r);
    }
    add("system interface", ports);
    // Addresses by their name, each once.
    let mut named: BTreeMap<String, Net> = BTreeMap::new();
    let mut policies: Vec<Row> = vec![];
    let id = |p: &Vec<Row>| (p.len() + 1).to_string();
    let inside: Vec<String> = n.ifaces.iter().filter(|f| f.nat_side == Some(true)).map(|f| f.name.clone()).collect();
    let mut vips = vec![];
    for x in &n.doors {
        let Some(i) = n.door_iface(x) else { continue };
        let name = match x.proto { Some(p) => format!("{}-{}-{}", x.inside, p.name(), x.oport), None => x.inside.to_string() };
        let mut r = Row::new(&name).with("extip", &[&x.outside.map(|o| o.to_string()).unwrap_or("0.0.0.0".into())]).with("mappedip", &[&x.inside.to_string()]).with("extintf", &[&n.ifaces[i].name]);
        if let Some(p) = x.proto {
            r = r.with("portforward", &["enable"]).with("protocol", &[p.name()]).with("extport", &[&x.oport.to_string()]).with("mappedport", &[&x.iport.to_string()]);
        }
        vips.push(r);
        policies.push(Row::new(id(&policies)).with("srcintf", &[&n.ifaces[i].name]).with("dstintf", &["any"]).with("action", &["accept"]).with("srcaddr", &["all"]).with("dstaddr", &[&name]).with("schedule", &["always"]).with("service", &["ALL"]));
    }
    for r in &n.nat {
        let Some(l) = n.acls.get(&r.list) else { continue };
        let nets: Vec<String> = l.rules.iter().filter(|x| x.permit).map(|x| {
            if x.src.len == 0 {
                return "all".into();
            }
            named.insert(x.src.to_string(), x.src);
            x.src.to_string()
        }).collect();
        if l.rules.iter().any(|x| !x.permit || x.dst.len > 0) {
            notes.push(format!("the translation of {} is simpler here: only the networks it is for are kept", r.list));
        }
        let from: Vec<&str> = if inside.is_empty() { vec!["any"] } else { inside.iter().map(String::as_str).collect() };
        let nets: Vec<&str> = nets.iter().map(String::as_str).collect();
        policies.push(Row::new(id(&policies)).with("srcintf", &from).with("dstintf", &[&r.out]).with("action", &["accept"]).with("srcaddr", &nets).with("dstaddr", &["all"]).with("schedule", &["always"]).with("service", &["ALL"]).with("nat", &["enable"]));
    }
    policies.push(Row::new(id(&policies)).with("srcintf", &["any"]).with("dstintf", &["any"]).with("action", &["accept"]).with("srcaddr", &["all"]).with("dstaddr", &["all"]).with("schedule", &["always"]).with("service", &["ALL"]));
    add("firewall address", named.iter().map(|(k, x)| { let x = two(*x); Row::new(k).with("subnet", &[&x[0], &x[1]]) }).collect());
    add("firewall vip", vips);
    add("firewall policy", policies);
    let mut servers = vec![];
    for (k, p) in n.pools.values().enumerate() {
        let Some(net) = p.net else { continue };
        let Some(f) = n.ifaces.iter().find(|f| f.ips.iter().any(|x| x.network() == net.network())) else { continue };
        let all = [(Ip::from(u32::from(net.network()) + 1), Ip::from((u32::from(net.network()) | !u32::from(net.mask())) - 1))];
        let own: Vec<(Ip, Ip)> = f.ips.iter().map(|x| (x.ip, x.ip)).collect();
        let less: Vec<(Ip, Ip)> = p.skip.iter().chain(&n.excluded).chain(&own).copied().collect();
        let free = crate::services::without(if p.ranges.is_empty() { &all } else { &p.ranges }, &less);
        let mut r = Row::new(k + 1).with("netmask", &[&net.mask().to_string()]).with("interface", &[&f.name]);
        if let Some(g) = p.gateway {
            r = r.with("default-gateway", &[&g.to_string()]);
        }
        for (k, x) in p.dns.iter().take(3).enumerate() {
            r = r.with(&format!("dns-server{}", k + 1), &[&x.to_string()]);
        }
        r.subs.push(Table { path: "system dhcp server/ip-range".into(), rows: free.iter().enumerate().map(|(k, x)| Row::new(k + 1).with("start-ip", &[&x.0.to_string()]).with("end-ip", &[&x.1.to_string()])).collect() });
        servers.push(r);
    }
    add("system dhcp server", servers);
    let mut routes = vec![];
    for r in &n.routes {
        let hole = r.out.as_deref() == Some("blackhole");
        let out = r.out.clone().filter(|o| !hole && n.iface(o).is_some()).or_else(|| n.ifaces.iter().find(|f| r.via.is_some_and(|v| f.ips.iter().any(|x| x.contains(v)))).map(|f| f.name.clone()));
        let x = two(r.net);
        let mut row = Row::new(routes.len() + 1).with("dst", &[&x[0], &x[1]]).with("distance", &[&r.distance.to_string()]);
        if hole {
            row = row.with("blackhole", &["enable"]);
        } else if let Some(o) = out {
            row = row.with("device", &[&o]);
        } else {
            notes.push(format!("route to {} was left out: FortiOS needs the interface, and no interface is in the network of its next hop", r.net));
            continue;
        }
        if let Some(v) = r.via {
            row = row.with("gateway", &[&v.to_string()]);
        }
        if !r.name.is_empty() {
            row = row.with("comment", &[&r.name]);
        }
        routes.push(row);
    }
    add("router static", routes);
    if let Some(o) = &n.ospf {
        // FortiOS does not start without its number.
        let id = o.id.or_else(|| n.ifaces.iter().filter(|f| f.kind == PortKind::Loopback).flat_map(|f| f.ips.iter().map(|x| x.ip)).max()).or_else(|| n.ifaces.iter().flat_map(|f| f.ips.iter().map(|x| x.ip)).max()).unwrap_or(Ip::new(1, 1, 1, 1));
        let mut r = Row::default().with("router-id", &[&id.to_string()]);
        if let Some(a) = o.default {
            r = r.with("default-information-originate", &[if a { "always" } else { "enable" }]);
        }
        let (mut areas, mut nets, mut own, mut quiet): (Vec<String>, Vec<Row>, Vec<Row>, Vec<&str>) = (vec![], vec![], vec![], vec![]);
        for (i, f) in n.ifaces.iter().enumerate() {
            let Some(a) = crate::proto::area_of(n, i) else { continue };
            let a = Ip::from(a).to_string();
            for x in &f.ips {
                let x = two(Net::new(x.network(), x.len));
                nets.push(Row::new(nets.len() + 1).with("prefix", &[&x[0], &x[1]]).with("area", &[&a]));
            }
            if crate::proto::passive(n, i) && f.kind != PortKind::Loopback {
                quiet.push(&f.name);
            }
            if f.ospf_cost.is_some() || f.ospf_prio.is_some() {
                let mut x = Row::new(&f.name).with("interface", &[&f.name]);
                if let Some(c) = f.ospf_cost { x = x.with("cost", &[&c.to_string()]); }
                if let Some(c) = f.ospf_prio { x = x.with("priority", &[&c.to_string()]); }
                own.push(x);
            }
            if !areas.contains(&a) {
                areas.push(a);
            }
        }
        if !quiet.is_empty() {
            r = r.with("passive-interface", &quiet);
        }
        let share: Vec<Row> = [("connected", o.connected), ("static", o.statics)].iter().filter(|x| x.1).map(|x| Row::new(x.0).with("status", &["enable"])).collect();
        for (k, rows) in [("area", areas.iter().map(Row::new).collect()), ("ospf-interface", own), ("network", nets), ("redistribute", share)] {
            r.subs.push(Table { path: format!("router ospf/{k}"), rows });
        }
        add("router ospf", vec![r]);
    }
    if let Some(b) = &n.bgp {
        let mut r = Row::default().with("as", &[&b.asn.to_string()]);
        if let Some(i) = b.id {
            r = r.with("router-id", &[&i.to_string()]);
        }
        let peers = b.peers.iter().map(|(ip, p)| {
            let mut x = Row::new(ip).with("remote-as", &[&p.asn.to_string()]);
            if let Some(s) = &p.source { x = x.with("update-source", &[s]); }
            if let Some(s) = &p.key { x = x.with("password", &[s]); }
            if let Some(s) = &p.weight { x = x.with("weight", &[&s.to_string()]); }
            if !p.desc.is_empty() { x = x.with("description", &[&p.desc]); }
            for (k, on) in [("ebgp-enforce-multihop", p.hops.is_some_and(|h| h > 1)), ("next-hop-self", p.next_self), ("shutdown", p.off), ("capability-default-originate", p.default), ("route-reflector-client", p.client)] {
                if on { x = x.with(k, &["enable"]); }
            }
            if [&p.map_in, &p.map_out, &p.prefix_in, &p.prefix_out].iter().any(|m| !m.is_empty()) {
                notes.push(format!("BGP neighbour {ip}: its route policies were left out, netzy does not know them at FortiOS yet"));
            }
            x
        }).collect();
        let nets = b.nets.iter().enumerate().map(|(k, x)| { let x = two(*x); Row::new(k + 1).with("prefix", &[&x[0], &x[1]]) }).collect();
        let share = [("connected", b.connected), ("static", b.statics), ("ospf", b.ospf)].iter().filter(|x| x.1).map(|x| Row::new(x.0).with("status", &["enable"])).collect();
        for (k, rows) in [("neighbor", peers), ("network", nets), ("redistribute", share)] {
            r.subs.push(Table { path: format!("router bgp/{k}"), rows });
        }
        add("router bgp", vec![r]);
    }
    tidy(&lines(&all))
}

/// Before a device becomes a FortiGate: what FortiOS cannot keep here goes, and says so.
pub(crate) fn trim(n: &mut Device, notes: &mut Vec<String>) {
    // It passes nothing on over IPv6 here, so there is nothing to say about that.
    notes.retain(|t| !t.ends_with("always passes IPv6 on"));
    let mut left = |on: bool, what: &str| {
        let t = format!("{what} left out: netzy does not write it for {} yet", Vendor::Fortinet.language());
        if on && !notes.contains(&t) {
            notes.push(t);
        }
    };
    left(n.ifaces.iter().any(|f| matches!(f.kind, PortKind::Lag(_))), "the bundle of cables (LACP) was");
    left(n.ifaces.iter().any(|f| matches!(f.kind, PortKind::Tunnel(_))), "the tunnel was");
    left(n.ifaces.iter().any(|f| !f.gates.is_empty()), "the shared gateway (VRRP, HSRP) was");
    left(n.ifaces.iter().any(|f| f.six != Default::default()) || !n.routes6.is_empty(), "IPv6 was");
    if n.ifaces.iter().any(|f| f.acl_in.is_some() || f.acl_out.is_some()) {
        notes.push("access lists at the interfaces were left out: a FortiGate asks its policies, and the last one allows everything until you change it".into());
    }
    n.ifaces.retain(|f| !matches!(f.kind, PortKind::Lag(_) | PortKind::Tunnel(_)));
    for f in &mut n.ifaces {
        f.gates.clear();
        f.six = Default::default();
        (f.acl_in, f.acl_out, f.acl6_in, f.acl6_out, f.bundle, f.tunnel) = (None, None, None, None, None, None);
        f.igp.clear();
        f.relay.clear();
    }
    n.igp.clear();
    n.routes6.clear();
    n.ospf6 = None;
    n.acls6.clear();
    n.vpn = Default::default();
}

/// The same device without its wall, for a vendor that has none: routing, addresses and translation stay.
pub(crate) fn opened(d: &Device, to: Vendor, notes: &mut Vec<String>) -> Device {
    let mut n = d.clone();
    let Some(w) = n.wall.take() else { return n };
    // FortiOS names the interface at every route; Cisco may hear both, for the others the next hop is enough.
    for k in 0..n.routes.len() {
        let near = n.routes[k].via.is_some_and(|v| n.routes[k].out.as_deref().and_then(|o| n.iface(o)).is_some_and(|i| n.ifaces[i].ips.iter().any(|x| x.contains(v))));
        if near && to != Vendor::Cisco {
            n.routes[k].out = None;
        }
    }
    let mut lost = 0;
    for p in w.policies.iter().filter(|p| !p.off) {
        if !(p.allow && p.src == [EVERY] && p.dst == [EVERY]) && !p.nat {
            lost += 1;
        }
        if !p.allow || !p.nat {
            continue;
        }
        let ports = |l: &[String]| -> Vec<usize> { (0..n.ifaces.len()).filter(|i| l.iter().any(|x| x == "any" || *x == n.ifaces[*i].name || w.zones.get(x).is_some_and(|z| z.ports.contains(&n.ifaces[*i].name)))).collect() };
        let (from, to) = (ports(&p.from), ports(&p.to));
        for o in to {
            let list = format!("NAT-{}-{}", p.id, n.ifaces[o].name);
            let l = n.acls.entry(list.clone()).or_default();
            l.basic = true;
            for s in &p.src {
                let (a, b) = (u32::from(s.0), u32::from(s.1));
                let len = (a ^ b).leading_zeros() as u8;
                l.add(None, crate::acl::Rule { seq: 0, permit: true, proto: Proto::Any, src: Net::new(Net::new(s.0, len).network(), len), dst: Net::new(Ip::UNSPECIFIED, 0), sport: None, dport: None, log: false }, 10);
            }
            n.nat.push(crate::services::Nat { list, out: n.ifaces[o].name.clone(), map: String::new() });
            n.ifaces[o].nat_side = Some(false);
            from.iter().filter(|i| **i != o).for_each(|i| {
                n.ifaces[*i].nat_side.get_or_insert(true);
            });
        }
    }
    if lost > 0 || !w.zones.is_empty() {
        notes.push("zones and firewall policies were left out: this device passes on whatever it can route".into());
    }
    n
}

// ---- changes ----

/// The commands that lead from one text to another.
pub(crate) fn between(old: &[String], goal: &[String]) -> Vec<String> {
    let (a, b) = (parse(old), parse(goal));
    let mut out = vec![];
    // First what is new and changed, then what nobody needs any more, backwards.
    for t in &b {
        changes(rows(&a, &t.path), t, 0, &mut out);
    }
    let mut gone = vec![];
    for t in a.iter().rev() {
        let keep = rows(&b, &t.path);
        let lost: Vec<&Row> = t.rows.iter().rev().filter(|r| !keep.iter().any(|k| k.key == r.key)).collect();
        if lost.is_empty() {
            continue;
        }
        gone.push(format!("config {}", t.path));
        for r in lost {
            if r.key.is_empty() {
                gone.extend(r.sets.iter().map(|s| format!("    unset {}", s.0)));
            } else if t.path == "system interface" && r.one("vlanid").is_empty() && r.one("type") != "loopback" {
                gone.push(format!("    edit {}", quoted(&r.key)));
                gone.extend(r.sets.iter().map(|s| format!("        unset {}", s.0)));
                gone.push("    next".into());
            } else {
                gone.push(format!("    delete {}", if r.key.parse::<u32>().is_ok() { r.key.clone() } else { quoted(&r.key) }));
            }
        }
        gone.push("end".into());
    }
    out.extend(gone);
    out
}

fn changes(old: &[Row], t: &Table, deep: usize, out: &mut Vec<String>) {
    let pad = "    ".repeat(deep);
    let mut body = vec![];
    for r in &t.rows {
        let was = old.iter().find(|o| o.key == r.key);
        if was == Some(r) {
            continue;
        }
        let inner = deep + if r.key.is_empty() { 1 } else { 2 };
        let ind = "    ".repeat(inner);
        let mut mine: Vec<String> = was.iter().flat_map(|w| &w.sets).filter(|s| !r.sets.iter().any(|x| x.0 == s.0)).map(|s| format!("{ind}unset {}", s.0)).collect();
        mine.extend(r.sets.iter().filter(|s| was.is_none_or(|w| !w.sets.contains(s))).map(|(k, v)| format!("{ind}set {k} {}", value(&t.path, k, v))));
        for s in &r.subs {
            let before = was.and_then(|w| w.subs.iter().find(|x| x.path == s.path)).map(|x| &x.rows[..]).unwrap_or(&[]);
            changes(before, s, inner, &mut mine);
        }
        for s in was.iter().flat_map(|w| &w.subs) {
            let now = r.subs.iter().find(|x| x.path == s.path).map(|x| &x.rows[..]).unwrap_or(&[]);
            let lost: Vec<&Row> = s.rows.iter().filter(|x| !now.iter().any(|n| n.key == x.key)).collect();
            if !lost.is_empty() {
                mine.push(format!("{ind}config {}", s.path.rsplit('/').next().unwrap()));
                mine.extend(lost.iter().map(|x| format!("{ind}    delete {}", if x.key.parse::<u32>().is_ok() { x.key.clone() } else { quoted(&x.key) })));
                mine.push(format!("{ind}end"));
            }
        }
        if !r.key.is_empty() {
            let mut one = vec![];
            write_row(&t.path, &Row::new(&r.key), deep, &mut one);
            body.push(one[0].clone());
            body.extend(mine);
            body.push(format!("{pad}    next"));
        } else {
            body.extend(mine);
        }
    }
    if !body.is_empty() {
        out.push(format!("{pad}config {}", t.path.rsplit('/').next().unwrap()));
        out.extend(body);
        out.push(format!("{pad}end"));
    }
}

/// A change that was made on the same device in other words, from `a` to `b`, for the device as it really is.
/// Policies and what belongs to them stay as they are.
pub(crate) fn wish(own: &[String], a: &[String], b: &[String], notes: &mut Vec<String>) -> Vec<String> {
    let mut now = parse(own);
    let (a, b) = (parse(a), parse(b));
    const WALL: &[&str] = &["firewall address", "firewall addrgrp", "firewall policy", "firewall vip", "system zone"];
    if WALL.iter().any(|p| rows(&a, p) != rows(&b, p)) {
        notes.push("translation and doors from outside are policies at a FortiGate: say them in its own window".into());
    }
    for s in SHAPES.iter().filter(|s| !WALL.contains(&s.path)) {
        let (x, y) = (rows(&a, s.path), rows(&b, s.path));
        if x == y {
            continue;
        }
        // Entries with a number are the same when they say the same.
        let counted = s.list == 'n';
        let twin = |r: &Row, l: &[Row]| l.iter().position(|o| if counted { o.sets == r.sets && o.subs == r.subs } else { o.key == r.key });
        let t = table(&mut now, &[(s.path.to_string(), None)]);
        for r in x.iter().filter(|r| twin(r, y).is_none()) {
            if let Some(k) = twin(r, &t.rows).or_else(|| t.rows.iter().position(|o| counted && ["dst", "gateway", "interface"].iter().all(|k| o.get(k) == r.get(k)))) {
                t.rows.remove(k);
            }
        }
        for r in y.iter().filter(|r| x.iter().all(|o| o != *r) && (!counted || twin(r, x).is_none())) {
            let old = x.iter().find(|o| !counted && o.key == r.key);
            if counted {
                let mut r = r.clone();
                r.key = (t.rows.iter().filter_map(|r| r.key.parse::<u32>().ok()).max().unwrap_or(0) + 1).to_string();
                t.rows.push(r);
                continue;
            }
            let k = t.rows.iter().position(|o| o.key == r.key).unwrap_or_else(|| {
                t.rows.push(Row::new(&r.key));
                t.rows.len() - 1
            });
            let row = &mut t.rows[k];
            for (k, v) in r.sets.iter().filter(|s| old.is_none_or(|o| !o.sets.contains(s))) {
                // A port keeps what else may be asked at it.
                if k == "allowaccess" && !row.get(k).is_empty() {
                    continue;
                }
                row.put(k, v.clone());
            }
            for (k, _) in old.iter().flat_map(|o| &o.sets).filter(|s| r.get(&s.0).is_empty()) {
                row.sets.retain(|s| s.0 != *k);
            }
            if old.is_none_or(|o| o.subs != r.subs) {
                row.subs = r.subs.clone();
            }
        }
    }
    between(&tidy(own), &tidy(&lines(&now)))
}

/// The ports a text names.
pub(crate) fn ports(text: &str) -> Vec<String> {
    let all = parse(&text.lines().map(String::from).collect::<Vec<_>>());
    let list = rows(&all, "system interface");
    let real: Vec<String> = list.iter().filter(|r| r.one("vlanid").is_empty() && !matches!(r.one("type"), "loopback" | "tunnel" | "aggregate" | "redundant" | "vlan")).map(|r| r.key.clone()).collect();
    let top = real.iter().filter_map(|p| p.strip_prefix("port")?.parse::<usize>().ok()).max().unwrap_or(0);
    let mut out: Vec<String> = (1..=top).map(|k| format!("port{k}")).collect();
    out.extend(real.into_iter().filter(|p| !p.strip_prefix("port").is_some_and(|n| n.parse::<usize>().is_ok())));
    out
}
