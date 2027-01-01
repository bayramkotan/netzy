//! The larger part of the templates: offices, two gateways, providers, tunnels, rules, IPv6.
use crate::model::*;
use crate::net::*;
use crate::recipe::{Recipe, Values};
use crate::six::Net6;

type Lines = Result<Vec<String>, String>;
type Field = (&'static str, &'static str, bool);

const HOST: Field = ("hostname", "R1", false);
const SWITCH: Field = ("hostname", "SW1", false);
const BANNER: Field = ("banner", "", true);
const LAN: Field = ("lan", "1 192.168.1.1/24", false);
const WAN: Field = ("wan", "2 203.0.113.2/30", false);
const HOP: Field = ("next_hop", "203.0.113.1", false);
const DNS: Field = ("dns", "9.9.9.9", true);
const VLANS: Field = ("vlans", "10 SALES, 20 IT, 99 MGMT", false);
const GATES: Field = ("gateways", "10 SALES 192.168.10.1/24, 20 IT 192.168.20.1/24", false);
const ACCESS: Field = ("access", "1-12 10, 13-20 20", false);
const MANAGE: Field = ("manage", "99 192.168.99.11/24", true);
const GATEWAY: Field = ("gateway", "192.168.99.1", true);
const ID: Field = ("router_id", "1.1.1.1", false);
const LINKS: Field = ("links", "1 10.0.12.1/30 0, 2 10.0.13.1/30 0, 3 192.168.1.1/24 0", false);
const NETS: Field = ("ports", "1 10.0.12.1/30, 2 10.0.13.1/30, 3 192.168.1.1/24", false);
const PEER: Field = ("peer", "203.0.113.6", false);
const TUNNEL: Field = ("tunnel", "10.255.0.1/30", false);
const FAR: Field = ("far", "192.168.2.0/24", false);

macro_rules! recipe {
    ($name:literal, $kind:ident, $ports:literal, $topic:literal, $about:literal, $fields:expr, $write:expr) => {
        Recipe { name: $name, kind: Kind::$kind, ports: $ports, topic: $topic, about: $about, fields: $fields, write: $write }
    };
}

pub static MORE: &[Recipe] = &[
    // ---- switches ----
    recipe!("small-switch", Switch, 8, "vlan", "a switch for one room: everybody in one network, and an address to manage it", &[SWITCH, ("access", "1-8 1", false), ("manage", "1 192.168.1.2/24", true), ("gateway", "192.168.1.1", true), BANNER], |v| {
        let mut t = v.head()?;
        v.access(&mut t)?;
        manage(v, &mut t)?;
        Ok(t)
    }),
    recipe!("bundle-switch", Switch, 24, "vlan", "a floor switch with two cables up that work as one (LACP)", &[SWITCH, VLANS, ACCESS, ("bundles", "23-24", false), MANAGE, GATEWAY, BANNER], |v| {
        let mut t = v.head()?;
        v.vlans(&mut t)?;
        v.access(&mut t)?;
        bundles(v, &mut t)?;
        manage(v, &mut t)?;
        Ok(t)
    }),
    recipe!("bundle-core", L3Switch, 24, "vlan", "a layer 3 switch in the middle: a bundle to every floor, the gateway of every VLAN", &[("hostname", "CORE1", false), GATES, ("bundles", "1-2, 3-4, 5-6", false), ("uplink", "24 10.0.0.2/30", true), ("next_hop", "10.0.0.1", true), ("priority", "4096", true), BANNER], |v| {
        let mut t = core(v)?;
        bundles(v, &mut t)?;
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        Ok(t)
    }),
    recipe!("ring-switch", Switch, 24, "vlan", "a switch in a ring: rapid spanning tree, and how likely it leads", &[SWITCH, VLANS, ACCESS, ("trunks", "23-24", false), ("priority", "8192", false), MANAGE, GATEWAY], |v| {
        let mut t = v.head()?;
        t.push("spanning-tree mode rapid-pvst".into());
        root(v, &mut t)?;
        v.vlans(&mut t)?;
        v.access(&mut t)?;
        v.trunks(&mut t)?;
        manage(v, &mut t)?;
        Ok(t)
    }),
    recipe!("locked-switch", Switch, 24, "vlan", "ports nobody uses are off and in a VLAN that leads nowhere", &[SWITCH, VLANS, ACCESS, ("trunks", "24", true), ("unused", "21-23", false), ("parking", "666", false), MANAGE, GATEWAY, ("banner", "Authorized access only", true)], |v| {
        let mut t = v.head()?;
        v.vlans(&mut t)?;
        let p = v.vlan("parking", v.get("parking")?)?;
        t.extend([format!("vlan {p}"), " name PARKING".into()]);
        v.access(&mut t)?;
        v.trunks(&mut t)?;
        for i in v.ports("unused")? {
            t.extend([format!("interface {i}"), " switchport mode access".into(), format!(" switchport access vlan {p}"), " shutdown".into()]);
        }
        manage(v, &mut t)?;
        Ok(t)
    }),
    recipe!("dhcp-switch", L3Switch, 24, "services", "a layer 3 switch that is the gateway of every VLAN and hands out the addresses", &[("hostname", "CORE1", false), GATES, DNS, ("trunks", "1-4", true), ("uplink", "24 10.0.0.2/30", true), ("next_hop", "10.0.0.1", true), BANNER], |v| {
        let mut t = core(v)?;
        v.trunks(&mut t)?;
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        for (id, _, net) in v.gateways()? {
            pool(v, &mut t, &format!("VLAN{id}"), &net)?;
        }
        Ok(t)
    }),
    recipe!("relay-switch", L3Switch, 24, "services", "gateways of the VLANs that pass questions for an address on to one DHCP server", &[("hostname", "DIST1", false), GATES, ("server", "10.0.0.53", false), ("trunks", "1-4", true), ("uplink", "24 10.0.0.2/30", false), ("next_hop", "10.0.0.1", false), BANNER], |v| {
        let mut t = core(v)?;
        v.trunks(&mut t)?;
        let s = v.ip("server", v.get("server")?)?;
        for (id, _, _) in v.gateways()? {
            t.extend([format!("interface Vlan{id}"), format!(" ip helper-address {s}")]);
        }
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        Ok(t)
    }),
    recipe!("pair-switch", L3Switch, 24, "services", "one of two layer 3 switches that share the address of every gateway (VRRP)", &[("hostname", "CORE1", false), ("gateways", "10 SALES 192.168.10.2/24, 20 IT 192.168.20.2/24", false), ("shared", "192.168.10.1, 192.168.20.1", false), ("strength", "120", false), ("trunks", "1-4, 24", false), ("uplink", "23 10.0.0.2/30", true), ("next_hop", "10.0.0.1", true)], |v| {
        let mut t = core(v)?;
        v.trunks(&mut t)?;
        let all = v.gateways()?;
        let shared = v.items("shared");
        if shared.len() != all.len() {
            return Err(v.wrong("shared"));
        }
        for ((id, _, net), s) in all.iter().zip(shared) {
            if *id > 255 {
                return Err(format!("gateways: a group of VRRP has a number up to 255, VLAN {id} is more"));
            }
            t.push(format!("interface Vlan{id}"));
            vrrp(v, &mut t, *id, net, s[0])?;
        }
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        Ok(t)
    }),
    // ---- offices ----
    recipe!("office-router", Router, 4, "services", "a whole small office: gateway, addresses by DHCP, and one public address for everybody", &[HOST, LAN, DNS, WAN, HOP, BANNER], |v| {
        let mut t = office(v)?;
        pool(v, &mut t, "OFFICE", &net(v, "lan")?)?;
        Ok(t)
    }),
    recipe!("publish-router", Router, 4, "services", "an office whose server is reached from outside", &[HOST, LAN, WAN, HOP, ("publish", "tcp 443 192.168.1.10 443, tcp 25 192.168.1.11 25", false), BANNER], |v| {
        let mut t = office(v)?;
        let out = at(v, "wan")?;
        for x in v.items("publish") {
            let [p @ ("tcp" | "udp"), a, ip, b] = x[..] else { return Err(v.wrong("publish")) };
            let (a, b) = (number(v, "publish", a, 65535)?, number(v, "publish", b, 65535)?);
            t.push(format!("ip nat inside source static {p} {} {b} interface {out} {a}", v.ip("publish", ip)?));
        }
        Ok(t)
    }),
    recipe!("guest-router", Router, 4, "acl", "a network for people and one for guests: guests reach the internet, but not the office", &[HOST, LAN, ("guests", "3 192.168.50.1/24", false), DNS, WAN, HOP, BANNER], |v| {
        let mut t = office(v)?;
        v.line(&mut t, "guests", "GUESTS")?;
        t.push(" ip nat inside".into());
        inside(v, &mut t, "guests")?;
        pool(v, &mut t, "OFFICE", &net(v, "lan")?)?;
        pool(v, &mut t, "GUESTS", &net(v, "guests")?)?;
        t.extend(["ip access-list extended GUEST".into(), format!(" deny ip any {}", wild(&net(v, "lan")?)), " permit ip any any".into()]);
        t.extend([format!("interface {}", at(v, "guests")?), " ip access-group GUEST in".into()]);
        Ok(t)
    }),
    recipe!("server-router", Router, 4, "acl", "servers behind a router: only the services you name are reached", &[HOST, LAN, ("servers", "3 10.10.10.1/24", false), ("allow", "tcp 443 10.10.10.10, udp 53 10.10.10.53", false), ("uplink", "2 10.0.12.1/30", true), ("next_hop", "10.0.12.2", true)], |v| {
        let mut t = v.head()?;
        v.line(&mut t, "lan", "LAN")?;
        v.line(&mut t, "servers", "SERVERS")?;
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        t.push("ip access-list extended SERVERS".into());
        for x in v.items("allow") {
            let [p @ ("tcp" | "udp"), n, ip] = x[..] else { return Err(v.wrong("allow")) };
            t.push(format!(" permit {p} any host {} eq {}", v.ip("allow", ip)?, number(v, "allow", n, 65535)?));
        }
        t.extend([" permit icmp any any".into(), " deny ip any any".into(), format!("interface {}", at(v, "servers")?), " ip access-group SERVERS out".into()]);
        Ok(t)
    }),
    recipe!("pair-router", Router, 4, "services", "one of two routers that share the address of the gateway (VRRP)", &[HOST, ("lan", "1 192.168.1.2/24", false), ("shared", "192.168.1.1", false), ("strength", "120", false), ("wan", "2 203.0.113.2/30", true), ("next_hop", "203.0.113.1", true), BANNER], |v| {
        let mut t = v.head()?;
        v.line(&mut t, "lan", "LAN")?;
        vrrp(v, &mut t, 1, &net(v, "lan")?, v.get("shared")?)?;
        v.line(&mut t, "wan", "WAN")?;
        v.default(&mut t, "next_hop", 1)?;
        Ok(t)
    }),
    recipe!("spare-route", Router, 4, "routing", "two ways to another office: the second one waits until the first one fails", &[HOST, LAN, ("line", "2 10.0.12.1/30", false), ("line2", "3 10.0.13.1/30", false), FAR, ("next_hop", "10.0.12.2", false), ("next_hop2", "10.0.13.2", false)], |v| {
        let mut t = v.head()?;
        v.line(&mut t, "lan", "LAN")?;
        v.line(&mut t, "line", "LINE 1")?;
        v.line(&mut t, "line2", "LINE 2")?;
        for f in far(v)? {
            t.push(format!("ip route {f} {}", v.ip("next_hop", v.get("next_hop")?)?));
            t.push(format!("ip route {f} {} 200", v.ip("next_hop2", v.get("next_hop2")?)?));
        }
        Ok(t)
    }),
    // ---- routing ----
    recipe!("rip-router", Router, 4, "ospf", "RIP version 2, the simplest way for routers to learn from each other", &[HOST, NETS], |v| {
        let (mut t, l) = lines(v)?;
        t.extend(["router rip".into(), " version 2".into(), " no auto-summary".into()]);
        t.extend(classes(&l));
        Ok(t)
    }),
    recipe!("eigrp-router", Router, 4, "ospf", "EIGRP, as Cisco routers like to do it", &[HOST, ("asn", "100", false), NETS], |v| {
        let (mut t, l) = lines(v)?;
        t.extend([format!("router eigrp {}", number(v, "asn", v.get("asn")?, 65535)?), " no auto-summary".into()]);
        t.extend(l.iter().map(|x| format!(" network {}", wild(&x.1))));
        Ok(t)
    }),
    recipe!("isis-router", Router, 4, "ospf", "IS-IS on level 2, as providers use it", &[HOST, ("net", "49.0001.0000.0000.0001.00", false), NETS], |v| {
        let n = v.get("net")?;
        if n.split('.').count() != 6 || !n.chars().all(|c| c.is_ascii_hexdigit() || c == '.') || !n.ends_with(".00") {
            return Err(v.wrong("net"));
        }
        let (mut t, l) = lines(v)?;
        t.extend(["router isis".into(), format!(" net {n}"), " is-type level-2-only".into(), " metric-style wide".into()]);
        t.extend(l.iter().flat_map(|x| [format!("interface {}", x.0), " ip router isis".into()]));
        Ok(t)
    }),
    recipe!("area-router", Router, 4, "ospf", "an OSPF router between the backbone and another area", &[("hostname", "ABR1", false), ("router_id", "3.3.3.3", false), ("links", "1 10.0.12.1/30 0, 2 10.1.1.1/30 1, 3 10.1.2.1/24 1", false), ("passive", "3", true), BANNER], |v| {
        let l = v.links()?;
        if !l.iter().any(|x| x.2 == 0) || l.iter().all(|x| x.2 == 0) {
            return Err("links: one port in area 0 and one in another area are needed".into());
        }
        crate::recipe::ospf(v)
    }),
    recipe!("practice-router", Router, 4, "ospf", "for practice: networks on loopbacks, as if there were more behind this router", &[HOST, ID, LINKS, ("passive", "3", true), ("loopbacks", "172.16.1.1/24, 172.16.2.1/24, 172.16.3.1/24", false)], |v| {
        let mut t = crate::recipe::ospf(v)?;
        for (k, x) in v.items("loopbacks").iter().enumerate() {
            t.extend([format!("interface Loopback{}", k + 1), format!(" ip address {}", v.addr("loopbacks", x[0])?), " ip ospf 1 area 0".into()]);
        }
        Ok(t)
    }),
    // ---- BGP ----
    recipe!("bgp-router", Router, 4, "bgp", "one provider, spoken to with BGP: it hears of your networks, and of nothing else", &[HOST, ("asn", "65001", false), LAN, WAN, ("neighbor", "203.0.113.1 65010", false), BANNER], |v| {
        let (mut t, me, own) = bgp(v)?;
        let (p, asn) = neighbor(v, "neighbor")?;
        t.extend(own);
        t.extend([format!("router bgp {me}"), format!(" neighbor {p} remote-as {asn}"), format!(" neighbor {p} prefix-list OWN out")]);
        Ok(t)
    }),
    recipe!("bgp-two", Router, 4, "bgp", "two providers: the first one is preferred, and nobody crosses your network from one to the other", &[HOST, ("asn", "65001", false), LAN, WAN, ("neighbor", "203.0.113.1 65010", false), ("wan2", "3 198.51.100.2/30", false), ("neighbor2", "198.51.100.1 65020", false)], |v| {
        let (mut t, me, own) = bgp(v)?;
        v.line(&mut t, "wan2", "WAN 2")?;
        let ((p, a), (q, b)) = (neighbor(v, "neighbor")?, neighbor(v, "neighbor2")?);
        t.extend(own);
        t.extend(["route-map FIRST permit 10".into(), " set local-preference 200".into()]);
        t.extend([format!("router bgp {me}"), format!(" neighbor {p} remote-as {a}"), format!(" neighbor {p} prefix-list OWN out"), format!(" neighbor {p} route-map FIRST in"), format!(" neighbor {q} remote-as {b}"), format!(" neighbor {q} prefix-list OWN out")]);
        Ok(t)
    }),
    recipe!("bgp-inside", Router, 4, "bgp", "BGP between routers of the same company, from loopback to loopback, with OSPF below", &[HOST, ID, ("asn", "65001", false), ("links", "1 10.0.12.1/30 0, 2 10.0.13.1/30 0", false), ("neighbors", "2.2.2.2, 3.3.3.3", false)], |v| inner(v, false)),
    recipe!("bgp-reflector", Router, 4, "bgp", "the router everybody in the company talks BGP to: it passes on what it hears (route reflector)", &[("hostname", "RR1", false), ID, ("asn", "65001", false), ("links", "1 10.0.12.1/30 0, 2 10.0.13.1/30 0", false), ("neighbors", "2.2.2.2, 3.3.3.3", false)], |v| inner(v, true)),
    recipe!("provider-router", Router, 4, "bgp", "the other side: a provider that gives its customers a default route", &[("hostname", "ISP1", false), ("asn", "65010", false), ("ports", "1 203.0.113.1/30, 2 203.0.113.5/30", false), ("customers", "203.0.113.2 65001, 203.0.113.6 65002", false)], |v| {
        let (mut t, _) = lines(v)?;
        t.push("ip route 0.0.0.0 0.0.0.0 Null0".into());
        t.push(format!("router bgp {}", asn(v, "asn", v.get("asn")?)?));
        for x in v.items("customers") {
            let [ip, a] = x[..] else { return Err(v.wrong("customers")) };
            let ip = v.ip("customers", ip)?;
            t.extend([format!(" neighbor {ip} remote-as {}", asn(v, "customers", a)?), format!(" neighbor {ip} default-originate")]);
        }
        Ok(t)
    }),
    // ---- tunnels ----
    recipe!("gre-router", Router, 4, "vpn", "a tunnel to another office over the internet, not encrypted (GRE)", &[HOST, LAN, WAN, HOP, PEER, TUNNEL, FAR], |v| tunnel(v, false)),
    recipe!("vpn-router", Router, 4, "vpn", "an encrypted tunnel to another office over the internet (GRE and IPsec)", &[HOST, LAN, WAN, HOP, PEER, TUNNEL, FAR, ("key", "ChangeMe-2027", false)], |v| tunnel(v, true)),
    // ---- IPv6 ----
    recipe!("six-router", Router, 4, "ipv6", "IPv4 and IPv6 side by side, with a default route for both", &[HOST, LAN, ("lan6", "2001:db8:1::1/64", false), WAN, HOP, ("wan6", "2001:db8:ffff::2/64", false), ("next_hop6", "2001:db8:ffff::1", false)], |v| {
        let mut t = v.head()?;
        t.push("ipv6 unicast-routing".into());
        v.line(&mut t, "lan", "LAN")?;
        t.push(format!(" ipv6 address {}", six(v, "lan6", v.get("lan6")?)?));
        v.line(&mut t, "wan", "WAN")?;
        t.push(format!(" ipv6 address {}", six(v, "wan6", v.get("wan6")?)?));
        v.default(&mut t, "next_hop", 1)?;
        let h = v.get("next_hop6")?;
        t.push(format!("ipv6 route ::/0 {}", h.parse::<crate::six::Ip6>().map_err(|_| v.wrong("next_hop6"))?));
        Ok(t)
    }),
    recipe!("six-ospf", Router, 4, "ipv6", "IPv6 with OSPFv3: the routers find the way by themselves", &[HOST, ID, ("links6", "1 2001:db8:12::1/64 0, 2 2001:db8:13::1/64 0, 3 2001:db8:1::1/64 0", false), BANNER], |v| {
        let mut t = v.head()?;
        t.extend(["ipv6 unicast-routing".into(), "ipv6 router ospf 1".into(), format!(" router-id {}", v.ip("router_id", v.get("router_id")?)?)]);
        for x in v.items("links6") {
            let [p, n, a] = x[..] else { return Err(v.wrong("links6")) };
            let a: u32 = a.parse().map_err(|_| v.wrong("links6"))?;
            t.extend([format!("interface {}", v.port("links6", p)?), format!(" ipv6 address {}", six(v, "links6", n)?), format!(" ipv6 ospf 1 area {a}"), " no shutdown".into()]);
        }
        Ok(t)
    }),
    recipe!("six-switch", L3Switch, 24, "ipv6", "the gateway of every VLAN in IPv4 and IPv6", &[("hostname", "CORE1", false), GATES, ("gateways6", "2001:db8:10::1/64, 2001:db8:20::1/64", false), ("trunks", "1-4", true), ("uplink", "24 10.0.0.2/30", true), ("next_hop", "10.0.0.1", true)], |v| {
        let mut t = core(v)?;
        t.push("ipv6 unicast-routing".into());
        let (all, l) = (v.gateways()?, v.items("gateways6"));
        if l.len() != all.len() {
            return Err(v.wrong("gateways6"));
        }
        for (g, x) in all.iter().zip(l) {
            t.extend([format!("interface Vlan{}", g.0), format!(" ipv6 address {}", six(v, "gateways6", x[0])?)]);
        }
        v.trunks(&mut t)?;
        v.line(&mut t, "uplink", "UPLINK")?;
        v.default(&mut t, "next_hop", 1)?;
        Ok(t)
    }),
];

/// Which vendors can do all of it.
pub fn able(name: &str, v: Vendor) -> bool {
    use crate::igp::P;
    match name {
        "rip-router" => v.routes_with(P::Rip),
        "eigrp-router" => v.routes_with(P::Eigrp),
        "isis-router" => v.routes_with(P::Isis),
        "office-router" | "guest-router" => v.translates() && v.leases(),
        "publish-router" => v.translates() && v != Vendor::Juniper,
        "vpn-router" => v.encrypts(),
        "gre-router" => v != Vendor::Nokia,
        "dhcp-switch" => v.leases(),
        "ring-switch" | "two-lines" | "spare-route" => v != Vendor::Nokia,
        _ => true,
    }
}

fn number(v: &Values, k: &str, s: &str, most: u32) -> Result<u32, String> {
    s.parse().ok().filter(|n| (1..=most).contains(n)).ok_or_else(|| v.wrong(k))
}

fn asn(v: &Values, k: &str, s: &str) -> Result<u32, String> {
    number(v, k, s, u32::MAX)
}

fn six(v: &Values, k: &str, s: &str) -> Result<Net6, String> {
    Net6::parse(s).filter(|n| n.len > 0 && n.ip != n.network().ip).ok_or_else(|| v.wrong(k))
}

/// The port and the address of a value like "2 10.0.0.1/30".
fn at(v: &Values, k: &str) -> Result<String, String> {
    v.port(k, v.get(k)?.split_once(' ').ok_or_else(|| v.wrong(k))?.0)
}

fn net(v: &Values, k: &str) -> Result<String, String> {
    v.addr(k, v.get(k)?.split_once(' ').ok_or_else(|| v.wrong(k))?.1)
}

fn read(addr: &str) -> Net {
    let (a, m) = addr.split_once(' ').unwrap();
    Net::new(a.parse().unwrap(), u32::from(m.parse::<Ip>().unwrap()).count_ones() as u8)
}

/// The network of an address, with a wildcard mask.
fn wild(addr: &str) -> String {
    let n = read(addr);
    format!("{} {}", n.network(), Ip::from(!u32::from(n.mask())))
}

fn far(v: &Values) -> Result<Vec<String>, String> {
    v.get("far")?;
    v.items("far").iter().map(|x| Net::parse(x[0]).filter(|n| x[0].contains('/') && n.ip == n.network()).map(|n| format!("{} {}", n.ip, n.mask())).ok_or_else(|| v.wrong("far"))).collect()
}

fn manage(v: &Values, t: &mut Vec<String>) -> Result<(), String> {
    if let Some(m) = v.opt("manage") {
        let (id, net) = m.split_once(' ').ok_or_else(|| v.wrong("manage"))?;
        t.extend([format!("interface Vlan{}", v.vlan("manage", id)?), format!(" ip address {}", v.addr("manage", net)?), " no shutdown".into()]);
    }
    if let Some(g) = v.opt("gateway") {
        t.push(format!("ip default-gateway {}", v.ip("gateway", g)?));
    }
    Ok(())
}

fn root(v: &Values, t: &mut Vec<String>) -> Result<(), String> {
    if let Some(p) = v.opt("priority") {
        let p: u32 = p.parse().ok().filter(|p| p % 4096 == 0 && *p <= 61440).ok_or_else(|| v.wrong("priority"))?;
        t.push(format!("spanning-tree vlan 1-4094 priority {p}"));
    }
    Ok(())
}

/// Name, VLANs and their gateways.
fn core(v: &Values) -> Lines {
    let mut t = v.head()?;
    t.push("ip routing".into());
    root(v, &mut t)?;
    let l = v.gateways()?;
    t.extend(l.iter().flat_map(|(id, name, _)| [format!("vlan {id}"), format!(" name {name}")]));
    t.extend(l.iter().flat_map(|(id, _, net)| [format!("interface Vlan{id}"), format!(" ip address {net}"), " no shutdown".into()]));
    Ok(t)
}

fn bundles(v: &Values, t: &mut Vec<String>) -> Result<(), String> {
    for (k, x) in v.items("bundles").into_iter().enumerate() {
        let mut l = vec![];
        for r in x {
            l.extend(v.range("bundles", r)?);
        }
        if !(2..=8).contains(&l.len()) {
            return Err("bundles: between 2 and 8 ports work as one".into());
        }
        t.extend(l.iter().flat_map(|p| [format!("interface {p}"), format!(" channel-group {} mode active", k + 1)]));
        t.push(format!("interface Port-channel{}", k + 1));
        t.push(" switchport mode trunk".into());
    }
    Ok(())
}

fn vrrp(v: &Values, t: &mut Vec<String>, group: u16, net: &str, shared: &str) -> Result<(), String> {
    let s = v.ip("shared", shared)?;
    let n = read(net);
    if !n.contains(s) || s == n.ip {
        return Err(format!("shared: {s} has to be another address of the network {}/{}", n.network(), n.len));
    }
    t.extend([format!(" vrrp {group} ip {s}"), format!(" vrrp {group} priority {}", number(v, "strength", v.get("strength")?, 254)?)]);
    Ok(())
}

/// One network inside, one line out, and one address for everybody.
fn office(v: &Values) -> Lines {
    let mut t = v.head()?;
    v.line(&mut t, "lan", "LAN")?;
    t.push(" ip nat inside".into());
    v.line(&mut t, "wan", "WAN")?;
    t.push(" ip nat outside".into());
    v.default(&mut t, "next_hop", 1)?;
    inside(v, &mut t, "lan")?;
    t.push(format!("ip nat inside source list INSIDE interface {} overload", at(v, "wan")?));
    Ok(t)
}

fn inside(v: &Values, t: &mut Vec<String>, k: &str) -> Result<(), String> {
    t.extend(["ip access-list standard INSIDE".into(), format!(" permit {}", wild(&net(v, k)?))]);
    Ok(())
}

/// Addresses for a network; the first ten stay free for what has a fixed one.
fn pool(v: &Values, t: &mut Vec<String>, name: &str, addr: &str) -> Result<(), String> {
    let n = read(addr);
    if n.len > 27 {
        return Err(format!("{}: with fewer than 30 addresses there is nothing to hand out", if name.starts_with("VLAN") { "gateways" } else if name == "GUESTS" { "guests" } else { "lan" }));
    }
    let base = u32::from(n.network());
    t.extend([format!("ip dhcp excluded-address {} {}", Ip::from(base + 1), Ip::from(base + 10)), format!("ip dhcp pool {name}"), format!(" network {} {}", n.network(), n.mask()), format!(" default-router {}", n.ip)]);
    if let Some(d) = v.opt("dns") {
        t.push(format!(" dns-server {}", v.ip("dns", d)?));
    }
    Ok(())
}

/// Name, and ports with addresses: "1 10.0.0.1/30, 2 ...".
fn lines(v: &Values) -> Result<(Vec<String>, Vec<(String, String)>), String> {
    let mut t = v.head()?;
    v.get("ports")?;
    let mut l = vec![];
    for x in v.items("ports") {
        let [p, n] = x[..] else { return Err(v.wrong("ports")) };
        let (p, n) = (v.port("ports", p)?, v.addr("ports", n)?);
        t.extend([format!("interface {p}"), format!(" ip address {n}"), " no shutdown".into()]);
        l.push((p, n));
    }
    Ok((t, l))
}

/// RIP only knows whole classes.
fn classes(l: &[(String, String)]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for (_, n) in l {
        let a = u32::from(read(n).ip);
        let m = match a >> 24 { 0..=127 => 0xff00_0000, 128..=191 => 0xffff_0000, _ => 0xffff_ff00u32 };
        let x = format!(" network {}", Ip::from(a & m));
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

fn neighbor(v: &Values, k: &str) -> Result<(Ip, u32), String> {
    let (ip, a) = v.get(k)?.split_once(' ').ok_or_else(|| v.wrong(k))?;
    Ok((v.ip(k, ip)?, asn(v, k, a.trim())?))
}

/// The start, the own number, and the lines that name the own networks.
fn bgp(v: &Values) -> Result<(Vec<String>, u32, Vec<String>), String> {
    let mut t = v.head()?;
    v.line(&mut t, "lan", "LAN")?;
    v.line(&mut t, "wan", "WAN")?;
    let (n, me) = (read(&net(v, "lan")?), asn(v, "asn", v.get("asn")?)?);
    let own = vec![format!("ip prefix-list OWN seq 5 permit {}/{}", n.network(), n.len), format!("router bgp {me}"), format!(" network {} mask {}", n.network(), n.mask())];
    Ok((t, me, own))
}

fn inner(v: &Values, reflects: bool) -> Lines {
    let mut t = crate::recipe::ospf(v)?;
    let id = v.ip("router_id", v.get("router_id")?)?;
    t.extend(["interface Loopback0".into(), format!(" ip address {id} 255.255.255.255"), " ip ospf 1 area 0".into()]);
    let me = asn(v, "asn", v.get("asn")?)?;
    t.extend([format!("router bgp {me}"), format!(" bgp router-id {id}")]);
    v.get("neighbors")?;
    for x in v.items("neighbors") {
        let n = v.ip("neighbors", x[0])?;
        t.extend([format!(" neighbor {n} remote-as {me}"), format!(" neighbor {n} update-source Loopback0")]);
        if reflects {
            t.push(format!(" neighbor {n} route-reflector-client"));
        }
    }
    Ok(t)
}

fn tunnel(v: &Values, secret: bool) -> Lines {
    let mut t = v.head()?;
    v.line(&mut t, "lan", "LAN")?;
    v.line(&mut t, "wan", "WAN")?;
    v.default(&mut t, "next_hop", 1)?;
    let (me, peer) = (read(&net(v, "wan")?).ip, v.ip("peer", v.get("peer")?)?);
    if secret {
        let key = v.get("key")?;
        if key.len() < 8 || key.len() > 60 || !key.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err("key: between 8 and 60 letters and digits".into());
        }
        t.extend(["crypto isakmp policy 10", " encryption aes 256", " hash sha256", " authentication pre-share", " group 14"].map(String::from));
        t.extend([format!("crypto isakmp key {key} address {peer}"), "crypto ipsec transform-set VPN esp-aes 256 esp-sha256-hmac".into(), " mode transport".into(), "crypto ipsec profile VPN".into(), " set transform-set VPN".into()]);
    }
    let inner = v.addr("tunnel", v.get("tunnel")?)?;
    t.extend(["interface Tunnel1".into(), format!(" ip address {inner}"), format!(" tunnel source {me}"), format!(" tunnel destination {peer}")]);
    if secret {
        t.push(" tunnel protection ipsec profile VPN".into());
    }
    // The other end of the tunnel: the other address of its small network.
    let n = read(&inner);
    let base = u32::from(n.network());
    let other = if n.len == 30 { Ip::from(base + if n.ip == Ip::from(base + 1) { 2 } else { 1 }) } else { return Err("tunnel: a network for two, like 10.255.0.1/30".into()) };
    t.extend(far(v)?.into_iter().map(|f| format!("ip route {f} {other}")));
    Ok(t)
}
