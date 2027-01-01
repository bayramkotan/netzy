//! More questions for the exams: what has to be counted, what has to be known by heart, and who wins when several want the same.
//! Questions stand on tables whose words are the same in every language.
use crate::learn::*;
use crate::model::Vendor;
use serde_json::{json, Value};

type Row = (&'static str, &'static str);

/// What is said to all routers of a kind at once.
const GROUPS: &[Row] = &[("224.0.0.5", "OSPF"), ("224.0.0.9", "RIPv2"), ("224.0.0.10", "EIGRP"), ("224.0.0.13", "PIM"), ("224.0.0.18", "VRRP"), ("224.0.0.22", "IGMPv3"), ("224.0.0.102", "HSRPv2 / GLBP"), ("224.0.0.251", "mDNS"), ("FF02::5", "OSPFv3"), ("FF02::9", "RIPng"), ("FF02::A", "EIGRP for IPv6"), ("FF02::1:2", "DHCPv6")];
const STANDARDS: &[Row] = &[
    ("VLAN tag", "802.1Q"), ("LACP", "802.3ad"), ("STP", "802.1D"), ("RSTP", "802.1w"), ("MSTP", "802.1s"), ("LLDP", "802.1AB"), ("port-based access control (RADIUS, EAP)", "802.1X"), ("Q-in-Q", "802.1ad"), ("MACsec", "802.1AE"), ("PoE", "802.3af"), ("PoE+", "802.3at"), ("PoE++", "802.3bt"),
    ("Wi-Fi 4", "802.11n"), ("Wi-Fi 5", "802.11ac"), ("Wi-Fi 6", "802.11ax"), ("Wi-Fi 7", "802.11be"), ("WPA2", "802.11i"), ("fast roaming (FT)", "802.11r"), ("Gigabit Ethernet, 1000BASE-T", "802.3ab"), ("10GBASE-T", "802.3an"),
];
const NUMBERS: &[Row] = &[("ICMP", "1"), ("IGMP", "2"), ("TCP", "6"), ("UDP", "17"), ("GRE", "47"), ("ESP", "50"), ("AH", "51"), ("ICMPv6", "58"), ("EIGRP", "88"), ("OSPF", "89"), ("PIM", "103"), ("VRRP", "112"), ("L2TPv3", "115"), ("SCTP", "132")];
const LAYERS: &[Row] = &[("Ethernet", "2"), ("MAC address", "2"), ("VLAN (802.1Q)", "2"), ("STP", "2"), ("LLDP", "2"), ("IPv4", "3"), ("IPv6", "3"), ("ICMP", "3"), ("TCP", "4"), ("UDP", "4"), ("HTTP", "7"), ("DNS", "7"), ("DHCP", "7"), ("SSH", "7"), ("SNMP", "7"), ("1000BASE-T", "1"), ("SFP", "1"), ("hub", "1"), ("switch", "2"), ("router", "3")];
const SIZES: &[Row] = &[
    ("IPv4 address", "32"), ("IPv6 address", "128"), ("MAC address", "48"), ("VLAN ID", "12"), ("TCP port", "16"), ("VXLAN VNI", "24"), ("MPLS label", "20"), ("DSCP", "6"), ("802.1p (CoS)", "3"), ("TTL", "8"), ("MD5", "128"), ("SHA-1", "160"), ("SHA-256", "256"), ("AS number (RFC 6793)", "32"), ("IPv4 DF", "1"),
    ("TCP sequence number", "32"), ("IPv6 interface ID", "64"), ("IPv6 flow label", "20"),
];
const DSCP: &[Row] = &[("EF", "46"), ("AF11", "10"), ("AF12", "12"), ("AF13", "14"), ("AF21", "18"), ("AF22", "20"), ("AF23", "22"), ("AF31", "26"), ("AF32", "28"), ("AF33", "30"), ("AF41", "34"), ("AF42", "36"), ("AF43", "38"), ("CS1", "8"), ("CS2", "16"), ("CS3", "24"), ("CS4", "32"), ("CS5", "40"), ("CS6", "48"), ("CS7", "56")];
const LSA: &[Row] = &[("1", "Router LSA"), ("2", "Network LSA"), ("3", "Summary LSA (network)"), ("4", "Summary LSA (ASBR)"), ("5", "AS External LSA"), ("7", "NSSA External LSA")];
const MEDIA: &[Row] = &[("10BASE-T", "10 Mbit/s"), ("100BASE-TX", "100 Mbit/s"), ("1000BASE-T", "1 Gbit/s"), ("1000BASE-LX", "1 Gbit/s"), ("2.5GBASE-T", "2.5 Gbit/s"), ("10GBASE-SR", "10 Gbit/s"), ("10GBASE-LR", "10 Gbit/s"), ("25GBASE-SR", "25 Gbit/s"), ("40GBASE-SR4", "40 Gbit/s"), ("100GBASE-LR4", "100 Gbit/s"), ("400GBASE-DR4", "400 Gbit/s")];
/// What comes after what.
const ORDER: &[(&str, &[&str])] = &[
    ("OSPF", &["Down", "Init", "2-Way", "ExStart", "Exchange", "Loading", "Full"]),
    ("BGP", &["Idle", "Connect", "OpenSent", "OpenConfirm", "Established"]),
    ("DHCP", &["DISCOVER", "OFFER", "REQUEST", "ACK"]),
    ("DHCPv6", &["SOLICIT", "ADVERTISE", "REQUEST", "REPLY"]),
    ("STP", &["Blocking", "Listening", "Learning", "Forwarding"]),
    ("TCP", &["SYN", "SYN-ACK", "ACK"]),
    ("OSI", &["Physical", "Data Link", "Network", "Transport", "Session", "Presentation", "Application"]),
];

/// How much every vendor believes a protocol, by default.
fn belief(v: Vendor) -> Option<&'static [Row]> {
    Some(match v {
        Vendor::Huawei => &[("OSPF", "10"), ("IS-IS", "15"), ("static", "60"), ("RIP", "100"), ("OSPF ASE", "150"), ("BGP", "255")],
        Vendor::Juniper => &[("static", "5"), ("OSPF internal", "10"), ("IS-IS level 1", "15"), ("IS-IS level 2", "18"), ("RIP", "100"), ("OSPF external", "150"), ("BGP", "170")],
        Vendor::Cisco => &[("connected", "0"), ("static", "1"), ("eBGP", "20"), ("EIGRP", "90"), ("OSPF", "110"), ("IS-IS", "115"), ("RIP", "120"), ("EIGRP external", "170"), ("iBGP", "200")],
        _ => return None,
    })
}

/// name, for the higher exams as well, only for them
pub(crate) const MORE: &[(&str, bool, bool)] = &[
    ("split", false, false), ("nth", false, false), ("sum", true, false), ("bin", false, false), ("private", false, false), ("fit", true, false), ("eui", true, false), ("mcast", true, true), ("kind6", true, false), ("len6", true, false),
    ("group", true, false), ("std", true, false), ("ipnum", true, false), ("layer", false, false), ("bits", true, false), ("dscp", true, true), ("lsa", true, true), ("speed", false, false), ("next", true, false),
    ("dist", true, false), ("cost", true, false), ("bgp", true, true), ("dr", true, false), ("gate", true, false), ("who", true, false), ("hops", false, false),
];

fn all(t: &[Row], back: bool) -> Vec<String> {
    t.iter().map(|r| if back { r.0 } else { r.1 }.to_string()).collect()
}

/// One row of a table: the left side is asked, the right side is the answer.
fn known(d: &mut Dice, key: &str, t: &[Row], back: bool) -> Option<Value> {
    let r = d.one(t);
    let (q, a) = if back { (r.1, r.0) } else { *r };
    let mut o = all(t, back);
    d.mix(&mut o);
    question(d, key, json!({"x": q}), a.into(), o, "fact", json!({"a": q, "b": a}))
}

fn mac(d: &mut Dice) -> [u8; 6] {
    let n = d.next();
    [[0x00, 0x1c, 0x54, 0x70, 0xa8][(n >> 40) as usize % 5], (n >> 32) as u8, (n >> 24) as u8, (n >> 16) as u8, (n >> 8) as u8, n as u8]
}

fn mac_text(m: &[u8]) -> String {
    m.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// Four that want the same thing: the best one is the answer.
fn race<T: Ord + Clone>(d: &mut Dice, key: &str, mut l: Vec<(T, String)>, why: &str) -> Option<Value> {
    l.sort();
    if l.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    question(d, key, json!({}), l[0].1.clone(), l[1..].iter().map(|x| x.1.clone()).collect(), why, json!({}))
}

pub(crate) fn more(d: &mut Dice, kind: &str, v: Vendor) -> Option<Value> {
    match kind {
        "split" => {
            let (a, more) = (d.between(16, 26) as u8, d.between(1, 4) as u8);
            let (_, net, _) = place(d, a);
            let n = 1u32 << more;
            question(d, kind, json!({"net": format!("{}/{a}", ip(net)), "len": a + more}), n.to_string(), [n * 2, n / 2, more as u32, n * 4, n - 1].iter().filter(|x| **x > 0).map(u32::to_string).collect(), "split", json!({"bits": more, "n": n}))
        }
        "nth" => {
            let (a, more) = (d.between(16, 24) as u8, d.between(2, 4) as u8);
            let (_, net, _) = place(d, a);
            let (b, k) = (a + more, d.between(2, (1 << more) - 1) as u32);
            let step = 1u32 << (32 - b);
            let at = |k: u32| format!("{}/{b}", ip(net + k * step));
            question(d, kind, json!({"net": format!("{}/{a}", ip(net)), "len": b, "k": k}), at(k - 1), vec![at(k), at(k.saturating_sub(2)), at(k + 1), format!("{}/{b}", ip(net + (k - 1) * step / 2)), at(k + 2)], "step", json!({"n": step}))
        }
        "sum" => {
            let (len, two) = (24u8, d.between(1, 4) as u8);
            let (_, net, _) = place(d, len - two);
            let n = 1u32 << two;
            let at = |l: u8| format!("{}/{l}", ip(net & mask(l)));
            let s = len - two;
            question(d, kind, json!({"a": format!("{}/24", ip(net)), "b": format!("{}/24", ip(net + (n - 1) * 256))}), at(s), vec![at(s - 1), at(s + 1), at(s - 2), at(24)], "sumup", json!({"n": n, "bits": two}))
        }
        "bin" => {
            let n = d.between(3, 250) as u32;
            let (f, back) = (|x: u32| format!("{:04b} {:04b}", x >> 4 & 15, x & 15), d.of(2) == 1);
            let o = [n ^ 1, n ^ 2, n ^ 8, n ^ 32];
            if back {
                question(d, kind, json!({"x": f(n)}), n.to_string(), o.iter().map(u32::to_string).collect(), "bin", json!({"a": f(n), "b": format!("0x{n:02x} = {n}")}))
            } else {
                question(d, kind, json!({"x": n}), f(n), o.iter().map(|x| f(*x)).collect(), "bin", json!({"a": n, "b": format!("0x{n:02x} = {}", f(n))}))
            }
        }
        "private" => {
            let (h, _, _) = place(d, 24);
            let low = |d: &mut Dice| d.of(1 << 16) as u32;
            let mut o: Vec<u32> = vec![172 << 24 | 32 << 16 | low(d), 172 << 24 | 15 << 16 | low(d), 192 << 24 | 169 << 16 | low(d), 11 << 24 | low(d), 192 << 24 | 167 << 16 | low(d), 9 << 24 | low(d), 100 << 24 | 10 << 16 | low(d)];
            d.mix(&mut o);
            question(d, kind, json!({}), ip(h), o.iter().map(|x| ip(*x)).collect(), "private", json!({}))
        }
        "fit" => {
            let len = d.between(18, 29) as u8;
            let (h, net, last) = place(d, len);
            let size = last - net + 1;
            let (up, down) = (d.of(size as u64) as u32, d.of(size as u64) as u32);
            question(d, kind, json!({"x": format!("{} {}", ip(net), ip(!mask(len)))}), ip(h), vec![ip(last.wrapping_add(1 + up)), ip(net.wrapping_sub(1 + down)), ip(last.wrapping_add(size + 2)), ip(net.wrapping_sub(size + 3))], "range", json!({"net": format!("{} {}", ip(net), ip(!mask(len))), "a": ip(net), "b": ip(last)}))
        }
        "eui" => {
            let m = mac(d);
            let f = |x: [u8; 8]| {
                let w = |k: usize| (x[k] as u16) << 8 | x[k + 1] as u16;
                short6([0xfe80, 0, 0, 0, w(0), w(2), w(4), w(6)])
            };
            let full = |a: u8, x: u8, y: u8| f([a, m[1], m[2], x, y, m[3], m[4], m[5]]);
            question(d, kind, json!({"x": mac_text(&m)}), full(m[0] ^ 2, 0xff, 0xfe), vec![full(m[0], 0xff, 0xfe), full(m[0] ^ 2, 0xfe, 0xff), full(m[0] ^ 2, 0, 0), full(m[0] ^ 1, 0xff, 0xfe)], "eui", json!({}))
        }
        "mcast" => {
            let g = [d.between(232, 239) as u8, d.of(256) as u8, d.between(1, 255) as u8, d.between(1, 255) as u8];
            let f = |b: u8, c: u8, e: u8| mac_text(&[1, 0, 0x5e, b, c, e]);
            question(d, kind, json!({"x": g.map(|x| x.to_string()).join(".")}), f(g[1] & 127, g[2], g[3]), vec![f(g[1] | 128, g[2], g[3]), f(g[1] & 127 ^ 1, g[2], g[3]), mac_text(&[0x33, 0x33, g[0], g[1], g[2], g[3]]), mac_text(&[1, 0, 0x5f, g[1] & 127, g[2], g[3]])], "mcast", json!({}))
        }
        "kind6" => {
            let n = d.between(1, 0xfffe) as u16;
            let mut l = [("link-local", short6([0xfe80, 0, 0, 0, 0, 0, 0, n])), ("multicast", short6([0xff02, 0, 0, 0, 0, 0, 1, n])), ("unique local", short6([0xfd00 | n >> 8, n, 1, 0, 0, 0, 0, 1])), ("global unicast", short6([0x2001, 0xdb8, n, 0, 0, 0, 0, 1])), ("loopback", "::1".into())];
            d.mix(&mut l);
            question(d, kind, json!({"x": l[0].0}), l[0].1.clone(), l[1..].iter().map(|x| x.1.clone()).collect(), "kind6", json!({}))
        }
        "len6" => {
            let more = *d.one(&[4u32, 8, 12, 16]);
            let n = 1u64 << more;
            question(d, kind, json!({"a": 64 - more}), n.to_string(), [n / 2, n * 2, more as u64, n * 16, n / 4].iter().map(u64::to_string).collect(), "split", json!({"bits": more, "n": n}))
        }
        "group" => known(d, kind, GROUPS, false),
        "std" => {
            let back = d.of(2) == 1;
            known(d, if back { "std2" } else { "std" }, STANDARDS, back)
        }
        "ipnum" => known(d, kind, NUMBERS, false),
        "layer" => known(d, kind, LAYERS, false),
        "bits" => known(d, kind, SIZES, false),
        "dscp" => known(d, kind, DSCP, false),
        "lsa" => known(d, kind, LSA, false),
        "speed" => known(d, kind, MEDIA, false),
        "next" => {
            let (p, l) = d.one(ORDER);
            let k = d.of(l.len() as u64 - 1) as usize;
            let mut o: Vec<String> = l.iter().enumerate().filter(|(i, _)| *i != k).map(|x| x.1.to_string()).collect();
            if o.len() < 4 {
                o.extend(if *p == "TCP" { ["RST", "FIN"] } else { ["DECLINE", "RELEASE"] }.map(String::from));
            }
            d.mix(&mut o);
            question(d, kind, json!({"p": p, "x": l[k]}), l[k + 1].into(), o, "order", json!({"t": l.join(" → ")}))
        }
        "dist" => {
            let t = belief(v)?;
            let (p, n) = d.one(t);
            let mut o = all(t, false);
            d.mix(&mut o);
            question(d, kind, json!({"p": p, "v": v.language()}), n.to_string(), o, "fact", json!({"a": v.language(), "b": t.iter().map(|r| format!("{} {}", r.0, r.1)).collect::<Vec<_>>().join(" · ")}))
        }
        "cost" => {
            let refs = *d.one(&[1_000u64, 10_000, 100_000]);
            let (name, speed) = *d.one(&[("100 Mbit/s", 100u64), ("1 Gbit/s", 1_000), ("10 Gbit/s", 10_000)]);
            let n = (refs / speed).max(1);
            question(d, kind, json!({"x": name, "r": refs}), n.to_string(), [n * 10, (n / 10).max(1), n * 100, n + 1, n * 2].iter().map(u64::to_string).collect(), "cost", json!({"r": refs, "s": speed, "n": n}))
        }
        "bgp" => {
            let mut l = vec![];
            for _ in 0..4 {
                let (pref, path, med) = (*d.one(&[100u32, 100, 200]), d.between(1, 3) as u32, *d.one(&[0u32, 50, 100]));
                l.push(((std::cmp::Reverse(pref), path, med), format!("LOCAL_PREF {pref} · AS_PATH {path} · MED {med}")));
            }
            race(d, kind, l, "bgp")
        }
        "dr" | "gate" => {
            let mut l = vec![];
            let base = if kind == "dr" { String::new() } else { format!("192.168.{}.", d.between(1, 200)) };
            let mut ids: Vec<u32> = (1..=9).collect();
            d.mix(&mut ids);
            for (k, n) in ids[..4].iter().enumerate() {
                let p = if kind == "dr" { *d.one(&[0u32, 1, 1, 10]) } else { *d.one(&[90u32, 100, 100, 120]) };
                let id = if kind == "dr" { format!("{n}.{n}.{n}.{n}") } else { format!("{base}{}", n + 1) };
                l.push((std::cmp::Reverse((p, *n)), format!("R{}: {p} · {id}", k + 1)));
            }
            if kind == "dr" && l.iter().all(|x| x.0 .0 .0 == 0) {
                return None;
            }
            race(d, kind, l, kind)
        }
        "who" => {
            let mut who = vec![Vendor::Cisco, Vendor::Huawei, Vendor::Juniper, Vendor::Nokia, Vendor::Mikrotik, Vendor::Aruba, Vendor::Zte];
            d.mix(&mut who);
            let x = examples()[d.of(examples().len() as u64) as usize].clone();
            let id = x["id"].as_str()?;
            let text = |v: Vendor| example(id, v).ok().and_then(|r| r["config"].as_str().map(|t| t.trim().to_string())).filter(|t| !t.is_empty());
            let l: Vec<(Vendor, String)> = who.into_iter().filter(|v| able(&x, *v)).filter_map(|v| Some((v, text(v)?))).collect();
            let (right, t) = l.first()?.clone();
            // Half of it alone has to tell who it is.
            let strange = |o: &str| t.lines().filter(|a| !o.lines().any(|b| b.trim() == a.trim())).count() * 2 > t.lines().count();
            if t.lines().count() > 14 {
                return None;
            }
            question(d, kind, json!({"text": t}), right.language().into(), l[1..].iter().filter(|o| strange(&o.1)).map(|o| o.0.language().to_string()).collect(), "", json!({}))
        }
        "hops" => {
            let (start, k) = (*d.one(&[64u32, 128, 255]), d.between(2, 14) as u32);
            question(d, kind, json!({"a": start, "b": start - k}), k.to_string(), [k + 1, k - 1, k * 2, k + 2].iter().map(u32::to_string).collect(), "ttl", json!({"a": start, "b": start - k, "n": k}))
        }
        _ => None,
    }
}

pub(crate) fn say(k: &str, a: impl Fn(&str) -> String) -> Option<String> {
    Some(match k {
        "split" => format!("How many networks with /{} fit into {}?", a("len"), a("net")),
        "nth" => format!("{} is cut into networks with /{}. Which one is number {}?", a("net"), a("len"), a("k")),
        "sum" => format!("Which single route covers all networks from {} to {}, and nothing else?", a("a"), a("b")),
        "bin" => format!("What is {} in the other way of writing, binary or decimal?", a("x")),
        "private" => "Which of these is a private address (RFC 1918)?".into(),
        "fit" => format!("A rule says: permit {}. Which address does it let through?", a("x")),
        "eui" => format!("The network card has the MAC address {}. Which link-local address comes of it (EUI-64)?", a("x")),
        "mcast" => format!("To which MAC address do frames for the group {} go?", a("x")),
        "kind6" => format!("Which of these addresses is {}?", a("x")),
        "len6" => format!("How many networks with /64 fit into a /{}?", a("a")),
        "group" => format!("Who listens to {}?", a("x")),
        "std" => format!("Which standard of the IEEE is this: {}?", a("x")),
        "std2" => format!("What is described by {}?", a("x")),
        "ipnum" => format!("Which protocol number does {} have inside an IP packet?", a("x")),
        "layer" => format!("On which layer of the OSI model is this: {}?", a("x")),
        "bits" => format!("How many bits long is this: {}?", a("x")),
        "dscp" => format!("Which DSCP value is {}?", a("x")),
        "lsa" => format!("What is an OSPF LSA of type {}?", a("x")),
        "speed" => format!("How fast is {}?", a("x")),
        "next" => format!("{}: what comes after {}?", a("p"), a("x")),
        "dist" => format!("How far away (administrative distance, preference) is {} on {} by default?", a("p"), a("v")),
        "cost" => format!("The reference bandwidth of OSPF is {} Mbit/s. What does a line with {} cost?", a("r"), a("x")),
        "bgp" => "BGP knows four paths to the same network from other networks. Which one is used?".into(),
        "dr" => "Four routers start OSPF on one switch at the same moment (priority · router ID). Who becomes the DR?".into(),
        "gate" => "Four routers share one gateway with VRRP (priority · address). Who is the master?".into(),
        "who" => format!("Whose language is this?\n{}", a("text")),
        "hops" => format!("A packet started with TTL {} and arrives with TTL {}. How many routers did it cross?", a("a"), a("b")),
        _ => return None,
    })
}

pub(crate) fn why(k: &str, b: impl Fn(&str) -> String) -> Option<String> {
    Some(match k {
        "fact" => format!("{}: {}", b("a"), b("b")),
        "order" => b("t"),
        "split" => format!("{} more bits for the network: 2^{} = {}", b("bits"), b("bits"), b("n")),
        "step" => format!("every one of them is {} addresses further than the one before; the first one begins where the whole begins", b("n")),
        "sumup" => format!("{} networks are 2^{}: the mask gets {} bits shorter", b("n"), b("bits"), b("bits")),
        "bin" => format!("{} = {}; the places are worth 128 64 32 16 8 4 2 1", b("a"), b("b")),
        "private" => "private are 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16".into(),
        "eui" => "ff:fe goes into the middle, and the seventh bit of the first byte is turned over".into(),
        "mcast" => "01:00:5e and the last 23 bits of the address".into(),
        "kind6" => "link-local: fe80::/10 · multicast: ff00::/8 · unique local: fc00::/7 · global unicast: 2000::/3 · loopback: ::1".into(),
        "cost" => format!("{} / {} = {}, and never less than 1", b("r"), b("s"), b("n")),
        "bgp" => "first the highest LOCAL_PREF, then the shortest AS_PATH, then the lowest MED".into(),
        "dr" => "the highest priority wins, then the highest router ID; who has priority 0 never takes part".into(),
        "gate" => "the highest priority wins, then the highest address".into(),
        "ttl" => format!("every router takes one away: {} - {} = {}", b("a"), b("b"), b("n")),
        _ => return None,
    })
}
