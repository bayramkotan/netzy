//! To learn from: small configurations in the words of any vendor, what the words of a command mean, the exams of the
//! vendors with the labs for them, and questions that are made anew each time.
use crate::convert::convert_text;
use crate::model::*;
use crate::net::*;
use crate::six::Ip6;
use serde_json::{json, Value};
use std::sync::OnceLock;

fn read(cell: &'static OnceLock<Vec<Value>>, text: &str) -> &'static [Value] {
    cell.get_or_init(|| serde_json::from_str(text).expect("the file is valid JSON"))
}

pub fn examples() -> &'static [Value] {
    static L: OnceLock<Vec<Value>> = OnceLock::new();
    read(&L, include_str!("examples.json"))
}

/// The exams as their makers name them. Codes change: `CHECKED` says when they were looked up.
pub fn certs() -> &'static [Value] {
    static L: OnceLock<Vec<Value>> = OnceLock::new();
    read(&L, include_str!("certs.json"))
}

pub const CHECKED: &str = "2027-01-01";

pub fn cert(name: &str) -> Result<&'static Value, String> {
    let low = name.to_lowercase();
    let code = |x: &Value| x["codes"].as_array().is_some_and(|l| l.iter().filter_map(Value::as_str).any(|c| c.to_lowercase().split(' ').any(|w| w == low)));
    certs()
        .iter()
        .find(|x| x["id"] == low.as_str() || x["name"].as_str().is_some_and(|n| n.to_lowercase() == low) || low != "lab" && code(x))
        .ok_or_else(|| format!("there is no exam called {name}; there are {}", certs().iter().filter_map(|x| x["id"].as_str()).collect::<Vec<_>>().join(", ")))
}

pub fn example_about(id: &str) -> &'static str {
    match id {
        "address" => "give a port an address",
        "two-addresses" => "two addresses on one port",
        "loopback" => "an address that never goes down",
        "description" => "write down what a port is for",
        "default-route" => "the way to everything unknown",
        "static-route" => "a route by hand",
        "spare" => "a second route for the day the first one fails",
        "vlan" => "a VLAN and a port in it",
        "trunk" => "one cable for several VLANs",
        "svi" => "the switch is the gateway of a VLAN",
        "subinterface" => "one router port for several VLANs",
        "lacp" => "two cables as one",
        "root" => "this switch leads the spanning tree",
        "edge" => "a port for a computer is ready at once",
        "ospf" => "OSPF in one area",
        "ospf-quiet" => "OSPF without neighbours at a port",
        "ospf-cost" => "make a way more expensive for OSPF",
        "ospf-default" => "tell the others the way to the internet",
        "rip" => "RIP",
        "eigrp" => "EIGRP",
        "isis" => "IS-IS",
        "bgp" => "BGP with a provider",
        "bgp-own" => "announce only your own networks",
        "bgp-prefer" => "prefer one provider",
        "bgp-mark" => "give routes a mark (community)",
        "reflector" => "a route reflector",
        "dhcp" => "hand out addresses",
        "relay" => "the address server is in another network",
        "nat" => "many computers behind one address",
        "nat-port" => "reach a server from the internet",
        "vrrp" => "two routers share a gateway address",
        "acl" => "guests may not reach the company",
        "acl-port" => "only the web page of a server is open",
        "ipv6" => "IPv6 addresses and the way out",
        "ospfv3" => "OSPF for IPv6",
        "acl6" => "rules for IPv6",
        "gre" => "a tunnel",
        "ipsec" => "an encrypted tunnel",
        _ => "",
    }
}

fn find(id: &str) -> Result<&'static Value, String> {
    examples().iter().find(|x| x["id"] == id).ok_or_else(|| format!("there is no example called {id}; there are {}", examples().iter().filter_map(|x| x["id"].as_str()).collect::<Vec<_>>().join(", ")))
}

pub(crate) fn able(x: &Value, v: Vendor) -> bool {
    use crate::igp::P;
    match x["id"].as_str().unwrap_or("") {
        "rip" => v.routes_with(P::Rip),
        "eigrp" => v.routes_with(P::Eigrp),
        "isis" => v.routes_with(P::Isis),
        "nat" => v.translates(),
        "nat-port" => v.translates() && v != Vendor::Juniper,
        "ipsec" => v.encrypts(),
        "gre" => v != Vendor::Nokia,
        "root" | "edge" | "spare" | "dhcp" => v != Vendor::Nokia,
        _ => true,
    }
}

pub fn list() -> Value {
    json!(examples()
        .iter()
        .map(|x| json!({"id": x["id"], "topic": x["topic"], "kind": x["kind"], "about": example_about(x["id"].as_str().unwrap()), "vendors": Vendor::ALL.iter().filter(|v| able(x, **v)).map(|v| v.name()).collect::<Vec<_>>()}))
        .collect::<Vec<_>>())
}

/// The example as one would type it at this vendor, without what every device has anyway.
pub fn example(id: &str, to: Vendor) -> Result<Value, String> {
    let x = find(id)?;
    if !able(x, to) {
        return Err(format!("{} does not have this", to.language()));
    }
    let kind = Kind::parse(x["kind"].as_str().unwrap()).unwrap();
    let lines: Vec<String> = x["text"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(|l| {
            let mut t = l.to_string();
            for k in (1..=8).rev() {
                t = t.replace(&format!("%{k}"), &kind.port_name(Vendor::Cisco, k - 1));
            }
            t
        })
        .collect();
    if to == Vendor::Cisco {
        // Written as a configuration looks: what belongs to a section stands under it.
        let head = |l: &str| ["interface ", "vlan ", "router ", "ip access-list ", "ipv6 access-list ", "ipv6 router ", "route-map ", "ip dhcp pool ", "crypto isakmp policy ", "crypto ipsec "].iter().any(|h| l.starts_with(h));
        let mut inside = false;
        let mut out: Vec<String> = vec![];
        for l in &lines {
            if l == "exit" {
                inside = false;
            } else if head(l) && !inside {
                inside = true;
                out.push(l.clone());
            } else {
                out.push(format!("{}{l}", if inside { " " } else { "" }));
            }
        }
        return Ok(json!({"id": id, "vendor": to.name(), "config": out.join("\n"), "notes": []}));
    }
    let c = convert_text(&lines.join("\n"), Some(Vendor::Cisco), to, Some(kind), &[])?;
    let plain = convert_text("hostname X", Some(Vendor::Cisco), to, Some(kind), &[])?.config;
    let common = |l: &String| plain.contains(l) || l.contains("host-name") || l.starts_with("hostname") || l.starts_with("sysname") || l.starts_with("/system identity");
    // A section whose head is common is kept as soon as something in it is not.
    let deep = |l: &str| l.starts_with(' ');
    let mark = |l: &str| matches!(l.trim(), "!" | "#" | "return" | "end" | "$");
    let mut out: Vec<String> = vec![];
    for (i, l) in c.config.iter().enumerate() {
        // Lines that stand alone say the port with them, and there nothing is there by itself.
        let port = l.split(' ').find(|w| w.starts_with("ethernet-") || w.starts_with("name=bridge"));
        let used = port.is_some_and(|p| p.starts_with("name=") || c.config.iter().any(|n| !plain.contains(n) && n.contains(p)));
        // ZTE writes the head of a port even when all about it stands elsewhere.
        if l.starts_with("interface gei-") && !c.config.get(i + 1).is_some_and(|n| deep(n)) {
            continue;
        }
        let own = used || !deep(l) && c.config[i + 1..].iter().take_while(|n| deep(n)).any(|n| !plain.contains(n));
        if !mark(l) && (!common(l) || own) {
            out.push(l.clone());
        }
    }
    let notes: Vec<&String> = c.notes.iter().filter(|n| !n.starts_with("spanning tree")).collect();
    Ok(json!({"id": id, "vendor": to.name(), "config": out.join("\n"), "notes": notes}))
}

/// Under which heading a command is looked for.
pub fn topic(c: &str) -> &'static str {
    let t = c.to_lowercase();
    let t = t.trim_start_matches("no ").trim_start_matches("undo ").trim_start_matches("set ").trim_start_matches("delete ");
    // Short ones only as a word of their own: "description" is not about RIP.
    let parts: Vec<&str> = t.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let has = |l: &[&str]| l.iter().any(|w| if w.len() < 5 && w.bytes().all(|b| b.is_ascii_alphanumeric()) { parts.contains(w) } else { t.contains(w) });
    if has(&["ipsec", "crypto", "ike", "isakmp", "tunnel", "gre", "keychain", "pre-share", "esp", "xfrm"]) {
        "vpn"
    } else if has(&["ipv6", "inet6", "ospfv3", "ospf3", "icmp6"]) {
        "ipv6"
    } else if has(&["bgp", "route-map", "route-policy", "prefix-list", "ip-prefix", "community", "as-path", "local-pref", "policy-statement", "routing-policy", "policy-options", "peer ", "neighbor ", "remote-as", "aggregate"]) && !has(&["lldp", "cdp", "ospf"]) {
        "bgp"
    } else if has(&["ospf", "rip", "eigrp", "isis", "is-type", "area"]) {
        "ospf"
    } else if has(&["access-list", "access-group", "acl", "firewall filter", "traffic-filter", "packet-filter", "permit", "deny", "rule "]) && !t.contains("security nat") {
        "acl"
    } else if has(&["dhcp", "nat", "vrrp", "standby", "helper", "pool", "gateway-list", "default-router", "dns-"]) {
        "services"
    } else if has(&["vlan", "switchport", "trunk", "spanning", "stp", "port-channel", "channel-group", "lacp", "eth-trunk", "bridge", "mac", "vlans", "bonding", "mac-vrf", "link-aggregation", "rstp"]) {
        "vlan"
    } else if has(&["route", "routing"]) {
        "routing"
    } else if has(&["ip ", "interface", "address", "arp", "mtu", "shutdown", "speed", "duplex", "description"]) {
        "ip"
    } else {
        "device"
    }
}

/// What the words of a command mean, as the device itself says it after a question mark.
pub fn words(v: Vendor, command: &str) -> Value {
    let mut line = String::new();
    json!(command
        .split(' ')
        .filter(|w| !w.is_empty())
        .map(|w| {
            let h = if v.family() == Vendor::Huawei { crate::vrp::help_text(&line, w) } else { crate::show::help_text(&line, w) };
            line += &format!("{w} ");
            json!({"word": w, "help": h})
        })
        .collect::<Vec<_>>())
}

/// Numbers that look thrown, from a seed the caller gives.
pub(crate) struct Dice(u64);

impl Dice {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub(crate) fn of(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub(crate) fn between(&mut self, a: u64, b: u64) -> u64 {
        a + self.of(b - a + 1)
    }
    pub(crate) fn one<'a, T>(&mut self, l: &'a [T]) -> &'a T {
        &l[self.of(l.len() as u64) as usize]
    }
    pub(crate) fn mix<T>(&mut self, l: &mut [T]) {
        for i in (1..l.len()).rev() {
            l.swap(i, self.of(i as u64 + 1) as usize);
        }
    }
}

pub(crate) fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

pub(crate) fn ip(n: u32) -> String {
    Ip::from(n).to_string()
}

/// A computer in a private network, never the first or the last address.
pub(crate) fn place(d: &mut Dice, len: u8) -> (u32, u32, u32) {
    let base = match d.of(3) {
        0 => 10 << 24 | (d.of(1 << 24) as u32),
        1 => 172 << 24 | (d.between(16, 31) as u32) << 16 | d.of(1 << 16) as u32,
        _ => 192 << 24 | 168 << 16 | d.of(1 << 16) as u32,
    };
    let net = base & mask(len);
    let last = net | !mask(len);
    (net + 1 + d.of((last - net - 1) as u64) as u32, net, last)
}

/// The right answer and three others, mixed.
pub(crate) fn question(d: &mut Dice, key: &str, args: Value, right: String, others: Vec<String>, why: &str, because: Value) -> Option<Value> {
    let mut l: Vec<String> = vec![right.clone()];
    for o in others {
        if l.len() < 4 && !l.contains(&o) {
            l.push(o);
        }
    }
    if l.len() < 4 {
        return None;
    }
    d.mix(&mut l);
    let at = l.iter().position(|x| *x == right)?;
    Some(json!({"key": key, "args": args, "choices": l, "right": at, "why": why, "because": because}))
}

/// The shortest way to write an address of IPv6.
pub(crate) fn short6(w: [u16; 8]) -> String {
    Ip6::from(w).to_string()
}

const KINDS: [&str; 13] = ["net", "last", "count", "mask", "wild", "size", "same", "port", "route", "six", "root", "trust", "what"];

fn make(d: &mut Dice, kind: &str, v: Vendor) -> Option<Value> {
    let len = d.between(17, 30) as u8;
    let (host, net, last) = place(d, len);
    let step = 1u32.wrapping_shl(32 - len as u32);
    let range = json!({"net": format!("{}/{len}", ip(net)), "a": ip(net), "b": ip(last)});
    match kind {
        "net" => {
            let o = [net.wrapping_sub(step), net.wrapping_add(step), host & mask(len + 1).max(1), host & mask(len.saturating_sub(1)), net + 1, host & mask(24)];
            question(d, kind, json!({"ip": format!("{}/{len}", ip(host))}), ip(net), o.iter().map(|x| ip(*x)).collect(), "range", range)
        }
        "last" => {
            let o = [last.wrapping_add(step), last.wrapping_sub(step), last - 1, last | 255, net];
            question(d, kind, json!({"ip": format!("{}/{len}", ip(host))}), ip(last), o.iter().map(|x| ip(*x)).collect(), "range", range)
        }
        "count" => {
            let n = (1u64 << (32 - len)) - 2;
            question(d, kind, json!({"len": len}), n.to_string(), vec![(n + 2).to_string(), ((n + 2) * 2 - 2).to_string(), ((n + 2) / 2).saturating_sub(2).to_string(), (n + 1).to_string()], "count", json!({"bits": 32 - len, "n": n}))
        }
        "mask" => question(d, kind, json!({"len": len}), ip(mask(len)), [len + 1, len - 1, len + 2, len - 2].iter().map(|l| ip(mask((*l).min(32)))).collect(), "sum", json!({"a": ip(mask(len)), "b": ip(!mask(len))})),
        "wild" => question(d, kind, json!({"mask": ip(mask(len))}), ip(!mask(len)), [len + 1, len - 1, len + 2, len - 2].iter().map(|l| ip(!mask((*l).min(32)))).collect(), "sum", json!({"a": ip(mask(len)), "b": ip(!mask(len))})),
        "size" => {
            let bits = d.between(3, 11);
            let n = d.between((1 << (bits - 1)) - 1, (1 << bits) - 2);
            question(d, kind, json!({"n": n}), format!("/{}", 32 - bits), [bits + 1, bits - 1, bits + 2].iter().map(|b| format!("/{}", 32 - b)).collect(), "count", json!({"bits": bits, "n": (1u64 << bits) - 2}))
        }
        "same" => {
            let mut near = net + 1 + d.of((last - net - 1) as u64) as u32;
            if near == host {
                near = if host > net + 1 { host - 1 } else { host + 1 };
            }
            let o = [last.wrapping_add(1 + d.of(step as u64 / 2 + 1) as u32 + 1), net.wrapping_sub(2 + d.of(step as u64 / 2 + 1) as u32), last.wrapping_add(step).wrapping_add(3)];
            question(d, kind, json!({"ip": format!("{}/{len}", ip(host))}), ip(near), o.iter().map(|x| ip(*x)).collect(), "range", range)
        }
        "port" => {
            let all: Vec<(String, String)> = crate::apps::PROTOCOLS.iter().map(|p| (p.name.to_uppercase(), p.port.to_string())).filter(|p| !p.1.is_empty()).collect();
            let (name, port) = d.one(&all).clone();
            let mut o: Vec<String> = all.into_iter().map(|p| p.1).collect();
            d.mix(&mut o);
            // Two that share a number would both be right.
            let digits = |s: &str| -> Vec<String> { s.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(String::from).collect() };
            o.retain(|x| !digits(x).iter().any(|n| digits(&port).contains(n)));
            question(d, kind, json!({"p": name}), port, o, "", json!({}))
        }
        "route" => {
            let to = 10u32 << 24 | d.of(1 << 24) as u32;
            let mut lens = [8u8, 16, 20, 24, 28];
            d.mix(&mut lens);
            let fits: Vec<u8> = lens[..2].to_vec();
            let best = *fits.iter().max()?;
            // One that is longer, but beside it.
            let beside = (to & mask(28)) ^ (1 << 5);
            let other = (to & mask(24)) ^ (1 << 9);
            let mut all = vec![format!("{}/{}", ip(to & mask(fits[0])), fits[0]), format!("{}/{}", ip(to & mask(fits[1])), fits[1]), format!("{}/{}", ip(beside & mask(29)), 29), format!("{}/24", ip(other))];
            all.retain(|x| x != &format!("{}/{best}", ip(to & mask(best))));
            all.push("0.0.0.0/0".into());
            question(d, kind, json!({"ip": ip(to)}), format!("{}/{best}", ip(to & mask(best))), all, "route", json!({"len": best}))
        }
        "six" => {
            let mut w = [0x2001, 0xdb8, 0, 0, 0, 0, 0, d.between(1, 0xff) as u16];
            w[2] = d.of(0xfff) as u16 + 1;
            if d.of(2) == 1 {
                w[6] = d.of(0xff) as u16 + 1;
            }
            let full = w.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(":");
            let right = short6(w);
            let mut o = vec![right.replace("::", ":"), right.replacen(&format!("{:x}:", w[2]), &format!("{:x}::", w[2] as u32 * 16), 1).replace(":::", "::"), format!("2001:db8::{:x}:{:x}", w[2], w[7]), format!("2001:db8:{:x}::{:x}", w[2], w[7] as u32 * 16)];
            o.retain(|x| *x != right);
            question(d, kind, json!({"ip": full}), right, o, "six", json!({}))
        }
        "root" => {
            let mut l: Vec<(u32, u64, String)> = (0..4).map(|k| (d.between(1, 3) as u32 * 4096 * if k > 1 { 2 } else { 1 }, d.of(0xffff_ffff), format!("SW{}", k + 1))).collect();
            let t = |x: &(u32, u64, String)| format!("{}: {} · {:02x}{:02x}.{:02x}{:02x}", x.2, x.0, x.1 >> 24 & 255, x.1 >> 16 & 255, x.1 >> 8 & 255, x.1 & 255);
            l.sort();
            question(d, kind, json!({}), t(&l[0]), l[1..].iter().map(t).collect(), "root", json!({}))
        }
        "trust" if v == Vendor::Cisco => {
            let mut all = vec![(1, "static"), (20, "eBGP"), (90, "EIGRP"), (110, "OSPF"), (115, "IS-IS"), (120, "RIP"), (200, "iBGP")];
            d.mix(&mut all);
            all.truncate(4);
            let best = all.iter().min()?.1;
            question(d, kind, json!({}), best.into(), all.iter().map(|x| x.1.to_string()).collect(), "trust", json!({"t": "static 1 · eBGP 20 · EIGRP 90 · OSPF 110 · IS-IS 115 · RIP 120 · iBGP 200"}))
        }
        "what" => {
            let mut all: Vec<&Value> = examples().iter().filter(|x| able(x, v)).collect();
            d.mix(&mut all);
            let first = all[0];
            // The nearest of them are about the same.
            all[1..].sort_by_key(|x| (x["kind"] != first["kind"], x["topic"] != first["topic"]));
            let text = |x: &Value| example(x["id"].as_str().unwrap(), v).ok().map(|r| r["config"].as_str().unwrap_or("").to_string()).filter(|t| t.lines().count() <= 16 && !t.is_empty());
            let right = text(first)?;
            // What holds all of the right answer would be right as well.
            let holds = |t: &String| right.lines().all(|l| t.lines().any(|m| m == l)) || t.lines().all(|l| right.lines().any(|m| m == l));
            let others: Vec<String> = all[1..9].iter().filter_map(|x| text(x)).filter(|t| !holds(t)).collect();
            question(d, kind, json!({"example": first["id"], "vendor": v.name()}), right, others, "", json!({}))
        }
        _ => crate::quiz::more(d, kind, v),
    }
}

/// `n` questions; for the higher exams less counting and more routing.
pub fn quiz(seed: u64, n: usize, level: u64, v: Vendor) -> Value {
    let mut d = Dice(seed);
    let mut kinds: Vec<&str> = KINDS.to_vec();
    kinds.extend(crate::quiz::MORE.iter().filter(|k| if level > 1 { k.1 } else { !k.2 }).map(|k| k.0));
    kinds.extend(["what", "what"]);
    if level > 1 {
        kinds.retain(|k| !["net", "count", "mask"].contains(k));
        kinds.extend(["bgp", "what"]);
    }
    let mut out: Vec<Value> = vec![];
    let mut bag: Vec<&str> = vec![];
    for _ in 0..n * 40 {
        if out.len() >= n {
            break;
        }
        if bag.is_empty() {
            bag = kinds.clone();
            d.mix(&mut bag);
        }
        let k = bag.pop().unwrap();
        if let Some(q) = make(&mut d, k, v) {
            if !out.iter().any(|x| x["key"] == q["key"] && x["args"] == q["args"] && x["choices"] == q["choices"]) && !(k == "what" && out.iter().any(|x| x["args"]["example"] == q["args"]["example"])) {
                out.push(q);
            }
        }
    }
    json!(out)
}

/// A question for people who read English; the keys are for everybody else.
pub fn say(q: &Value) -> String {
    let a = |k: &str| q["args"][k].as_str().map(String::from).unwrap_or_else(|| q["args"][k].to_string());
    match q["key"].as_str().unwrap_or("") {
        "net" => format!("Which network is {} in?", a("ip")),
        "last" => format!("What is the broadcast address of the network of {}?", a("ip")),
        "count" => format!("How many devices get an address in a /{}?", a("len")),
        "mask" => format!("How is /{} written as a mask?", a("len")),
        "wild" => format!("Which wildcard mask belongs to {}?", a("mask")),
        "size" => format!("{} devices need an address. What is the smallest network for them?", a("n")),
        "same" => format!("Which of these addresses is in the same network as {}?", a("ip")),
        "port" => format!("Which port does {} use?", a("p")),
        "route" => format!("A router knows all of these. Which route does a packet to {} take?", a("ip")),
        "six" => format!("What is the short way to write {}?", a("ip")),
        "root" => "Which switch leads the spanning tree?".into(),
        "trust" => "A Cisco router learns the same network in four ways. Which one does it use?".into(),
        "what" => format!("Which of these does this: {}?", example_about(&a("example"))),
        k => crate::quiz::say(k, a).unwrap_or_else(|| k.into()),
    }
}

pub fn why(q: &Value) -> String {
    let b = |k: &str| q["because"][k].as_str().map(String::from).unwrap_or_else(|| q["because"][k].to_string());
    match q["why"].as_str().unwrap_or("") {
        "range" => format!("{} goes from {} to {}", b("net"), b("a"), b("b")),
        "count" => format!("{} bits are left: 2^{} - 2 = {}, for the first address is the network and the last one is for everybody", b("bits"), b("bits"), b("n")),
        "sum" => format!("{} and {} add up to 255.255.255.255", b("a"), b("b")),
        "route" => format!("of all routes that fit, the longest one wins: /{}", b("len")),
        "six" => "zeros in front are left out, and :: stands once for the longest row of zeros".into(),
        "root" => "the lowest priority wins, and if it is the same the lowest MAC address".into(),
        "trust" => format!("the lowest distance wins: {}", b("t")),
        k => crate::quiz::why(k, b).unwrap_or_default(),
    }
}
