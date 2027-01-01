//! Access lists: which packets may pass an interface. One model for all vendors, every language has its own words.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Any,
    Icmp,
    Tcp,
    Udp,
    Gre,
    Esp,
}
impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Any => "ip",
            Proto::Icmp => "icmp",
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Gre => "gre",
            Proto::Esp => "esp",
        }
    }
    pub fn read(s: &str) -> Option<Proto> {
        [Proto::Any, Proto::Icmp, Proto::Tcp, Proto::Udp, Proto::Gre, Proto::Esp].into_iter().find(|p| p.name() == s)
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Rule {
    pub seq: u32,
    pub permit: bool,
    pub proto: Proto,
    /// Always network addresses; 0.0.0.0/0 is anybody.
    pub src: Net,
    pub dst: Net,
    /// Ports of TCP and UDP, from and to. None: whatever they are.
    pub sport: Option<Ports>,
    pub dport: Option<Ports>,
    /// Writes a message when it decides about a packet.
    pub log: bool,
}
pub type Ports = (u16, u16);

/// Ports that have a name everywhere.
const NAMES: &[(&str, u16)] = &[
    ("ftp-data", 20), ("ftp", 21), ("ssh", 22), ("telnet", 23), ("smtp", 25), ("domain", 53), ("dns", 53), ("bootps", 67), ("bootpc", 68), ("tftp", 69), ("www", 80), ("http", 80), ("pop3", 110),
    ("ntp", 123), ("imap", 143), ("snmp", 161), ("snmptrap", 162), ("snmp-trap", 162), ("bgp", 179), ("https", 443), ("isakmp", 500), ("syslog", 514), ("rdp", 3389),
];
pub fn port(s: &str) -> Option<u16> {
    s.parse().ok().or_else(|| NAMES.iter().find(|n| n.0 == s).map(|n| n.1))
}
/// `80`, `http`, `8000-8010`.
pub fn ports(s: &str) -> Option<Ports> {
    if let Some(p) = port(s) {
        return Some((p, p));
    }
    let (a, b) = s.split_once('-')?;
    let r = (port(a)?, port(b)?);
    (r.0 <= r.1).then_some(r)
}
pub fn ports_text(p: Ports) -> String {
    if p.0 == p.1 { p.0.to_string() } else { format!("{}-{}", p.0, p.1) }
}
/// `eq 80`, `gt 1023`, `range 8000 8010`: what it says, and how many words it took. None: there is nothing about ports.
pub(crate) fn compare(w: &[&str]) -> Result<Option<(Ports, usize)>, &'static str> {
    let one = |k: usize| w.get(k).ok_or("incomplete").and_then(|x| port(x).ok_or("invalid"));
    Ok(Some(match w.first() {
        Some(&"eq") => ((one(1)?, one(1)?), 2),
        Some(&"gt") => ((one(1)?.checked_add(1).ok_or("invalid")?, 65535), 2),
        Some(&"lt") => ((0, one(1)?.checked_sub(1).ok_or("invalid")?), 2),
        Some(&"range") => {
            let r = (one(1)?, one(2)?);
            if r.0 > r.1 {
                return Err("invalid");
            }
            (r, 3)
        }
        Some(&"neq") => return Err("later"),
        _ => return Ok(None),
    }))
}
/// The same the other way: how Cisco and Huawei write it.
pub(crate) fn compared(v: Vendor, udp: bool, p: Ports) -> String {
    let name = |p: u16| {
        let known: &[u16] = if udp { &[53, 67, 68, 69, 123, 161, 162, 514] } else { &[21, 23, 25, 53, 80, 110] };
        let own = matches!(v, Vendor::Cisco | Vendor::Huawei | Vendor::Comware) && known.contains(&p) && !(v != Vendor::Cisco && p == 53);
        if own { NAMES.iter().find(|n| n.1 == p).unwrap().0.to_string() } else { p.to_string() }
    };
    match p {
        (a, b) if a == b => format!("eq {}", name(a)),
        (0, b) if b < 65535 => format!("lt {}", b + 1),
        (a, 65535) if a > 0 => format!("gt {}", a - 1),
        (a, b) => format!("range {a} {b}"),
    }
}
impl Rule {
    /// Everything from everywhere to everywhere.
    pub fn all(&self) -> bool {
        self.proto == Proto::Any && self.src.len == 0 && self.dst.len == 0 && self.sport.is_none() && self.dport.is_none()
    }
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Acl {
    /// Looks at the source only.
    pub basic: bool,
    /// In the order they are asked.
    pub rules: Vec<Rule>,
}

pub const ANY: Net = Net { ip: Ip::UNSPECIFIED, len: 0 };

impl Vendor {
    /// What happens to a packet that no rule mentions.
    pub fn acl_rest(self) -> bool {
        matches!(self, Vendor::Huawei | Vendor::Comware | Vendor::Mikrotik | Vendor::Nokia)
    }
}

impl Acl {
    pub fn add(&mut self, seq: Option<u32>, r: Rule, step: u32) {
        let seq = seq.unwrap_or_else(|| self.rules.last().map(|l| l.seq / step * step + step).unwrap_or(if step == 5 { 0 } else { step }));
        self.rules.retain(|x| x.seq != seq);
        let at = self.rules.iter().position(|x| x.seq > seq).unwrap_or(self.rules.len());
        self.rules.insert(at, Rule { seq, ..r });
    }
}

impl Device {
    /// Does the list let a packet through? None: no rule says anything, or there is no such list.
    pub fn verdict(&self, name: &str, proto: Proto, src: Ip, dst: Ip, ports: Option<Ports>) -> Option<&Rule> {
        let fits = |want: Option<Ports>, has: Option<u16>| want.is_none_or(|w| has.is_some_and(|p| w.0 <= p && p <= w.1));
        self.acls.get(name)?.rules.iter().find(|r| (r.proto == Proto::Any || r.proto == proto) && r.src.contains(src) && r.dst.contains(dst) && fits(r.sport, ports.map(|p| p.0)) && fits(r.dport, ports.map(|p| p.1)))
    }

    /// Takes a list away, also from the interfaces that use it.
    pub fn drop_acl(&mut self, name: &str) -> bool {
        self.hits.retain(|k, _| k.0 != name);
        self.acls.remove(name).is_some()
    }
}

/// `any`, `host 10.0.0.1`, `10.0.0.0 0.0.0.255`, `10.0.0.0/24`, `10.0.0.1`. How many words it took.
fn address(w: &[&str]) -> Option<(Net, usize)> {
    let first = *w.first()?;
    let net = |ip: Ip, len| Net::new(Net::new(ip, len).network(), len);
    if first.len() >= 2 && "any".starts_with(first) {
        return Some((ANY, 1));
    }
    if first == "host" {
        return Some((net(w.get(1)?.parse().ok()?, 32), 2));
    }
    if let Some(n) = Net::parse(first) {
        return Some((net(n.ip, n.len), 1));
    }
    let ip: Ip = first.parse().ok()?;
    match w.get(1) {
        // Huawei writes a single address with the wildcard 0.
        Some(&"0") => Some((net(ip, 32), 2)),
        Some(x) => match x.parse::<Ip>() {
            Ok(wild) if len_of(Ip::from(!u32::from(wild))).is_some() => Some((net(ip, len_of(Ip::from(!u32::from(wild)))?), 2)),
            Ok(_) if w.len() > 2 && w[2].parse::<Ip>().is_ok() => None,
            _ => Some((net(ip, 32), 1)),
        },
        None => Some((net(ip, 32), 1)),
    }
}

/// The rest of a rule behind permit or deny.
fn tail(basic: bool, text: &str) -> Result<Rule, &'static str> {
    let low = text.to_lowercase();
    let mut w: Vec<&str> = low.split_whitespace().collect();
    let mut r = Rule { seq: 0, permit: true, proto: Proto::Any, src: ANY, dst: ANY, sport: None, dport: None, log: false };
    if matches!(w.last(), Some(&("log" | "log-input"))) {
        r.log = true;
        w.pop();
    }
    if basic {
        let (n, k) = address(&w).ok_or("invalid")?;
        r.src = n;
        w.drain(..k);
    } else {
        // "any" as the protocol is Aruba's word for ip.
        r.proto = match w.first() {
            None => return Err("incomplete"),
            Some(&"any") => Proto::Any,
            Some(p) => match Proto::read(p) {
                Some(p) => p,
                None if ["igmp", "ospf", "ahp", "eigrp", "pim", "sctp"].contains(p) => return Err("later"),
                None => return Err("invalid"),
            },
        };
        w.remove(0);
        for side in [true, false] {
            if w.is_empty() {
                return Err("incomplete");
            }
            let (n, k) = address(&w).ok_or("invalid")?;
            *(if side { &mut r.src } else { &mut r.dst }) = n;
            w.drain(..k);
            if matches!(r.proto, Proto::Tcp | Proto::Udp) {
                if let Some((p, k)) = compare(&w)? {
                    *(if side { &mut r.sport } else { &mut r.dport }) = Some(p);
                    w.drain(..k);
                }
            }
        }
    }
    match w.first() {
        None => Ok(r),
        // Flags and logging are real, and not simulated.
        Some(&("neq" | "log" | "log-input" | "established" | "echo" | "echo-reply" | "count" | "dscp" | "tos" | "time-range" | "fragments")) => Err("later"),
        _ => Err("invalid"),
    }
}

fn wild(n: Net) -> String {
    format!("{} {}", n.ip, Ip::from(!u32::from(n.mask())))
}

/// An address the way a vendor writes it in a rule.
fn told(v: Vendor, n: Net) -> String {
    match (v, n.len) {
        (_, 0) => "any".into(),
        (Vendor::Aruba, 32) => n.ip.to_string(),
        (Vendor::Zte, 32) => format!("{} 0.0.0.0", n.ip),
        (_, 32) => format!("host {}", n.ip),
        (Vendor::Arista | Vendor::Aruba | Vendor::Dell, _) => n.to_string(),
        _ => wild(n),
    }
}

/// `permit ip any host 1.1.1.1`, without the number.
fn ios_rule(v: Vendor, basic: bool, r: &Rule) -> String {
    let act = if r.permit { "permit" } else { "deny" };
    let log = if r.log { " log" } else { "" };
    if basic {
        return format!("{act} {}{log}", told(v, r.src));
    }
    let proto = if v == Vendor::Aruba && r.proto == Proto::Any { "any" } else { r.proto.name() };
    let port = |p: Option<Ports>| p.map(|p| format!(" {}", compared(v, r.proto == Proto::Udp, p))).unwrap_or_default();
    format!("{act} {proto} {}{} {}{}{log}", told(v, r.src), port(r.sport), told(v, r.dst), port(r.dport))
}

/// The lists in the language of Cisco, Arista and Aruba.
pub fn ios_config(d: &Device) -> Vec<String> {
    let mut t: Vec<String> = d.inspect.iter().flat_map(|(n, l)| l.iter().map(move |p| format!("ip inspect name {n} {p}"))).collect();
    if !t.is_empty() {
        t.push("!".into());
    }
    for (name, a) in &d.acls {
        let pad = match d.vendor {
            Vendor::Arista => "   ",
            Vendor::Aruba => "    ",
            _ => " ",
        };
        t.push(match d.vendor {
            Vendor::Aruba => format!("access-list ip {name}"),
            Vendor::Arista => format!("ip access-list {}{name}", if a.basic { "standard " } else { "" }),
            _ => format!("ip access-list {} {name}", if a.basic { "standard" } else { "extended" }),
        });
        for r in &a.rules {
            // Aruba has no lists that look at the source only.
            let basic = a.basic && !matches!(d.vendor, Vendor::Aruba | Vendor::Dell | Vendor::Zte);
            let usual = d.vendor == Vendor::Cisco && a.rules.iter().enumerate().all(|(k, r)| r.seq == (k as u32 + 1) * 10);
            t.push(format!("{pad}{}{}", if usual { String::new() } else { format!("{} ", r.seq) }, ios_rule(d.vendor, basic, r)));
        }
        if d.vendor != Vendor::Aruba {
            t.push("!".into());
        }
    }
    t
}

/// The lines under an interface.
pub fn ios_iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![];
    for (way, a) in [("in", &f.acl_in), ("out", &f.acl_out)] {
        if let Some(a) = a {
            t.push(match d.vendor {
                Vendor::Aruba => format!("apply access-list ip {a} {}{way}", if matches!(f.kind, PortKind::Svi(_)) { "routed-" } else { "" }),
                _ => format!("ip access-group {a} {way}"),
            });
        }
    }
    for (way, a) in [("in", &f.inspect_in), ("out", &f.inspect_out)] {
        t.extend(a.iter().map(|a| format!("ip inspect {a} {way}")));
    }
    t
}

fn plain_number(name: &str) -> Option<u32> {
    name.parse().ok()
}

fn vrp_rule(basic: bool, r: &Rule) -> String {
    let addr = |n: Net| if n.len == 32 { format!("{} 0", n.ip) } else { wild(n) };
    let mut l = format!("rule {} {}", r.seq, if r.permit { "permit" } else { "deny" });
    if !basic {
        l += &format!(" {}", r.proto.name());
    }
    if r.src.len > 0 {
        l += &format!(" source {}", addr(r.src));
    }
    if let Some(p) = r.sport {
        l += &format!(" source-port {}", compared(Vendor::Huawei, r.proto == Proto::Udp, p));
    }
    if r.dst.len > 0 && !basic {
        l += &format!(" destination {}", addr(r.dst));
    }
    if let Some(p) = r.dport {
        l += &format!(" destination-port {}", compared(Vendor::Huawei, r.proto == Proto::Udp, p));
    }
    if r.log {
        l += " logging";
    }
    l
}

pub fn vrp_config(d: &Device) -> Vec<String> {
    let hp = d.vendor == Vendor::Comware;
    let mut t = vec![];
    for (k, (name, a)) in d.acls.iter().enumerate() {
        let kind = if a.basic { "basic" } else { "advanced" };
        t.push(match (hp, plain_number(name)) {
            (true, Some(_)) => format!("acl {kind} {name}"),
            (true, None) => format!("acl {kind} name {name}"),
            (false, Some(_)) => format!("acl number {name}"),
            (false, None) => format!("acl name {name} {}", if a.basic { 2999 } else { 3999 } - k as u32),
        });
        t.extend(a.rules.iter().map(|r| format!(" {}", vrp_rule(a.basic, r))));
        t.push("#".into());
    }
    t
}

pub fn vrp_iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![];
    for (way, a) in [("inbound", &f.acl_in), ("outbound", &f.acl_out)] {
        if let Some(a) = a {
            let name = if plain_number(a).is_some() { a.clone() } else { format!("name {a}") };
            t.push(if d.vendor == Vendor::Comware { format!("packet-filter {name} {way}") } else { format!("traffic-filter {way} acl {name}") });
        }
    }
    t
}

/// Another vendor: names that are allowed there, and the same answer for packets no rule mentions.
/// What a list is called at another vendor.
pub fn new_name(to: Vendor, name: &str, basic: bool) -> String {
    match plain_number(name) {
        Some(k) if to.family() == Vendor::Huawei && (2000..=3999).contains(&k) => name.into(),
        Some(k) if to.twin() == Vendor::Cisco && (if basic { 1..=99 } else { 100..=199 }).contains(&k) => name.into(),
        Some(_) => format!("ACL{name}"),
        None => {
            // A word that starts with a letter is a name everywhere.
            let x: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
            if x.starts_with(|c: char| c.is_ascii_alphabetic()) { x } else { format!("ACL{x}") }
        }
    }
}

pub fn convert(n: &mut Device, from: Vendor) {
    let to = n.vendor;
    let huawei = to.family() == Vendor::Huawei;
    let old = std::mem::take(&mut n.acls);
    n.hits.clear();
    let new = |name: &str, basic: bool| new_name(to, name, basic);
    let names: Vec<(String, String)> = old.iter().map(|(k, a)| (k.clone(), new(k, a.basic))).collect();
    for (k, mut a) in old {
        // What translation does not find in its list it leaves alone, at every vendor.
        let for_nat = n.nat.iter().any(|r| r.list == k) && !n.ifaces.iter().any(|f| f.acl_in.as_ref() == Some(&k) || f.acl_out.as_ref() == Some(&k));
        if !for_nat && from.acl_rest() != to.acl_rest() && !a.rules.is_empty() && !a.rules.iter().any(Rule::all) {
            a.add(None, Rule { seq: 0, permit: from.acl_rest(), proto: Proto::Any, src: ANY, dst: ANY, sport: None, dport: None, log: false }, if from.family() == Vendor::Huawei { 5 } else { 10 });
        }
        // Only the Huawei family counts from 0.
        if !huawei && a.rules.first().is_some_and(|r| r.seq == 0) || a.rules.last().is_some_and(|r| r.seq > 65535) {
            a.rules.iter_mut().zip(1..).for_each(|(r, k)| r.seq = k * 10);
        }
        if matches!(to, Vendor::Aruba) || to.written() {
            a.basic = false;
        }
        n.acls.insert(new(&k, a.basic), a);
    }
    for r in n.nat.iter_mut().map(|r| &mut r.list).chain(n.policies.values_mut().flatten().map(|m| &mut m.list)) {
        if let Some(x) = names.iter().find(|x| x.0 == *r) {
            *r = x.1.clone();
        }
    }
    for f in &mut n.ifaces {
        for x in [&mut f.acl_in, &mut f.acl_out] {
            if let Some(a) = x {
                *a = names.iter().find(|(o, _)| o == a).map(|x| x.1.clone()).unwrap_or(new(a, false));
            }
        }
    }
}

fn ok() -> Reply {
    Reply::default()
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}

impl Lab {
    /// Commands of the Cisco and the Huawei family: `acl-…` in the tables.
    pub(crate) fn acl_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let huawei = v.family() == Vendor::Huawei;
        let step = if huawei { 5 } else { 10 };
        let wrong = |kind: &'static str| match (kind, huawei) {
            ("later", _) => err("unsupported", crate::ios::NOT_YET),
            ("incomplete", false) => err("incomplete", "% Incomplete command."),
            ("incomplete", true) => err("incomplete", "Error: Incomplete command."),
            (_, false) => err("invalid", "% Invalid input detected at '^' marker."),
            (_, true) => err("invalid", "Error: Wrong parameter found."),
        };
        let dev = &mut self.devices[d];
        match id {
            "acl-ext" | "acl-std" => {
                let basic = id == "acl-std";
                if plain_number(&a[0]).is_some_and(|n| if huawei { false } else if basic { !(1..=99).contains(&n) && !(1300..=1999).contains(&n) } else { !(100..=199).contains(&n) && !(2000..=2699).contains(&n) }) {
                    return wrong("invalid");
                }
                if dev.acls.get(&a[0]).is_some_and(|x| x.basic != basic && !x.rules.is_empty()) {
                    return err("rejected", "% Access list with this name already exists with another type");
                }
                dev.acls.entry(a[0].clone()).or_default().basic = basic;
                s.at = At::Acl(a[0].clone());
            }
            // acl 3000, acl name GUEST 3999
            "acl-num" | "acl-name" | "acl-name-only" => {
                let basic = a.last().and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n < 3000);
                dev.acls.entry(a[0].clone()).or_insert(Acl { basic, rules: vec![] });
                s.at = At::Acl(a[0].clone());
            }
            "acl-no" => {
                if !dev.drop_acl(&a[0]) && huawei {
                    return err("rejected", "Error: The ACL does not exist.");
                }
                if s.at == At::Acl(a[0].clone()) {
                    s.at = At::Config;
                }
            }
            // access-list 101 permit ip any any
            "acl-line-permit" | "acl-line-deny" => {
                let basic = a[0].parse::<u32>().is_ok_and(|n| n < 100);
                match tail(basic, &a[1]) {
                    Ok(r) => {
                        let l = dev.acls.entry(a[0].clone()).or_default();
                        l.basic = basic;
                        l.add(None, Rule { permit: id.ends_with("permit"), ..r }, step);
                    }
                    Err(k) => return wrong(k),
                }
            }
            "acl-in" | "acl-out" | "acl-no-in" | "acl-no-out" => {
                let At::If(names) = &s.at else { return ok() };
                for n in names.clone() {
                    let Some(i) = dev.iface(&n) else { continue };
                    if dev.is_switchport(i) {
                        return err("rejected", if huawei { "Error: netzy filters only at interfaces with an address." } else { "% netzy filters only at interfaces with an address" });
                    }
                    if huawei && !id.contains("no") && !dev.acls.contains_key(&a[0]) {
                        return err("rejected", "Error: The ACL does not exist.");
                    }
                    let f = &mut dev.ifaces[i];
                    let x = if id.ends_with("in") { &mut f.acl_in } else { &mut f.acl_out };
                    *x = (!id.contains("no")).then(|| a[0].clone());
                }
            }
            "acl-permit" | "acl-deny" | "acl-seq" | "acl-no-seq" | "acl-no-permit" | "acl-no-deny" => {
                let At::Acl(name) = &s.at else { return ok() };
                let list = dev.acls.entry(name.clone()).or_default();
                let (seq, text) = match id {
                    "acl-no-seq" => {
                        let n = a[0].parse().unwrap_or(0);
                        let had = list.rules.len();
                        list.rules.retain(|r| r.seq != n);
                        return if had == list.rules.len() { err("rejected", if huawei { "Error: The rule does not exist." } else { "% Sequence number not found" }) } else { ok() };
                    }
                    "acl-seq" => {
                        let Some((w, r)) = a[1].split_once(' ') else { return wrong("incomplete") };
                        (a[0].parse().ok(), (w.to_lowercase(), r.to_string()))
                    }
                    "acl-no-permit" | "acl-no-deny" => (None, (id[7..].to_string(), a[0].clone())),
                    _ => (None, (id[4..].to_string(), a[0].clone())),
                };
                let permit = match text.0.as_str() {
                    w if w.len() > 1 && "permit".starts_with(w) => true,
                    w if w.len() > 1 && "deny".starts_with(w) => false,
                    "remark" => return ok(),
                    _ => return wrong("invalid"),
                };
                match tail(list.basic, &text.1) {
                    Ok(r) => {
                        let r = Rule { permit, ..r };
                        let same = |x: &Rule| Rule { seq: 0, ..x.clone() } == Rule { seq: 0, ..r.clone() };
                        if id.starts_with("acl-no") {
                            list.rules.retain(|x| !same(x));
                        } else if seq.is_some() || !list.rules.iter().any(same) {
                            list.add(seq, r, step);
                        }
                    }
                    Err(k) => return wrong(k),
                }
            }
            // rule 5 deny ip source 10.0.0.0 0.255.255.255 destination any
            "acl-rule" | "acl-rule-seq" => {
                let At::Acl(name) = &s.at else { return ok() };
                let list = dev.acls.entry(name.clone()).or_default();
                let (seq, text) = if id == "acl-rule-seq" { (a[0].parse().ok(), &a[1]) } else { (None, &a[0]) };
                let low = text.to_lowercase();
                let mut w: Vec<&str> = low.split_whitespace().collect();
                let permit = match w.first() {
                    Some(x) if "permit".starts_with(x) => true,
                    Some(x) if "deny".starts_with(x) => false,
                    _ => return wrong("invalid"),
                };
                w.remove(0);
                let mut r = Rule { seq: 0, permit, proto: Proto::Any, src: ANY, dst: ANY, sport: None, dport: None, log: false };
                if !list.basic {
                    match w.first().map(|p| Proto::read(p)) {
                        None => return wrong("incomplete"),
                        Some(None) => return wrong(if w[0].starts_with(|c: char| c.is_ascii_digit()) || ["gre", "igmp", "ospf", "ipinip"].contains(&w[0]) { "later" } else { "invalid" }),
                        Some(Some(p)) => r.proto = p,
                    }
                    w.remove(0);
                }
                while !w.is_empty() {
                    if w[0] == "logging" {
                        r.log = true;
                        w.remove(0);
                        continue;
                    }
                    if matches!(w[0], "source-port" | "destination-port") && !list.basic {
                        if !matches!(r.proto, Proto::Tcp | Proto::Udp) {
                            return wrong("invalid");
                        }
                        let (p, k) = match compare(&w[1..]) {
                            Ok(Some(x)) => x,
                            Ok(None) => return wrong(if w.len() < 2 { "incomplete" } else { "invalid" }),
                            Err(k) => return wrong(k),
                        };
                        *(if w[0] == "source-port" { &mut r.sport } else { &mut r.dport }) = Some(p);
                        w.drain(..k + 1);
                        continue;
                    }
                    let source = "source".starts_with(w[0]) && w[0].len() > 1;
                    if !source && !("destination".starts_with(w[0]) && w[0].len() > 2 && !list.basic) {
                        return wrong(if ["icmp-type", "counting", "time-range", "dscp", "fragment", "vpn-instance", "established", "tcp-flag"].contains(&w[0]) { "later" } else { "invalid" });
                    }
                    let Some((n, k)) = address(&w[1..]) else { return wrong(if w.len() < 2 { "incomplete" } else { "invalid" }) };
                    *(if source { &mut r.src } else { &mut r.dst }) = n;
                    w.drain(..k + 1);
                }
                list.add(seq, r, step);
            }
            "acl-clear" => dev.hits.clear(),
            "acl-show" => return self.acl_show(d, a.first().map(String::as_str)),
            _ => return err("unsupported", crate::ios::NOT_YET),
        }
        ok()
    }

    fn acl_show(&self, d: usize, only: Option<&str>) -> Reply {
        let dev = &self.devices[d];
        let mut t: Vec<String> = vec![];
        for (name, a) in dev.acls.iter().filter(|x| only.is_none_or(|o| o.eq_ignore_ascii_case(x.0))) {
            let hits = |r: &Rule| dev.hits.get(&(name.clone(), r.seq)).copied().unwrap_or(0);
            match dev.vendor {
                Vendor::Huawei | Vendor::Comware => {
                    let hp = dev.vendor == Vendor::Comware;
                    let (kind, label) = (if a.basic { "Basic" } else { "Advanced" }, if plain_number(name).is_some() { format!(" {name}") } else { format!(" name {name}") });
                    t.push(if hp { format!("{kind} IPv4 ACL{label}, {} rules,\nACL's step is 5", a.rules.len()) } else { format!("{kind} ACL{label}, {} rules\nAcl's step is 5", a.rules.len()) });
                    t.extend(a.rules.iter().map(|r| format!(" {}{}", vrp_rule(a.basic, r), if hits(r) == 0 { String::new() } else if hp { format!(" ({} times matched)", hits(r)) } else { format!(" ({} matches)", hits(r)) })));
                    t.push(String::new());
                }
                Vendor::Aruba => {
                    t.push(format!("Type       Name\n  Sequence Action  L3 Protocol  Source / Destination\n{}\nIPv4       {name}", "-".repeat(79)));
                    t.extend(a.rules.iter().map(|r| format!("  {:>8} {:<7} {:<12} {} / {}   {} hits", r.seq, if r.permit { "permit" } else { "deny" }, if r.proto == Proto::Any { "any" } else { r.proto.name() }, told(Vendor::Aruba, r.src) + &r.sport.map(|p| format!(" {}", compared(Vendor::Aruba, false, p))).unwrap_or_default(), told(Vendor::Aruba, r.dst) + &r.dport.map(|p| format!(" {}", compared(Vendor::Aruba, false, p))).unwrap_or_default(), hits(r))));
                }
                v => {
                    t.push(if v == Vendor::Arista { format!("{}IP Access List {name}", if a.basic { "Standard " } else { "" }) } else { format!("{} IP access list {name}", if a.basic { "Standard" } else { "Extended" }) });
                    t.extend(a.rules.iter().map(|r| {
                        let n = hits(r);
                        format!("    {} {}{}", r.seq, ios_rule(v, a.basic, r), if n == 0 { String::new() } else if v == Vendor::Arista { format!(" [match {n} packets]") } else { format!(" ({n} match{})", if n == 1 { "" } else { "es" }) })
                    }));
                }
            }
        }
        Reply { out: t.join("\n").trim_end().to_string(), ..Default::default() }
    }

    /// Asks the list at an interface. False: the packet stays here.
    pub(crate) fn passes(&mut self, d: usize, i: usize, inbound: bool, p: &Packet) -> bool {
        self.remember_flow(d, i, inbound, p);
        let f = &self.devices[d].ifaces[i];
        let Some(name) = (if inbound { &f.acl_in } else { &f.acl_out }).clone() else { return true };
        let dev = &self.devices[d];
        // A list that does not exist, or says nothing, stops nobody.
        if dev.acls.get(&name).is_none_or(|a| a.rules.is_empty()) {
            return true;
        }
        let proto = p.l4();
        if inbound && self.known_flow(d, p) {
            self.log(d, Some(i), "guard", format!("{} to {} answers what went out: it may pass", p.src, p.dst), None);
            return true;
        }
        let (good, what) = match dev.verdict(&name, proto, p.src, p.dst, p.ports()).cloned() {
            Some(r) => {
                *self.devices[d].hits.entry((name.clone(), r.seq)).or_default() += 1;
                if r.log {
                    let port = self.devices[d].ifaces[i].name.clone();
                    let v = self.devices[d].vendor;
                    let (from, to) = p.ports().filter(|_| matches!(proto, Proto::Tcp | Proto::Udp)).map(|(a, b)| (format!("({a})"), format!("({b})"))).unwrap_or_default();
                    let what = if matches!(proto, Proto::Icmp) { "DP" } else { "P" };
                    let bare = p.ports().filter(|_| matches!(proto, Proto::Tcp | Proto::Udp));
                    let t = match v {
                        Vendor::Huawei => format!("%ACLE/4/ACLLOG: Acl {name} {} {} {}{from} -> {}{to} (1 packets)", if r.permit { "permit" } else { "deny" }, proto.name(), p.src, p.dst),
                        Vendor::Comware => format!("%FILTER/6/FILTER_IPV4_EXECUTION: ACL={name}; Rule={}; SrcIPAddr={}; DstIPAddr={}; Protocol={}; MatchCount=1; Event={}", r.seq, p.src, p.dst, proto.name().to_uppercase(), if r.permit { "Permit" } else { "Deny" }),
                        Vendor::Juniper => { let (a, b) = bare.unwrap_or((0, 0)); format!("PFE_FW_SYSLOG_IP: FW: {port} {} {} {} {} {a} {b} (1 packets)", if r.permit { "A" } else { "D" }, proto.name(), p.src, p.dst) }
                        Vendor::Mikrotik => { let w = |x: Option<u16>| x.map(|x| format!(":{x}")).unwrap_or_default(); format!("firewall,info forward: {}:{port}, proto {}, {}{}->{}{}", if inbound { "in" } else { "out" }, proto.name().to_uppercase(), p.src, w(bare.map(|x| x.0)), p.dst, w(bare.map(|x| x.1))) }
                        Vendor::Nokia => format!("acl|{}|{name} entry {} {} {} {}{from} -> {}{to} on {port}", if r.permit { "accept" } else { "drop" }, r.seq, proto.name(), if inbound { "input" } else { "output" }, p.src, p.dst),
                        _ => format!("%SEC-6-IPACCESSLOG{what}: list {name} {} {} {}{from} -> {}{to}, 1 packet", if r.permit { "permitted" } else { "denied" }, proto.name(), p.src, p.dst),
                    };
                    self.note_down(d, t);
                }
                (r.permit, format!("rule {} of {name}", r.seq))
            }
            None => (dev.vendor.acl_rest(), format!("the end of {name}")),
        };
        if !good {
            self.log(d, Some(i), "drop", format!("{} to {} is not allowed: {what}", p.src, p.dst), None);
            if matches!(self.devices[d].vendor.kin(), Vendor::Cisco | Vendor::Arista) && inbound {
                let me = self.devices[d].ifaces[i].ips.first().map(|n| n.ip);
                let (id, seq) = p.probe();
                self.complain(d, me, p, L4::Unreachable { code: 13, id, seq, to: p.dst, probe: p.carries() });
            }
        }
        good
    }
}
