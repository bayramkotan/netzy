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
}
impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Any => "ip",
            Proto::Icmp => "icmp",
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
    pub fn read(s: &str) -> Option<Proto> {
        [Proto::Any, Proto::Icmp, Proto::Tcp, Proto::Udp].into_iter().find(|p| p.name() == s)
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
}
impl Rule {
    /// Everything from everywhere to everywhere.
    pub fn all(&self) -> bool {
        self.proto == Proto::Any && self.src.len == 0 && self.dst.len == 0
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
    pub fn verdict(&self, name: &str, proto: Proto, src: Ip, dst: Ip) -> Option<&Rule> {
        self.acls.get(name)?.rules.iter().find(|r| (r.proto == Proto::Any || r.proto == proto) && r.src.contains(src) && r.dst.contains(dst))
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
    let mut r = Rule { seq: 0, permit: true, proto: Proto::Any, src: ANY, dst: ANY };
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
                None if ["igmp", "gre", "ospf", "esp", "ahp", "eigrp", "pim", "sctp"].contains(p) => return Err("later"),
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
        }
    }
    match w.first() {
        None => Ok(r),
        // Ports, flags and logging are real, and not simulated.
        Some(&("eq" | "gt" | "lt" | "neq" | "range" | "log" | "log-input" | "established" | "echo" | "echo-reply" | "count" | "dscp" | "tos" | "time-range" | "fragments")) => Err("later"),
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
        (_, 32) => format!("host {}", n.ip),
        (Vendor::Arista | Vendor::Aruba, _) => n.to_string(),
        _ => wild(n),
    }
}

/// `permit ip any host 1.1.1.1`, without the number.
fn ios_rule(v: Vendor, basic: bool, r: &Rule) -> String {
    let act = if r.permit { "permit" } else { "deny" };
    if basic {
        return format!("{act} {}", told(v, r.src));
    }
    let proto = if v == Vendor::Aruba && r.proto == Proto::Any { "any" } else { r.proto.name() };
    format!("{act} {proto} {} {}", told(v, r.src), told(v, r.dst))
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
            let basic = a.basic && d.vendor != Vendor::Aruba;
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
    if r.dst.len > 0 && !basic {
        l += &format!(" destination {}", addr(r.dst));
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
        Some(k) if to == Vendor::Cisco && (if basic { 1..=99 } else { 100..=199 }).contains(&k) => name.into(),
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
            a.add(None, Rule { seq: 0, permit: from.acl_rest(), proto: Proto::Any, src: ANY, dst: ANY }, if from.family() == Vendor::Huawei { 5 } else { 10 });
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
    for r in n.nat.iter_mut().map(|r| &mut r.list).chain(n.maps.values_mut().map(|m| &mut m.list)) {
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
                let mut r = Rule { seq: 0, permit, proto: Proto::Any, src: ANY, dst: ANY };
                if !list.basic {
                    match w.first().map(|p| Proto::read(p)) {
                        None => return wrong("incomplete"),
                        Some(None) => return wrong(if w[0].starts_with(|c: char| c.is_ascii_digit()) || ["gre", "igmp", "ospf", "ipinip"].contains(&w[0]) { "later" } else { "invalid" }),
                        Some(Some(p)) => r.proto = p,
                    }
                    w.remove(0);
                }
                while !w.is_empty() {
                    let source = "source".starts_with(w[0]) && w[0].len() > 1;
                    if !source && !("destination".starts_with(w[0]) && w[0].len() > 2 && !list.basic) {
                        return wrong(if w[0].ends_with("-port") || ["icmp-type", "logging", "counting", "time-range", "dscp", "fragment", "vpn-instance", "established", "tcp-flag"].contains(&w[0]) { "later" } else { "invalid" });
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
                    t.extend(a.rules.iter().map(|r| format!("  {:>8} {:<7} {:<12} {} / {}   {} hits", r.seq, if r.permit { "permit" } else { "deny" }, if r.proto == Proto::Any { "any" } else { r.proto.name() }, told(Vendor::Aruba, r.src), told(Vendor::Aruba, r.dst), hits(r))));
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
        let (good, what) = match dev.verdict(&name, proto, p.src, p.dst).cloned() {
            Some(r) => {
                *self.devices[d].hits.entry((name.clone(), r.seq)).or_default() += 1;
                (r.permit, format!("rule {} of {name}", r.seq))
            }
            None => (dev.vendor.acl_rest(), format!("the end of {name}")),
        };
        if !good {
            self.log(d, Some(i), "drop", format!("{} to {} is not allowed: {what}", p.src, p.dst), None);
            if matches!(self.devices[d].vendor, Vendor::Cisco | Vendor::Arista) && inbound {
                let me = self.devices[d].ifaces[i].ips.first().map(|n| n.ip);
                let (id, seq) = p.probe();
                self.complain(d, me, p, L4::Unreachable { code: 13, id, seq, to: p.dst, probe: p.carries() });
            }
        }
        good
    }
}
