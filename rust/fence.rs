//! Access lists for IPv6: which packets may pass an interface, in the words of every vendor.
//! What neighbours ask each other on a cable is never held up.
use crate::acl::{compare, compared, new_name, port, ports, ports_text, Ports, Proto};
use crate::igp::Words;
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::six::{Ip6, Net6, P6};

#[derive(Clone, PartialEq, Debug)]
pub struct Rule6 {
    pub seq: u32,
    pub permit: bool,
    pub proto: Proto,
    pub src: Net6,
    pub dst: Net6,
    pub sport: Option<Ports>,
    pub dport: Option<Ports>,
}

pub const ANY6: Net6 = Net6 { ip: Ip6::UNSPECIFIED, len: 0 };

fn read_proto(w: &str) -> Option<Proto> {
    match w {
        "ipv6" | "any" => Some(Proto::Any),
        "icmp" | "icmpv6" | "icmp6" => Some(Proto::Icmp),
        "ip" => None,
        _ => Proto::read(w),
    }
}
fn proto(v: Vendor, p: Proto) -> &'static str {
    match p {
        Proto::Any if v == Vendor::Aruba => "any",
        Proto::Any => "ipv6",
        Proto::Icmp if matches!(v, Vendor::Cisco | Vendor::Ruijie | Vendor::Dell) => "icmp",
        Proto::Icmp if v == Vendor::Nokia => "icmp6",
        Proto::Icmp if v == Vendor::Juniper => "icmp6",
        Proto::Icmp => "icmpv6",
        p => p.name(),
    }
}

/// `any`, `host 2001:db8::1`, `2001:db8::/64`, `2001:db8::1`, `2001:db8:: 64`. How many words it took.
fn address(w: &[&str]) -> Option<(Net6, usize)> {
    let first = *w.first()?;
    if first == "any" {
        return Some((ANY6, 1));
    }
    if first == "host" {
        return Some((Net6::new(w.get(1)?.parse().ok()?, 128), 2));
    }
    if let Some(n) = Net6::parse(first) {
        return Some((n.network(), 1));
    }
    let ip: Ip6 = first.parse().ok()?;
    match w.get(1).and_then(|x| x.parse::<u8>().ok()).filter(|n| *n <= 128) {
        Some(n) => Some((Net6::new(ip, n).network(), 2)),
        None => Some((Net6::new(ip, 128), 1)),
    }
}

/// `permit tcp any host 2001:db8::1 eq 80`
fn cisco_rule(text: &str) -> Result<Rule6, &'static str> {
    let low = text.to_lowercase();
    let mut w: Vec<&str> = low.split_whitespace().collect();
    let permit = match w.first() {
        Some(x) if x.len() > 1 && "permit".starts_with(x) => true,
        Some(x) if x.len() > 1 && "deny".starts_with(x) => false,
        None => return Err("incomplete"),
        _ => return Err("invalid"),
    };
    let p = w.get(1).ok_or("incomplete")?;
    let mut r = Rule6 { seq: 0, permit, proto: read_proto(p).ok_or(if ["ospf", "sctp", "pcp", "ahp"].contains(p) { "later" } else { "invalid" })?, src: ANY6, dst: ANY6, sport: None, dport: None };
    w.drain(..2);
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
    match w.first() {
        None => Ok(r),
        Some(&("log" | "log-input" | "nd-na" | "nd-ns" | "neq" | "established" | "echo-request" | "echo-reply" | "router-advertisement" | "count" | "dscp")) => Err("later"),
        _ => Err("invalid"),
    }
}

/// `permit tcp source 2001:db8::/64 destination-port eq 80`
fn huawei_rule(text: &str) -> Result<Rule6, &'static str> {
    let low = text.to_lowercase();
    let mut w: Vec<&str> = low.split_whitespace().collect();
    let permit = match w.first() {
        Some(x) if "permit".starts_with(x) => true,
        Some(x) if "deny".starts_with(x) => false,
        _ => return Err("invalid"),
    };
    let mut r = Rule6 { seq: 0, permit, proto: read_proto(w.get(1).ok_or("incomplete")?).ok_or("invalid")?, src: ANY6, dst: ANY6, sport: None, dport: None };
    w.drain(..2);
    while !w.is_empty() {
        let what = w.remove(0);
        match what {
            "source-port" | "destination-port" if matches!(r.proto, Proto::Tcp | Proto::Udp) => {
                let (p, k) = compare(&w)?.ok_or(if w.is_empty() { "incomplete" } else { "invalid" })?;
                *(if what == "source-port" { &mut r.sport } else { &mut r.dport }) = Some(p);
                w.drain(..k);
            }
            "source" | "destination" => {
                let (n, k) = address(&w).ok_or(if w.is_empty() { "incomplete" } else { "invalid" })?;
                *(if what == "source" { &mut r.src } else { &mut r.dst }) = n;
                w.drain(..k);
            }
            "logging" | "icmp6-type" | "counting" | "time-range" | "fragment" => return Err("later"),
            _ => return Err("invalid"),
        }
    }
    Ok(r)
}

fn told(v: Vendor, n: Net6) -> String {
    match n.len {
        0 => "any".into(),
        128 if v == Vendor::Aruba => n.ip.to_string(),
        128 => format!("host {}", n.ip),
        _ => n.to_string(),
    }
}

fn line(v: Vendor, r: &Rule6) -> String {
    let act = if r.permit { "permit" } else { "deny" };
    let ports = |p: Option<Ports>| p.map(|p| format!(" {}", compared(v, r.proto == Proto::Udp, p))).unwrap_or_default();
    if v.family() == Vendor::Huawei {
        let mut l = format!("rule {} {act} {}", r.seq, proto(v, r.proto));
        for (word, n, p) in [("source", r.src, r.sport), ("destination", r.dst, r.dport)] {
            if n.len > 0 {
                l += &format!(" {word} {n}");
            }
            if p.is_some() {
                l += &format!(" {word}-port{}", ports(p));
            }
        }
        return l;
    }
    format!("{act} {} {}{} {}{}", proto(v, r.proto), told(v, r.src), ports(r.sport), told(v, r.dst), ports(r.dport))
}

/// The lists in the words of the device.
pub(crate) fn config(d: &Device) -> Vec<String> {
    let v = d.vendor;
    let mut t = vec![];
    for (name, l) in &d.acls6 {
        let (head, pad, end) = match v {
            Vendor::Huawei => (format!("acl ipv6 name {name} advance"), " ", "#"),
            Vendor::Comware => (format!("acl ipv6 advanced name {name}"), " ", "#"),
            Vendor::Aruba => (format!("access-list ipv6 {name}"), "    ", ""),
            Vendor::Arista => (format!("ipv6 access-list {name}"), "   ", "!"),
            Vendor::Zte => (format!("ipv6-access-list {name}"), " ", "!"),
            _ => (format!("ipv6 access-list {name}"), " ", "!"),
        };
        t.push(head);
        let usual = v == Vendor::Cisco && l.iter().enumerate().all(|(k, r)| r.seq == (k as u32 + 1) * 10);
        t.extend(l.iter().map(|r| {
            let n = match v {
                _ if usual || v.family() == Vendor::Huawei => String::new(),
                Vendor::Cisco => format!("sequence {} ", r.seq),
                Vendor::Dell => format!("seq {} ", r.seq),
                Vendor::Zte => format!("rule {} ", r.seq),
                _ => format!("{} ", r.seq),
            };
            format!("{pad}{n}{}", line(v, r))
        }));
        if !end.is_empty() {
            t.push(end.into());
        }
    }
    t
}

/// The lines under an interface.
pub(crate) fn iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let svi = matches!(f.kind, PortKind::Svi(_));
    [("in", &f.acl6_in), ("out", &f.acl6_out)]
        .into_iter()
        .filter_map(|(way, a)| a.as_ref().map(|a| (way, a)))
        .map(|(way, a)| match d.vendor {
            Vendor::Huawei => format!("traffic-filter {way}bound ipv6 acl name {a}"),
            Vendor::Comware => format!("packet-filter ipv6 name {a} {way}bound"),
            Vendor::Aruba => format!("apply access-list ipv6 {a} {}{way}", if svi { "routed-" } else { "" }),
            Vendor::Arista | Vendor::Dell => format!("ipv6 access-group {a} {way}"),
            _ => format!("ipv6 traffic-filter {a} {way}"),
        })
        .collect()
}

pub(crate) fn words(w: &mut Words, v: Vendor) {
    match v {
        Vendor::Huawei | Vendor::Comware => {
            let hp = v == Vendor::Comware;
            if hp {
                w.see("S", "acl ipv6 advanced name WORD", "fe-list");
                w.see("S", "undo acl ipv6 advanced name WORD", "fe-no-list");
            } else {
                w.see("S", "acl ipv6 name WORD", "fe-list");
                w.see("S", "acl ipv6 name WORD advance", "fe-list");
                w.see("S", "undo acl ipv6 name WORD", "fe-no-list");
            }
            w.see("9", "rule LINE", "fe-rule");
            w.see("9", "rule <0-4294967294> LINE", "fe-rule-n");
            w.see("9", "undo rule <0-4294967294>", "fe-no-n");
            for way in ["in", "out"] {
                if hp {
                    w.see("I", &format!("packet-filter ipv6 name WORD {way}bound"), &format!("fe-{way}"));
                    w.see("I", &format!("undo packet-filter ipv6 name WORD {way}bound"), &format!("fe-no-{way}"));
                } else {
                    w.see("I", &format!("traffic-filter {way}bound ipv6 acl name WORD"), &format!("fe-{way}"));
                    w.see("I", &format!("traffic-filter {way}bound acl ipv6 name WORD"), &format!("fe-{way}"));
                    w.see("I", &format!("undo traffic-filter {way}bound ipv6 acl"), &format!("fe-no-{way}"));
                    w.see("I", &format!("undo traffic-filter {way}bound acl ipv6"), &format!("fe-no-{way}"));
                }
            }
            w.see("USIVRALDBXKTYZWM689", "display acl ipv6 all", "fe-show");
            w.see("USIVRALDBXKTYZWM689", "display acl ipv6 name WORD", "fe-show");
        }
        _ if !v.written() => {
            let list = match v {
                Vendor::Aruba => "access-list ipv6",
                Vendor::Zte => "ipv6-access-list",
                _ => "ipv6 access-list",
            };
            w.see("C", &format!("{list} WORD"), "fe-list");
            w.see("C", &format!("no {list} WORD"), "fe-no-list");
            for act in ["permit", "deny"] {
                w.see("9", &format!("{act} LINE"), &format!("fe-{act}"));
                w.see("9", &format!("no {act} LINE"), &format!("fe-no-{act}"));
            }
            w.see("9", "remark LINE", "nothing");
            let n = match v {
                Vendor::Cisco => "sequence <1-2147483647>",
                Vendor::Dell => "seq <1-2147483647>",
                Vendor::Zte => "rule <1-2147483647>",
                _ => "<1-2147483647>",
            };
            w.see("9", &format!("{n} LINE"), "fe-rule-n");
            w.see("9", &format!("no {n}"), "fe-no-n");
            if v == Vendor::Zte {
                for (way, id) in [("ingress", "in"), ("egress", "out")] {
                    w.see("C", &format!("ipv6-access-group interface IFACE {way} WORD"), &format!("fe-at-{id}"));
                    w.see("C", &format!("no ipv6-access-group interface IFACE {way} WORD"), &format!("fe-no-at-{id}"));
                }
                w.see("UP", "show ipv6-access-lists", "fe-show");
                w.see("UP", "show ipv6-access-lists name WORD", "fe-show");
                return;
            }
            for way in ["in", "out"] {
                let at: Vec<String> = match v {
                    Vendor::Aruba => vec![format!("apply access-list ipv6 WORD {way}"), format!("apply access-list ipv6 WORD routed-{way}")],
                    Vendor::Arista | Vendor::Dell => vec![format!("ipv6 access-group WORD {way}")],
                    _ => vec![format!("ipv6 traffic-filter WORD {way}")],
                };
                for x in at {
                    w.see("I", &x, &format!("fe-{way}"));
                    w.see("I", &format!("no {x}"), &format!("fe-no-{way}"));
                }
            }
            let show = match v {
                Vendor::Aruba => "show access-list ipv6",
                Vendor::Dell => "show ipv6 access-lists",
                _ => "show ipv6 access-list",
            };
            w.see("UP", show, "fe-show");
            w.see("UP", &format!("{show} WORD"), "fe-show");
        }
        _ => {}
    }
}

impl Lab {
    pub(crate) fn fence_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let huawei = v.family() == Vendor::Huawei;
        let no = |kind: &'static str, t: &str| Reply { out: t.into(), error: Some(kind), closed: false };
        let wrong = |kind: &str| match (kind, huawei) {
            ("later", _) => no("unsupported", crate::ios::NOT_YET),
            ("incomplete", false) => no("incomplete", "% Incomplete command."),
            ("incomplete", true) => no("incomplete", "Error: Incomplete command."),
            (_, false) => no("invalid", "% Invalid input detected at '^' marker."),
            (_, true) => no("invalid", "Error: Wrong parameter found."),
        };
        let dev = &mut self.devices[d];
        match id {
            "fe-list" => {
                dev.acls6.entry(a[0].clone()).or_default();
                s.at = At::Acl6(a[0].clone());
            }
            "fe-no-list" => {
                if dev.acls6.remove(&a[0]).is_none() && huawei {
                    return no("rejected", "Error: The ACL does not exist.");
                }
            }
            "fe-in" | "fe-out" | "fe-no-in" | "fe-no-out" | "fe-at-in" | "fe-at-out" | "fe-no-at-in" | "fe-no-at-out" => {
                let (names, a) = match &s.at {
                    _ if id.contains("-at-") => (vec![a[0].clone()], &a[1..]),
                    At::If(names) => (names.clone(), a),
                    _ => return Reply::default(),
                };
                for n in names {
                    let Some(i) = dev.iface(&n) else { continue };
                    if dev.is_switchport(i) {
                        return no("rejected", if huawei { "Error: netzy filters only at interfaces with an address." } else { "% netzy filters only at interfaces with an address" });
                    }
                    let f = &mut dev.ifaces[i];
                    *(if id.ends_with("in") { &mut f.acl6_in } else { &mut f.acl6_out }) = (!id.starts_with("fe-no")).then(|| a[0].clone());
                }
            }
            "fe-show" => {
                let mut t = vec![];
                for (name, l) in dev.acls6.iter().filter(|x| a.first().is_none_or(|n| n == x.0)) {
                    t.push(if huawei { format!("Advanced IPv6 ACL named {name}, {} rules", l.len()) } else { format!("IPv6 access list {name}") });
                    t.extend(l.iter().map(|r| {
                        let n = dev.hits6.get(&(name.clone(), r.seq)).copied().unwrap_or(0);
                        let hits = if n == 0 { String::new() } else { format!(" ({n} match{})", if n == 1 { "" } else { "es" }) };
                        if huawei { format!(" {}{hits}", line(v, r)) } else { format!("    {}{hits} sequence {}", line(v, r), r.seq) }
                    }));
                }
                return Reply { out: t.join("\n"), ..Default::default() };
            }
            _ => {
                let At::Acl6(name) = &s.at else { return Reply::default() };
                let l = dev.acls6.entry(name.clone()).or_default();
                let (seq, text) = match id {
                    "fe-no-n" => {
                        let (n, had) = (a[0].parse().unwrap_or(0), l.len());
                        l.retain(|r| r.seq != n);
                        return if had == l.len() { no("rejected", if huawei { "Error: The rule does not exist." } else { "% Sequence number not found" }) } else { Reply::default() };
                    }
                    "fe-rule-n" => (a[0].parse::<u32>().ok(), a[1].clone()),
                    "fe-rule" => (None, a[0].clone()),
                    _ => (None, format!("{} {}", id.rsplit('-').next().unwrap(), a[0])),
                };
                let r = match if huawei { huawei_rule(&text) } else { cisco_rule(&text) } {
                    Ok(r) => r,
                    Err(k) => return wrong(k),
                };
                let same = |x: &Rule6| Rule6 { seq: 0, ..x.clone() } == r;
                if id.starts_with("fe-no-") {
                    l.retain(|x| !same(x));
                } else if seq.is_some() || !l.iter().any(same) {
                    let step = if huawei { 5 } else { 10 };
                    let seq = seq.unwrap_or_else(|| l.last().map(|x| x.seq / step * step + step).unwrap_or(if huawei { 0 } else { step }));
                    l.retain(|x| x.seq != seq);
                    l.push(Rule6 { seq, ..r });
                    l.sort_by_key(|x| x.seq);
                }
            }
        }
        Reply::default()
    }

    /// Asks the list at an interface. False: the packet stays here.
    pub(crate) fn passes6(&mut self, d: usize, i: usize, inbound: bool, p: &P6) -> bool {
        let f = &self.devices[d].ifaces[i];
        let Some(name) = (if inbound { &f.acl6_in } else { &f.acl6_out }).clone() else { return true };
        let Some(l) = self.devices[d].acls6.get(&name).filter(|l| !l.is_empty()) else { return true };
        let rule = l.iter().find(|r| matches!(r.proto, Proto::Any | Proto::Icmp) && r.src.contains(p.src) && r.dst.contains(p.dst)).cloned();
        let (good, what) = match rule {
            Some(r) => {
                *self.devices[d].hits6.entry((name.clone(), r.seq)).or_default() += 1;
                (r.permit, format!("rule {} of {name}", r.seq))
            }
            None => (self.devices[d].vendor.acl_rest(), format!("the end of {name}")),
        };
        if !good {
            self.log(d, Some(i), "drop", format!("{} to {} is not allowed: {what}", p.src, p.dst), None);
        }
        good
    }
}

pub(crate) fn convert(n: &mut Device, from: Vendor) {
    let to = n.vendor;
    n.hits6.clear();
    if n.acls6.is_empty() && n.ifaces.iter().all(|f| f.acl6_in.is_none() && f.acl6_out.is_none()) {
        return;
    }
    let name = |x: &String| new_name(to, x, false);
    for (k, mut l) in std::mem::take(&mut n.acls6) {
        let all = |r: &Rule6| r.proto == Proto::Any && r.src.len == 0 && r.dst.len == 0;
        if from.acl_rest() != to.acl_rest() && !l.is_empty() && !l.iter().any(all) {
            let seq = l.last().unwrap().seq / 10 * 10 + 10;
            l.push(Rule6 { seq, permit: from.acl_rest(), proto: Proto::Any, src: ANY6, dst: ANY6, sport: None, dport: None });
        }
        if to.family() != Vendor::Huawei && l.first().is_some_and(|r| r.seq == 0) {
            l.iter_mut().zip(1..).for_each(|(r, k)| r.seq = k * 10);
        }
        n.acls6.insert(name(&k), l);
    }
    for f in &mut n.ifaces {
        for x in [&mut f.acl6_in, &mut f.acl6_out].into_iter().flatten() {
            *x = name(x);
        }
    }
}

// ---- RouterOS ----

/// Rules stand at their interface there, one after another.
pub(crate) fn ros(d: &Device, iface: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    for f in &d.ifaces {
        for (way, a) in [("in", &f.acl6_in), ("out", &f.acl6_out)] {
            let Some((name, l)) = a.as_ref().and_then(|a| d.acls6.get_key_value(a)) else { continue };
            for r in l {
                let mut x = format!("/ipv6 firewall filter add chain=forward {way}-interface={}", iface(f));
                for (w, n) in [("src", r.src), ("dst", r.dst)] {
                    if n.len > 0 {
                        x += &format!(" {w}-address={n}");
                    }
                }
                if r.proto != Proto::Any {
                    x += &format!(" protocol={}", if r.proto == Proto::Icmp { "icmpv6" } else { r.proto.name() });
                }
                x += &r.sport.map(|p| format!(" src-port={}", ports_text(p))).unwrap_or_default();
                x += &r.dport.map(|p| format!(" dst-port={}", ports_text(p))).unwrap_or_default();
                t.push(format!("{x} action={} comment={name}", if r.permit { "accept" } else { "drop" }));
            }
        }
    }
}

/// One rule of RouterOS at a device: its interface and way, its properties. Err: what does not fit.
pub(crate) fn ros_read(n: &mut Device, get: &dyn Fn(&str) -> String) -> Result<(), String> {
    let (from, to) = (get("in-interface"), get("out-interface"));
    if get("chain") != "forward" {
        return Err(format!("chain {}: netzy filters what is routed, chain forward", get("chain")));
    }
    if !from.is_empty() && !to.is_empty() {
        return Err("netzy checks one interface in a rule, in-interface or out-interface".into());
    }
    let proto = match get("protocol").as_str() {
        "" => Proto::Any,
        "icmpv6" => Proto::Icmp,
        w => Proto::read(w).unwrap_or(Proto::Any),
    };
    if (!get("src-port").is_empty() || !get("dst-port").is_empty()) && !matches!(proto, Proto::Tcp | Proto::Udp) {
        return Err("ports need protocol=tcp or protocol=udp".into());
    }
    let net = |w: &str| Net6::parse(&get(w)).map(|n| n.network()).unwrap_or(ANY6);
    let rule = Rule6 { seq: 0, permit: matches!(get("action").as_str(), "" | "accept"), proto, src: net("src-address"), dst: net("dst-address"), sport: ports(&get("src-port")), dport: ports(&get("dst-port")) };
    let on: Vec<usize> = (0..n.ifaces.len()).filter(|i| { let f = &n.ifaces[*i]; if from.is_empty() && to.is_empty() { !f.six.nets.is_empty() } else { f.name == from || f.name == to } }).collect();
    if on.is_empty() {
        return Err(format!("there is no interface {from}{to}"));
    }
    let label = get("comment");
    for i in on {
        let f = &mut n.ifaces[i];
        let used = if to.is_empty() { &mut f.acl6_in } else { &mut f.acl6_out };
        let fresh = used.is_none();
        let name = used
            .get_or_insert_with(|| {
                let good = !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
                if good { label.clone() } else { format!("{}-{}", if to.is_empty() { "IN6" } else { "OUT6" }, f.name) }
            })
            .clone();
        // The same list at a second interface is written a second time here.
        let again = fresh && n.acls6.contains_key(&name);
        let l = n.acls6.entry(name).or_default();
        if again || l.iter().any(|x| Rule6 { seq: 0, ..x.clone() } == rule) {
            continue;
        }
        let seq = l.last().map(|x| x.seq).unwrap_or(0) + 10;
        l.push(Rule6 { seq, ..rule.clone() });
    }
    Ok(())
}

// ---- Junos and SR Linux ----

pub(crate) fn junos(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    for (name, l) in &d.acls6 {
        for r in l {
            let head = format!("set firewall family inet6 filter {name} term {}", r.seq);
            for (w, n) in [("source", r.src), ("destination", r.dst)] {
                if n.len > 0 {
                    t.push(format!("{head} from {w}-address {n}"));
                }
            }
            if r.proto != Proto::Any {
                t.push(format!("{head} from next-header {}", proto(Vendor::Juniper, r.proto)));
            }
            t.extend(r.sport.map(|p| format!("{head} from source-port {}", ports_text(p))));
            t.extend(r.dport.map(|p| format!("{head} from destination-port {}", ports_text(p))));
            t.push(format!("{head} then {}", if r.permit { "accept" } else { "discard" }));
        }
    }
    for f in &d.ifaces {
        for (way, a) in [("input", &f.acl6_in), ("output", &f.acl6_out)] {
            if let Some(a) = a.as_ref().filter(|a| d.acls6.get(*a).is_some_and(|l| !l.is_empty())) {
                t.push(format!("{} family inet6 filter {way} {a}", unit(f)));
            }
        }
    }
}

pub(crate) fn srl(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    for (name, l) in &d.acls6 {
        for r in l {
            let head = format!("set / acl acl-filter {name} type ipv6 entry {}", r.seq.clamp(1, 65535));
            for (w, n) in [("source", r.src), ("destination", r.dst)] {
                if n.len > 0 {
                    t.push(format!("{head} match ipv6 {w}-ip prefix {n}"));
                }
            }
            if r.proto != Proto::Any {
                t.push(format!("{head} match ipv6 next-header {}", proto(Vendor::Nokia, r.proto)));
            }
            for (side, p) in [("source", r.sport), ("destination", r.dport)] {
                match p {
                    Some((a, b)) if a == b => t.push(format!("{head} match transport {side}-port value {a}")),
                    Some((a, b)) => t.extend([format!("{head} match transport {side}-port range start {a}"), format!("{head} match transport {side}-port range end {b}")]),
                    None => {}
                }
            }
            t.push(format!("{head} action {}", if r.permit { "accept" } else { "drop" }));
        }
    }
    for f in &d.ifaces {
        for (way, a) in [("input", &f.acl6_in), ("output", &f.acl6_out)] {
            if let Some(a) = a.as_ref().filter(|a| d.acls6.get(*a).is_some_and(|l| !l.is_empty())) {
                t.push(format!("set / acl interface {} {way} acl-filter {a} type ipv6", unit(f)));
            }
        }
    }
}

pub(crate) fn read(n: &mut Device, rows: &[(usize, &'static str, Vec<String>)], behind: &dyn Fn(&Device, &str) -> Option<usize>, bad: &mut Vec<(usize, String)>) {
    let nokia = n.vendor == Vendor::Nokia;
    // Name, term, line, rule, and whether an action was said.
    let mut all: Vec<(String, String, usize, Rule6, bool)> = vec![];
    for (k, id, a) in rows.iter().filter(|r| r.1.starts_with("f6-")) {
        if matches!(*id, "f6-in" | "f6-out" | "f6-at-in" | "f6-at-out") {
            continue;
        }
        let i = all.iter().position(|t| t.0 == a[0] && t.1 == a[1]).unwrap_or_else(|| {
            all.push((a[0].clone(), a[1].clone(), *k, Rule6 { seq: 0, permit: true, proto: Proto::Any, src: ANY6, dst: ANY6, sport: None, dport: None }, !nokia));
            all.len() - 1
        });
        let t = &mut all[i];
        let net = || Net6::parse(&a[2]).map(|n| n.network()).unwrap_or(ANY6);
        match &id[3..] {
            "src" => t.3.src = net(),
            "dst" => t.3.dst = net(),
            "icmp" => t.3.proto = Proto::Icmp,
            "tcp" => t.3.proto = Proto::Tcp,
            "udp" => t.3.proto = Proto::Udp,
            w @ ("sport" | "dport" | "slow" | "shigh" | "dlow" | "dhigh") => {
                let x = if w.starts_with('s') { &mut t.3.sport } else { &mut t.3.dport };
                let (p, one) = (if w.ends_with("port") { ports(&a[2]) } else { None }, port(&a[2]));
                match (w, one) {
                    (w, _) if w.ends_with("port") && p.is_some() => *x = p,
                    (w, Some(n)) if w.ends_with("low") => x.get_or_insert((0, 65535)).0 = n,
                    (w, Some(n)) if w.ends_with("high") => x.get_or_insert((0, 65535)).1 = n,
                    _ => bad.push((*k, format!("{} is no port", a[2]))),
                }
            }
            "accept" => (t.3.permit, t.4) = (true, true),
            "drop" => (t.3.permit, t.4) = (false, true),
            _ => {}
        }
    }
    if nokia {
        all.sort_by_key(|t| (t.0.clone(), t.1.parse::<u32>().unwrap_or(0)));
    }
    for (name, term, k, r, said) in all {
        if !said {
            bad.push((k, format!("entry {term} of {name} has no action")));
            continue;
        }
        if (r.sport.is_some() || r.dport.is_some()) && !matches!(r.proto, Proto::Tcp | Proto::Udp) {
            bad.push((k, format!("{term} of {name}: ports need the protocol tcp or udp")));
            continue;
        }
        let l = n.acls6.entry(name).or_default();
        let last = l.last().map(|x| x.seq);
        let seq = term.parse::<u32>().ok().filter(|x| last.is_none_or(|l| l < *x)).unwrap_or(last.map(|x| x / 10 * 10 + 10).unwrap_or(10));
        l.push(Rule6 { seq, ..r });
    }
    for (k, id, a) in rows.iter().filter(|r| matches!(r.1, "f6-in" | "f6-out" | "f6-at-in" | "f6-at-out")) {
        let (at, name) = if id.contains("at") { (a[0].clone(), a[1].clone()) } else { (format!("{}.{}", a[0], a[1]), a[2].clone()) };
        if !n.acls6.contains_key(&name) {
            bad.push((*k, format!("filter {name} is not defined")));
        }
        let Some(i) = behind(n, &at).filter(|i| !n.is_switchport(*i)) else {
            bad.push((*k, format!("{at}: netzy filters only at interfaces with an address")));
            continue;
        };
        let f = &mut n.ifaces[i];
        *(if id.ends_with("in") { &mut f.acl6_in } else { &mut f.acl6_out }) = Some(name);
    }
}
