//! Which routes a router takes and tells on, and what it changes about them: prefix lists and route policies
//! (route-map at Cisco and Arista, route-policy at Huawei and HPE).
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;

/// One line of a prefix list.
#[derive(Clone, PartialEq, Debug)]
pub struct Prefix {
    pub seq: u32,
    pub permit: bool,
    pub net: Net,
    /// Lengths that fit; without both only the length of the network itself.
    pub ge: Option<u8>,
    pub le: Option<u8>,
}

/// One step of a policy: what it looks at, and what it changes.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Step {
    pub seq: u32,
    pub permit: bool,
    /// An access list.
    pub list: String,
    /// A prefix list.
    pub prefix: String,
    /// The interface a packet leaves by, for address translation.
    pub out: String,
    pub pref: Option<u32>,
    pub med: Option<u32>,
    pub weight: Option<u16>,
    pub prepend: Vec<u32>,
    pub hop: Option<Ip>,
    /// A list of communities the route must have.
    pub comm: String,
    /// Communities it gets; `add`: beside those it has.
    pub marks: Vec<u32>,
    pub add: bool,
}

impl Prefix {
    fn fits(&self, n: Net) -> bool {
        let (from, to) = match (self.ge, self.le) {
            (None, None) => (self.net.len, self.net.len),
            (a, b) => (a.unwrap_or(self.net.len), b.unwrap_or(32)),
        };
        n.len >= self.net.len && self.net.contains(n.ip) && (from..=to).contains(&n.len)
    }

    fn text(&self, vrp: bool) -> String {
        let how = if self.permit { "permit" } else { "deny" };
        let (g, l) = if vrp { ("greater-equal", "less-equal") } else { ("ge", "le") };
        let mut t = if vrp { format!("{how} {} {}", self.net.ip, self.net.len) } else { format!("{how} {}", self.net) };
        self.ge.iter().for_each(|x| t += &format!(" {g} {x}"));
        self.le.iter().for_each(|x| t += &format!(" {l} {x}"));
        t
    }
}

impl Device {
    /// What a prefix list says. One that does not exist lets everything through.
    pub fn prefix_lets(&self, name: &str, n: Net) -> bool {
        let Some(l) = self.prefixes.get(name) else { return true };
        l.iter().find(|p| p.fits(n)).is_some_and(|p| p.permit)
    }

    /// The step of a policy that decides over a route. None: the route is refused.
    pub fn policy(&self, name: &str, n: Net, marks: &[u32]) -> Option<Step> {
        let Some(l) = self.policies.get(name) else {
            // Huawei lets everything through when the policy does not exist, Cisco nothing.
            return (self.vendor.family() == Vendor::Huawei).then(Step::default);
        };
        let listed = |a: &str| match self.acls.get(a) {
            Some(a) => a.rules.iter().find(|r| r.src.contains(n.ip)).map(|r| r.permit).unwrap_or(false),
            None => true,
        };
        let s = l.iter().find(|s| (s.list.is_empty() || listed(&s.list)) && (s.prefix.is_empty() || self.prefix_lets(&s.prefix, n)) && (s.comm.is_empty() || self.marked(&s.comm, marks)))?;
        s.permit.then(|| s.clone())
    }

    /// Does anything of this need the newest lab files?
    pub fn has_rules(&self) -> bool {
        !self.prefixes.is_empty() || self.policies.iter().any(|(k, l)| !self.nat.iter().any(|r| r.map == *k) || l.len() != 1 || l[0] != Step { seq: 10, permit: true, list: l[0].list.clone(), out: l[0].out.clone(), ..Default::default() })
    }
}

pub fn config(d: &Device) -> Vec<String> {
    let mut t = vec![];
    match d.vendor {
        Vendor::Cisco | Vendor::Arista | Vendor::Ruijie | Vendor::Dell | Vendor::Zte | Vendor::Aruba => {
            let pad = match d.vendor { Vendor::Arista => "   ", Vendor::Aruba => "    ", _ => " " };
            let aruba = d.vendor == Vendor::Aruba;
            for (n, l) in &d.prefixes {
                // ZTE writes the network and its length apart.
                t.extend(l.iter().map(|p| { let x = p.text(false); format!("ip prefix-list {n} seq {} {}", p.seq, if d.vendor == Vendor::Zte { x.replacen('/', " ", 1) } else { x }) }));
                if !aruba {
                    t.push("!".into());
                }
            }
            t.extend(crate::extra::lists(d));
            for (n, l) in &d.policies {
                for s in l {
                    t.push(format!("route-map {n} {} {}", if s.permit { "permit" } else { "deny" }, s.seq));
                    let mut p = |x: String| t.push(format!("{pad}{x}"));
                    if !s.list.is_empty() {
                        p(format!("match ip address {}", s.list));
                    }
                    if !s.prefix.is_empty() {
                        p(format!("match ip address prefix-list {}", s.prefix));
                    }
                    if !s.out.is_empty() {
                        p(format!("match interface {}", s.out));
                    }
                    crate::extra::step(d.vendor, s).into_iter().for_each(&mut p);
                    s.pref.iter().for_each(|x| p(format!("set local-preference {x}")));
                    s.med.iter().for_each(|x| p(format!("set metric {x}")));
                    s.weight.iter().for_each(|x| p(format!("set weight {x}")));
                    if !s.prepend.is_empty() {
                        p(format!("set as-path prepend {}", numbers(&s.prepend)));
                    }
                    s.hop.iter().for_each(|x| p(format!("set ip next-hop {x}")));
                    if !aruba {
                        t.push("!".into());
                    }
                }
            }
        }
        Vendor::Huawei | Vendor::Comware => {
            let hp = d.vendor == Vendor::Comware;
            let word = if hp { "ip prefix-list" } else { "ip ip-prefix" };
            for (n, l) in &d.prefixes {
                t.extend(l.iter().map(|p| format!("{word} {n} index {} {}", p.seq, p.text(true))));
                t.push("#".into());
            }
            t.extend(crate::extra::lists(d));
            for (n, l) in &d.policies {
                for s in l {
                    t.push(format!("route-policy {n} {} node {}", if s.permit { "permit" } else { "deny" }, s.seq));
                    let mut p = |x: String| t.push(format!(" {x}"));
                    if !s.list.is_empty() {
                        p(format!("if-match {} {}", if hp { "ip address acl" } else { "acl" }, s.list));
                    }
                    if !s.prefix.is_empty() {
                        p(format!("if-match {} {}", if hp { "ip address prefix-list" } else { "ip-prefix" }, s.prefix));
                    }
                    crate::extra::step(d.vendor, s).into_iter().for_each(&mut p);
                    s.pref.iter().for_each(|x| p(format!("apply local-preference {x}")));
                    s.med.iter().for_each(|x| p(format!("apply cost {x}")));
                    s.weight.iter().for_each(|x| p(format!("apply preferred-value {x}")));
                    if !s.prepend.is_empty() {
                        p(format!("apply as-path {}{}", numbers(&s.prepend), if hp { "" } else { " additive" }));
                    }
                    s.hop.iter().for_each(|x| p(if hp { format!("apply next-hop {x}") } else { format!("apply ip-address next-hop {x}") }));
                    t.push("#".into());
                }
            }
        }
        _ => {}
    }
    t
}

fn numbers(l: &[u32]) -> String {
    l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}

impl Lab {
    /// `ru-pl-...`: a prefix list, the letters behind say which words were typed: s number, g and l lengths, m the length apart.
    pub(crate) fn rules_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let dev = &mut self.devices[d];
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let no = |t: &str| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ok = Reply::default;
        if let Some(how) = id.strip_prefix("ru-pl-") {
            let (permit, how) = (how.starts_with('p'), &how[1..]);
            let mut w = a.iter();
            let name = w.next().unwrap().clone();
            let l = dev.prefixes.entry(name.clone()).or_default();
            let seq = if how.contains('s') { w.next().unwrap().parse().unwrap_or(0) } else { l.last().map(|p| p.seq).unwrap_or(0) / if vrp { 10 } else { 5 } * if vrp { 10 } else { 5 } + if vrp { 10 } else { 5 } };
            let net = if how.contains('m') { w.next().unwrap().parse::<Ip>().ok().zip(w.next().unwrap().parse::<u8>().ok()).map(|(i, n)| Net::new(i, n)) } else { Net::parse(w.next().unwrap()) };
            let mut len = |c: char| if how.contains(c) { w.next().and_then(|x| x.parse::<u8>().ok()) } else { None };
            let (ge, le) = (len('g'), len('l'));
            let good = net.filter(|n| ge.is_none_or(|g| g > n.len || vrp && g == n.len) && le.is_none_or(|x| x > n.len || vrp && x == n.len) && ge.zip(le).is_none_or(|(g, x)| g <= x));
            let Some(n) = good else {
                if l.is_empty() {
                    dev.prefixes.remove(&name);
                }
                return no(if vrp { "The lengths do not fit: mask length <= greater-equal <= less-equal." } else { "Invalid prefix range, make sure: len < ge-value <= le-value" });
            };
            l.retain(|p| p.seq != seq);
            l.push(Prefix { seq, permit, net: Net::new(n.network(), n.len), ge, le });
            l.sort_by_key(|p| p.seq);
            return ok();
        }
        match id {
            "ru-cl" | "ru-cl-d" | "ru-no-cl-l" => {
                let Some(all) = a[1].split_whitespace().map(crate::extra::read).collect::<Option<Vec<u32>>>().filter(|l| !l.is_empty()) else { return no("A community is two numbers, such as 65001:100.") };
                let m = crate::extra::Marked { permit: id != "ru-cl-d", all };
                let l = dev.communities.entry(a[0].clone()).or_default();
                l.retain(|x| x.all != m.all);
                if id != "ru-no-cl-l" {
                    l.push(m);
                }
                if l.is_empty() {
                    dev.communities.remove(&a[0]);
                }
            }
            "ru-cl-s" | "ru-cl-d-s" | "ru-no-cl-s" => {
                // The numbers only say the order.
                let at = (a[1].parse::<usize>().unwrap_or(10).div_ceil(10)).saturating_sub(1);
                let same = a[1].parse::<usize>().is_ok_and(|n| n % 10 == 0);
                let new = if id == "ru-no-cl-s" {
                    None
                } else {
                    match a[2].split_whitespace().map(crate::extra::read).collect::<Option<Vec<u32>>>().filter(|l| !l.is_empty()) {
                        Some(all) => Some(crate::extra::Marked { permit: id == "ru-cl-s", all }),
                        None => return no("A community is two numbers, such as 65001:100."),
                    }
                };
                let l = dev.communities.entry(a[0].clone()).or_default();
                let at = at.min(l.len());
                if same && at < l.len() {
                    l.remove(at);
                }
                if let Some(m) = new {
                    l.insert(at, m);
                }
                if l.is_empty() {
                    dev.communities.remove(&a[0]);
                }
            }
            "ru-no-cl" => {
                if dev.communities.remove(&a[0]).is_none() {
                    return no("There is no such community list.");
                }
            }
            "ru-no-pl" => {
                if dev.prefixes.remove(&a[0]).is_none() {
                    return no("There is no such prefix list.");
                }
            }
            "ru-no-pl-s" => {
                let n: u32 = a[1].parse().unwrap_or(0);
                let Some(l) = dev.prefixes.get_mut(&a[0]) else { return no("There is no such prefix list.") };
                l.retain(|p| p.seq != n);
                if l.is_empty() {
                    dev.prefixes.remove(&a[0]);
                }
            }
            "ru-map" | "ru-map-p" | "ru-map-d" => {
                let seq = a.get(1).and_then(|x| x.parse().ok()).unwrap_or(10);
                let l = dev.policies.entry(a[0].clone()).or_default();
                match l.iter_mut().find(|x| x.seq == seq) {
                    Some(x) if id != "ru-map" => x.permit = id != "ru-map-d",
                    Some(_) => {}
                    None => {
                        l.push(Step { seq, permit: id != "ru-map-d", ..Default::default() });
                        l.sort_by_key(|x| x.seq);
                    }
                }
                s.at = At::Map(a[0].clone(), seq);
            }
            "ru-no-map" => {
                dev.policies.remove(&a[0]);
            }
            "ru-no-map-s" => {
                let n: u32 = a[1].parse().unwrap_or(0);
                if let Some(l) = dev.policies.get_mut(&a[0]) {
                    l.retain(|x| x.seq != n);
                    if l.is_empty() {
                        dev.policies.remove(&a[0]);
                    }
                }
            }
            _ => {
                let At::Map(m, seq) = &s.at else { return ok() };
                let Some(x) = dev.policies.get_mut(m).and_then(|l| l.iter_mut().find(|x| x.seq == *seq)) else { return ok() };
                let off = id.starts_with("ru-no-");
                let first = a.first().cloned().unwrap_or_default();
                let num = (!off).then(|| first.parse::<u32>().ok()).flatten();
                match id.strip_prefix("ru-no-").or(id.strip_prefix("ru-")).unwrap_or("") {
                    "list" => x.list = if off { String::new() } else { first },
                    "prefix" => x.prefix = if off { String::new() } else { first },
                    "out" => x.out = if off { String::new() } else { first },
                    "pref" => x.pref = num,
                    "med" => x.med = num,
                    "weight" => x.weight = num.map(|n| n as u16),
                    "hop" => x.hop = (!off).then(|| first.parse().ok()).flatten(),
                    "seen" => x.comm = if off { String::new() } else { first },
                    "marks" => {
                        (x.marks, x.add) = (vec![], false);
                        for w in first.split_whitespace().filter(|_| !off) {
                            match crate::extra::read(w) {
                                _ if w == "additive" => x.add = true,
                                Some(c) => x.marks.push(c),
                                None => {
                                    (x.marks, x.add) = (vec![], false);
                                    return no("A community is two numbers, such as 65001:100.");
                                }
                            }
                        }
                    }
                    "path" => {
                        x.prepend.clear();
                        for w in first.split_whitespace().filter(|w| !off && *w != "additive") {
                            match w.parse() {
                                Ok(n) if n > 0 => x.prepend.push(n),
                                _ => {
                                    x.prepend.clear();
                                    return no("Only numbers of AS belong here.");
                                }
                            }
                        }
                    }
                    _ => {}
                }
                let list = dev.policies[m][0].list.clone();
                dev.nat.iter_mut().filter(|r| r.map == *m).for_each(|r| r.list = list.clone());
            }
        }
        ok()
    }

    pub(crate) fn rules_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let want = |n: &str| a.first().is_none_or(|x| x == n);
        let mut t: Vec<String> = vec![];
        if id == "rs-marks" {
            for (n, l) in dev.communities.iter().filter(|x| want(x.0)) {
                t.push(if vrp { format!("Community filter {n}") } else { format!("Named Community standard list {n}") });
                t.extend(l.iter().map(|m| format!("    {} {}", if m.permit { "permit" } else { "deny" }, crate::extra::texts(dev.vendor, &m.all))));
            }
        } else if id == "rs-prefix" {
            for (n, l) in dev.prefixes.iter().filter(|x| want(x.0)) {
                t.push(if vrp { format!("Prefix-list {n}\nPermitted 0\nDenied 0") } else { format!("ip prefix-list {n}: {} entries", l.len()) });
                t.extend(l.iter().map(|p| if vrp { format!("        index: {:<21}{}", p.seq, p.text(true)) } else { format!("   seq {} {}", p.seq, p.text(false)) }));
            }
        } else {
            for (n, l) in dev.policies.iter().filter(|x| want(x.0)) {
                if vrp {
                    t.push(format!("Route-policy : {n}"));
                }
                for s in l {
                    let how = if s.permit { "permit" } else { "deny" };
                    let mut one = dev.clone();
                    one.policies = [(n.clone(), vec![s.clone()])].into();
                    one.prefixes.clear();
                    one.communities.clear();
                    let lines: Vec<String> = config(&one).into_iter().filter(|x| x.starts_with(' ')).map(|x| x.trim().to_string()).collect();
                    if vrp {
                        t.push(format!("  {how} : {}", s.seq));
                        for (head, w) in [("Match clauses :", "if-match"), ("Apply clauses :", "apply")] {
                            let own: Vec<&String> = lines.iter().filter(|x| x.starts_with(w)).collect();
                            if !own.is_empty() {
                                t.push(format!("          {head}"));
                                t.extend(own.iter().map(|x| format!("                  {x}")));
                            }
                        }
                    } else {
                        t.push(format!("route-map {n}, {how}, sequence {}", s.seq));
                        for (head, w) in [("Match clauses:", "match "), ("Set clauses:", "set ")] {
                            t.push(format!("  {head}"));
                            t.extend(lines.iter().filter_map(|x| x.strip_prefix(w)).map(|x| format!("    {x}")));
                        }
                    }
                }
            }
        }
        if t.is_empty() && !a.is_empty() {
            return Reply { out: if vrp { "Error: It does not exist.".into() } else { format!("% {} not found", if id == "rs-prefix" { "Prefix list" } else if id == "rs-marks" { "Community list" } else { "route-map" }) }, error: Some("rejected"), closed: false };
        }
        Reply { out: t.join("\n"), ..Default::default() }
    }
}
