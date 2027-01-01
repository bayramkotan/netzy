//! Rules for routes at Juniper, Nokia and MikroTik: prefix lists and route maps as their policies, filters and chains.
use crate::bgp::{Bgp, Peer};
use crate::model::*;
use crate::net::*;
use crate::rules::{Prefix, Step};
use std::collections::BTreeMap;

pub(crate) type Row = (usize, &'static str, Vec<String>);

/// What a policy lets out: protocols, networks, and whether the own address is put in front.
#[derive(Default, Debug)]
pub(crate) struct Policy {
    pub from: Vec<&'static str>,
    pub nets: Vec<Net>,
    pub own: bool,
    /// Networks of which the parts are not told.
    pub hides: Vec<Net>,
    /// Policies that are asked by this one.
    pub asks: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Policies {
    /// Where the own routes come from.
    pub sources: BTreeMap<String, Policy>,
    pub maps: BTreeMap<String, Vec<Step>>,
    pub lists: BTreeMap<String, Vec<Prefix>>,
    /// Names under which a prefix list stands at a neighbour, when they are others.
    pub alias: BTreeMap<String, String>,
    /// Lists of communities.
    pub marks: BTreeMap<String, Vec<crate::extra::Marked>>,
}

/// A term of Junos or a statement of SR Linux.
#[derive(Default)]
struct Term {
    name: String,
    from: Vec<&'static str>,
    nets: Vec<(Net, Option<u8>, Option<u8>)>,
    uses: Vec<String>,
    step: Step,
    own: bool,
    /// a accept, r reject, n on to the next.
    act: char,
}

fn net(s: &str) -> Net {
    Net::parse(s).map(|n| Net::new(n.network(), n.len)).unwrap_or(Net::new(Ip::UNSPECIFIED, 0))
}

/// From shortest to longest, as a prefix list has it.
fn lengths(n: Net, from: u8, to: u8) -> (Option<u8>, Option<u8>) {
    match (from <= n.len, to >= 32) {
        (true, _) if to <= n.len => (None, None),
        (true, _) => (None, Some(to)),
        (false, true) => (Some(from), None),
        (false, false) => (Some(from), Some(to)),
    }
}
fn range(p: &Prefix) -> (u8, u8) {
    match (p.ge, p.le) {
        (None, None) => (p.net.len, p.net.len),
        (a, b) => (a.unwrap_or(p.net.len), b.unwrap_or(32)),
    }
}

fn numbered(name: &str, k: usize, by: u32) -> u32 {
    name.trim_start_matches(|c: char| !c.is_ascii_digit()).parse().ok().filter(|_| name.chars().all(|c| c.is_ascii_digit())).unwrap_or((k as u32 + 1) * by)
}

fn list_of(nets: &[(Net, Option<u8>, Option<u8>)]) -> Vec<Prefix> {
    nets.iter().enumerate().map(|(k, x)| Prefix { seq: (k as u32 + 1) * 5, permit: true, net: x.0, ge: x.1, le: x.2 }).collect()
}

/// Policies of Junos. `imported`: the names that stand at an import.
pub(crate) fn junos_read(rows: &[Row]) -> Policies {
    let mut all: BTreeMap<&String, Vec<Term>> = BTreeMap::new();
    let mut marks: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (_, _, a) in rows.iter().filter(|r| r.1 == "cm-def") {
        marks.entry(a[0].clone()).or_default().extend(a[1].split_whitespace().filter_map(|w| crate::extra::read(crate::tree::unquote(w).trim())));
    }
    // Which communities a term looks for.
    let mut looks: Vec<(String, String, String)> = vec![];
    for (_, id, a) in rows {
        let Some((head, what)) = id.split_once('-').filter(|x| matches!(x.0, "p" | "pt")) else { continue };
        let inside = head == "pt";
        let (name, a) = (&a[0], &a[1..]);
        let (term, a) = if inside { (a[0].as_str(), &a[1..]) } else { ("", a) };
        let terms = all.entry(name).or_default();
        let k = terms.iter().position(|t| t.name == term).unwrap_or_else(|| {
            terms.push(Term { name: term.into(), ..Default::default() });
            terms.len() - 1
        });
        let t = &mut terms[k];
        let len = |k: usize| a.get(k).and_then(|x| x.trim_start_matches('/').parse::<u8>().ok()).unwrap_or(32).min(32);
        match what {
            "static" | "direct" | "ospf" | "bgp" | "aggregate" | "rip" | "isis" => t.from.push(match what { "rip" => "rip", "isis" => "isis", "static" => "static", "direct" => "direct", "ospf" => "ospf", "bgp" => "bgp", _ => "aggregate" }),
            "filter" => t.nets.push((net(&a[0]), None, None)),
            "long" => t.nets.push((net(&a[0]), None, Some(32))),
            "longer" => t.nets.push((net(&a[0]), Some(net(&a[0]).len + 1), None)),
            "upto" => {
                let n = net(&a[0]);
                let (g, l) = lengths(n, n.len, len(1));
                t.nets.push((n, g, l));
            }
            "range" => {
                let n = net(&a[0]);
                let (x, y) = a[1].split_once('-').unwrap_or((&a[1], "/32"));
                let num = |s: &str| s.trim_start_matches('/').parse::<u8>().unwrap_or(32).min(32);
                let (g, l) = lengths(n, num(x), num(y));
                t.nets.push((n, g, l));
            }
            "use" => t.uses.push(a[0].clone()),
            "pref" => t.step.pref = a[0].parse().ok(),
            "med" => t.step.med = a[0].parse().ok(),
            "path" => t.step.prepend = crate::tree::unquote(&a.join(" ")).split_whitespace().filter_map(|x| x.parse().ok()).collect(),
            "hop" => t.step.hop = a[0].parse().ok(),
            "self" => t.own = true,
            "comm" => looks.push((name.clone(), term.to_string(), a[0].clone())),
            "cset" | "cadd" => {
                t.step.add |= what == "cadd" && t.step.marks.is_empty();
                t.step.marks.extend(marks.get(&a[0]).into_iter().flatten().copied());
            }
            "accept" => t.act = 'a',
            "reject" => t.act = 'r',
            "next" => t.act = 'n',
            _ => {}
        }
    }
    let mut out = Policies::default();
    for (name, term, c) in &looks {
        let s = &mut all.get_mut(name).unwrap().iter_mut().find(|t| t.name == *term).unwrap().step;
        if s.comm.is_empty() {
            s.comm = c.clone();
        }
        let l = out.marks.entry(s.comm.clone()).or_default();
        let m = crate::extra::Marked { permit: true, all: marks.get(c).cloned().unwrap_or_default() };
        if !m.all.is_empty() && !l.contains(&m) {
            l.push(m);
        }
    }
    for (name, all) in &marks {
        // A second line of a list has the name of the list and a number.
        let inside = looks.iter().any(|l| l.2 == *name);
        if !inside && *name != crate::extra::junos_name(all) && !all.is_empty() {
            let m = crate::extra::Marked { permit: true, all: all.clone() };
            let line = name.rsplit_once('-').and_then(|(b, n)| Some((b, n.parse::<usize>().ok().filter(|n| *n > 1)?)));
            match line.and_then(|(b, n)| out.marks.get_mut(b).filter(|l| l.len() == n - 1 && !looks.iter().any(|x| x.2 == *b))) {
                Some(l) => l.push(m),
                None => {
                    out.marks.insert(name.clone(), vec![m]);
                }
            }
        }
    }
    // What stands outside of the terms is asked last.
    all.values_mut().for_each(|l| l.sort_by_key(|t| t.name.is_empty()));
    let imported: Vec<&String> = rows.iter().filter(|r| matches!(r.1, "bp-in" | "bg-in")).filter_map(|r| r.2.last()).collect();
    for (name, terms) in all {
        let bare = |t: &Term| t.nets.is_empty() && t.uses.is_empty() && t.from.is_empty();
        let changes = |t: &Term| t.step != Step::default();
        let ends = terms.last().is_some_and(|t| t.act == 'r' && bare(t));
        let source = terms.iter().any(|t| !t.from.is_empty() || t.act == 'n' || t.own);
        let special = terms.iter().any(|t| changes(t) || !t.uses.is_empty() || t.nets.iter().any(|n| (n.1, n.2) != (None, None)) && t.act == 'a');
        if source || !(ends || special || imported.contains(&name)) {
            let p = out.sources.entry(name.clone()).or_default();
            for t in &terms {
                p.own |= t.own;
                p.asks.extend(t.uses.iter().cloned());
                if t.act == 'r' {
                    p.hides.extend(t.nets.iter().filter(|n| n.1.is_some()).map(|n| n.0));
                } else if t.act != '\0' && t.from.contains(&"aggregate") {
                } else if t.act != '\0' && t.nets.is_empty() {
                    p.from.extend(t.from.iter().filter(|w| **w != "bgp"));
                } else if t.act != '\0' {
                    p.nets.extend(t.nets.iter().map(|n| n.0));
                }
            }
            continue;
        }
        let body = &terms[..terms.len() - ends as usize];
        if ends && !body.is_empty() && body.iter().all(|t| t.nets.len() == 1 && t.uses.is_empty() && !changes(t) && matches!(t.act, 'a' | 'r')) {
            let l = body.iter().enumerate().map(|(k, t)| Prefix { seq: numbered(&t.name, k, 5), permit: t.act == 'a', net: t.nets[0].0, ge: t.nets[0].1, le: t.nets[0].2 }).collect();
            out.lists.insert(name.clone(), sorted(l, |p: &mut Prefix| &mut p.seq, 5));
            continue;
        }
        let mut steps = vec![];
        for (k, t) in body.iter().enumerate() {
            let mut s = Step { seq: numbered(&t.name, k, 10), permit: t.act != 'r', ..t.step.clone() };
            if let Some(u) = t.uses.first() {
                s.prefix = u.clone();
            } else if !t.nets.is_empty() {
                s.prefix = format!("{name}-{}", s.seq);
                out.lists.insert(s.prefix.clone(), list_of(&t.nets));
            }
            steps.push(s);
        }
        if !ends && steps.last().is_none_or(|s| !s.prefix.is_empty() || !s.comm.is_empty() || !s.permit) {
            // Without a last word BGP goes on with what it does by itself: it takes and tells.
            steps.push(Step { seq: steps.last().map(|s| s.seq).unwrap_or(0) + 10, permit: true, ..Default::default() });
        }
        out.maps.insert(name.clone(), sorted(steps, |s: &mut Step| &mut s.seq, 10));
    }
    out
}

/// The order of the text decides. Numbers that do not follow it are given anew.
fn sorted<T>(mut l: Vec<T>, seq: impl Fn(&mut T) -> &mut u32, by: u32) -> Vec<T> {
    let mut last = 0;
    let good = l.iter_mut().all(|x| {
        let s = *seq(x);
        let up = s > last;
        last = s;
        up
    });
    if !good {
        l.iter_mut().enumerate().for_each(|(k, x)| *seq(x) = (k as u32 + 1) * by);
    }
    l
}

pub(crate) fn srl_read(rows: &[Row]) -> Policies {
    let mut out = Policies::default();
    let mut sets: BTreeMap<String, Vec<(Net, Option<u8>, Option<u8>)>> = BTreeMap::new();
    for (_, id, a) in rows.iter().filter(|r| matches!(r.1, "y-set" | "y-range")) {
        let n = net(&a[1]);
        let (g, l) = match a.get(2).filter(|_| *id == "y-range").and_then(|x| x.split_once("..")) {
            Some((x, y)) => lengths(n, x.parse().unwrap_or(n.len), y.parse().unwrap_or(32)),
            None => (None, None),
        };
        sets.entry(a[0].clone()).or_default().push((n, g, l));
    }
    let mut marks: BTreeMap<String, (bool, Vec<u32>)> = BTreeMap::new();
    for (_, id, a) in rows.iter().filter(|r| matches!(r.1, "y-mark" | "y-many" | "y-every")) {
        let m = marks.entry(a[0].clone()).or_default();
        if *id == "y-mark" {
            m.1.extend(crate::extra::read(&crate::tree::unquote(&a[1])));
        } else {
            m.0 = *id == "y-many";
        }
    }
    let mut all: BTreeMap<&String, (Vec<Term>, char)> = BTreeMap::new();
    for (_, id, a) in rows.iter().filter(|r| r.1.starts_with("y-") && !matches!(r.1, "y-set" | "y-range" | "y-mark" | "y-many" | "y-every")) {
        let (terms, rest) = all.entry(&a[0]).or_default();
        if let Some(w) = id.strip_prefix("y-rest-") {
            *rest = w.chars().next().unwrap();
            continue;
        }
        let k = terms.iter().position(|t| t.name == a[1]).unwrap_or_else(|| {
            terms.push(Term { name: a[1].clone(), ..Default::default() });
            terms.len() - 1
        });
        let t = &mut terms[k];
        let num = || a[2].parse::<u32>().ok();
        match &id[2..] {
            "static" => t.from.push("static"),
            "local" => t.from.push("direct"),
            "ospf" => t.from.push("ospf"),
            "isis" => t.from.push("isis"),
            "bgp" => t.from.push("bgp"),
            "agg" => t.from.push("aggregate"),
            "use" => t.uses.push(a[2].clone()),
            "pref" => t.step.pref = num(),
            "med" => t.step.med = num(),
            "comm" => t.step.comm = a[2].clone(),
            "cset" | "cadd" => {
                t.step.add = &id[2..] == "cadd";
                t.step.marks = marks.get(&a[2]).map(|m| m.1.clone()).unwrap_or_default();
            }
            "path" => {
                let n = t.step.prepend.len().max(1);
                t.step.prepend = vec![num().unwrap_or(1); n];
            }
            "times" => {
                let asn = t.step.prepend.first().copied().unwrap_or(0);
                t.step.prepend = vec![asn; num().unwrap_or(1).clamp(1, 50) as usize];
            }
            "hop" => t.step.hop = a[2].parse().ok(),
            "accept" => t.act = 'a',
            "reject" => t.act = 'r',
            "next" => t.act = 'n',
            _ => {}
        }
    }
    let imported: Vec<&String> = rows.iter().filter(|r| matches!(r.1, "bp-in" | "bg-in")).filter_map(|r| r.2.last()).collect();
    let mut taken: Vec<String> = vec![];
    for (name, (terms, rest)) in &mut all {
        let source = terms.iter().any(|t| !t.from.is_empty() || t.act == 'n');
        let changes = terms.iter().any(|t| t.step != Step::default());
        if source || !(*rest == 'r' || changes || imported.contains(name)) {
            let p = out.sources.entry(name.to_string()).or_default();
            for t in terms.iter().filter(|t| matches!(t.act, 'a' | 'n')) {
                p.from.extend(t.from.iter().filter(|w| !matches!(**w, "bgp" | "aggregate")));
                for u in &t.uses {
                    p.nets.extend(sets.get(u).into_iter().flatten().map(|x| x.0));
                }
            }
            taken.extend(terms.iter().flat_map(|t| t.uses.iter().cloned()));
            continue;
        }
        if let ([t], Some(l)) = (&terms[..], name.strip_prefix("pl-")) {
            if t.uses == [l] && t.act == 'a' && *rest == 'r' && !changes {
                out.alias.insert(name.to_string(), l.into());
                continue;
            }
        }
        let mut steps: Vec<Step> = terms
            .iter()
            .enumerate()
            .map(|(k, t)| Step { seq: numbered(&t.name, k, 10), permit: t.act != 'r', prefix: t.uses.first().cloned().unwrap_or_default(), prepend: t.step.prepend.iter().filter(|x| **x > 0).copied().collect(), ..t.step.clone() })
            .collect();
        if *rest != 'r' && steps.last().is_none_or(|s| !s.prefix.is_empty() || !s.comm.is_empty() || !s.permit) {
            steps.push(Step { seq: steps.last().map(|s| s.seq).unwrap_or(0) + 10, permit: true, ..Default::default() });
        }
        out.maps.insert(name.to_string(), sorted(steps, |s: &mut Step| &mut s.seq, 10));
    }
    for (name, (any, l)) in marks {
        let looked = out.maps.values().flatten().any(|s| s.comm == name);
        if !l.is_empty() && (looked || name != crate::extra::junos_name(&l)) {
            let line = |all| crate::extra::Marked { permit: true, all };
            out.marks.insert(name, if any { l.into_iter().map(|c| line(vec![c])).collect() } else { vec![line(l)] });
        }
    }
    for (name, l) in &sets {
        if !taken.contains(name) || out.maps.values().flatten().any(|s| s.prefix == *name) {
            out.lists.insert(name.clone(), list_of(l));
        }
    }
    out
}

/// What reflectors call their circle: the own number, or the highest address.
pub(crate) fn cluster(d: &Device, b: &Bgp) -> Ip {
    b.id.or(d.ospf.as_ref().and_then(|o| o.id)).or(d.ifaces.iter().filter(|f| f.kind == PortKind::Loopback).flat_map(|f| &f.ips).map(|n| n.ip).max()).or(d.ifaces.iter().flat_map(|f| &f.ips).map(|n| n.ip).max()).unwrap_or(Ip::new(1, 1, 1, 1))
}

fn words(l: &[u32]) -> String {
    l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}

pub(crate) fn junos(d: &Device, t: &mut Vec<String>) {
    let p = "set policy-options policy-statement";
    t.extend(crate::extra::junos_defs(d));
    for (name, l) in &d.prefixes {
        for x in l {
            let (a, b) = range(x);
            let how = match (a, b) {
                _ if a == b && a == x.net.len => "exact".into(),
                (a, 32) if a == x.net.len => "orlonger".to_string(),
                (a, b) if a == x.net.len => format!("upto /{b}"),
                (a, b) => format!("prefix-length-range /{a}-/{b}"),
            };
            t.push(format!("{p} {name} term {} from route-filter {} {how}", x.seq, x.net));
            t.push(format!("{p} {name} term {} then {}", x.seq, if x.permit { "accept" } else { "reject" }));
        }
        t.push(format!("{p} {name} then reject"));
    }
    for (name, l) in &d.policies {
        for s in l {
            let head = format!("{p} {name} term {}", s.seq);
            if !s.prefix.is_empty() {
                t.push(format!("{head} from policy {}", s.prefix));
            }
            if let Some(l) = d.communities.get(&s.comm) {
                t.extend(crate::extra::junos_lines(&s.comm, l).into_iter().map(|(n, _)| format!("{head} from community {n}")));
            }
            if !s.marks.is_empty() {
                t.push(format!("{head} then community {} {}", if s.add { "add" } else { "set" }, crate::extra::junos_name(&s.marks)));
            }
            t.extend(s.pref.map(|x| format!("{head} then local-preference {x}")));
            t.extend(s.med.map(|x| format!("{head} then metric {x}")));
            if !s.prepend.is_empty() {
                t.push(format!("{head} then as-path-prepend \"{}\"", words(&s.prepend)));
            }
            t.extend(s.hop.map(|x| format!("{head} then next-hop {x}")));
            t.push(format!("{head} then {}", if s.permit { "accept" } else { "reject" }));
        }
        t.push(format!("{p} {name} then reject"));
    }
}

pub(crate) fn srl(d: &Device, t: &mut Vec<String>) {
    let p = "set / routing-policy";
    t.extend(crate::extra::srl_defs(d));
    for (name, l) in &d.prefixes {
        for x in l {
            let (a, b) = range(x);
            let how = if a == b && a == x.net.len { "exact".into() } else { format!("{a}..{b}") };
            t.push(format!("{p} prefix-set {name} prefix {} mask-length-range {how}", x.net));
        }
    }
    let used = |name: &String| d.bgp.as_ref().is_some_and(|b| b.peers.values().any(|x| x.prefix_in == *name || x.prefix_out == *name));
    for name in d.prefixes.keys().filter(|n| used(n)) {
        t.push(format!("{p} policy pl-{name} default-action policy-result reject"));
        t.push(format!("{p} policy pl-{name} statement 10 match prefix-set {name}"));
        t.push(format!("{p} policy pl-{name} statement 10 action policy-result accept"));
    }
    for (name, l) in &d.policies {
        t.push(format!("{p} policy {name} default-action policy-result reject"));
        for s in l {
            let head = format!("{p} policy {name} statement {}", s.seq);
            if !s.prefix.is_empty() {
                t.push(format!("{head} match prefix-set {}", s.prefix));
            }
            if d.communities.contains_key(&s.comm) {
                t.push(format!("{head} match bgp community-set {}", s.comm));
            }
            if !s.marks.is_empty() {
                t.push(format!("{head} action bgp communities {} {}", if s.add { "add" } else { "replace" }, crate::extra::junos_name(&s.marks)));
            }
            t.push(format!("{head} action policy-result {}", if s.permit { "accept" } else { "reject" }));
            t.extend(s.pref.map(|x| format!("{head} action bgp local-preference set {x}")));
            t.extend(s.med.map(|x| format!("{head} action bgp med set {x}")));
            if let Some(a) = s.prepend.first() {
                t.push(format!("{head} action bgp as-path prepend as-number {a}"));
                t.push(format!("{head} action bgp as-path prepend repeat-n {}", s.prepend.len()));
            }
            t.extend(s.hop.map(|x| format!("{head} action bgp next-hop set {x}")));
        }
    }
}

// ---- RouterOS ----

pub(crate) fn ros(d: &Device, t: &mut Vec<String>) {
    let fits = |x: &Prefix| {
        let (a, b) = range(x);
        if a == b && a == x.net.len { format!("dst == {}", x.net) } else { format!("dst in {} && dst-len in {a}-{b}", x.net) }
    };
    let mut add = |chain: &str, rule: String, note: String| t.push(format!("/routing filter rule add chain={chain} rule=\"{rule}\" comment=\"{note}\""));
    for (name, l) in &d.prefixes {
        for x in l {
            add(name, format!("if ({}) {{ {} }}", fits(x), if x.permit { "accept" } else { "reject" }), format!("list {}", x.seq));
        }
    }
    for (name, l) in &d.policies {
        for s in l {
            let mut act: Vec<String> = vec![];
            act.extend(s.pref.map(|x| format!("set bgp-local-pref {x}")));
            // What is told to others has a word of its own.
            let told = d.bgp.as_ref().is_some_and(|b| b.peers.values().any(|p| p.map_out == *name));
            act.extend(s.med.map(|x| format!("set bgp-{}med {x}", if told { "out-" } else { "" })));
            if !s.prepend.is_empty() {
                act.push(format!("set bgp-path-prepend {}", s.prepend.len()));
            }
            act.extend(s.hop.map(|x| format!("set gw {x}")));
            let comma = |l: &[u32]| crate::extra::texts(Vendor::Mikrotik, l).replace(' ', ",");
            if !s.marks.is_empty() {
                act.push(format!("{} bgp-communities {}", if s.add { "append" } else { "set" }, comma(&s.marks)));
            }
            act.push(if s.permit { "accept" } else { "reject" }.into());
            let act = act.join("; ");
            let seen: Vec<String> = d.communities.get(&s.comm).into_iter().flatten().filter(|m| m.permit).map(|m| format!("bgp-communities includes {}", comma(&m.all))).collect();
            let nets: Vec<String> = d.prefixes.get(&s.prefix).into_iter().flatten().map(fits).collect();
            let note = format!("step {} {}{}", s.seq, s.prefix, if seen.is_empty() { String::new() } else { format!(" community {}", s.comm) }).replace("  ", " ").trim().to_string();
            match (nets.is_empty(), seen.is_empty()) {
                (true, true) => add(name, act, note),
                (false, true) => nets.iter().for_each(|x| add(name, format!("if ({x}) {{ {act} }}"), note.clone())),
                (true, false) => seen.iter().for_each(|x| add(name, format!("if ({x}) {{ {act} }}"), note.clone())),
                (false, false) => nets.iter().for_each(|n| seen.iter().for_each(|x| add(name, format!("if ({n} && {x}) {{ {act} }}"), note.clone()))),
            }
        }
    }
}

/// One rule: which networks, which communities, and what is done. Err: what netzy does not understand.
pub(crate) fn ros_rule(rule: &str, asn: u32) -> Result<(Option<(Net, Option<u8>, Option<u8>)>, Vec<u32>, Step), String> {
    let marks = |v: &str| v.split([',', ' ']).filter(|x| !x.is_empty()).map(|x| crate::extra::read(x).ok_or(format!("{x} is no community"))).collect::<Result<Vec<u32>, String>>();
    let mut seen = vec![];
    let r = rule.trim();
    let (cond, act) = match r.strip_prefix("if") {
        Some(x) => {
            let x = x.trim_start().strip_prefix('(').ok_or("expected ( after if")?;
            let (c, a) = x.split_once(')').ok_or("missing )")?;
            let a = a.trim().strip_prefix('{').and_then(|a| a.trim_end().strip_suffix('}')).ok_or("expected { … } after the condition")?;
            (c.trim(), a)
        }
        None => ("", r),
    };
    let (mut to, mut len): (Option<(Net, bool)>, Option<(u8, u8)>) = (None, None);
    for c in cond.split("&&").map(str::trim).filter(|c| !c.is_empty()) {
        if let Some(x) = c.strip_prefix("bgp-communities ") {
            let v = x.trim().strip_prefix("includes ").ok_or(format!("{c}: netzy knows bgp-communities includes"))?;
            seen.extend(marks(v)?);
            continue;
        }
        let at = c.find(|x: char| x == ' ' || "=<>!".contains(x)).ok_or(format!("{c}: not understood"))?;
        let (what, rest) = c.split_at(at);
        let rest = rest.trim();
        let (op, v) = if let Some(v) = rest.strip_prefix("in ") { ("in", v) } else { let k = rest.find(|x: char| !"=<>!".contains(x)).unwrap_or(rest.len()); rest.split_at(k) };
        let v = v.trim();
        let n = v.parse::<u8>().ok().filter(|n| *n <= 32);
        match (what, op) {
            ("dst", "in" | "==") => to = Some((Net::parse(v).map(|n| Net::new(n.network(), n.len)).ok_or(format!("{v} is not a network"))?, op == "==")),
            ("dst-len", "in") => len = Some(v.split_once('-').and_then(|(a, b)| Some((a.trim().parse().ok()?, b.trim().parse().ok()?))).ok_or(format!("{v}: a range such as 8-24"))?),
            ("dst-len", "==") => len = Some(n.map(|n| (n, n)).ok_or("dst-len: 0 to 32")?),
            ("dst-len", ">") => len = Some((n.ok_or("dst-len: 0 to 32")? + 1, len.map(|l| l.1).unwrap_or(32))),
            ("dst-len", ">=") => len = Some((n.ok_or("dst-len: 0 to 32")?, len.map(|l| l.1).unwrap_or(32))),
            ("dst-len", "<") => len = Some((len.map(|l| l.0).unwrap_or(0), n.ok_or("dst-len: 0 to 32")?.saturating_sub(1))),
            ("dst-len", "<=") => len = Some((len.map(|l| l.0).unwrap_or(0), n.ok_or("dst-len: 0 to 32")?)),
            _ => return Err(format!("{c}: netzy looks at dst, dst-len and bgp-communities")),
        }
    }
    let net = match (to, len) {
        (None, None) => None,
        (Some((n, true)), _) => Some((n, None, None)),
        (Some((n, _)), l) => {
            let (a, b) = l.unwrap_or((n.len, 32));
            let (g, l) = lengths(n, a, b);
            Some((n, g, l))
        }
        (None, Some((a, b))) => {
            let n = Net::new(Ip::UNSPECIFIED, 0);
            let (g, l) = lengths(n, a, b);
            Some((n, g, l))
        }
    };
    let mut s = Step::default();
    let mut said = false;
    for a in act.split(';').map(str::trim).filter(|a| !a.is_empty()) {
        let w: Vec<&str> = a.split_whitespace().collect();
        let num = || w.get(2).and_then(|x| x.parse::<u32>().ok()).ok_or(format!("{a}: a number is missing"));
        match w[..] {
            ["accept"] => (s.permit, said) = (true, true),
            ["reject"] => said = true,
            ["set", "bgp-local-pref", _] => s.pref = Some(num()?),
            ["set", "bgp-med" | "bgp-out-med", _] => s.med = Some(num()?),
            ["set", "bgp-path-prepend", _] => s.prepend = vec![asn; num()?.min(16) as usize],
            ["set" | "append", "bgp-communities", ref l @ ..] if !l.is_empty() => (s.add, s.marks) = (w[0] == "append", marks(&l.join(","))?),
            ["set", "gw", x] => s.hop = Some(x.parse().map_err(|_| format!("{x} is not an address"))?),
            _ => return Err(format!("{a}: not understood; netzy knows accept, reject, set bgp-local-pref, bgp-med, bgp-path-prepend, bgp-communities and gw")),
        }
    }
    if !said {
        return Err("accept or reject is missing at the end".into());
    }
    Ok((net, seen, s))
}

/// Chains from their rules: (name of the chain, rule, comment).
pub(crate) fn ros_read(rules: &[(usize, String, String, String)], asn: u32, bad: &mut Vec<(usize, String)>) -> Policies {
    let mut out = Policies::default();
    let mut chains: Vec<&String> = rules.iter().map(|r| &r.1).collect();
    chains.sort();
    chains.dedup();
    for c in chains {
        let mine: Vec<_> = rules.iter().filter(|r| r.1 == *c).filter_map(|r| ros_rule(&r.2, asn).map_err(|w| bad.push((r.0, w))).ok().map(|x| (x, r.3.as_str()))).collect();
        if mine.iter().all(|(x, note)| note.starts_with("list ") && x.0.is_some() && x.1.is_empty() && x.2 == Step { permit: x.2.permit, ..Default::default() }) {
            let l = mine.iter().enumerate().map(|(k, (x, note))| { let n = x.0.unwrap(); Prefix { seq: numbered(&note[5..], k, 5), permit: x.2.permit, net: n.0, ge: n.1, le: n.2 } }).collect();
            out.lists.insert(c.clone(), sorted(l, |p: &mut Prefix| &mut p.seq, 5));
            continue;
        }
        let mut steps: Vec<(Step, Vec<(Net, Option<u8>, Option<u8>)>, &str, Vec<Vec<u32>>)> = vec![];
        for (k, ((n, c, s), note)) in mine.into_iter().enumerate() {
            if let Some(last) = steps.last_mut().filter(|l| note.starts_with("step ") && l.2 == note && (n.is_some() || !c.is_empty()) && Step { seq: 0, ..l.0.clone() } == s) {
                last.1.extend(n.filter(|n| !last.1.contains(n)));
                if !c.is_empty() && !last.3.contains(&c) {
                    last.3.push(c);
                }
                continue;
            }
            let seq = note.strip_prefix("step ").and_then(|x| x.split(' ').next()?.parse().ok()).unwrap_or((k as u32 + 1) * 10);
            steps.push((Step { seq, ..s }, n.into_iter().collect(), note, if c.is_empty() { vec![] } else { vec![c] }));
        }
        let mut done = vec![];
        for (mut s, nets, note, seen) in steps {
            let (note, called) = note.split_once(" community ").map_or((note, None), |x| (x.0, Some(x.1.to_string())));
            if !seen.is_empty() {
                let list: Vec<crate::extra::Marked> = seen.into_iter().map(|all| crate::extra::Marked { permit: true, all }).collect();
                let name = called.filter(|n| out.marks.get(n).is_none_or(|l| *l == list)).unwrap_or(format!("{c}-c{}", s.seq));
                out.marks.insert(name.clone(), list);
                s.comm = name;
            }
            if !nets.is_empty() {
                // The name of the list stands in the note, as long as the rules say the same.
                let named = note.strip_prefix("step ").and_then(|x| x.split_once(' ')).map(|x| x.1.to_string());
                let there = named.filter(|n| rules.iter().filter(|r| r.1 == *n).filter_map(|r| ros_rule(&r.2, asn).ok()?.0).eq(nets.iter().copied()));
                s.prefix = there.unwrap_or_else(|| {
                    let n = format!("{c}-{}", s.seq);
                    out.lists.insert(n.clone(), list_of(&nets));
                    n
                });
            }
            done.push(s);
        }
        out.maps.insert(c.clone(), sorted(done, |s: &mut Step| &mut s.seq, 10));
    }
    out
}

/// "3m", "1m30s", "90s", "90" in seconds.
pub(crate) fn seconds(s: &str) -> Option<u16> {
    let (mut sum, mut n) = (0u32, String::new());
    for c in s.chars() {
        match c {
            '0'..='9' => n.push(c),
            's' | 'm' | 'h' => {
                sum += n.parse::<u32>().ok()? * match c { 's' => 1, 'm' => 60, _ => 3600 };
                n.clear();
            }
            _ => return None,
        }
    }
    if !n.is_empty() {
        sum += n.parse::<u32>().ok()?;
    }
    u16::try_from(sum).ok().filter(|_| !s.is_empty())
}

// ---- another vendor ----

/// Makes of the rules what the vendor can say, and tells what is lost.
pub(crate) fn convert(n: &mut Device, notes: &mut Vec<String>) {
    let to = n.vendor;
    let lang = to.language();
    // Maps of address translation are no business of routes.
    let nat: Vec<String> = n.policies.iter().filter(|(k, l)| n.nat.iter().any(|r| r.map == **k) || l.iter().any(|s| !s.out.is_empty())).map(|x| x.0.clone()).collect();
    n.policies.retain(|k, _| !nat.contains(k));
    // An access list only looks at the address: the same as every length below it.
    let mut made: BTreeMap<String, Vec<Prefix>> = BTreeMap::new();
    for s in n.policies.values_mut().flatten().filter(|s| !s.list.is_empty()) {
        let l = std::mem::take(&mut s.list);
        let Some(a) = n.acls.get(&l) else { continue };
        let name = if n.prefixes.contains_key(&l) { format!("{l}-acl") } else { l.clone() };
        let rules = a.rules.iter().enumerate().map(|(k, r)| Prefix { seq: (k as u32 + 1) * 5, permit: r.permit, net: r.src, ge: None, le: (r.src.len < 32).then_some(32) }).collect();
        made.insert(name.clone(), rules);
        s.prefix = name;
    }
    if !made.is_empty() {
        notes.push(format!("Rules for routes: access lists became prefix lists: {}", made.keys().cloned().collect::<Vec<_>>().join(", ")));
        n.prefixes.extend(made);
    }
    let b_asn = n.bgp.as_ref().map(|b| b.asn).unwrap_or(0);
    let mut lost: Vec<String> = vec![];
    if to.written() {
        let weights = n.policies.values().flatten().any(|s| s.weight.is_some());
        n.policies.values_mut().flatten().for_each(|s| s.weight = None);
        if weights {
            notes.push(format!("Rules for routes: the weight was left out: {lang} has none"));
        }
        let lists: Vec<String> = n.prefixes.keys().cloned().collect();
        for s in n.policies.values_mut().flatten().filter(|s| !s.prefix.is_empty() && !lists.contains(&s.prefix)) {
            lost.push(std::mem::take(&mut s.prefix));
        }
    }
    if matches!(to, Vendor::Nokia | Vendor::Mikrotik) {
        for s in n.policies.values_mut().flatten().filter(|s| s.prepend.iter().any(|x| if to == Vendor::Mikrotik { *x != b_asn } else { *x != s.prepend[0] })) {
            s.prepend = vec![if to == Vendor::Mikrotik { b_asn } else { s.prepend[0] }; s.prepend.len()];
            notes.push(format!("Rules for routes: {lang} puts one number in front, several times: {}", words(&s.prepend)));
        }
    }
    if let Some(b) = n.bgp.as_mut().filter(|_| to.written()) {
        let mut both = false;
        for p in b.peers.values_mut() {
            for (m, l) in [(&mut p.map_in, &mut p.prefix_in), (&mut p.map_out, &mut p.prefix_out)] {
                if !m.is_empty() && !n.policies.contains_key(m) {
                    lost.push(std::mem::take(m));
                }
                if !l.is_empty() && !n.prefixes.contains_key(l) {
                    lost.push(std::mem::take(l));
                }
                if !m.is_empty() && !l.is_empty() {
                    l.clear();
                    both = true;
                }
            }
        }
        if both {
            notes.push(format!("BGP: a neighbour had a prefix list and a policy for the same direction: {lang} asks one after the other, so only the policy was kept"));
        }
    }
    lost.sort();
    lost.dedup();
    if !lost.is_empty() {
        notes.push(format!("Rules for routes: these names were left out, nothing stands behind them yet: {}", lost.join(", ")));
    }
    if to == Vendor::Nokia || to == Vendor::Mikrotik && n.policies.values().flatten().any(|s| n.prefixes.get(&s.prefix).is_some_and(|l| l.iter().any(|p| !p.permit))) {
        refuse(n, notes);
    }
}

/// Where a list only has what is allowed, a refusal becomes a step of its own.
fn refuse(n: &mut Device, notes: &mut Vec<String>) {
    let mixed: Vec<String> = n.prefixes.iter().filter(|x| x.1.iter().any(|p| !p.permit)).map(|x| x.0.clone()).collect();
    for name in mixed {
        let l = n.prefixes[&name].clone();
        let part = |p: &Prefix| format!("{name}-{}", p.seq);
        let direct = n.bgp.as_ref().is_some_and(|b| b.peers.values().any(|p| p.prefix_in == name || p.prefix_out == name));
        let mut split = false;
        if direct && n.vendor == Vendor::Nokia {
            let map = format!("map-{name}");
            n.policies.insert(map.clone(), l.iter().map(|p| Step { seq: p.seq, permit: p.permit, prefix: part(p), ..Default::default() }).collect());
            for p in n.bgp.as_mut().unwrap().peers.values_mut() {
                for (m, x) in [(&mut p.map_in, &mut p.prefix_in), (&mut p.map_out, &mut p.prefix_out)] {
                    if *x == name {
                        x.clear();
                        *m = map.clone();
                    }
                }
            }
            split = true;
        }
        let mut vague = false;
        for steps in n.policies.values_mut() {
            while let Some(k) = steps.iter().position(|s| s.prefix == name) {
                let s = steps.remove(k);
                // What the list refuses goes on to the next step. Only behind the last one that is a refusal.
                vague |= k < steps.len() && s.permit;
                let new = l.iter().filter(|p| s.permit || p.permit).map(|p| Step { permit: s.permit && p.permit, prefix: part(p), ..if p.permit { s.clone() } else { Step { seq: s.seq, ..Default::default() } } });
                steps.splice(k..k, new.collect::<Vec<_>>());
                steps.iter_mut().enumerate().for_each(|(k, s)| s.seq = (k as u32 + 1) * 10);
                split = true;
            }
        }
        if vague {
            notes.push(format!("Rules for routes: what {name} refuses is refused for good here, and not asked again by the steps behind it: check it"));
        }
        if split || n.vendor == Vendor::Nokia {
            for p in &l {
                n.prefixes.insert(part(p), vec![Prefix { permit: true, ..p.clone() }]);
            }
            let still = n.bgp.as_ref().is_some_and(|b| b.peers.values().any(|p| p.prefix_in == name || p.prefix_out == name));
            if !still {
                n.prefixes.remove(&name);
            }
            notes.push(format!("Rules for routes: the prefix list {name} refuses something; it became steps of a policy, one for each line"));
        }
    }
}

/// The neighbours as the written vendors have them: each one says all of it itself.
pub(crate) fn alone(b: &mut Bgp, to: Vendor, notes: &mut Vec<String>) {
    let quiet = b.quiet;
    let common = b.timers;
    for p in b.peers.values_mut() {
        *p = Peer { off: p.off || !p.active.unwrap_or(!quiet), active: None, group: None, soft: false, community: false, timers: p.timers.or(common), ..p.clone() };
        if let Some((k, h)) = p.timers {
            if to == Vendor::Juniper && k != h / 3 {
                notes.push(format!("BGP: Junos asks every third of the hold time: keepalive {} instead of {k}", h / 3));
                p.timers = Some((h / 3, h));
            }
        }
    }
    notes.dedup();
    b.quiet = false;
    b.timers = None;
    b.groups.clear();
}
