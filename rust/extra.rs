//! Communities of BGP: marks on a route that tell others what it is, or what to do with it. Lists of them, what a policy
//! sets and looks for, in the words of Cisco, Arista, Ruijie, Dell, Huawei, H3C/HPE and Juniper.
use crate::igp::Words;
use crate::model::*;
use crate::rules::Step;
use std::collections::BTreeMap;

/// One line of a list: it fits when all of its communities stand at the route.
#[derive(Clone, PartialEq, Debug)]
pub struct Marked {
    pub permit: bool,
    pub all: Vec<u32>,
}

/// Not to another AS, to nobody, and not out of the own confederation.
pub const NO_EXPORT: u32 = 0xFFFF_FF01;
pub const NO_ADVERTISE: u32 = 0xFFFF_FF02;
pub const LOCAL_AS: u32 = 0xFFFF_FF03;

pub fn read(w: &str) -> Option<u32> {
    match w.to_lowercase().as_str() {
        "no-export" => return Some(NO_EXPORT),
        "no-advertise" => return Some(NO_ADVERTISE),
        "local-as" | "no-export-subconfed" => return Some(LOCAL_AS),
        _ => {}
    }
    match w.split_once(':') {
        Some((a, b)) => Some((a.parse::<u16>().ok()? as u32) << 16 | b.parse::<u16>().ok()? as u32),
        None => w.parse().ok(),
    }
}

pub fn text(v: Vendor, c: u32) -> String {
    match c {
        NO_EXPORT => "no-export".into(),
        NO_ADVERTISE => "no-advertise".into(),
        LOCAL_AS if matches!(v, Vendor::Cisco | Vendor::Arista | Vendor::Ruijie | Vendor::Dell) => "local-AS".into(),
        LOCAL_AS => "no-export-subconfed".into(),
        _ => format!("{}:{}", c >> 16, c & 0xFFFF),
    }
}

pub fn texts(v: Vendor, l: &[u32]) -> String {
    l.iter().map(|c| text(v, *c)).collect::<Vec<_>>().join(" ")
}

impl Device {
    /// Does a list find what it looks for? One that does not exist finds nothing.
    pub fn marked(&self, name: &str, has: &[u32]) -> bool {
        self.communities.get(name).is_some_and(|l| l.iter().find(|m| m.all.iter().all(|c| has.contains(c))).is_some_and(|m| m.permit))
    }
    pub fn uses_marks(&self) -> bool {
        !self.communities.is_empty() || self.policies.values().flatten().any(|s| !s.marks.is_empty() || !s.comm.is_empty())
    }
}

pub(crate) fn words(w: &mut Words, v: Vendor) {
    crate::fence::words(w, v);
    match v {
        Vendor::Aruba => {
            let list = "ip community-list standard WORD";
            for (act, id) in [("permit", "ru-cl"), ("deny", "ru-cl-d")] {
                w.see("C", &format!("{list} {act} LINE"), id);
                w.see("C", &format!("{list} seq <1-4294967295> {act} LINE"), &format!("{id}-s"));
                w.see("C", &format!("no {list} {act} LINE"), "ru-no-cl-l");
                w.see("C", &format!("no {list} seq <1-4294967295> {act} LINE"), "ru-no-cl-s");
            }
            w.see("C", &format!("no {list}"), "ru-no-cl");
            w.see("C", &format!("no {list} seq <1-4294967295>"), "ru-no-cl-s");
            w.see("M", "match community-list WORD", "ru-seen");
            w.see("M", "no match community-list", "ru-no-seen");
            w.see("M", "no match community-list WORD", "ru-no-seen");
            w.see("M", "set community LINE", "ru-marks");
            w.see("M", "no set community", "ru-no-marks");
            w.see("M", "no set community LINE", "ru-no-marks");
            for which in ["", " both", " standard", " extended"] {
                w.see("B", &format!("neighbor A.B.C.D send-community{which}"), "bg-comm");
                w.see("B", &format!("no neighbor A.B.C.D send-community{which}"), "bg-no-comm");
            }
            w.see("UP", "show ip community-list", "rs-marks");
            w.see("UP", "show ip community-list WORD", "rs-marks");
            w.see("UP", "show logging", "sh-log");
        }
        Vendor::Zte => {
            for (act, id) in [("permit", "ru-cl"), ("deny", "ru-cl-d")] {
                w.see("C", &format!("ip community-list <1-99> {act} LINE"), id);
                w.see("C", &format!("no ip community-list <1-99> {act} LINE"), "ru-no-cl-l");
            }
            w.see("C", "no ip community-list <1-99>", "ru-no-cl");
            w.see("M", "match community-list <1-99>", "ru-seen");
            w.see("M", "no match community-list", "ru-no-seen");
            w.see("M", "no match community-list <1-99>", "ru-no-seen");
            w.see("M", "set community LINE", "ru-marks");
            w.see("M", "no set community", "ru-no-marks");
            w.see("M", "no set community LINE", "ru-no-marks");
            w.see("B", "neighbor A.B.C.D send-community", "bg-comm");
            w.see("B", "no neighbor A.B.C.D send-community", "bg-no-comm");
            w.see("UP", "show ip community-list", "rs-marks");
            w.see("UP", "show ip community-list <1-99>", "rs-marks");
        }
        Vendor::Huawei | Vendor::Comware => {
            let hp = v == Vendor::Comware;
            let list = if hp { "ip community-list" } else { "ip community-filter" };
            for name in ["basic WORD", "<1-99>"] {
                w.see("S", &format!("{list} {name} permit LINE"), "ru-cl");
                w.see("S", &format!("{list} {name} deny LINE"), "ru-cl-d");
                w.see("S", &format!("undo {list} {name}"), "ru-no-cl");
                w.see("S", &format!("undo {list} {name} permit LINE"), "ru-no-cl-l");
                w.see("S", &format!("undo {list} {name} deny LINE"), "ru-no-cl-l");
            }
            if hp {
                w.see("M", "if-match community name WORD", "ru-seen");
                w.see("M", "if-match community <1-99>", "ru-seen");
                w.see("M", "undo if-match community", "ru-no-seen");
            } else {
                w.see("M", "if-match community-filter WORD", "ru-seen");
                w.see("M", "undo if-match community-filter", "ru-no-seen");
                w.see("M", "undo if-match community-filter WORD", "ru-no-seen");
            }
            w.see("M", "apply community LINE", "ru-marks");
            w.see("M", "undo apply community", "ru-no-marks");
            w.see("USIVRALDBXKTYZWM689", &format!("display {list}"), "rs-marks");
            w.see("USIVRALDBXKTYZWM689", &format!("display {list} WORD"), "rs-marks");
        }
        Vendor::Cisco | Vendor::Arista | Vendor::Ruijie | Vendor::Dell => {
            let mut names = vec!["standard WORD"];
            if v != Vendor::Dell {
                names.push(if v == Vendor::Arista { "WORD" } else { "<1-99>" });
            }
            for name in names {
                w.see("C", &format!("ip community-list {name} permit LINE"), "ru-cl");
                w.see("C", &format!("ip community-list {name} deny LINE"), "ru-cl-d");
                w.see("C", &format!("no ip community-list {name}"), "ru-no-cl");
                w.see("C", &format!("no ip community-list {name} permit LINE"), "ru-no-cl-l");
                w.see("C", &format!("no ip community-list {name} deny LINE"), "ru-no-cl-l");
            }
            if matches!(v, Vendor::Cisco | Vendor::Ruijie) {
                w.see("C", "ip bgp-community new-format", "nothing");
                w.see("C", "no ip bgp-community new-format", "nothing");
            }
            w.see("M", "match community WORD", "ru-seen");
            w.see("M", "no match community", "ru-no-seen");
            w.see("M", "no match community WORD", "ru-no-seen");
            w.see("M", "set community LINE", "ru-marks");
            w.see("M", "no set community", "ru-no-marks");
            w.see("M", "no set community LINE", "ru-no-marks");
            w.see("UP", "show ip community-list", "rs-marks");
            w.see("UP", "show ip community-list WORD", "rs-marks");
        }
        _ => {}
    }
}

/// The lists as the device writes them.
pub(crate) fn lists(d: &Device) -> Vec<String> {
    let v = d.vendor;
    let mut t = vec![];
    for (name, l) in &d.communities {
        let number = name.parse::<u32>().is_ok();
        let head = match v {
            Vendor::Huawei if number => format!("ip community-filter {name}"),
            Vendor::Huawei => format!("ip community-filter basic {name}"),
            Vendor::Comware if number => format!("ip community-list {name}"),
            Vendor::Comware => format!("ip community-list basic {name}"),
            Vendor::Arista => format!("ip community-list {name}"),
            _ if number && v != Vendor::Dell => format!("ip community-list {name}"),
            _ => format!("ip community-list standard {name}"),
        };
        if v == Vendor::Aruba {
            t.extend(l.iter().enumerate().map(|(k, m)| format!("ip community-list standard {name} seq {} {} {}", (k + 1) * 10, if m.permit { "permit" } else { "deny" }, texts(v, &m.all))));
            continue;
        }
        t.extend(l.iter().map(|m| format!("{head} {} {}", if m.permit { "permit" } else { "deny" }, texts(v, &m.all))));
    }
    if !t.is_empty() && v != Vendor::Aruba {
        t.push(if v.family() == Vendor::Huawei { "#" } else { "!" }.into());
    }
    t
}

/// The lines of one step.
pub(crate) fn step(v: Vendor, s: &Step) -> Vec<String> {
    let mut t = vec![];
    if !s.comm.is_empty() {
        t.push(match v {
            Vendor::Huawei => format!("if-match community-filter {}", s.comm),
            Vendor::Comware if s.comm.parse::<u32>().is_ok() => format!("if-match community {}", s.comm),
            Vendor::Comware => format!("if-match community name {}", s.comm),
            Vendor::Aruba | Vendor::Zte => format!("match community-list {}", s.comm),
            _ => format!("match community {}", s.comm),
        });
    }
    if !s.marks.is_empty() {
        t.push(format!("{} community {}{}", if v.family() == Vendor::Huawei { "apply" } else { "set" }, texts(v, &s.marks), if s.add { " additive" } else { "" }));
    }
    t
}

// ---- Junos: every community has a name there ----

pub(crate) fn junos_name(l: &[u32]) -> String {
    l.iter().map(|c| format!("c-{}", text(Vendor::Juniper, *c).replace(':', "-"))).collect::<Vec<_>>().join("-")
}

/// What a list looks for, as sets of SR Linux: one of several single marks, or all marks of one line. None: that is no set.
pub(crate) fn srl_set(l: &[Marked]) -> Option<(&'static str, Vec<u32>)> {
    match l {
        [m] if m.permit => Some((if m.all.len() > 1 { "all" } else { "any" }, m.all.clone())),
        _ if !l.is_empty() && l.iter().all(|m| m.permit && m.all.len() == 1) => Some(("any", l.iter().map(|m| m.all[0]).collect())),
        _ => None,
    }
}

pub(crate) fn srl_defs(d: &Device) -> Vec<String> {
    let mut out: BTreeMap<String, (&str, Vec<u32>)> = BTreeMap::new();
    for (name, l) in &d.communities {
        out.extend(srl_set(l).map(|x| (name.clone(), x)));
    }
    for s in d.policies.values().flatten().filter(|s| !s.marks.is_empty()) {
        out.entry(junos_name(&s.marks)).or_insert(("all", s.marks.clone()));
    }
    let p = "set / routing-policy community-set";
    out.into_iter()
        .flat_map(|(n, (how, l))| {
            let mut t = if l.len() > 1 && how == "any" { vec![format!("{p} {n} match-set-options any")] } else { vec![] };
            t.extend(l.iter().map(|c| format!("{p} {n} member {}", text(Vendor::Nokia, *c))));
            t
        })
        .collect()
}

/// Names of the lines of a list: the first one has the name of the list.
pub(crate) fn junos_lines<'a>(name: &str, l: &'a [Marked]) -> Vec<(String, &'a Marked)> {
    l.iter().filter(|m| m.permit).enumerate().map(|(k, m)| (if k == 0 { name.to_string() } else { format!("{name}-{}", k + 1) }, m)).collect()
}

pub(crate) fn junos_defs(d: &Device) -> Vec<String> {
    let mut out: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (name, l) in &d.communities {
        out.extend(junos_lines(name, l).into_iter().map(|(n, m)| (n, m.all.clone())));
    }
    for s in d.policies.values().flatten().filter(|s| !s.marks.is_empty()) {
        out.entry(junos_name(&s.marks)).or_insert(s.marks.clone());
    }
    out.into_iter().flat_map(|(n, l)| l.into_iter().map(move |c| format!("set policy-options community {n} members {}", text(Vendor::Juniper, c)))).collect()
}
