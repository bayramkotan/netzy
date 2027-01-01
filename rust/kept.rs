//! What a configuration says about the device itself: who may log in, the clock, monitoring. It changes nothing in the simulated
//! network, but it belongs to the configuration and is kept word by word.
use crate::ios::{ok, At, Reply, Session};
use crate::model::*;

pub type Kept = Vec<Vec<String>>;

pub const SAID: &str = "% netzy: kept in the configuration; it changes nothing in the simulation.";

/// First words of such lines. Those of a section are followed by lines of their own.
const CISCO: &[&str] = &[
    "enable secret", "enable password", "username", "service", "ntp", "snmp-server", "ip ssh", "ip domain-name", "ip domain name", "ip name-server", "ip http", "logging host", "logging trap", "logging source-interface", "logging on",
    "logging console", "clock timezone", "clock summer-time", "aaa", "tacacs-server", "tacacs", "radius-server", "login block-for", "alias", "archive", "security passwords", "management", "user",
];
const CISCO_PARTS: &[&str] = &["line con", "line vty", "line aux", "line console", "management ssh", "management telnet", "management api"];
const HUAWEI: &[&str] = &["stelnet", "ssh", "telnet server", "telnet ipv6", "ntp-service", "snmp-agent", "info-center", "super password", "clock timezone", "clock daylight-saving-time", "password-control", "ip http", "ip https", "http server", "http secure-server", "undo telnet", "set save-configuration", "domain"];
const HUAWEI_PARTS: &[&str] = &["aaa", "user-interface", "line vty", "line aux", "line class", "local-user", "domain", "role"];

pub const PARTS: [&str; 5] = ["config-line", "aaa", "ui", "luser", "config-mgmt"];

fn begins(line: &str, head: &str) -> bool {
    let mut w = line.split_whitespace();
    head.split(' ').all(|h| w.next() == Some(h))
}

/// Does the configuration keep this line, and do others belong to it?
fn kind(v: Vendor, line: &str) -> Option<bool> {
    let (one, many) = if v.family() == Vendor::Huawei { (HUAWEI, HUAWEI_PARTS) } else { (CISCO, CISCO_PARTS) };
    if many.iter().any(|h| begins(line, h)) {
        return Some(true);
    }
    one.iter().any(|h| begins(line, h)).then_some(false)
}

impl Lab {
    /// Takes a line nobody else knows, when it is one of these.
    pub(crate) fn keep(&mut self, d: usize, s: &mut Session, line: &str) -> Option<Reply> {
        if matches!(s.at, At::User | At::Priv) {
            return None;
        }
        let t = line.trim();
        let dev = &mut self.devices[d];
        if t.is_empty() || t.contains('?') {
            return None;
        }
        let word = if dev.vendor.family() == Vendor::Huawei { "undo " } else { "no " };
        let gone = t.strip_prefix(word);
        // Users stand inside aaa at Huawei, and alone at Comware.
        let inside = match s.at {
            At::Skip("aaa") => !begins(gone.unwrap_or(t), "user-interface") && !(kind(dev.vendor, t) == Some(false)),
            At::Skip(p) => PARTS.contains(&p) && kind(dev.vendor, gone.unwrap_or(t)).is_none(),
            _ => false,
        };
        if inside {
            let own = dev.kept.last_mut()?;
            // One thing is said once: the newer line takes the place of the older one.
            let first = |l: &str| l.split_whitespace().take(2).map(String::from).collect::<Vec<_>>();
            match gone {
                Some(g) => own.retain(|l| !l.starts_with(g)),
                None if own[1..].iter().any(|l| l == t) => {}
                None => {
                    if let Some(l) = own[1..].iter_mut().find(|l| first(l) == first(t) && !t.starts_with("local-user") && !t.starts_with("service-type")) { *l = t.into() } else { own.push(t.into()) }
                }
            }
            return Some(ok(SAID));
        }
        if let Some(g) = gone {
            kind(dev.vendor, g)?;
            let n = dev.kept.len();
            dev.kept.retain(|k| !k[0].starts_with(g));
            // "no service x" and the like are settings of their own.
            if dev.kept.len() == n {
                dev.kept.push(vec![t.into()]);
            }
            return Some(ok(SAID));
        }
        let many = kind(dev.vendor, t)?;
        if t.split_whitespace().count() < 2 && !matches!(t, "aaa" | "snmp-agent") {
            return None;
        }
        if begins(t, "crypto key") {
            return Some(ok(SAID));
        }
        // The same user, the same section: the old words make room, and a section is found again.
        let at = if many { dev.kept.iter().position(|k| k[0] == t) } else { None };
        let was = match at {
            Some(k) => dev.kept.remove(k),
            None => vec![t.into()],
        };
        if !many {
            let same = |k: &Vec<String>| k[0] == t || ["username", "enable secret", "enable password", "super password"].iter().any(|h| begins(t, h) && begins(&k[0], h) && (*h != "username" || k[0].split_whitespace().nth(1) == t.split_whitespace().nth(1)));
            dev.kept.retain(|k| !same(k));
            let not = format!("{word}{t}");
            dev.kept.retain(|k| k[0] != not);
        }
        dev.kept.push(was);
        if many {
            let word = t.split_whitespace().next().unwrap_or("");
            s.at = At::Skip(PARTS[["line", "aaa", "user-interface", "local-user"].iter().position(|w| *w == word).unwrap_or(4)]);
        } else {
            s.at = At::Config;
        }
        Some(ok(SAID))
    }
}

pub fn config(d: &Device) -> Vec<String> {
    if d.kept.is_empty() {
        return vec![];
    }
    let end = if d.vendor.family() == Vendor::Huawei { "#" } else { "!" };
    let mut t = vec![];
    for k in d.kept.iter().filter(|k| k.len() == 1 && kind(d.vendor, &k[0]) != Some(true)) {
        t.push(k[0].clone());
    }
    if !t.is_empty() {
        t.push(end.into());
    }
    for k in d.kept.iter().filter(|k| k.len() > 1 || kind(d.vendor, &k[0]) == Some(true)) {
        t.push(k[0].clone());
        t.extend(k[1..].iter().map(|l| format!(" {l}")));
        t.push(end.into());
    }
    t
}
