//! The one place that knows which command language belongs to which vendor.
use crate::ios::{self, At, Reply, Session};
use crate::model::*;
use crate::{export, host, ros, show, tree, vrp};

/// Gives a device whose text is its configuration a new text, and works everything out from it.
pub(crate) fn settle(d: &mut Device, text: Vec<String>) {
    let text = tidy_as(d.vendor, d.kind, text);
    let (mut n, _) = match d.vendor {
        Vendor::Mikrotik => ros::settle(d, &text),
        Vendor::Fortinet => (crate::forti::settle(d, &text).0, vec![]),
        _ => tree::settle(d, &text),
    };
    let same = n.ifaces.iter().map(|f| (&f.name, &f.ips)).eq(d.ifaces.iter().map(|f| (&f.name, &f.ips)));
    if !same {
        // What was learned points at interfaces by their position.
        n.forget();
    }
    n.sync_lags();
    n.leases.retain(|_, l| n.pools.contains_key(&l.1));
    n.text = text;
    if matches!(n.vendor, Vendor::Mikrotik | Vendor::Fortinet) {
        // Every change is kept, nothing has to be saved.
        n.startup = Some(n.text.clone());
    }
    *d = n;
}

pub(crate) fn tidy_as(v: Vendor, kind: Kind, text: Vec<String>) -> Vec<String> {
    match v {
        Vendor::Mikrotik => ros::tidy(&text),
        Vendor::Fortinet => crate::forti::tidy(&text),
        _ => tree::tidy(v, kind, &text),
    }
}

/// Statements in the form the device keeps them.
pub(crate) fn tidy(v: Vendor, text: Vec<String>) -> Vec<String> {
    tidy_as(v, Kind::L3Switch, text)
}

pub fn prompt(d: &Device, s: &Session) -> String {
    match (d.kind, d.vendor) {
        (Kind::Host, _) => format!("{}> ", d.name),
        (_, Vendor::Mikrotik) => ros::prompt(d, s),
        (_, Vendor::Fortinet) => crate::forti::prompt(d, s),
        (_, v) if v.written() => tree::prompt(d, s),
        (_, v) if v.family() == Vendor::Cisco => ios::prompt(d, s),
        _ => vrp::prompt(d, s),
    }
}

/// The configuration as text. See `show::config` for `compact`.
pub fn config(d: &Device, compact: bool) -> Vec<String> {
    match (d.kind, d.vendor) {
        (Kind::Host, _) => host::host_config(d),
        (_, v) if v.written() => d.text.clone(),
        (_, Vendor::Aruba) => {
            let mut t = export::write(d, compact).0;
            let at = t.iter().position(|l| l.starts_with("hostname ")).map_or(0, |k| k + 1);
            t.splice(at..at, crate::kept::config(d).into_iter().filter(|l| l != "!"));
            t
        }
        (_, v) if v.family() == Vendor::Cisco => show::config(d, compact),
        _ => vrp::config(d, compact),
    }
}

/// The command that leaves configuration mode, when the session is in it. Ctrl-Z sends it.
pub fn leave(d: &Device, s: &Session) -> Option<&'static str> {
    if d.kind == Kind::Host || matches!(d.vendor, Vendor::Mikrotik | Vendor::Fortinet) || matches!(s.at, At::User | At::Priv) {
        return None;
    }
    if d.vendor.written() {
        return Some(if d.vendor == Vendor::Juniper { "exit configuration-mode" } else { "enter running" });
    }
    Some(if d.vendor.family() == Vendor::Cisco { "end" } else { "return" })
}

/// Messages a device writes to its console when an interface changes.
pub fn link_log(v: Vendor, name: &str, old: &str, now: &str) -> Vec<String> {
    let mut log = vec![];
    if v.written() || v == Vendor::Aruba || v.is_kin() {
        return log;
    }
    let flips = (now == "up") != (old == "up");
    match v.family() {
        Vendor::Cisco => {
            if now == "administratively down" {
                log.push(format!("%LINK-5-CHANGED: Interface {name}, changed state to administratively down"));
            } else if flips {
                log.push(format!("%LINK-3-UPDOWN: Interface {name}, changed state to {now}"));
            }
            if flips {
                log.push(format!("%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {}", if now == "up" { "up" } else { "down" }));
            }
        }
        _ => {
            if flips {
                let s = if now == "up" { "UP" } else { "DOWN" };
                log.push(format!("%%01PHY/1/PHY(l)[0]:    {name}: change status to {}", s.to_lowercase()));
                log.push(format!("%%01IFNET/4/LINK_STATE(l)[1]:The line protocol IP on the interface {name} has entered the {s} state."));
            }
        }
    }
    log
}

impl Lab {
    pub fn dev_exec(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        let mut r = self.dev_line(d, s, line);
        // The bundle decides for its members.
        if self.devices[d].ifaces.iter().any(|f| f.bundle.is_some()) && self.devices[d].sync_lags() {
            if let (crate::ios::At::If(n), None, true) = (&s.at, r.error, r.out.is_empty()) {
                let dev = &self.devices[d];
                if let Some(l) = n.iter().filter_map(|n| dev.iface(n)).find_map(|i| (dev.ifaces[i].kind == PortKind::Physical).then(|| dev.lag(dev.ifaces[i].bundle?.0))?) {
                    r.out = format!("{} decides for its members: say it there", dev.ifaces[l].name);
                }
            }
        }
        r
    }

    fn dev_line(&mut self, d: usize, s: &mut Session, line: &str) -> Reply {
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => self.host_exec(d, line),
            (_, Vendor::Mikrotik) => self.ros_exec(d, s, line),
            (_, Vendor::Fortinet) => self.forti_exec(d, s, line),
            (_, v) if v.written() => self.tree_exec(d, s, line),
            (_, v) if v.family() == Vendor::Cisco => self.ios_exec(d, s, line),
            _ => self.vrp_exec(d, s, line),
        }
    }

    pub fn dev_help(&self, d: usize, s: &Session, line: &str) -> String {
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => host::help(),
            (_, Vendor::Mikrotik) => self.ros_help(d, s, line),
            (_, Vendor::Fortinet) => self.forti_help(d, s, line),
            (_, v) if v.written() => self.tree_help(d, s, line),
            (_, v) if v.family() == Vendor::Cisco => self.ios_help(d, s, line),
            _ => self.vrp_help(d, s, line),
        }
    }

    pub fn dev_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => None,
            (_, Vendor::Mikrotik) => self.ros_complete(d, s, line),
            (_, Vendor::Fortinet) => self.forti_complete(d, s, line),
            (_, v) if v.written() => self.tree_complete(d, s, line),
            (_, v) if v.family() == Vendor::Cisco => self.ios_complete(d, s, line),
            _ => self.vrp_complete(d, s, line),
        }
    }

    /// Restart from the startup configuration.
    pub fn reload(&mut self, d: usize) {
        let start = self.devices[d].startup.clone();
        self.devices[d].factory();
        self.devices[d].booted = self.now;
        if let Some(lines) = start {
            self.load_config(d, &lines.join("\n"), true);
        }
    }

    /// Applies configuration text. `boot`: start empty, and an interface that is mentioned
    /// without `shutdown` comes up, as when a device starts. Returns the lines that did not work.
    pub fn load_config(&mut self, d: usize, text: &str, boot: bool) -> Vec<(usize, String, &'static str, String)> {
        if self.devices[d].vendor == Vendor::Fortinet {
            return self.forti_load(d, text, boot);
        }
        if self.devices[d].vendor.written() && self.devices[d].kind != Kind::Host {
            if !boot {
                let v = self.devices[d].vendor;
                let have = self.devices[d].text.join("\n");
                // Blocks have no lines to compare; they are taken as they are.
                if v == Vendor::Mikrotik || !text.lines().any(|l| l.trim_end().ends_with('{')) {
                    let fitted = crate::console::fit(v, &have, text);
                    let line = |l: &str| text.lines().position(|x| !l.is_empty() && x.trim() == l).map(|n| n + 1).unwrap_or(0);
                    let bad = if v == Vendor::Mikrotik { self.ros_load(d, &fitted.join("\n"), false) } else { self.tree_load(d, &fitted.join("\n"), false) };
                    return bad.into_iter().map(|b| (line(&b.1).max(1), b.1, b.2, b.3)).collect();
                }
            }
            return if self.devices[d].vendor == Vendor::Mikrotik { self.ros_load(d, text, boot) } else { self.tree_load(d, text, boot) };
        }
        let (host, vendor) = (self.devices[d].kind == Kind::Host, self.devices[d].vendor.family());
        if boot {
            self.devices[d].factory();
            if !host {
                for l in text.lines() {
                    let name = l.trim_start().strip_prefix("interface ").and_then(|n| self.devices[d].iface_name(n.trim()));
                    if let Some(i) = name.and_then(|n| self.devices[d].iface(&n)) {
                        self.devices[d].ifaces[i].shutdown = false;
                    }
                }
            }
        }
        let mut s = Session::config();
        let mut bad = vec![];
        // The relatives of Cisco have sections inside sections: a line further out leaves those inside.
        let nested = !host && (self.devices[d].vendor.is_kin() && text.lines().any(|l| l.starts_with(' ')) || self.devices[d].vendor == Vendor::Arista && text.lines().any(|l| l.starts_with("ip security")));
        let mut depth: Vec<usize> = vec![];
        for (n, l) in text.lines().enumerate() {
            let t = l.trim();
            let deep = l.len() - l.trim_start().len();
            // What stands around a configuration that was copied from a terminal.
            let frame = t.is_empty()
                || match vendor {
                    _ if host => false,
                    Vendor::Cisco => {
                        t.starts_with("Building configuration")
                            || t.starts_with("Current configuration")
                            || t.starts_with("version ") && !matches!(t, "version 1" | "version 2")
                            || matches!(t, "end" | "configure terminal" | "conf t") || matches!(t, "enable" | "en") && !l.starts_with(' ')
                    }
                    _ => t.starts_with("version ") && !matches!(t, "version 1" | "version 2") || t.starts_with(['!', '<']) || t.starts_with("[V") || matches!(t, "return" | "system-view" | "sys"),
                };
            if s.banner.is_none() && frame {
                continue;
            }
            // Indentation is what ends a section in a saved configuration.
            let top = !l.starts_with(' ') && t != "EOF";
            if s.banner.is_none() && top && (matches!(s.at, At::Skip(_)) || vendor == Vendor::Huawei && t == "#") {
                s.at = At::Config;
            }
            while nested && s.banner.is_none() && depth.last().is_some_and(|x| *x >= deep) {
                depth.pop();
                self.dev_exec(d, &mut s, "exit");
            }
            let before = s.at.clone();
            let r = self.dev_exec(d, &mut s, l);
            if s.at != before || deep == 0 && s.at != At::Config {
                if t == "exit" {
                    depth.pop();
                } else {
                    depth.push(deep);
                }
            }
            // The lines under an interface this device lacks must not land in the one before it.
            if r.error.is_some() && top && s.at == before && t.to_lowercase().starts_with("int") {
                s.at = At::Skip("config");
            }
            if let Some(e) = r.error {
                let msg = r.out.lines().map(str::trim).find(|x| !x.is_empty() && *x != "^").unwrap_or("").to_string();
                bad.push((n + 1, t.to_string(), e, msg));
            }
        }
        bad
    }
}
