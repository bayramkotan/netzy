//! The one place that knows which command language belongs to which vendor.
use crate::ios::{self, At, Reply, Session};
use crate::model::*;
use crate::{host, show, vrp};

pub fn prompt(d: &Device, s: &Session) -> String {
    match (d.kind, d.vendor) {
        (Kind::Host, _) => format!("{}> ", d.name),
        (_, v) if v.family() == Vendor::Cisco => ios::prompt(d, s),
        _ => vrp::prompt(d, s),
    }
}

/// The configuration as text. See `show::config` for `compact`.
pub fn config(d: &Device, compact: bool) -> Vec<String> {
    match (d.kind, d.vendor) {
        (Kind::Host, _) => host::host_config(d),
        (_, v) if v.family() == Vendor::Cisco => show::config(d, compact),
        _ => vrp::config(d, compact),
    }
}

/// The command that leaves configuration mode, when the session is in it. Ctrl-Z sends it.
pub fn leave(d: &Device, s: &Session) -> Option<&'static str> {
    if d.kind == Kind::Host || matches!(s.at, At::User | At::Priv) {
        return None;
    }
    Some(if d.vendor.family() == Vendor::Cisco { "end" } else { "return" })
}

/// Messages a device writes to its console when an interface changes.
pub fn link_log(v: Vendor, name: &str, old: &str, now: &str) -> Vec<String> {
    let mut log = vec![];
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
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => self.host_exec(d, line),
            (_, v) if v.family() == Vendor::Cisco => self.ios_exec(d, s, line),
            _ => self.vrp_exec(d, s, line),
        }
    }

    pub fn dev_help(&self, d: usize, s: &Session, line: &str) -> String {
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => host::help(),
            (_, v) if v.family() == Vendor::Cisco => self.ios_help(d, s, line),
            _ => self.vrp_help(d, s, line),
        }
    }

    pub fn dev_complete(&self, d: usize, s: &Session, line: &str) -> Option<String> {
        match (self.devices[d].kind, self.devices[d].vendor) {
            (Kind::Host, _) => None,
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
        let (host, vendor) = (self.devices[d].kind == Kind::Host, self.devices[d].vendor.family());
        if boot {
            self.devices[d].factory();
            if !host {
                for l in text.lines() {
                    let name = l.strip_prefix("interface ").and_then(|n| self.devices[d].iface_name(n.trim()));
                    if let Some(i) = name.and_then(|n| self.devices[d].iface(&n)) {
                        self.devices[d].ifaces[i].shutdown = false;
                    }
                }
            }
        }
        let mut s = Session::config();
        let mut bad = vec![];
        for (n, l) in text.lines().enumerate() {
            let t = l.trim();
            // What stands around a configuration that was copied from a terminal.
            let frame = t.is_empty()
                || match vendor {
                    _ if host => false,
                    Vendor::Cisco => {
                        t.starts_with("Building configuration")
                            || t.starts_with("Current configuration")
                            || t.starts_with("version ")
                            || matches!(t, "end" | "configure terminal" | "conf t" | "enable" | "en")
                    }
                    _ => t.starts_with("version ") || t.starts_with(['!', '<']) || t.starts_with("[V") || matches!(t, "return" | "system-view" | "sys"),
                };
            if s.banner.is_none() && frame {
                continue;
            }
            // Indentation is what ends a section in a saved configuration.
            let top = !l.starts_with(' ') && t != "EOF";
            if s.banner.is_none() && top && (matches!(s.at, At::Skip(_)) || vendor == Vendor::Huawei && t == "#") {
                s.at = At::Config;
            }
            let before = s.at.clone();
            let r = self.dev_exec(d, &mut s, l);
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
