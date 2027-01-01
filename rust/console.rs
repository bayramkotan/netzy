//! Talks to a real device over its console: looks who is there, keeps a backup, loads a configuration, compares afterwards.
//! Knows nothing about cables; a [`Wire`] carries the characters.
use crate::model::{Kind, Vendor};
use std::time::{Duration, Instant};

pub trait Wire: Send {
    fn send(&mut self, bytes: &[u8]) -> Result<(), String>;
    /// What has arrived; waits a moment when there is nothing.
    fn take(&mut self) -> Result<Vec<u8>, String>;
}

/// What the device wants to know before it lets anybody in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    User,
    Password,
    /// The password for the privileged mode.
    Enable,
}

pub struct Talk<'a> {
    wire: &'a mut dyn Wire,
    /// Everything that comes from the device, as it comes.
    seen: &'a mut dyn FnMut(&[u8]),
    ask: &'a mut dyn FnMut(Ask) -> Option<String>,
    to: Vendor,
    prompt: String,
    /// How long the line has to be silent before an answer counts as complete.
    pub quiet: Duration,
    pub patience: Duration,
}

#[derive(Debug, Default)]
pub struct Loaded {
    pub sent: usize,
    /// The command and what the device said to it.
    pub refused: Vec<(String, String)>,
    /// Junos and SR Linux: nothing was applied because something was refused.
    pub dropped: bool,
    /// The device goes back by itself after this many minutes unless the change is confirmed.
    pub back_in: Option<u32>,
}

struct Speech {
    all: &'static str,
    page: &'static str,
    enter: &'static str,
    leave: &'static str,
}

fn speech(t: Vendor) -> Speech {
    let s = |page, all, enter, leave| Speech { all, page, enter, leave };
    match t {
        Vendor::Cisco => s("terminal length 0", "show running-config", "configure terminal", "end"),
        Vendor::Arista => s("terminal length 0", "show running-config", "configure terminal", "end"),
        Vendor::Ruijie | Vendor::Zte => s("terminal length 0", "show running-config", "configure terminal", "end"),
        Vendor::Dell => s("terminal length 0", "show running-configuration", "configure terminal", "end"),
        Vendor::Huawei => s("screen-length 0 temporary", "display current-configuration", "system-view", "return"),
        Vendor::Comware => s("screen-length disable", "display current-configuration", "system-view", "return"),
        Vendor::Aruba => s("no page", "show running-config", "configure terminal", "end"),
        Vendor::Mikrotik => s("", "/export", "", ""),
        Vendor::Fortinet => s("", "show", "", ""),
        Vendor::Juniper => s("set cli screen-length 0", "show configuration | display set | no-more", "configure", "exit"),
        Vendor::Nokia => s("environment cli-engine type basic", "info flat from running", "enter candidate", "quit"),
    }
}

/// Minutes until a change that nobody confirms is taken back.
const BACK: u32 = 10;

/// The text as it stands on a screen: no colours, no carriage returns, erased characters gone.
pub fn plain(bytes: &[u8]) -> String {
    let t = String::from_utf8_lossy(bytes);
    let mut out: Vec<char> = vec![];
    let mut c = t.chars().peekable();
    // Where the cursor stands in the last line.
    let mut at = 0usize;
    while let Some(x) = c.next() {
        let start = out.iter().rposition(|c| *c == '\n').map_or(0, |i| i + 1);
        match x {
            '\x1b' => match c.next() {
                Some('[') => {
                    let mut n = String::new();
                    let mut end = ' ';
                    for y in c.by_ref() {
                        if ('@'..='~').contains(&y) {
                            end = y;
                            break;
                        }
                        n.push(y);
                    }
                    match end {
                        // Pagers go back and wipe their line.
                        'D' => at = at.saturating_sub(n.parse().unwrap_or(1)),
                        'K' => out.truncate(if n == "2" { start } else { (start + at).min(out.len()) }),
                        _ => {}
                    }
                }
                Some(']') => {
                    for y in c.by_ref() {
                        if y == '\x07' || y == '\\' {
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\r' => at = 0,
            '\x08' => at = at.saturating_sub(1),
            '\n' => {
                out.push('\n');
                at = 0;
            }
            x if x < ' ' && x != '\t' => {}
            x => {
                if start + at < out.len() {
                    out[start + at] = x;
                } else {
                    out.push(x);
                }
                at += 1;
            }
        }
    }
    let t: String = out.into_iter().collect();
    t.lines().map(str::trim_end).collect::<Vec<_>>().join("\n") + if t.ends_with('\n') { "\n" } else { "" }
}

fn last(t: &str) -> &str {
    if t.ends_with('\n') { "" } else { t.lines().last().unwrap_or("").trim() }
}

fn is_prompt(l: &str) -> bool {
    let l = l.trim_end();
    l.len() > 1 && l.len() < 120 && !l.contains(": ") && match l.chars().last() {
        Some(']') => l.starts_with('['),
        Some('>') => l.starts_with(['<', '[']) || !l.contains(char::is_whitespace),
        // Ruijie and its kin write the port with a space: SW1(config-if-GigabitEthernet 0/1)#
        // FortiOS: FGT1 (port1) #
        Some('#') if l.ends_with(") #") && l.split_once(" (").is_some_and(|x| !x.0.contains(char::is_whitespace)) => true,
        Some('#') => !l.starts_with('#') && !l.split_once('(').filter(|x| x.1.ends_with(")#")).map_or(l.trim_end_matches('#').trim_end(), |x| x.0).contains(char::is_whitespace) || l.starts_with('['),
        Some('%' | '$') => !l.contains(char::is_whitespace),
        _ => false,
    }
}

/// The name of a device out of its prompt: `admin@R1>`, `[~SW1]`, `SW1#`, `[admin@MT] >`, `A:srl#`.
pub fn name_of(prompt: &str) -> String {
    let p = prompt.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let p = p.rsplit(['@', ':']).next().unwrap_or(p);
    let n: String = p.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    if n.is_empty() { "device".into() } else { n }
}

fn is_more(l: &str) -> bool {
    let l = l.to_lowercase();
    l.contains("more") && (l.contains("--") || l.contains("press")) || l.contains("-- [q quit")
}

/// The first line of an answer in which the device complains.
fn complaint(t: &str) -> Option<String> {
    t.lines().map(str::trim).find(|l| {
        let s = l.to_lowercase();
        (l.starts_with("% ") || l.starts_with('%') && l.len() > 3 && !l.contains("%%"))
            && !s.starts_with("%warning")
            && !["portfast", "%sys-", "%link", "%lineproto"].iter().any(|w| s.contains(w))
            && !(l.starts_with('%') && l.contains('-') && l.contains(": "))
            || ["error:", "command parse error", "value parse error", "command fail. return code", "ambiguous command", "syntax error", "invalid input", "invalid parameter", "unknown command", "bad command name", "expected ", "failure:", "input does not match", "no such item", "unrecognized command", "incomplete command", "wrong parameter", "too many parameters", "ambiguous command", "parsing error"].iter().any(|w| s.starts_with(w))
    }).map(String::from)
}

impl<'a> Talk<'a> {
    pub fn new(wire: &'a mut dyn Wire, to: Vendor, seen: &'a mut dyn FnMut(&[u8]), ask: &'a mut dyn FnMut(Ask) -> Option<String>) -> Self {
        Talk { wire, seen, ask, to, prompt: String::new(), quiet: Duration::from_millis(350), patience: Duration::from_secs(25) }
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    /// Reads until `done` says so for the text so far and the line is silent.
    fn until(&mut self, done: &dyn Fn(&str) -> bool) -> Result<String, String> {
        let mut raw: Vec<u8> = vec![];
        let (mut news, mut long) = (Instant::now(), Instant::now());
        loop {
            let b = self.wire.take()?;
            if !b.is_empty() {
                (self.seen)(&b);
                raw.extend(b);
                (news, long) = (Instant::now(), Instant::now());
                continue;
            }
            // The prompt with the known name of the device ends an answer for sure; anything else needs the silence.
            let silent = news.elapsed();
            let known = !self.prompt.is_empty() && silent >= self.quiet / 6 && {
                let t = plain(&raw[raw.len().saturating_sub(300)..]);
                is_prompt(last(&t)) && last(&t).contains(&name_of(&self.prompt))
            };
            if (known || silent >= self.quiet) && !raw.is_empty() {
                let t = plain(&raw);
                let l = last(&t);
                if is_more(l) {
                    // The pager stays out of the text.
                    let keep = t.len() - l.len();
                    raw = t[..keep].as_bytes().to_vec();
                    self.wire.send(b" ")?;
                    news = Instant::now();
                    continue;
                }
                if done(l) {
                    return Ok(t);
                }
                news = Instant::now();
            }
            if long.elapsed() > self.patience {
                let t = plain(&raw);
                return Err(if raw.is_empty() { "the device does not answer: look at the cable, the speed, and whether another program uses the port".into() } else { format!("the device waits at a place that is not understood: {}", last(&t)) });
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Types a command and gives the answer without the echo and the prompt.
    pub fn exec(&mut self, cmd: &str) -> Result<String, String> {
        self.wire.send(format!("{cmd}\r").as_bytes())?;
        let mut t = self.until(&|l| is_prompt(l) || asks(l).is_some())?;
        // Questions of a command that was meant: y and Enter.
        for _ in 0..4 {
            match asks(last(&t)) {
                Some(a) => {
                    self.wire.send(a.as_bytes())?;
                    t += &self.until(&|l| is_prompt(l) || asks(l).is_some())?;
                }
                None => break,
            }
        }
        self.prompt = last(&t).to_string();
        let first = cmd.lines().last().unwrap_or("").trim();
        let mut lines: Vec<&str> = t.lines().collect();
        lines.pop();
        if let Some(i) = lines.iter().take(cmd.lines().count() + 1).position(|l| !first.is_empty() && l.ends_with(first)) {
            lines.drain(..=i);
        }
        // SR Linux writes its prompt over two lines.
        if self.to == Vendor::Nokia && lines.last().is_some_and(|l| l.starts_with("--{")) {
            lines.pop();
        }
        Ok(lines.join("\n").trim_matches('\n').to_string())
    }

    /// Finds the prompt, logs in when asked, and goes to the mode from which everything can be read.
    pub fn enter(&mut self) -> Result<(), String> {
        let mut tries = 0;
        self.wire.send(b"\r")?;
        let mut state = Ask::User;
        // Asked again after a password: it was not the right one.
        let mut given = false;
        let why = |given: bool, what: &'static str| if given { "the device did not accept the user name or the password" } else { what };
        loop {
            tries += 1;
            if tries > 12 {
                return Err("the device did not let anybody in".into());
            }
            let t = self.until(&|l| !l.is_empty()).or_else(|e| if tries < 3 && e.starts_with("the device does not") { self.wire.send(b"\r").map(|_| String::new()) } else { Err(e) })?;
            let l = last(&t).to_string();
            let low = l.to_lowercase();
            if low.ends_with("login:") || low.ends_with("username:") || low.ends_with("user name:") || low.ends_with("user:") || low.ends_with("login name:") {
                let mut u = (self.ask)(Ask::User).ok_or(why(given, "the device asks for a user name"))?;
                if self.to == Vendor::Mikrotik && !u.contains('+') {
                    u += "+ct1000w"; // no colours, a wide screen
                }
                state = Ask::Password;
                self.wire.send(format!("{u}\r").as_bytes())?;
            } else if low.ends_with("password:") {
                let kind = if state == Ask::Enable { Ask::Enable } else { Ask::Password };
                let p = (self.ask)(kind).ok_or(why(given, "the device asks for a password"))?;
                given = true;
                self.wire.send(format!("{p}\r").as_bytes())?;
            } else if low.contains("[yes/no]") || low.ends_with("(yes/no):") {
                self.wire.send(b"no\r")?;
            } else if low.contains("press return") || low.contains("press enter") || low.contains("press any key") {
                self.wire.send(b"\r")?;
            } else if is_prompt(&l) {
                self.prompt = l.clone();
                let config = l.contains("(config") || matches!(self.to, Vendor::Huawei | Vendor::Comware) && l.starts_with('[');
                if config {
                    self.exec(speech(self.to).leave)?;
                    break;
                }
                if self.to == Vendor::Juniper && l.ends_with('%') {
                    self.wire.send(b"cli\r")?;
                    continue;
                }
                if matches!(self.to.kin(), Vendor::Cisco | Vendor::Arista | Vendor::Aruba) && l.ends_with('>') {
                    if state == Ask::Enable {
                        return Err("the device did not open its privileged mode".into());
                    }
                    state = Ask::Enable;
                    self.wire.send(b"enable\r")?;
                    continue;
                }
                break;
            } else {
                self.wire.send(b"\r")?;
            }
        }
        let page = speech(self.to).page;
        if !page.is_empty() {
            self.exec(page)?;
        }
        Ok(())
    }

    /// The whole configuration as the device writes it.
    pub fn backup(&mut self) -> Result<String, String> {
        let long = std::mem::replace(&mut self.patience, Duration::from_secs(90));
        let t = self.exec(speech(self.to).all);
        self.patience = long;
        let t = t?;
        match complaint(&t).filter(|_| t.lines().count() < 6) {
            Some(c) => Err(format!("the device does not show its configuration: {c}")),
            None => Ok(t),
        }
    }

    /// Types the configuration in. It works at once on most devices, but it is not kept over a restart until [`Talk::keep`].
    pub fn load(&mut self, text: &str) -> Result<Loaded, String> {
        let s = speech(self.to);
        let mut out = Loaded::default();
        let have = if self.to.written() { self.backup()? } else { String::new() };
        if !s.enter.is_empty() {
            self.exec(s.enter)?;
        }
        // Those who stay in a place until somebody leaves it, and the word for leaving.
        let out_of = match self.to { Vendor::Huawei | Vendor::Comware => "quit", _ => "exit" };
        let views = !self.to.written();
        // At the others a line of the first level is understood anywhere.
        let always = out_of == "quit" || matches!(self.to, Vendor::Zte | Vendor::Dell);
        // The prompt that belongs to every depth of the text.
        let mut depth: Vec<(usize, String)> = vec![(0, self.prompt.clone())];
        for unit in fit(self.to, &have, text) {
            let ind = unit.len() - unit.trim_start().len();
            if views {
                depth.retain(|d| d.0 <= ind);
                if depth.last().is_none_or(|d| d.0 < ind) {
                    depth.push((ind, self.prompt.clone()));
                }
                let home = depth.last().unwrap().1.clone();
                for _ in 0..if always || ind > 0 { 4 } else { 0 } {
                    if bare(&self.prompt) == bare(&home) {
                        break;
                    }
                    self.exec(out_of)?;
                }
            }
            let cmd = unit.trim_start();
            let answer = self.exec(cmd)?;
            out.sent += 1;
            if let Some(c) = complaint(&answer) {
                out.refused.push((cmd.lines().next().unwrap_or("").into(), c));
            }
            if views && (cmd.starts_with("sysname ") || cmd.starts_with("hostname ")) {
                depth[0].1 = self.prompt.clone();
            }
        }
        match self.to {
            Vendor::Juniper => {
                let ok = out.refused.is_empty() && {
                    // What is wrong stands above the line that says that something is wrong.
                    let a = self.exec("commit check")?;
                    complaint(&a).map(|_| out.refused.push(("commit check".into(), a.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("[edit")).collect::<Vec<_>>().join(" "))))
                }.is_none();
                if ok {
                    self.exec(&format!("commit confirmed {BACK}"))?;
                    out.back_in = Some(BACK);
                } else {
                    self.exec("rollback 0")?;
                    out.dropped = true;
                }
                self.exec("exit")?;
            }
            Vendor::Nokia => {
                if out.refused.is_empty() {
                    let a = self.exec(&format!("commit confirmed timeout {}", BACK * 60))?;
                    match complaint(&a) {
                        Some(c) => {
                            out.refused.push(("commit".into(), c));
                            out.dropped = true;
                        }
                        None => out.back_in = Some(BACK),
                    }
                } else {
                    out.dropped = true;
                }
                self.exec(if out.dropped { "discard now" } else { "enter running" })?;
            }
            _ => {
                // Newer Huawei devices collect the changes and want a commit.
                if self.to == Vendor::Huawei && (self.prompt.starts_with("[~") || self.prompt.starts_with("[*")) {
                    if let Some(c) = complaint(&self.exec("commit")?) {
                        out.refused.push(("commit".into(), c));
                    }
                }
                if !s.leave.is_empty() {
                    self.exec(s.leave)?;
                }
            }
        }
        Ok(out)
    }

    /// Makes what is running survive a restart.
    pub fn keep(&mut self) -> Result<(), String> {
        let cmds: &[&str] = match self.to {
            Vendor::Huawei => &["save"],
            Vendor::Comware => &["save force"],
            Vendor::Mikrotik | Vendor::Fortinet => &[],
            Vendor::Juniper => &["configure", "commit", "exit"],
            Vendor::Nokia => &["tools system configuration confirmed-accept", "save startup"],
            _ => &["write memory"],
        };
        for c in cmds {
            if let Some(e) = complaint(&self.exec(c)?) {
                return Err(format!("{c}: {e}"));
            }
        }
        Ok(())
    }
}

/// `[~SW1]` and `[*SW1]` are the same place.
fn bare(p: &str) -> String {
    p.replace(['~', '*'], "")
}

/// The answer to a question of the commands this program types.
fn asks(l: &str) -> Option<&'static str> {
    let s = l.to_lowercase();
    if s.ends_with("[confirm]") || s.ends_with("press the enter key):") || s.contains("press enter key") {
        Some("\r")
    } else if s.ends_with("[y/n]:") || s.ends_with("[y/n]") || s.ends_with("[y/n]?") || s.ends_with("(y/n)?") || s.ends_with("(y/n)") {
        Some("y\r")
    } else {
        None
    }
}

/// Commands to type, in order. A text over several lines (a banner) stays in one piece.
pub fn units(text: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut lines = text.lines();
    while let Some(l) = lines.next() {
        let l = l.trim_end();
        let t = l.trim();
        if t.is_empty() || matches!(t, "!" | "#" | "end" | "return") || t.starts_with("! ") || t.starts_with("# ") {
            continue;
        }
        let mut unit = l.to_string();
        if let Some(rest) = t.strip_prefix("banner motd").or_else(|| t.strip_prefix("banner login")).map(str::trim) {
            // The first sign ends the text; a sole line EOF does it when there is none.
            let mark = if rest.starts_with("^C") { "^C".into() } else { rest.chars().next().map(String::from).unwrap_or("EOF".into()) };
            if rest.is_empty() || !rest[mark.len()..].contains(&mark) {
                for m in lines.by_ref() {
                    unit += "\n";
                    unit += m;
                    if m.trim_end().ends_with(&mark) {
                        break;
                    }
                }
            }
            if mark == "^C" {
                // Ctrl+C would leave the command: another sign that is not in the text.
                let sign = ['^', '~', '|', '@', '$'].into_iter().find(|c| !unit.replace("^C", "").contains(*c)).unwrap_or('^');
                unit = unit.replace("^C", &sign.to_string());
            }
        } else if !t.starts_with("set ") && !t.starts_with('/') && t.matches('"').count() % 2 == 1 {
            for m in lines.by_ref() {
                unit += "\n";
                unit += m;
                if m.matches('"').count() % 2 == 1 {
                    break;
                }
            }
        }
        out.push(unit);
    }
    out
}

/// Every line with the lines above it that it belongs to: `interface Gi0/1 > no shutdown`.
pub fn paths(text: &str) -> Vec<String> {
    if crate::convert::own_shape(text) == Some(Vendor::Mikrotik) {
        return crate::ros::entries(text);
    }
    let mut up: Vec<(usize, String)> = vec![];
    let mut out = vec![];
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() || matches!(t, "!" | "#" | "end" | "next" | "return" | "exit" | "exit-address-family") || t.starts_with(['!', '#']) || t.starts_with("Building configuration") || t.starts_with("Current configuration") {
            continue;
        }
        let ind = l.len() - l.trim_start().len();
        up.retain(|u| u.0 < ind);
        up.push((ind, t.to_string()));
        out.push(up.iter().map(|u| u.1.as_str()).collect::<Vec<_>>().join(" > "));
    }
    out
}

/// What is only in the old text and what is only in the new one.
pub fn compare(old: &str, new: &str) -> (Vec<String>, Vec<String>) {
    let (a, b) = (paths(old), paths(new));
    let only = |x: &[String], y: &[String]| {
        let y: std::collections::HashSet<String> = y.iter().map(|s| s.to_lowercase()).collect();
        x.iter().filter(|l| !y.contains(&l.to_lowercase())).cloned().collect::<Vec<_>>()
    };
    (only(&a, &b), only(&b, &a))
}

/// The ports of the device by the names it uses itself, read from its configuration. Empty when it does not list all of them.
pub fn ports(to: Vendor, config: &str) -> Vec<String> {
    if to.written() {
        return mentioned(to, Kind::L3Switch, config);
    }
    let mut out: Vec<String> = vec![];
    let mut fresh = false;
    for l in config.lines() {
        // A port in the network for the management alone, by its own lines.
        let own = l.trim().to_lowercase();
        if l.starts_with(' ') && own.contains("vrf") && (own.contains("mgmt") || own.contains("management")) {
            if fresh {
                out.pop();
            }
            fresh = false;
        }
        let Some(n) = l.trim_end().strip_prefix("interface ") else { continue };
        let n = n.trim().replace(' ', "");
        let low = n.to_lowercase();
        let port = match to {
            Vendor::Aruba => n.starts_with(|c: char| c.is_ascii_digit()),
            _ => {
                n.starts_with(|c: char| c.is_ascii_alphabetic())
                    && n.contains(|c: char| c.is_ascii_digit())
                    && !n.contains('.')
                    // Ports for the management alone are not part of the network.
                    && !["vlan", "loopback", "null", "tunnel", "port-channel", "aggregateport", "smartgroup", "bridge-aggregation", "route-aggregation", "eth-trunk", "meth", "m-gigabit", "m-ethernet", "management", "mgmt", "bvi", "dialer", "virtual", "nve", "vbdif", "appgigabit", "bluetooth", "wlan", "cellular", "inloopback", "register-tunnel", "stack-port"].iter().any(|w| low.starts_with(w))
            }
        };
        fresh = port && !out.contains(&n);
        if fresh {
            out.push(n);
        }
    }
    out
}

/// The ports a text of Juniper, Nokia or MikroTik mentions. The usual names are filled up to the highest one.
pub(crate) fn mentioned(v: Vendor, kind: Kind, text: &str) -> Vec<String> {
    if v == Vendor::Fortinet {
        return crate::forti::ports(text);
    }
    let usual = |i: usize| kind.port_name(v, i);
    let (mut top, mut more) = (None, vec![]);
    for w in text.split(|c: char| c.is_whitespace() || "=,\"[]{};%".contains(c)) {
        let w = w.split('.').next().unwrap_or("");
        if let Some(i) = (0..100).find(|i| usual(*i) == w) {
            top = top.max(Some(i));
        } else if ["xe-", "et-", "mge-", "ge-", "ethernet-", "sfp", "qsfp", "combo"].iter().any(|p| w.starts_with(p)) && w.ends_with(|c: char| c.is_ascii_digit()) && !more.iter().any(|m| m == w) {
            more.push(w.to_string());
        }
    }
    let mut out: Vec<String> = top.map(|t| (0..=t).map(usual).collect()).unwrap_or_default();
    out.extend(more);
    out
}

/// Whose device it is, by the text of its configuration.
pub fn whose(config: &str) -> Option<Vendor> {
    (!config.trim().is_empty()).then(|| crate::convert::detect(config))
}

/// What has to be said so that a text fits on a device that is not empty: what stands in its way is taken away,
/// and what is there already is changed instead of added. `have`: the configuration of the device.
pub(crate) fn fit(to: Vendor, have: &str, want: &str) -> Vec<String> {
    if to == Vendor::Mikrotik {
        return crate::ros::fit(have, want);
    }
    if to == Vendor::Fortinet {
        return want.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(String::from).collect();
    }
    if !to.written() {
        return units(want);
    }
    let head = if to == Vendor::Juniper { "set " } else { "set / " };
    let list = |t: &str| -> Vec<Vec<String>> { t.lines().filter_map(|l| l.trim().strip_prefix(head)).map(|l| l.split_whitespace().map(String::from).collect()).collect() };
    let (old, new) = (list(have), list(want));
    let mut gone: Vec<String> = vec![];
    let mut take = |w: &[String]| {
        let p = w.join(" ");
        // Once is enough, also for what is under it.
        if !gone.iter().any(|g| p == *g || p.starts_with(&format!("{g} "))) {
            gone.push(p);
        }
    };
    let starts = |l: &[String], w: &[&str]| l.len() >= w.len() && l.iter().zip(w).all(|(a, b)| a == b);
    let clash = |a: &str, b: &str| match (crate::net::Net::parse(a), crate::net::Net::parse(b), crate::six::Net6::parse(a), crate::six::Net6::parse(b)) {
        (Some(a), Some(b), ..) => b.overlaps(a),
        (_, _, Some(a), Some(b)) => b.overlaps(a),
        _ => false,
    };
    let moved = |a: &str, p: &str| new.iter().any(|n| n.get(1).is_some_and(|q| q != p) && n[0].starts_with("interface") && n.iter().position(|x| x == "address").is_some_and(|k| n.get(k + 1).is_some_and(|b| clash(a, b))));
    // An address goes with all that hangs on it, a shared gateway for example, unless it stays.
    let whole = |l: &[String], n: usize| if l.len() > n && !new.iter().any(|x| x.len() >= n && x[..n] == l[..n]) { n } else { l.len() };
    for l in old.iter().filter(|l| !new.contains(l)) {
        let w: Vec<&str> = l.iter().map(String::as_str).collect();
        match (to, w.as_slice()) {
            (Vendor::Juniper, ["interfaces", p, "unit", u, "family", fam, rest @ ..]) => {
                let unit = ["interfaces", p, "unit", u];
                let here: Vec<&Vec<String>> = new.iter().filter(|n| starts(n, &unit)).collect();
                let other = here.iter().any(|n| n.get(4).is_some_and(|x| x == "family") && n.get(5).is_some_and(|x| x != fam));
                let same = here.iter().any(|n| n.get(4).is_some_and(|x| x == "family") && n.get(5).is_some_and(|x| x == fam));
                let more = new.iter().any(|n| starts(n, &["interfaces", p, "unit"]) && n[3] != *u);
                // The same network at another interface: it moves.
                let moves = rest.first() == Some(&"address") && rest.get(1).is_some_and(|a| moved(a, p));
                if moves {
                    take(&l[..whole(l, 8)]);
                } else if other && !same {
                    take(&l[..6]);
                } else if more && here.is_empty() && !matches!(*p, "irb" | "lo0") {
                    take(&l[..4]);
                } else if same && rest.first() == Some(&"address") {
                    if here.iter().any(|n| n.get(6).is_some_and(|x| x == "address")) {
                        take(&l[..whole(l, 8)]);
                    }
                } else if same && *fam == "ethernet-switching" && matches!(rest.first(), Some(&"vlan" | &"interface-mode" | &"port-mode")) {
                    take(&l[..if rest[0] == "vlan" { l.len().min(8) } else { 7 }]);
                }
            }
            (Vendor::Juniper, ["routing-options", "static", "route", net, ..]) if new.iter().any(|n| starts(n, &["routing-options", "static", "route", net])) => take(&l[..4]),
            (Vendor::Nokia, ["network-instance", _, "interface", s]) if !s.starts_with("irb") => {
                let port = s.split('.').next().unwrap_or("");
                if new.iter().any(|n| n.len() == 4 && n[0] == "network-instance" && n[2] == "interface" && n[3].split('.').next() == Some(port)) {
                    take(l);
                }
            }
            (Vendor::Nokia, ["interface", p, "subinterface", _, "ipv4" | "ipv6", "address", a, ..]) if moved(a, p) => take(&l[..whole(l, 7)]),
            (Vendor::Nokia, ["interface", p, "subinterface", u, rest @ ..]) if !p.starts_with("irb") => {
                let any = new.iter().any(|n| starts(n, &["interface", p, "subinterface"]));
                let here: Vec<&Vec<String>> = new.iter().filter(|n| starts(n, &["interface", p, "subinterface", u])).collect();
                let bridged = |n: &[String]| n.get(4).is_some_and(|x| x == "type") && n.get(5).is_some_and(|x| x == "bridged");
                if any && (here.is_empty() || rest.first() == Some(&"ipv4") || bridged(l) && !here.iter().any(|n| bridged(n))) {
                    take(&l[..4]);
                }
            }
            (Vendor::Nokia, ["interface", p, "subinterface", u, "ipv4", "address", ..]) if new.iter().any(|n| starts(n, &["interface", p, "subinterface", u, "ipv4", "address"])) => take(l),
            _ => {}
        }
    }
    let slash = if to == Vendor::Nokia { "/ " } else { "" };
    gone.into_iter().map(|g| format!("delete {slash}{g}")).chain(units(want)).collect()
}
