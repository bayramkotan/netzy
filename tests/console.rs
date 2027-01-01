//! The console driver against devices that behave like real ones on a cable: echo, login, pages, banners, their own prompts.
use netzy::console::{compare, paths, plain, ports, units, whose, Ask, Talk, Wire};
use netzy::Vendor;
use netzy::Engine;
use serde_json::{json, Value};
use std::time::Duration;

/// A device of the simulator behind a cable.
struct Sim {
    e: Engine,
    out: Vec<u8>,
    line: String,
    state: u8,
    pages: bool,
    held: Vec<String>,
}

impl Sim {
    fn new(vendor: &str, kind: &str, login: bool) -> Sim {
        let mut e = Engine::new("bench");
        assert_eq!(e.call(&json!({"op": "add", "kind": kind, "name": "D1", "vendor": vendor}))["ok"], true);
        Sim { e, out: vec![], line: String::new(), state: if login { 0 } else { 3 }, pages: true, held: vec![] }
    }
    fn prompt(&mut self) -> String {
        self.e.call(&json!({"op": "prompt", "device": "D1"}))["result"].as_str().unwrap().to_string()
    }
    fn put(&mut self, t: &str) {
        self.out.extend(t.replace('\n', "\r\n").bytes());
    }
    fn page(&mut self) {
        let n = self.held.len().min(20);
        let part: Vec<String> = self.held.drain(..n).collect();
        self.put(&(part.join("\n") + "\n"));
        if self.held.is_empty() {
            let p = self.prompt();
            self.put(&p);
        } else {
            self.put(" --More-- ");
        }
    }
    fn enter(&mut self) {
        let l = std::mem::take(&mut self.line);
        self.put("\n");
        match self.state {
            0 if l.is_empty() => self.put("Username: "),
            0 => {
                self.state = if l == "admin" || l == "admin+ct1000w" { 1 } else { 0 };
                self.put("Password: ");
            }
            1 if l == "secret" => {
                self.state = 3;
                let p = self.prompt();
                self.put(&p);
            }
            1 => {
                self.state = 0;
                self.put("% Login invalid\n\nUsername: ");
            }
            _ => {
                if l.starts_with("terminal length 0") || l.starts_with("screen-length") {
                    self.pages = false;
                }
                let r = self.e.call(&json!({"op": "exec", "device": "D1", "command": l}));
                let t = r["result"][0]["output"].as_str().or(r["result"]["output"].as_str()).unwrap_or("").to_string();
                self.held = t.lines().map(String::from).collect();
                if self.pages && self.held.len() > 20 {
                    self.page();
                } else {
                    self.held.clear();
                    if !t.is_empty() {
                        self.put(&(t + "\n"));
                    }
                    let p = self.prompt();
                    self.put(&p);
                }
            }
        }
    }
}

impl Wire for Sim {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        for c in String::from_utf8_lossy(b).chars() {
            if !self.held.is_empty() {
                // The pager wipes its line with backspaces.
                self.out.extend(b"\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08          \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08");
                self.page();
            } else if c == '\r' || c == '\n' {
                self.enter();
            } else {
                self.line.push(c);
                if self.state != 1 {
                    self.out.push(c as u8);
                }
            }
        }
        Ok(())
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        // In pieces, as a slow line brings them.
        let n = self.out.len().min(300);
        Ok(self.out.drain(..n).collect())
    }
}

fn talk<T>(w: &mut dyn Wire, to: Vendor, act: impl FnOnce(&mut Talk) -> Result<T, String>) -> Result<T, String> {
    let mut once = [Some("admin"), Some("secret"), Some("secret")];
    let mut ask = |a: Ask| once[a as usize].take().map(String::from);
    let mut seen = |_: &[u8]| {};
    let mut t = Talk::new(w, to, &mut seen, &mut ask);
    t.quiet = Duration::from_millis(12);
    t.patience = Duration::from_millis(600);
    t.enter()?;
    act(&mut t)
}

fn recipe(name: &str, to: &str, ports: &[String]) -> String {
    let r = Engine::default().call(&json!({"op": "recipe", "name": name, "to": to, "ports": ports}));
    assert_eq!(r["ok"], true, "{name} {to}: {r}");
    r["result"]["config"].as_str().unwrap().into()
}

fn recipes() -> Vec<Value> {
    Engine::default().call(&json!({"op": "recipes"}))["result"].as_array().unwrap().clone()
}

#[test]
fn every_template_loads_into_every_simulated_vendor_over_the_cable() {
    for r in recipes() {
        let (name, kind) = (r["name"].as_str().unwrap(), r["kind"].as_str().unwrap());
        for v in ["cisco", "huawei", "arista", "comware", "aruba", "juniper", "nokia", "mikrotik", "ruijie", "dell", "zte"] {
            if !r["vendors"].as_array().unwrap().contains(&json!(v)) {
                continue;
            }
            let to = Vendor::read(v).unwrap();
            let mut sim = Sim::new(v, kind, true);
            let before = talk(&mut sim, to, |t| t.backup()).unwrap_or_else(|e| panic!("{name} {v}: {e}"));
            assert!(!before.contains("More"), "{name} {v}: the pager is in the text\n{before}");
            assert_eq!(whose(&before), Some(to), "{name} {v}\n{before}");
            let real = ports(to, &before);
            // Ports nobody touched are not in the texts of the last three.
            let silent = matches!(v, "juniper" | "nokia" | "mikrotik");
            assert!(silent || real.len() == sim.e.lab.devices[0].ports, "{name} {v}: {real:?}");
            assert_eq!(if silent { sim.e.lab.devices[0].ports } else { real.len() }, sim.e.lab.devices[0].ports, "{name} {v}: {real:?}");
            let text = recipe(name, v, &real);
            // The second time the login is over: only the prompt answers.
            let r = talk(&mut sim, to, |t| t.load(&text)).unwrap_or_else(|e| panic!("{name} {v}: {e}\n{text}"));
            assert!(r.refused.is_empty(), "{name} {v}: {:?}\n{text}", r.refused);
            let after = talk(&mut sim, to, |t| t.backup()).unwrap();
            let have = paths(&after);
            let lost: Vec<String> = paths(&text).into_iter().filter(|p| !have.contains(p) && !harmless(p)).collect();
            assert!(lost.is_empty(), "{name} {v}: not on the device: {lost:#?}\n--- sent\n{text}\n--- device\n{after}");
        }
    }
}

/// A whole FortiGate over the cable, twice, and one line it does not know.
#[test]
fn a_fortigate_over_the_cable() {
    let to = Vendor::read("fortinet").unwrap();
    let text = "config system interface\n    edit \"port1\"\n        set ip 203.0.113.1 255.255.255.0\n        set allowaccess ping\n    next\n    edit \"port2\"\n        set ip 192.168.1.1 255.255.255.0\n        set frobnicate now\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"LAN to WAN\"\n        set srcintf \"port2\"\n        set dstintf \"port1\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set schedule \"always\"\n        set service \"ALL\"\n        set nat enable\n    next\nend\n";
    let mut sim = Sim::new("fortinet", "router", true);
    for _ in 0..2 {
        let r = talk(&mut sim, to, |t| t.load(text)).unwrap();
        assert_eq!(r.refused.len(), 1, "{:?}", r.refused);
        let after = talk(&mut sim, to, |t| t.backup()).unwrap();
        assert_eq!(whose(&after), Some(to), "{after}");
        assert!(!after.contains("More"), "{after}");
        let have = paths(&after);
        let lost: Vec<String> = paths(text).into_iter().filter(|p| !have.contains(p)).collect();
        assert!(lost.len() == 1 && lost[0].contains("frobnicate"), "{lost:?}\n{after}");
        assert_eq!(ports(to, &after), ["port1", "port2"]);
    }
}

/// The second template finds the first one on the device: what is in its way goes, what is there is changed.
#[test]
fn a_template_fits_on_a_device_that_is_not_empty() {
    let mut bad = vec![];
    let full = std::env::var("FULL").is_ok();
    for kind in ["l3switch", "switch", "router"] {
        for v in ["juniper", "nokia", "mikrotik"] {
            let names: Vec<String> = recipes().iter().filter(|r| r["kind"] == kind && r["vendors"].as_array().unwrap().contains(&json!(v))).map(|r| r["name"].as_str().unwrap().to_string()).collect();
            for (i, a) in names.iter().enumerate() {
                // Every one over a few others; over all of them it takes minutes.
                for b in names.iter().enumerate().filter(|(j, _)| *j != i && (full || (j + names.len() - i) % names.len() % 5 == 1)).map(|x| x.1) {
                    let to = Vendor::read(v).unwrap();
                    let mut sim = Sim::new(v, kind, false);
                    talk(&mut sim, to, |t| t.load(&recipe(a, v, &[]))).unwrap();
                    let text = recipe(b, v, &[]);
                    let r = talk(&mut sim, to, |t| t.load(&text)).unwrap();
                    let have = paths(&talk(&mut sim, to, |t| t.backup()).unwrap());
                    let lost: Vec<String> = paths(&text).into_iter().filter(|p| !have.contains(p)).collect();
                    if !r.refused.is_empty() || !lost.is_empty() {
                        bad.push(format!("{v}: {b} over {a}: {:?} {lost:#?}", r.refused));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}\n{}", bad.len(), bad.join("\n"));
}

/// Lines that say what is so anyway; a device leaves them out of its text.
fn harmless(p: &str) -> bool {
    let l = p.rsplit(" > ").next().unwrap();
    ["no shutdown", "undo shutdown", "ip routing", "no ip routing", "quit", "exit"].contains(&l) || p.contains("banner motd")
}

#[test]
fn login_errors_and_silence_are_said() {
    let mut sim = Sim::new("cisco", "router", true);
    let mut ask = |a: Ask| (a == Ask::User).then(|| "admin".to_string());
    let mut seen = |_: &[u8]| {};
    let mut t = Talk::new(&mut sim, Vendor::read("cisco").unwrap(), &mut seen, &mut ask);
    t.quiet = Duration::from_millis(12);
    assert_eq!(t.enter().unwrap_err(), "the device asks for a password");

    struct Dead;
    impl Wire for Dead {
        fn send(&mut self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn take(&mut self) -> Result<Vec<u8>, String> {
            Ok(vec![])
        }
    }
    assert!(talk(&mut Dead, Vendor::read("cisco").unwrap(), |t| t.backup()).unwrap_err().contains("does not answer"));
}

#[test]
fn refused_commands_are_reported_with_the_answer_of_the_device() {
    for (v, text, cmd) in [("cisco", "hostname X1\nfrobnicate now\ninterface GigabitEthernet0/0\n description A\n", "frobnicate now"), ("huawei", "sysname X1\nfrobnicate now\ninterface GigabitEthernet0/0/0\n description A\nip route-static 10.9.0.0 16 NULL0\n", "frobnicate now")] {
        let mut sim = Sim::new(v, "router", false);
        let to = Vendor::read(v).unwrap();
        let r = talk(&mut sim, to, |t| t.load(text)).unwrap();
        assert_eq!(r.refused.len(), 1, "{:?}", r.refused);
        assert_eq!(r.refused[0].0, cmd);
        assert_eq!(sim.e.lab.devices[0].hostname, "X1");
        assert_eq!(sim.e.lab.devices[0].ifaces[0].desc, "A");
    }
}

/// Devices that collect changes and commit them; as far as the driver sees them.
struct Commit {
    nokia: bool,
    out: Vec<u8>,
    line: String,
    config: bool,
    running: Vec<String>,
    wish: Vec<String>,
    bad: &'static str,
    timer: bool,
    log: Vec<String>,
}
impl Commit {
    fn new(nokia: bool, bad: &'static str) -> Commit {
        Commit { nokia, out: vec![], line: String::new(), config: false, running: vec![if nokia { "set / system name host-name lab".into() } else { "set system host-name lab".into() }], wish: vec![], bad, timer: false, log: vec![] }
    }
    fn prompt(&self) -> &'static str {
        match (self.nokia, self.config) {
            (true, true) => "--{ * candidate shared default }--[  ]--\r\nA:lab# ",
            (true, false) => "--{ running }--[  ]--\r\nA:lab# ",
            (false, true) => "[edit]\r\nadmin@lab# ",
            (false, false) => "admin@lab> ",
        }
    }
}
impl Wire for Commit {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        for c in String::from_utf8_lossy(b).chars() {
            if c != '\r' {
                self.line.push(c);
                self.out.push(c as u8);
                continue;
            }
            let l = std::mem::take(&mut self.line);
            self.out.extend(b"\r\n");
            self.log.push(l.clone());
            let mut say = String::new();
            match l.as_str() {
                "configure" | "enter candidate" => {
                    self.config = true;
                    self.wish = self.running.clone();
                }
                "exit" | "discard now" | "enter running" => self.config = false,
                "rollback 0" => self.wish = self.running.clone(),
                "commit check" => say = "configuration check succeeds\r\n".into(),
                "commit" | "tools system configuration confirmed-accept" => self.timer = false,
                x if x.starts_with("commit confirmed") => {
                    self.running = self.wish.clone();
                    self.timer = true;
                    say = "commit complete\r\n".into();
                }
                x if x.starts_with("show conf") || x.starts_with("info flat") => say = self.running.join("\r\n") + "\r\n",
                x if !self.bad.is_empty() && x.contains(self.bad) => say = if self.nokia { "Parsing error: Unknown token\r\n".into() } else { "                 ^\r\nsyntax error, expecting <command>.\r\n".into() },
                x if x.starts_with("set / ") || !self.nokia && x.starts_with("set ") && !x.starts_with("set cli") => self.wish.push(x.into()),
                _ => {}
            }
            self.out.extend(say.bytes());
            self.out.extend(self.prompt().bytes());
        }
        Ok(())
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        Ok(std::mem::take(&mut self.out))
    }
}

#[test]
fn junos_and_sr_linux_take_all_or_nothing_and_go_back_unless_confirmed() {
    for (nokia, name) in [(false, "juniper"), (true, "nokia")] {
        let to = Vendor::read(name).unwrap();
        let text = recipe("ospf-router", name, &[]);
        let mut d = Commit::new(nokia, "");
        let r = talk(&mut d, to, |t| t.load(&text)).unwrap();
        assert!(r.refused.is_empty() && !r.dropped, "{name}: {:?}", r.refused);
        assert_eq!((r.back_in, d.timer, d.config), (Some(10), true, false));
        let after = talk(&mut d, to, |t| t.backup()).unwrap();
        assert!(compare(&after, &text).1.is_empty(), "{name}: {after}");
        assert_eq!(whose(&after), Some(to));
        talk(&mut d, to, |t| t.keep()).unwrap();
        assert!(!d.timer);

        let mut d = Commit::new(nokia, "ospf");
        let r = talk(&mut d, to, |t| t.load(&text)).unwrap();
        assert!(!r.refused.is_empty() && r.dropped && r.back_in.is_none(), "{name}");
        assert_eq!(d.running.len(), 1, "{name}: something was applied");
        assert!(!d.config);
    }
}

#[test]
fn every_template_speaks_every_language_and_says_what_is_wrong_with_a_value() {
    let mut e = Engine::default();
    let all: Vec<String> = e.call(&json!({"op": "vendors"}))["result"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap().into()).collect();
    assert_eq!(all.len(), 12);
    for r in recipes() {
        for v in &all {
            assert!(recipe(r["name"].as_str().unwrap(), v, &[]).lines().count() > 3);
        }
        for f in r["fields"].as_array().unwrap() {
            let k = f["name"].as_str().unwrap();
            let empty = e.call(&json!({"op": "recipe", "name": r["name"], "values": {k: ""}}));
            // "vlans" and "access" of an empty switch are fine to leave out.
            if f["optional"] == true {
                assert_eq!(empty["ok"], true, "{} {k}: {empty}", r["name"]);
            }
            if !["banner"].contains(&k) {
                let bad = e.call(&json!({"op": "recipe", "name": r["name"], "values": {k: "!?"}}));
                assert!(bad["error"].as_str().is_some_and(|m| m.starts_with(&format!("{k}:"))), "{} {k}: {bad}", r["name"]);
            }
        }
    }
    let r = e.call(&json!({"op": "fill", "text": "hostname {{name}}\nvlan {{vlan=10}}\n name {{name}}-{{vlan}}", "values": {"name": "A"}}));
    assert_eq!(r["result"]["text"], "hostname A\nvlan 10\n name A-10");
    let r = e.call(&json!({"op": "fill", "text": "hostname {{name}}"}));
    assert_eq!((r["result"]["open"][0].as_str(), r["result"]["text"].as_str()), (Some("name"), Some("hostname {{name}}")));
}

#[test]
fn written_languages_look_as_their_vendors_write_them() {
    let has = |text: &str, want: &[&str]| want.iter().for_each(|w| assert!(text.lines().any(|l| l.trim() == *w), "{w} is not in\n{text}"));
    let t = recipe("access-switch", "mikrotik", &[]);
    has(&t, &["/system identity set name=SW1", "/interface bridge port add bridge=bridge1 interface=ether1 pvid=10 edge=yes", "/interface bridge vlan add bridge=bridge1 tagged=bridge1,ether23,ether24 vlan-ids=99 comment=MGMT", "/ip address add address=192.168.99.11/24 interface=vlan99", "/ip route add dst-address=0.0.0.0/0 gateway=192.168.99.1"]);
    assert_eq!(t.lines().last(), Some("/interface bridge set bridge1 vlan-filtering=yes"));
    has(&recipe("two-lines", "juniper", &[]), &["set routing-options static route 0.0.0.0/0 next-hop 203.0.113.1", "set routing-options static route 0.0.0.0/0 qualified-next-hop 198.51.100.1 preference 200", "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.2/30"]);
    has(&recipe("vlan-router", "nokia", &[]), &["set / interface ethernet-1/1 vlan-tagging true", "set / interface ethernet-1/1 subinterface 10 vlan encap single-tagged vlan-id 10", "set / network-instance default interface ethernet-1/1.10"]);
    has(&recipe("core-switch", "aruba", &[]), &["spanning-tree priority 1", "interface vlan 10", "vlan trunk allowed all", "ip route 0.0.0.0/0 10.0.0.1"]);
    let text = recipe("branch-router", "cisco", &["GigabitEthernet0/0/0".into(), "GigabitEthernet0/0/1".into(), "GigabitEthernet0/0/2".into()]);
    has(&text, &["interface GigabitEthernet0/0/1", "ip address 203.0.113.2 255.255.255.252"]);
}

#[test]
fn the_screen_and_the_pieces() {
    assert_eq!(plain(b"a\r\n --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08          \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08b\r\n"), "a\nb\n");
    assert_eq!(plain(b"  ---- More ----\x1b[16D                \x1b[16Dnext"), "next");
    assert_eq!(plain(b"\x1b[32m\x1b[1madmin\x1b[m@x"), "admin@x");
    let u = units("!\nbanner motd ^C\nhello\nyou ^C\nhostname A\n#\nheader shell information \"one\ntwo\"\nset x \"a b\"\n");
    assert_eq!(u, ["banner motd ^\nhello\nyou ^", "hostname A", "header shell information \"one\ntwo\"", "set x \"a b\""]);
    assert_eq!(paths("interface A\n ip address 1\n!\nend"), ["interface A", "interface A > ip address 1"]);
    let real = "interface GigabitEthernet0/0\n vrf forwarding Mgmt\ninterface GigabitEthernet1/0/1\ninterface Vlan1\ninterface AppGigabitEthernet1/0/1\n";
    assert_eq!(ports(Vendor::read("cisco").unwrap(), real), ["GigabitEthernet1/0/1"]);
}

/// What a template says it can do for a vendor, it does whole.
#[test]
fn templates_keep_their_word() {
    let mut bad = vec![];
    for r in recipes() {
        for v in r["vendors"].as_array().unwrap() {
            let x = Engine::default().call(&json!({"op": "recipe", "name": r["name"], "to": v}));
            if x["ok"] != true {
                bad.push(format!("{} {v}: {}", r["name"], x["error"]));
                continue;
            }
            for n in x["result"]["notes"].as_array().unwrap() {
                let n = n.as_str().unwrap();
                if !n.starts_with("spanning tree") && n.contains("left out") || n.contains("no word") || n.contains("does not") || n.contains("cannot") || std::env::var("SHOW").is_ok() {
                    bad.push(format!("{} {v}: {n}", r["name"]));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}\n{}", bad.len(), bad.join("\n"));
    assert!(recipes().len() > 35);
}
