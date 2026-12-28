//! From one vendor's configuration to another's: read into the neutral model, written out in the other language.
use crate::dialect;
use crate::model::*;
use crate::net::*;

/// The same device from another vendor. Second part: what does not carry over exactly.
pub fn convert(d: &Device, to: Vendor) -> (Device, Vec<String>) {
    let mut notes: Vec<String> = vec![];
    if d.vendor == to || d.kind == Kind::Host {
        return (d.clone(), notes);
    }
    let from = d.vendor;
    let mut n = d.clone();
    n.vendor = to;
    n.names = if d.names.is_empty() { vec![] } else { d.ifaces[..d.ports].iter().map(|f| port_name(&f.name, d.kind, to)).collect() };
    let blank = {
        let mut x = n.clone();
        x.factory();
        x
    };
    // Names first, because routes and subinterfaces refer to them.
    let mut names: Vec<(String, String)> = vec![];
    for (i, f) in d.ifaces.iter().enumerate() {
        let new = match f.kind {
            PortKind::Physical => blank.ifaces[i].name.clone(),
            PortKind::Sub { parent } => format!("{}.{}", blank.ifaces[parent].name, f.name.rsplit('.').next().unwrap_or("1")),
            PortKind::Svi(v) => to.vlan_iface(v),
            PortKind::Loopback => {
                let k: u32 = f.name.trim_start_matches(|c: char| !c.is_ascii_digit()).parse().unwrap_or(0);
                if to == Vendor::Huawei && k > 1023 {
                    notes.push(format!("{}: Huawei loopbacks end at 1023, this one became LoopBack{}", f.name, k % 1024));
                }
                format!("{}{}", to.loopback(), if to == Vendor::Huawei { k % 1024 } else { k })
            }
        };
        names.push((f.name.clone(), new.clone()));
        n.ifaces[i].name = new;
    }
    names.push((from.null().into(), to.null().into()));
    // VLAN 1 has an interface from the start on both, off at Cisco and on at Huawei. Without an address it says nothing.
    if let Some(i) = n.svi(1).filter(|&i| n.ifaces[i].ips.is_empty()) {
        n.ifaces[i].shutdown = to == Vendor::Cisco;
    }
    for i in 0..n.ifaces.len() {
        port(&mut n, i, from, &mut notes);
    }
    for r in &mut n.routes {
        if let Some(o) = &mut r.out {
            if let Some((_, new)) = names.iter().find(|(old, _)| old == o) {
                *o = new.clone();
            }
        }
        if r.distance == from.static_distance() {
            r.distance = to.static_distance();
        } else {
            notes.push(format!("route to {}: distance {} was kept; {} trusts a plain static route with {}", r.net, r.distance, to.language(), to.static_distance()));
        }
        if to == Vendor::Huawei && r.via.is_none() && r.out.as_deref() != Some(to.null()) {
            notes.push(format!("route to {} names only an interface; Huawei also needs the next hop address on Ethernet", r.net));
        }
        if to == Vendor::Cisco && !r.name.is_empty() {
            r.name = r.name.replace(' ', "-");
        }
    }
    let any = Net::new(Ip::UNSPECIFIED, 0);
    match (to, d.kind) {
        (Vendor::Huawei, Kind::Switch) => {
            if let Some(g) = n.gateway.take() {
                n.routes.push(Static { net: any, via: Some(g), out: None, distance: 60, name: String::new() });
            }
        }
        (Vendor::Cisco, Kind::Switch) => {
            n.gateway = n.routes.iter().find(|r| r.net == any).and_then(|r| r.via);
            for r in n.routes.iter().filter(|r| r.net != any) {
                notes.push(format!("route to {} was left out: a Cisco layer 2 switch only has a default gateway", r.net));
            }
            n.routes.clear();
        }
        _ => {}
    }
    if d.kind == Kind::L3Switch {
        if to == Vendor::Huawei && !d.ip_routing {
            notes.push("ip routing was off; a Huawei layer 3 switch always routes".into());
        }
        n.ip_routing = true;
    }
    if to == Vendor::Cisco {
        // Cisco names have no spaces and are used once.
        let mut used: Vec<String> = vec![];
        for (v, name) in n.vlans.iter_mut() {
            let mut x: String = name.replace(' ', "-").chars().take(32).collect();
            if used.contains(&x) {
                x = format!("{}-{v}", x.chars().take(27).collect::<String>());
            }
            if x != *name {
                notes.push(format!("VLAN {v}: the name \"{name}\" became {x}"));
            }
            used.push(x.clone());
            *name = x;
        }
    }
    crate::proto_cli::convert(&mut n, &mut notes);
    n.forget();
    (n, notes)
}

fn port(n: &mut Device, i: usize, from: Vendor, notes: &mut Vec<String>) {
    let switch = n.kind.switches();
    let f = &mut n.ifaces[i];
    if let (Some((v, true)), Vendor::Huawei) = (f.tag, n.vendor) {
        notes.push(format!("{}: native VLAN {v} on a subinterface has no Huawei counterpart, the frames are tagged now", f.name));
        f.tag = Some((v, false));
    }
    if f.kind != PortKind::Physical || !switch || f.mode == Mode::Routed {
        return;
    }
    if from == Vendor::Cisco {
        match f.mode {
            Mode::Auto if f.access == 1 => {
                f.mode = Mode::Hybrid;
                f.native = 1;
                f.allowed = Vlans::none();
                f.untagged = Vlans::none();
                f.untagged.set(1, true);
            }
            Mode::Auto => f.mode = Mode::Access,
            Mode::Desirable => {
                f.mode = Mode::Trunk;
                notes.push(format!("{}: Huawei does not negotiate trunks (DTP), the port is a fixed trunk now", f.name));
            }
            _ => {}
        }
        f.negotiate = false;
        return;
    }
    f.negotiate = true;
    if f.mode == Mode::Hybrid {
        let plain: Vec<u16> = f.untagged.iter().collect();
        if f.allowed == Vlans::none() && plain.len() <= 1 {
            // One untagged VLAN: an access port. In VLAN 1 that is simply an untouched port.
            f.access = f.native;
            f.mode = if f.native == 1 { Mode::Auto } else { Mode::Access };
        } else {
            f.mode = Mode::Trunk;
            if plain.iter().any(|v| *v != f.native) {
                notes.push(format!("{}: Cisco sends only the native VLAN {} without a tag, a hybrid port could send {}", f.name, f.native, f.untagged));
            }
            let extra = f.untagged.clone();
            extra.iter().for_each(|v| f.allowed.set(v, true));
        }
        f.native = if f.mode == Mode::Trunk { f.native } else { 1 };
    }
    if f.mode != Mode::Trunk {
        f.allowed = Vlans::all();
    }
}

/// The usual name of a port at the other vendor: `Gi1/0/24` and `GE0/0/24`, `Fa0/1` and `Eth0/0/1`.
fn port_name(name: &str, kind: Kind, to: Vendor) -> String {
    let cut = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
    let (word, num) = name.split_at(cut);
    let types = [("FastEthernet", "Ethernet"), ("TenGigabitEthernet", "XGigabitEthernet"), ("FortyGigabitEthernet", "40GE"), ("HundredGigE", "100GE")];
    let mut n: Vec<u32> = num.split('/').filter_map(|x| x.parse().ok()).collect();
    let word = match to {
        Vendor::Huawei => {
            if n.len() == 2 {
                n.insert(0, 0);
            } else if n.len() == 3 && kind.switches() && n[0] > 0 {
                n[0] -= 1; // stack members are counted from 1 there and from 0 here
            }
            types.iter().find(|t| t.0 == word).map(|t| t.1).unwrap_or(word)
        }
        Vendor::Cisco => {
            if n.len() == 3 && kind == Kind::L3Switch {
                n[0] += 1;
            } else if n.len() == 3 && n[0] == 0 {
                n.remove(0);
            }
            types.iter().find(|t| t.1 == word).map(|t| t.0).unwrap_or(word)
        }
    };
    format!("{word}{}", n.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("/"))
}

pub struct Converted {
    pub kind: Kind,
    pub config: Vec<String>,
    /// Lines of the source that netzy does not know: number, text, kind of error, message.
    pub problems: Vec<(usize, String, &'static str, String)>,
    pub notes: Vec<String>,
    pub ports: Vec<(String, String)>,
}

/// Guesses whose configuration this is.
pub fn detect(text: &str) -> Vendor {
    let has = |w: &[&str]| text.lines().filter(|l| w.iter().any(|w| l.trim_start().starts_with(w))).count();
    let huawei = has(&["sysname ", "#", "undo ", "stp ", "ospf ", "port link-type", "ip route-static", "vlan batch", "interface Vlanif", "display "]);
    let cisco = has(&["hostname ", "!", "no ", "switchport", "spanning-tree ", "router ", "ip route ", "interface Vlan", "service ", "show "]) - has(&["interface Vlanif"]);
    if huawei > cisco { Vendor::Huawei } else { Vendor::Cisco }
}

fn detect_kind(text: &str) -> Kind {
    let has = |w: &[&str]| text.lines().any(|l| w.iter().any(|w| l.trim_start().starts_with(w)));
    if !has(&["switchport", "port link-type", "port hybrid", "port default", "port trunk", "vlan ", "undo portswitch", "no switchport"]) {
        Kind::Router
    } else if has(&["ip default-gateway"]) && !has(&["ip routing"]) {
        Kind::Switch
    } else {
        Kind::L3Switch
    }
}

/// Converts configuration text, also from a device whose ports netzy has never seen.
pub fn convert_text(text: &str, from: Option<Vendor>, to: Vendor, kind: Option<Kind>) -> Result<Converted, String> {
    let from = from.unwrap_or_else(|| detect(text));
    if from == to {
        return Err(format!("the text is already in the language of {}", to.language()));
    }
    let kind = kind.unwrap_or_else(|| detect_kind(text));
    if kind == Kind::Host {
        return Err("a computer has no vendor configuration".into());
    }
    let mut names: Vec<String> = vec![];
    for l in text.lines() {
        let Some(n) = l.trim_end().strip_prefix("interface ") else { continue };
        let n = n.replace(' ', "");
        let n = n.split('.').next().unwrap_or("");
        let low = n.to_lowercase();
        let port = n.contains(|c: char| c.is_ascii_digit()) && n.starts_with(|c: char| c.is_ascii_alphabetic()) && !["vlan", "loopback", "null", "tunnel", "port-channel", "eth-trunk", "meth", "bvi", "dialer", "virtual-template"].iter().any(|w| low.starts_with(w));
        if port && !names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
            names.push(n.into());
        }
    }
    if names.is_empty() {
        names = (0..kind.default_ports()).map(|i| kind.port_name(from, i)).collect();
    }
    let mut lab = Lab::new("convert");
    let name = "device";
    let d = lab.add_device(name, kind, from, Some(names.len().min(200)))?;
    lab.devices[d].names = names;
    lab.devices[d].factory();
    let problems = lab.load_config(d, text, true);
    let (new, notes) = convert(&lab.devices[d], to);
    let ports = lab.devices[d].ifaces.iter().zip(&new.ifaces).map(|(a, b)| (a.name.clone(), b.name.clone())).filter(|(a, b)| a != b).collect();
    // Every port of the text appears, also an empty one that has to be switched on.
    let config = dialect::config(&new, true);
    Ok(Converted { kind, config, problems, notes, ports })
}

impl Lab {
    /// Exchanges a device for the same one from another vendor; cables and configuration stay.
    pub fn change_vendor(&mut self, d: usize, to: Vendor) -> Vec<String> {
        let old = &self.devices[d];
        if old.kind == Kind::Host || old.vendor == to {
            return vec![];
        }
        let startup = old.startup.clone().map(|lines| {
            let mut x = Lab::new("x");
            let mut dev = old.clone();
            dev.ifaces.iter_mut().for_each(|f| f.peer = None);
            x.devices.push(dev);
            x.load_config(0, &lines.join("\n"), true);
            dialect::config(&convert(&x.devices[0], to).0, true)
        });
        let (mut new, notes) = convert(old, to);
        new.startup = startup;
        self.devices[d] = new;
        notes
    }
}
