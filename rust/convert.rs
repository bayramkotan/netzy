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
    if !d.role.is_empty() && (d.role != "firewall" || d.vendor != Vendor::Fortinet && to != Vendor::Fortinet) {
        return (d.clone(), vec![format!("{} speaks only the language of Cisco here and stays as it is", d.name)]);
    }
    if !d.inspect.is_empty() {
        notes.push("ip inspect was left out: only Cisco has it here; answers from outside need a rule of their own".into());
    }
    if to == Vendor::Fortinet && d.kind != Kind::Router {
        return (d.clone(), vec![format!("{} stays as it is: a FortiGate takes the place of a router, not of a switch", d.name)]);
    }
    let opened = crate::forti::opened(d, to, &mut notes);
    let d = &opened;
    let from = d.vendor;
    let (cisco, huawei) = (to.family() == Vendor::Cisco, to.family() == Vendor::Huawei);
    let mut n = d.clone();
    n.vendor = to;
    // Only these two make firewalls here; for the others it is a router from now on.
    if n.role == "firewall" && !matches!(to, Vendor::Cisco | Vendor::Fortinet) {
        n.role = "";
    }
    n.names = if d.names.is_empty() { vec![] } else { port_names(d, to) };
    (n.text, n.draft, n.past) = (vec![], None, vec![]);
    // What is said to be left out has to be gone, or it would go on working without being seen.
    n.inspect.clear();
    for f in n.ifaces.iter_mut() {
        (f.inspect_in, f.inspect_out) = (None, None);
    }
    if !d.kept.is_empty() {
        notes.push("users, clock and monitoring of the device were left out: every vendor writes them in its own way".into());
        n.kept.clear();
    }
    let blank = n.bare();
    // Names first, because routes and subinterfaces refer to them.
    let mut names: Vec<(String, String)> = vec![];
    for (i, f) in d.ifaces.iter().enumerate() {
        let new = match f.kind {
            PortKind::Physical => blank.ifaces[i].name.clone(),
            PortKind::Sub { parent } => {
                let own = f.name.rsplit_once('.').and_then(|x| x.1.parse::<u32>().ok()).filter(|n| *n > 0);
                format!("{}.{}", blank.ifaces[parent].name, own.or(f.tag.map(|t| t.0 as u32)).unwrap_or(1))
            }
            PortKind::Svi(v) => to.vlan_iface(v),
            // Without a name at the new one it is left out below.
            // What is encrypted is another interface at Juniper.
            PortKind::Tunnel(k) if to == Vendor::Juniper && f.tunnel.as_ref().is_some_and(|t| t.guard.is_some()) => format!("st0.{k}"),
            PortKind::Tunnel(k) => to.tunnel_name(k).unwrap_or(f.name.clone()),
            PortKind::Lag(k) => to.lag_name(k, f.mode == Mode::Routed),
            PortKind::Loopback => {
                let mut k = crate::export::number(&f.name).unwrap_or(0);
                // Names of one's own may have the same number or none.
                while names.iter().any(|x| x.1 == format!("{}{k}", to.loopback())) {
                    k += 1;
                }
                if huawei && k > 1023 {
                    notes.push(format!("{}: {} loopbacks end at 1023, this one became LoopBack{}", f.name, to.language(), k % 1024));
                }
                format!("{}{}", to.loopback(), if huawei { k % 1024 } else { k })
            }
        };
        names.push((f.name.clone(), new.clone()));
        n.ifaces[i].name = new;
    }
    names.push((from.null().into(), to.null().into()));
    // VLAN 1 has an interface from the start everywhere, off at Cisco and on elsewhere. Without an address it says nothing.
    if let Some(i) = n.svi(1).filter(|&i| !n.ifaces[i].numbered()) {
        n.ifaces[i].shutdown = to == Vendor::Cisco;
    }
    if n.kind.switches() && n.svi(1).is_none() && !to.written() {
        let mut f = n.blank(to.vlan_iface(1), PortKind::Svi(1));
        f.shutdown = to == Vendor::Cisco;
        n.ifaces.push(f);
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
        if huawei && r.via.is_none() && r.out.as_deref() != Some(to.null()) {
            notes.push(format!("route to {} names only an interface; {} also needs the next hop address on Ethernet", r.net, to.language()));
        }
        if cisco && !r.name.is_empty() {
            r.name = r.name.replace(' ', "-");
        }
    }
    let any = Net::new(Ip::UNSPECIFIED, 0);
    match (to, d.kind) {
        (_, Kind::Switch) if to != Vendor::Cisco => {
            if let Some(g) = n.gateway.take() {
                n.routes.push(Static { net: any, via: Some(g), out: None, distance: to.static_distance(), name: String::new() });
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
        let always = !matches!(to, Vendor::Cisco | Vendor::Arista);
        if always && !d.ip_routing {
            notes.push(format!("ip routing was off; a layer 3 switch of {} always routes", to.language()));
        }
        n.ip_routing = d.ip_routing || always;
    }
    if cisco {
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
    crate::lag::convert(&mut n, &mut notes);
    crate::proto_cli::convert(&mut n, from, &mut notes);
    crate::igp::convert(&mut n, from, &mut notes);
    crate::acl::convert(&mut n, from);
    crate::fence::convert(&mut n, from);
    crate::services::convert(&mut n, d, &mut notes);
    crate::door::convert(&mut n, d, &mut notes);
    crate::tunnel::convert(&mut n, from, &names, &mut notes);
    crate::gate::convert(&mut n, &mut notes);
    crate::six::convert(&mut n, from, &names, &mut notes);
    crate::bgp::convert(&mut n, from, &names, &mut notes);
    crate::meet::convert(&mut n, from);
    crate::kin::convert(&mut n, &mut notes);
    for s in n.policies.values_mut().flatten() {
        // What only the translation of Cisco looks at, and the interface under its new name.
        if to != Vendor::Cisco {
            s.out.clear();
        } else if let Some(x) = names.iter().find(|x| x.0 == s.out) {
            s.out = x.1.clone();
        }
    }
    if to.written() && n.kind.switches() {
        // A port in a VLAN that does not exist is asleep at Cisco; here the text would not be taken.
        for i in 0..n.ports {
            let (v, on) = (n.ifaces[i].access, n.is_switchport(i) && n.ifaces[i].mode != Mode::Trunk);
            if on && !n.vlans.contains_key(&v) {
                notes.push(format!("VLAN {v} was added, because {} belongs to it", n.ifaces[i].name));
                n.vlans.insert(v, vlan_name(v));
            }
        }
    }
    if to == Vendor::Fortinet {
        crate::forti::trim(&mut n, &mut notes);
    }
    if to.written() {
        let (text, more) = crate::export::write(&n, true);
        notes.extend(more);
        n.text.clear();
        dialect::settle(&mut n, text);
    } else if to == Vendor::Aruba {
        notes.extend(crate::export::write(&n, true).1);
    }
    n.forget();
    (n, notes)
}

fn port(n: &mut Device, i: usize, from: Vendor, notes: &mut Vec<String>) {
    let switch = n.kind.switches();
    let f = &mut n.ifaces[i];
    let to = n.vendor;
    if let (Some((v, true)), true) = (f.tag, to != Vendor::Cisco) {
        notes.push(format!("{}: native VLAN {v} on a subinterface has no counterpart in {}, the frames are tagged now", f.name, to.language()));
        f.tag = Some((v, false));
    }
    if !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) || !switch || f.mode == Mode::Routed {
        return;
    }
    let untouched = f.mode == Mode::Access && f.access == 1 && f.desc.is_empty() && !f.edge && f.stp_cost.is_none() && f.stp_prio.is_none();
    if from.family() == to.family() {
        // Close relatives: only what a port does when nobody has said anything is different.
        match to {
            Vendor::Cisco if untouched => f.mode = Mode::Auto,
            _ if to == Vendor::Arista || to == Vendor::Aruba || to.is_kin() || to.written() => {
                if f.mode == Mode::Desirable {
                    notes.push(format!("{}: {} does not negotiate trunks (DTP), the port is a fixed trunk now", f.name, to.language()));
                }
                f.mode = if matches!(f.mode, Mode::Trunk | Mode::Desirable) { Mode::Trunk } else { Mode::Access };
                f.negotiate = true;
            }
            Vendor::Huawei if untouched => hybrid(f),
            Vendor::Comware if f.mode == Mode::Hybrid && f.native == 1 && f.allowed == Vlans::none() && f.untagged.iter().eq([1]) => f.mode = Mode::Access,
            _ => {}
        }
        return;
    }
    if from.family() == Vendor::Cisco {
        if untouched && from != Vendor::Cisco && to == Vendor::Huawei {
            return hybrid(f);
        }
        match f.mode {
            Mode::Auto if f.access == 1 && to == Vendor::Huawei => hybrid(f),
            Mode::Auto => f.mode = Mode::Access,
            Mode::Desirable => {
                f.mode = Mode::Trunk;
                notes.push(format!("{}: {} does not negotiate trunks (DTP), the port is a fixed trunk now", f.name, to.language()));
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
            f.mode = if f.native == 1 && to == Vendor::Cisco { Mode::Auto } else { Mode::Access };
        } else {
            f.mode = Mode::Trunk;
            if plain.iter().any(|v| *v != f.native) {
                notes.push(format!("{}: {} sends only the native VLAN {} without a tag, a hybrid port could send {}", f.name, to.language(), f.native, f.untagged));
            }
            let extra = f.untagged.clone();
            extra.iter().for_each(|v| f.allowed.set(v, true));
        }
        f.native = if f.mode == Mode::Trunk { f.native } else { 1 };
    } else if untouched && to == Vendor::Cisco {
        f.mode = Mode::Auto;
    }
    if f.mode != Mode::Trunk {
        f.allowed = Vlans::all();
    }
}

fn hybrid(f: &mut Iface) {
    f.mode = Mode::Hybrid;
    f.native = 1;
    f.allowed = Vlans::none();
    f.untagged = Vlans::none();
    f.untagged.set(1, true);
}

/// The usual names of the ports at the other vendor, each one once.
fn port_names(d: &Device, to: Vendor) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for (i, f) in d.ifaces[..d.ports].iter().enumerate() {
        // Arista simply counts: Ethernet1, Ethernet2, ...
        let counts = |v: Vendor| v.written() || v.is_kin() || matches!(v, Vendor::Arista | Vendor::Aruba);
        let mut name = if counts(to) || counts(d.vendor) { d.kind.port_name(to, i) } else { port_name(&f.name, d.kind, d.vendor, to) };
        let mut k = i;
        while out.contains(&name) {
            name = d.kind.port_name(to, k);
            k += 1;
        }
        out.push(name);
    }
    out
}

/// `Gi1/0/24` and `GE0/0/24`, `Fa0/1` and `Eth0/0/1`.
fn port_name(name: &str, kind: Kind, from: Vendor, to: Vendor) -> String {
    let cut = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
    let (word, num) = name.split_at(cut);
    let types = [
        ["FastEthernet", "Ethernet", "Ethernet"],
        ["TenGigabitEthernet", "XGigabitEthernet", "Ten-GigabitEthernet"],
        ["FortyGigabitEthernet", "40GE", "FortyGigE"],
        ["HundredGigE", "100GE", "HundredGigE"],
    ];
    let column = |v: Vendor| match v {
        Vendor::Huawei => 1,
        Vendor::Comware => 2,
        _ => 0,
    };
    let mut n: Vec<u32> = num.split('/').filter_map(|x| x.parse().ok()).collect();
    // First to slot/subslot/port with stack members counted from 1, then to the habit of the other side.
    if n.len() == 2 {
        n.insert(0, if kind.switches() { 1 } else { 0 });
    } else if n.len() == 3 && kind.switches() && from == Vendor::Huawei {
        n[0] += 1;
    }
    if n.len() == 3 {
        match to {
            Vendor::Huawei if kind.switches() => n[0] = n[0].saturating_sub(1),
            Vendor::Cisco if kind != Kind::L3Switch && n[0] <= 1 => {
                n.remove(0);
            }
            Vendor::Comware if !kind.switches() && n[0] == 0 => {
                n.remove(0);
            }
            _ => {}
        }
    }
    let word = types.iter().find(|t| t[column(from)] == word).map(|t| t[column(to)]).unwrap_or(word);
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
    if let Some(v) = own_shape(text) {
        return v;
    }
    let has = |w: &[&str]| text.lines().filter(|l| w.iter().any(|w| l.trim_start().starts_with(w))).count();
    let huawei = has(&["sysname ", "#", "undo ", "stp ", "ospf ", "port link-type", "ip route-static", "vlan batch", "interface Vlanif", "display "]);
    let cisco = has(&["hostname ", "!", "no ", "switchport", "spanning-tree ", "router ", "ip route ", "interface Vlan", "service ", "show "]) - has(&["interface Vlanif"]);
    if huawei > cisco {
        let hp = has(&["port access vlan", "port trunk permit", "port link-mode", "interface Vlan-interface", "vlan-type dot1q", "stp global", "undo stp global"]) + has(&["interface GigabitEthernet1/0/"]).min(1)
            // Huawei counts slot, card and port; an HPE router leaves the slot out.
            + text.lines().any(|l| l.trim_end().strip_prefix("interface GigabitEthernet").is_some_and(|n| n.matches('/').count() == 1)) as usize;
        let own = has(&["vlan batch", "port default vlan", "port trunk allow-pass", "interface Vlanif", "undo portswitch", "dot1q termination", "stp enable"]);
        return if hp > own { Vendor::Comware } else { Vendor::Huawei };
    }
    let arista = text.lines().any(|l| {
        let l = l.trim();
        let slash = |p: &str| l.strip_prefix(p).and_then(|r| r.split(' ').next()).is_some_and(|w| w.contains('/') && w.starts_with(|c: char| c.is_ascii_digit()));
        l.contains("EOS") || slash("ip address ") || slash("ip route ") || l.strip_prefix("interface Ethernet").is_some_and(|r| r.chars().all(|c| c.is_ascii_digit()))
    });
    if arista { Vendor::Arista } else { Vendor::Cisco }
}

/// Vendors whose lines look like nobody else's.
pub(crate) fn own_shape(text: &str) -> Option<Vendor> {
    let line = |w: &[&str]| text.lines().any(|l| w.iter().any(|w| l.trim_start().starts_with(w)));
    if text.contains("config-version=") || line(&["config system interface", "config firewall ", "config system global", "config router "]) {
        Some(Vendor::Fortinet)
    } else if text.contains("RouterOS") || line(&["/interface", "/ip address", "/ip/address", "/system identity"]) {
        Some(Vendor::Mikrotik)
    } else if line(&["set / ", "network-instance ", "admin-state "]) {
        Some(Vendor::Nokia)
    } else if line(&["set system host-name", "set version ", "set interfaces ", "set vlans ", "routing-options {", "host-name "]) || line(&["interfaces {"]) {
        Some(Vendor::Juniper)
    } else if text.contains("ZXR10") || line(&["switchvlan-configuration", "interface gei-", "interface xgei-", "interface smartgroup", "ipv4-access-list "]) {
        Some(Vendor::Zte)
    } else if text.contains("OS10") || line(&["interface ethernet1/1/", "interface ethernet 1/1/", "vrrp-group ", "remote-as "]) && !line(&["set ", "neighbor-group"]) {
        Some(Vendor::Dell)
    } else if text.contains("RGOS") || text.contains("Ruijie") || line(&["interface AggregatePort", "port-group ", "interface GigabitEthernet 0/", "interface VLAN "]) && !line(&["sysname ", "undo "]) {
        Some(Vendor::Ruijie)
    } else if text.contains("AOS-CX") || line(&["interface 1/1/", "vlan trunk allowed", "vlan access "]) {
        Some(Vendor::Aruba)
    } else {
        None
    }
}

fn detect_kind(text: &str) -> Kind {
    if let Some(v) = own_shape(text) {
        let has = |w: &[&str]| text.lines().any(|l| w.iter().any(|w| l.contains(w)));
        return match v {
            Vendor::Fortinet => Kind::Router,
            Vendor::Mikrotik if !has(&["bridge port", "bridge vlan"]) => Kind::Router,
            Vendor::Juniper if !has(&["ethernet-switching", "irb"]) => Kind::Router,
            Vendor::Nokia if !has(&["bridged", "mac-vrf"]) => Kind::Router,
            Vendor::Aruba if !has(&["vlan "]) => Kind::Router,
            Vendor::Ruijie | Vendor::Dell | Vendor::Zte if !has(&["switchport", "interface vlan", "interface VLAN", "\nvlan "]) => Kind::Router,
            _ => Kind::L3Switch,
        };
    }
    let has = |w: &[&str]| text.lines().any(|l| w.iter().any(|w| l.trim_start().starts_with(w)));
    if !has(&["switchport", "port link-type", "port hybrid", "port default", "port trunk", "port access", "port link-mode", "vlan ", "undo portswitch", "no switchport"]) {
        Kind::Router
    } else if has(&["ip default-gateway"]) && !has(&["ip routing"]) {
        Kind::Switch
    } else {
        Kind::L3Switch
    }
}

/// Converts configuration text, also from a device whose ports netzy has never seen.
pub fn convert_text(text: &str, from: Option<Vendor>, to: Vendor, kind: Option<Kind>, real: &[String]) -> Result<Converted, String> {
    let from = from.unwrap_or_else(|| detect(text));
    if to == from {
        return Err(format!("the text is already in the language of {}", to.language()));
    }
    let kind = kind.unwrap_or_else(|| detect_kind(text));
    if kind == Kind::Host {
        return Err("a computer has no vendor configuration".into());
    }
    let mut names: Vec<String> = vec![];
    if from.written() {
        names = crate::console::mentioned(from, kind, text);
    }
    for l in text.lines().filter(|_| !from.written()) {
        let Some(n) = l.trim_end().strip_prefix("interface ") else { continue };
        let n = n.replace(' ', "");
        let n = n.split('.').next().unwrap_or("");
        let low = n.to_lowercase();
        let port = n.contains(|c: char| c.is_ascii_digit()) && (n.starts_with(|c: char| c.is_ascii_alphabetic()) || from == Vendor::Aruba) && !["vlan", "loopback", "null", "tunnel", "port-channel", "aggregateport", "smartgroup", "eth-trunk", "meth", "bvi", "dialer", "virtual-template"].iter().any(|w| low.starts_with(w));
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
    if !real.is_empty() {
        let dev = &lab.devices[d];
        let (config, notes) = crate::export::export(dev, to, real);
        let ports = dev.ifaces[..dev.ports].iter().enumerate().map(|(i, f)| (f.name.clone(), real.get(i).cloned().unwrap_or(kind.port_name(to, i)))).collect();
        return Ok(Converted { kind, config, problems, notes, ports });
    }
    let (new, notes) = convert(&lab.devices[d], to);
    let ports = lab.devices[d].ifaces[..lab.devices[d].ports].iter().zip(&new.ifaces).map(|(a, b)| (a.name.clone(), b.name.clone())).filter(|(a, b)| a != b).collect();
    // Every port of the text appears, also an empty one that has to be switched on.
    let config = crate::export::loading(to, dialect::config(&new, true));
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
        if to != Vendor::Mikrotik {
            new.startup = startup;
        }
        self.devices[d] = new;
        notes
    }
}
