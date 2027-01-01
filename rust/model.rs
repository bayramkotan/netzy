//! The vendor-neutral state of a lab. Command dialects read and change this and nothing else.
use crate::net::*;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Router,
    /// Layer 2 switch with a management address.
    Switch,
    /// Switch that also routes.
    L3Switch,
    Host,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s.to_lowercase().as_str() {
            "router" => Kind::Router,
            "switch" => Kind::Switch,
            "l3switch" | "l3-switch" => Kind::L3Switch,
            "host" | "pc" => Kind::Host,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Router => "router",
            Kind::Switch => "switch",
            Kind::L3Switch => "l3switch",
            Kind::Host => "host",
        }
    }
    pub fn switches(self) -> bool {
        matches!(self, Kind::Switch | Kind::L3Switch)
    }
    pub fn default_ports(self) -> usize {
        match self {
            Kind::Router => 4,
            Kind::Host => 1,
            _ => 24,
        }
    }
    pub fn port_name(self, vendor: Vendor, i: usize) -> String {
        match self {
            Kind::Host => format!("eth{i}"),
            _ if vendor == Vendor::Arista => format!("Ethernet{}", i + 1),
            _ if vendor == Vendor::Dell => format!("ethernet1/1/{}", i + 1),
            Kind::Router if vendor == Vendor::Zte => format!("gei-0/1/0/{}", i + 1),
            _ if vendor == Vendor::Zte => format!("gei-0/1/1/{}", i + 1),
            Kind::L3Switch if vendor == Vendor::Ruijie => format!("GigabitEthernet0/{}", i + 1),
            _ if vendor == Vendor::Aruba => format!("1/1/{}", i + 1),
            _ if vendor == Vendor::Juniper => format!("ge-0/0/{i}"),
            _ if vendor == Vendor::Mikrotik => format!("ether{}", i + 1),
            _ if vendor == Vendor::Fortinet => format!("port{}", i + 1),
            _ if vendor == Vendor::Nokia => format!("ethernet-1/{}", i + 1),
            Kind::Switch if vendor == Vendor::Comware => format!("GigabitEthernet1/0/{}", i + 1),
            Kind::Router if vendor == Vendor::Huawei => format!("GigabitEthernet0/0/{i}"),
            Kind::Switch | Kind::L3Switch if vendor == Vendor::Huawei => format!("GigabitEthernet0/0/{}", i + 1),
            Kind::Router => format!("GigabitEthernet0/{i}"),
            Kind::Switch => format!("GigabitEthernet0/{}", i + 1),
            Kind::L3Switch => format!("GigabitEthernet1/0/{}", i + 1),
        }
    }
}

/// Whose command language a device speaks. The simulation itself is the same for all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Vendor {
    Cisco,
    Huawei,
    /// Arista EOS: close to Cisco IOS.
    Arista,
    /// HPE and H3C: close to Huawei VRP.
    Comware,
    /// Aruba AOS-CX: close to Cisco IOS.
    Aruba,
    Juniper,
    Mikrotik,
    /// Nokia SR Linux.
    Nokia,
    /// Ruijie RGOS, Dell OS10 and ZTE ZXR10: relatives of Cisco IOS, see kin.rs.
    Ruijie,
    Dell,
    Zte,
    /// Fortinet FortiGate: a firewall, see forti.rs. Not in `ALL`, because it only comes as one kind of device.
    Fortinet,
}

impl Vendor {
    pub const ALL: [Vendor; 11] = [Vendor::Cisco, Vendor::Huawei, Vendor::Arista, Vendor::Aruba, Vendor::Comware, Vendor::Juniper, Vendor::Mikrotik, Vendor::Nokia, Vendor::Ruijie, Vendor::Dell, Vendor::Zte];
    pub fn parse(s: &str) -> Option<Vendor> {
        match s.to_lowercase().as_str() {
            "hp" | "hpe" | "h3c" => Some(Vendor::Comware),
            // The systems by their names.
            "ios" | "ios-xe" => Some(Vendor::Cisco),
            "vrp" => Some(Vendor::Huawei),
            "eos" => Some(Vendor::Arista),
            "aos-cx" | "aoscx" => Some(Vendor::Aruba),
            "junos" => Some(Vendor::Juniper),
            "routeros" => Some(Vendor::Mikrotik),
            "srlinux" | "sr-linux" => Some(Vendor::Nokia),
            "rgos" | "reyee" => Some(Vendor::Ruijie),
            "os10" | "dell-emc" | "smartfabric" => Some(Vendor::Dell),
            "zxr10" | "rosng" => Some(Vendor::Zte),
            "fortios" | "fortigate" | "forti" | "fortinet" => Some(Vendor::Fortinet),
            s => Vendor::ALL.into_iter().find(|v| v.name() == s),
        }
    }
    /// For messages: cisco, huawei, ...
    pub fn names() -> String {
        format!("{}, and fortinet for firewalls", Vendor::ALL.map(Vendor::name).join(", "))
    }
    pub fn read(s: &str) -> Result<Vendor, String> {
        Vendor::parse(s).ok_or_else(|| format!("unknown vendor {s}; there are {}", Vendor::names()))
    }
    /// The way of counting this one shares: Cisco or Huawei.
    pub fn family(self) -> Vendor {
        match self {
            Vendor::Huawei | Vendor::Comware => Vendor::Huawei,
            _ => Vendor::Cisco,
        }
    }
    /// The configuration itself is what the device keeps (`Device::text`), and everything else follows from it.
    pub fn written(self) -> bool {
        matches!(self, Vendor::Juniper | Vendor::Mikrotik | Vendor::Nokia | Vendor::Fortinet)
    }
    pub fn name(self) -> &'static str {
        match self {
            Vendor::Cisco => "cisco",
            Vendor::Huawei => "huawei",
            Vendor::Arista => "arista",
            Vendor::Comware => "comware",
            Vendor::Aruba => "aruba",
            Vendor::Juniper => "juniper",
            Vendor::Mikrotik => "mikrotik",
            Vendor::Nokia => "nokia",
            Vendor::Ruijie => "ruijie",
            Vendor::Dell => "dell",
            Vendor::Zte => "zte",
            Vendor::Fortinet => "fortinet",
        }
    }
    pub fn language(self) -> &'static str {
        match self {
            Vendor::Cisco => "Cisco IOS",
            Vendor::Huawei => "Huawei VRP",
            Vendor::Arista => "Arista EOS",
            Vendor::Comware => "H3C / HPE Comware",
            Vendor::Aruba => "Aruba AOS-CX",
            Vendor::Juniper => "Juniper Junos",
            Vendor::Mikrotik => "MikroTik RouterOS 7",
            Vendor::Nokia => "Nokia SR Linux",
            Vendor::Ruijie => "Ruijie RGOS",
            Vendor::Dell => "Dell SmartFabric OS10",
            Vendor::Zte => "ZTE ZXR10",
            Vendor::Fortinet => "Fortinet FortiOS",
        }
    }
    /// How much a static route is trusted when nothing is said about it.
    pub fn static_distance(self) -> u8 {
        match self {
            Vendor::Huawei | Vendor::Comware => 60,
            Vendor::Juniper | Vendor::Nokia => 5,
            Vendor::Fortinet => 10,
            _ => 1,
        }
    }
    pub fn vlan_iface(self, vlan: u16) -> String {
        let word = match self {
            Vendor::Huawei => "Vlanif",
            Vendor::Comware => "Vlan-interface",
            Vendor::Aruba | Vendor::Mikrotik | Vendor::Dell | Vendor::Zte => "vlan",
            Vendor::Ruijie => "VLAN",
            Vendor::Juniper => "irb.",
            Vendor::Nokia => "irb0.",
            _ => "Vlan",
        };
        format!("{word}{vlan}")
    }
    pub fn null(self) -> &'static str {
        match self {
            Vendor::Huawei | Vendor::Comware => "NULL0",
            Vendor::Aruba => "nullroute",
            Vendor::Dell => "null0",
            Vendor::Zte => "null1",
            Vendor::Juniper => "discard",
            Vendor::Mikrotik | Vendor::Nokia | Vendor::Fortinet => "blackhole",
            _ => "Null0",
        }
    }
    pub fn loopback(self) -> &'static str {
        match self {
            Vendor::Huawei | Vendor::Comware => "LoopBack",
            Vendor::Aruba | Vendor::Mikrotik | Vendor::Dell | Vendor::Zte => "loopback",
            Vendor::Juniper => "lo0.",
            Vendor::Nokia => "lo",
            _ => "Loopback",
        }
    }
}

/// The name a VLAN has when nobody named it.
pub fn vlan_name(v: u16) -> String {
    if v == 1 { "default".into() } else { format!("VLAN{v:04}") }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PortKind {
    Physical,
    Sub { parent: usize },
    Svi(u16),
    Loopback,
    /// Several cables as one.
    Lag(u16),
    /// One end of a VPN.
    Tunnel(u32),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    Routed,
    Access,
    Trunk,
    /// Negotiated: a trunk when the other end wants one.
    Auto,
    Desirable,
    /// Tagged for the VLANs in `allowed`, untagged for those in `untagged`.
    Hybrid,
}

#[derive(Clone, Default)]
pub struct Counters {
    pub rx: u64,
    pub rx_bytes: u64,
    pub tx: u64,
    pub tx_bytes: u64,
}

#[derive(Clone)]
pub struct Iface {
    pub name: String,
    pub kind: PortKind,
    pub mac: Mac,
    pub shutdown: bool,
    pub desc: String,
    /// The first address is the primary one.
    pub ips: Vec<Net>,
    pub mode: Mode,
    pub negotiate: bool,
    pub access: u16,
    pub native: u16,
    pub allowed: Vlans,
    pub untagged: Vlans,
    /// 802.1Q number of a subinterface, and whether it takes untagged frames.
    pub tag: Option<(u16, bool)>,
    pub speed: String,
    pub duplex: String,
    pub stp_cost: Option<u32>,
    pub stp_prio: Option<u16>,
    /// Only a computer is expected here (portfast).
    pub edge: bool,
    pub ospf_cost: Option<u16>,
    pub ospf_prio: Option<u8>,
    /// OSPF switched on for this interface alone.
    pub ospf_area: Option<u32>,
    pub ospf_passive: Option<bool>,
    pub igp: BTreeMap<crate::igp::P, crate::igp::On>,
    /// Kilobits a second and tens of microseconds, as written at Cisco.
    pub bandwidth: Option<u32>,
    pub delay: Option<u32>,
    /// The bundle a port belongs to, and how it finds out about the other end.
    pub bundle: Option<(u16, crate::lag::Bond)>,
    /// Shared gateway addresses (VRRP, HSRP) by group.
    pub gates: BTreeMap<u8, crate::gate::Group>,
    pub six: crate::six::Six,
    pub tunnel: Option<crate::tunnel::Tunnel>,
    /// What it does not say about itself (LLDP, CDP).
    pub shy: crate::meet::Shy,
    /// Names of the lists that packets are checked against, coming in and going out.
    pub inspect_in: Option<String>,
    pub inspect_out: Option<String>,
    pub acl_in: Option<String>,
    pub acl_out: Option<String>,
    pub acl6_in: Option<String>,
    pub acl6_out: Option<String>,
    /// Gives addresses to who asks here, where a vendor wants that said.
    pub serve: bool,
    /// Servers that questions for an address are passed on to.
    pub relay: Vec<Ip>,
    /// A computer that asks for its address.
    pub client: bool,
    /// Inside (true) or outside of the address translation.
    pub nat_side: Option<bool>,
    pub count: Counters,
    /// The other end of the cable: device, port, one-way delay in microseconds.
    pub peer: Option<(usize, usize, u64)>,
}

impl Iface {
    /// Has it an address, of either kind?
    pub fn numbered(&self) -> bool {
        !self.ips.is_empty() || self.six != Default::default()
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Static {
    /// Always a network address.
    pub net: Net,
    pub via: Option<Ip>,
    /// Interface name; the null interface discards.
    pub out: Option<String>,
    pub distance: u8,
    pub name: String,
}

#[derive(Clone, Copy)]
pub struct Learned {
    pub mac: Mac,
    pub iface: usize,
    pub at: u64,
}

#[derive(Clone)]
pub struct Device {
    pub name: String,
    pub id: u16,
    pub kind: Kind,
    pub vendor: Vendor,
    /// What it is used for, see gear.rs. Empty: just what its kind says.
    pub role: &'static str,
    /// Services a server does not offer.
    pub off: std::collections::BTreeSet<&'static str>,
    /// Firewall: rules that remember what went out, and what they remember.
    pub inspect: BTreeMap<String, std::collections::BTreeSet<&'static str>>,
    pub flows: Vec<(&'static str, (Ip, Ip, u16))>,
    /// Port names that differ from the usual ones, for a configuration from a real device.
    pub names: Vec<String>,
    pub on: bool,
    pub hostname: String,
    pub ports: usize,
    pub pos: Option<(f64, f64)>,
    pub ifaces: Vec<Iface>,
    pub vlans: BTreeMap<u16, String>,
    pub routes: Vec<Static>,
    /// Passes IPv6 packets on.
    pub six_routing: bool,
    pub routes6: Vec<crate::six::Static6>,
    pub ospf6: Option<crate::six::Ospf6>,
    pub gateway6: Option<crate::six::Ip6>,
    /// Neighbours by interface and address, and packets that wait for one.
    pub near6: BTreeMap<(usize, crate::six::Ip6), Mac>,
    pub waiting6: Vec<(usize, crate::six::Ip6, crate::six::P6)>,
    pub gateway: Option<Ip>,
    pub ip_routing: bool,
    pub domain_lookup: bool,
    pub banner: String,
    pub stp: crate::proto::Stp,
    pub ospf: Option<crate::proto::Ospf>,
    pub igp: BTreeMap<crate::igp::P, crate::igp::Igp>,
    pub bgp: Option<crate::bgp::Bgp>,
    pub vpn: crate::tunnel::Vpn,
    pub acls: BTreeMap<String, crate::acl::Acl>,
    pub acls6: BTreeMap<String, Vec<crate::fence::Rule6>>,
    pub hits6: BTreeMap<(String, u32), u64>,
    /// How many packets a rule decided about: list and number of the rule.
    pub hits: BTreeMap<(String, u32), u64>,
    /// Messages of the device, the newest last. Gone with a restart.
    pub journal: Vec<String>,
    pub dhcp_on: bool,
    pub pools: BTreeMap<String, crate::services::Pool>,
    /// Addresses no pool gives away.
    pub excluded: Vec<crate::services::Span>,
    /// Servers a relay asks, under the number of their group (ZTE).
    pub relays: BTreeMap<u16, BTreeMap<u16, Ip>>,
    pub leases: BTreeMap<Ip, (Mac, String)>,
    pub nat: Vec<crate::services::Nat>,
    /// Doors from outside: port forwarding and fixed addresses.
    pub doors: Vec<crate::door::Door>,
    /// Route policies and prefix lists.
    pub policies: BTreeMap<String, Vec<crate::rules::Step>>,
    pub prefixes: BTreeMap<String, Vec<crate::rules::Prefix>>,
    /// Lists of communities by name.
    pub communities: BTreeMap<String, Vec<crate::extra::Marked>>,
    /// LLDP, where somebody has said something about it; CDP only when it is switched off.
    pub lldp: Option<bool>,
    /// Users, clock, monitoring: kept word by word.
    pub kept: crate::kept::Kept,
    /// A security device: its zones and policies. None: whatever is routed may pass.
    pub wall: Option<crate::wall::Wall>,
    pub no_cdp: bool,
    pub nat_table: Vec<crate::services::Talk>,
    /// The configuration, statement by statement, where it is what the device keeps.
    pub text: Vec<String>,
    /// Changes that wait for a commit.
    pub draft: Option<Vec<String>>,
    /// What was committed before, the newest first.
    pub past: Vec<Vec<String>>,
    pub startup: Option<Vec<String>>,
    pub booted: u64,
    pub arp: BTreeMap<Ip, Learned>,
    pub macs: BTreeMap<(u16, Mac), Learned>,
    /// Packets of a host waiting for an ARP answer.
    pub waiting: Vec<(usize, Ip, Packet)>,
}

#[derive(Clone)]
pub struct Route {
    pub code: char,
    /// OSPF: IA between areas, E2 from outside.
    pub sub: &'static str,
    pub metric: u32,
    pub net: Net,
    pub distance: u8,
    pub via: Option<Ip>,
    pub out: Option<String>,
    /// Where packets really leave: interface and the neighbour to ask for (none: the destination itself).
    pub hop: Option<(usize, Option<Ip>)>,
}

impl Device {
    pub fn new(name: &str, id: u16, kind: Kind, vendor: Vendor, ports: usize) -> Device {
        let mut d = Device {
            name: name.into(),
            id,
            kind,
            vendor,
            role: "",
            off: Default::default(),
            inspect: BTreeMap::new(),
            flows: vec![],
            names: vec![],
            on: true,
            hostname: name.into(),
            ports,
            pos: None,
            ifaces: vec![],
            vlans: BTreeMap::new(),
            routes: vec![],
            six_routing: false,
            routes6: vec![],
            ospf6: None,
            gateway6: None,
            near6: BTreeMap::new(),
            waiting6: vec![],
            gateway: None,
            ip_routing: false,
            domain_lookup: true,
            banner: String::new(),
            stp: crate::proto::Stp::new(vendor),
            ospf: None,
            igp: BTreeMap::new(),
            bgp: None,
            vpn: Default::default(),
            acls: BTreeMap::new(),
            acls6: BTreeMap::new(),
            hits6: BTreeMap::new(),
            hits: BTreeMap::new(),
            journal: vec![],
            dhcp_on: false,
            pools: BTreeMap::new(),
            excluded: vec![],
            relays: BTreeMap::new(),
            leases: BTreeMap::new(),
            nat: vec![],
            doors: vec![],
            nat_table: vec![],
            policies: BTreeMap::new(),
            prefixes: BTreeMap::new(),
            communities: BTreeMap::new(),
            lldp: None,
            kept: vec![],
            wall: None,
            no_cdp: false,
            text: vec![],
            draft: None,
            past: vec![],
            startup: None,
            booted: 0,
            arp: BTreeMap::new(),
            macs: BTreeMap::new(),
            waiting: vec![],
        };
        d.factory();
        d
    }

    /// Back to an empty configuration. Cables stay in.
    pub fn factory(&mut self) {
        if self.vendor.written() && self.kind != Kind::Host {
            self.draft = None;
            self.past.clear();
            let text = self.first_text();
            crate::dialect::settle(self, text);
            return self.forget();
        }
        let peers: Vec<_> = self.ifaces.iter().map(|i| i.peer).collect();
        self.ifaces.clear();
        self.hostname = self.name.clone();
        for i in 0..self.ports {
            let name = self.names.get(i).cloned().unwrap_or_else(|| self.kind.port_name(self.vendor, i));
            let mut f = self.blank(name, PortKind::Physical);
            f.mac = Mac(f.mac.0 + 1 + i as u64);
            self.port_default(&mut f);
            f.peer = peers.get(i).copied().flatten();
            self.ifaces.push(f);
        }
        self.vlans.clear();
        if self.kind.switches() {
            self.vlans.insert(1, "default".into());
            let mut v = self.blank(self.vendor.vlan_iface(1), PortKind::Svi(1));
            v.shutdown = self.vendor == Vendor::Cisco;
            self.ifaces.push(v);
        }
        self.routes.clear();
        self.gateway = None;
        // A Huawei layer 3 switch routes from the start.
        self.ip_routing = self.kind == Kind::Router || self.kind == Kind::L3Switch && !matches!(self.vendor, Vendor::Cisco | Vendor::Arista);
        self.domain_lookup = true;
        self.banner.clear();
        self.stp = crate::proto::Stp::new(self.vendor);
        self.ospf = None;
        self.igp.clear();
        self.bgp = None;
        self.lldp = None;
        self.kept.clear();
        self.no_cdp = false;
        self.vpn = Default::default();
        self.acls.clear();
        self.acls6.clear();
        self.inspect.clear();
        self.off.clear();
        self.no_services();
        self.no_six();
        self.leases.clear();
        self.forget();
    }

    /// What an untouched port of this device does.
    pub fn port_default(&self, f: &mut Iface) {
        let switch = self.kind.switches();
        match self.vendor {
            Vendor::Cisco => {
                f.shutdown = self.kind == Kind::Router;
                f.mode = if switch { Mode::Auto } else { Mode::Routed };
            }
            Vendor::Arista | Vendor::Comware | Vendor::Aruba | Vendor::Ruijie | Vendor::Dell | Vendor::Zte => {
                f.negotiate = self.vendor != Vendor::Comware;
                f.mode = if switch { Mode::Access } else { Mode::Routed };
            }
            Vendor::Huawei => {
                f.negotiate = false;
                f.mode = if switch { Mode::Hybrid } else { Mode::Routed };
                f.allowed = Vlans::none();
                f.untagged.set(1, true);
            }
            // Nothing until the configuration says so.
            _ => f.shutdown = self.vendor == Vendor::Nokia,
        }
    }

    /// Ends OSPF. Costs stay, as on a device.
    pub fn drop_ospf(&mut self) {
        self.ospf = None;
        for f in &mut self.ifaces {
            f.ospf_area = None;
            f.ospf_passive = None;
        }
    }

    pub fn no_services(&mut self) {
        self.dhcp_on = false;
        self.ifaces.iter_mut().for_each(|f| {
            f.serve = false;
            f.relay.clear();
            f.nat_side = None;
        });
        self.pools.clear();
        self.excluded.clear();
        self.relays.clear();
        self.nat.clear();
        self.doors.clear();
        self.policies.clear();
        self.prefixes.clear();
        self.communities.clear();
    }

    pub fn forget(&mut self) {
        self.flows.clear();
        self.nat_table.clear();
        self.arp.clear();
        self.macs.clear();
        self.waiting.clear();
        self.near6.clear();
        self.waiting6.clear();
        self.hits.clear();
        self.hits6.clear();
        self.journal.clear();
    }

    pub fn base_mac(&self) -> Mac {
        Mac(0x024e_5a00_0000 | (self.id as u64) << 8)
    }

    pub fn blank(&self, name: String, kind: PortKind) -> Iface {
        Iface {
            name,
            kind,
            mac: self.base_mac(),
            shutdown: false,
            desc: String::new(),
            ips: vec![],
            mode: Mode::Routed,
            negotiate: true,
            access: 1,
            native: 1,
            allowed: Vlans::all(),
            untagged: Vlans::none(),
            tag: None,
            bundle: None,
            speed: "auto".into(),
            duplex: "auto".into(),
            stp_cost: None,
            stp_prio: None,
            inspect_in: None,
            inspect_out: None,
            acl_in: None,
            acl_out: None,
            acl6_in: None,
            acl6_out: None,
            edge: false,
            serve: false,
            relay: vec![],
            client: false,
            nat_side: None,
            ospf_cost: None,
            ospf_prio: None,
            ospf_area: None,
            ospf_passive: None,
            igp: BTreeMap::new(),
            bandwidth: None,
            delay: None,
            gates: BTreeMap::new(),
            six: Default::default(),
            tunnel: None,
            shy: Default::default(),
            count: Counters::default(),
            peer: None,
        }
    }

    /// The ports without any configuration, for devices whose text decides everything.
    pub fn bare(&self) -> Device {
        let mut n = self.clone();
        n.ifaces.clear();
        for i in 0..self.ports {
            let usual = self.names.get(i).cloned().unwrap_or_else(|| self.kind.port_name(self.vendor, i));
            let mut f = self.blank(usual, PortKind::Physical);
            f.mac = Mac(f.mac.0 + 1 + i as u64);
            self.port_default(&mut f);
            if let Some(old) = self.ifaces.get(i) {
                f.peer = old.peer;
                f.count = old.count.clone();
            }
            n.ifaces.push(f);
        }
        n.hostname = self.name.clone();
        n.vlans.clear();
        if self.kind.switches() {
            n.vlans.insert(1, "default".into());
        }
        n.routes.clear();
        n.acls.clear();
        n.acls6.clear();
        n.no_services();
        n.no_six();
        n.gateway = None;
        n.ip_routing = self.kind != Kind::Switch;
        n.banner.clear();
        n.stp = crate::proto::Stp::new(self.vendor);
        n.stp.off = Vlans::all();
        n.ospf = None;
        n.igp.clear();
        n.bgp = None;
        n.lldp = None;
        n.kept.clear();
        n.no_cdp = false;
        n.vpn = Default::default();
        n
    }

    /// What a device of these vendors says when it is new.
    fn first_text(&self) -> Vec<String> {
        let port = |i: usize| self.names.get(i).cloned().unwrap_or_else(|| self.kind.port_name(self.vendor, i));
        let ports = (0..self.ports).map(port);
        let switch = self.kind.switches();
        match self.vendor {
            Vendor::Juniper => {
                let mut t = vec![format!("set system host-name {}", self.name)];
                if switch {
                    t.extend(ports.map(|p| format!("set interfaces {p} unit 0 family ethernet-switching")));
                    t.push("set protocols rstp interface all".into());
                }
                t
            }
            Vendor::Mikrotik => {
                let mut t = vec![format!("/system identity set name={}", self.name)];
                if switch {
                    t.push("/interface bridge add name=bridge1".into());
                    t.extend(ports.map(|p| format!("/interface bridge port add bridge=bridge1 interface={p}")));
                }
                t
            }
            _ => {
                // A new SR Linux device is empty. As a switch it starts here with all ports in one network, so that it is one.
                let mut t = vec![format!("set / system name host-name {}", self.name)];
                if switch {
                    for p in ports.collect::<Vec<_>>() {
                        t.extend([format!("set / interface {p} admin-state enable"), format!("set / interface {p} subinterface 0 type bridged"), format!("set / network-instance vlan1 interface {p}.0")]);
                    }
                    t.push("set / network-instance vlan1 type mac-vrf".into());
                }
                t.push("set / network-instance default type default".into());
                t
            }
        }
    }

    pub fn iface(&self, name: &str) -> Option<usize> {
        self.ifaces.iter().position(|i| i.name.eq_ignore_ascii_case(name))
    }

    /// Interface types this device has: those of its ports, then the virtual ones.
    pub fn iface_types(&self) -> Vec<String> {
        let mut t: Vec<String> = vec![];
        for f in self.ifaces.iter().filter(|f| f.kind == PortKind::Physical) {
            let w = f.name.trim_end_matches(|c: char| !c.is_ascii_alphabetic());
            // Aruba's ports are only numbers.
            let w = if w.is_empty() { "1/1/1" } else if self.vendor == Vendor::Zte { "gei-" } else { w };
            if !t.iter().any(|x| x == w) {
                t.push(w.into());
            }
        }
        if self.kind.switches() {
            t.push(self.vendor.vlan_iface(0).trim_end_matches('0').into());
        }
        for (k, l) in self.vendor.lags().iter().enumerate() {
            // HPE has two kinds: between switch ports, and with an address.
            if self.vendor != Vendor::Comware || if k == 0 { self.kind.switches() } else { self.kind != Kind::Switch } {
                t.push(l.to_string());
            }
        }
        if matches!(self.kind, Kind::Router | Kind::L3Switch) || self.vendor != Vendor::Cisco && self.kind == Kind::Switch {
            t.push(self.vendor.loopback().into());
            if self.kind != Kind::Switch {
                t.push(match self.vendor { Vendor::Aruba | Vendor::Dell => "tunnel", Vendor::Zte => "gre_tunnel", _ => "Tunnel" }.into());
            }
            t.push(self.vendor.null().trim_end_matches(['0', '1']).into());
        }
        t
    }

    /// Full name for what a person typed: `g0/1`, `Gi0/1`, `gigabitethernet 0/1.10`, `vlan10`, `lo0`.
    pub fn iface_name(&self, s: &str) -> Option<String> {
        let s = s.replace(' ', "");
        // An access point: its radio has a digit in the name.
        if self.role == "ap" {
            if let Some(i) = self.iface(&s).or_else(|| self.iface(&s.to_lowercase().replacen("do", "Dot11Radio", 1))) {
                return Some(self.ifaces[i].name.clone());
            }
        }
        if self.vendor.written() || self.vendor == Vendor::Aruba && s.starts_with(|c: char| c.is_ascii_digit()) {
            let known = |n: &str| self.iface(n).map(|i| self.ifaces[i].name.clone());
            // ge-0/0/0.0 is the port itself here.
            return known(&s).or_else(|| known(s.strip_suffix(".0")?)).or_else(|| {
                let (p, n) = s.split_once('.')?;
                (self.vendor == Vendor::Aruba && self.kind == Kind::Router && n.parse::<u32>().is_ok_and(|n| n > 0)).then(|| known(p).map(|p| format!("{p}.{n}")))?
            });
        }
        let cut = s.find(|c: char| c.is_ascii_digit())?;
        let (mut word, num) = (s[..cut].to_lowercase(), &s[cut..]);
        if word == "ge" {
            word = "gi".into();
        }
        let t = self.iface_types().into_iter().find(|t| !word.is_empty() && t.to_lowercase().starts_with(&word))?;
        let number = |s: &str, max: u32| s.parse::<u32>().ok().filter(|n| *n <= max);
        match t.to_lowercase().as_str() {
            "vlan" | "vlanif" | "vlan-interface" => number(num, 4094).filter(|n| *n > 0).map(|n| self.vendor.vlan_iface(n as u16)),
            "loopback" => number(num, if self.vendor.family() == Vendor::Cisco { i32::MAX as u32 } else { 1023 }).map(|n| format!("{t}{n}")),
            "lag" | "port-channel" | "aggregateport" | "smartgroup" | "eth-trunk" | "bridge-aggregation" | "route-aggregation" => number(num, 128).filter(|n| *n > 0).map(|n| format!("{t}{n}")),
            "gre_tunnel" => number(num, 4000).and_then(|n| self.vendor.tunnel_name(n)),
            "tunnel" => {
                let huawei = self.vendor == Vendor::Huawei;
                number(if huawei { num.strip_prefix("0/0/").unwrap_or(num) } else { num }, if huawei { 511 } else { 65535 }).and_then(|n| self.vendor.tunnel_name(n))
            }
            "null" => (num == if self.vendor == Vendor::Zte { "1" } else { "0" }).then(|| self.vendor.null().into()),
            _ => {
                let (port, sub) = match num.split_once('.') {
                    Some((p, s)) => (p, Some(s)),
                    None => (num, None),
                };
                let name = format!("{t}{port}");
                self.iface(&name)?;
                match sub {
                    None => Some(name),
                    Some(s) if self.kind == Kind::Router => number(s, u32::MAX - 1).filter(|n| *n > 0).map(|n| format!("{name}.{n}")),
                    _ => None,
                }
            }
        }
    }

    pub fn svi(&self, vlan: u16) -> Option<usize> {
        self.ifaces.iter().position(|f| f.kind == PortKind::Svi(vlan))
    }

    /// Short name as shown in tables: `Gi0/1`, `Vl10`, `Lo0`.
    pub fn short(name: &str) -> String {
        for (l, s) in [("Port-channel", "Po"), ("Port-Channel", "Po"), ("Bridge-Aggregation", "BAGG"), ("Route-Aggregation", "RAGG"), ("GigabitEthernet", "Gi"), ("Dot11Radio", "Do"), ("ethernet-", "e"), ("Ten-GigabitEthernet", "XGE"), ("Ethernet", "Et"), ("Vlan-interface", "Vlan-int"), ("Vlanif", "Vlanif"), ("Vlan", "Vl"), ("Loopback", "Lo"), ("LoopBack", "Lo"), ("Tunnel", "Tu")] {
            if let Some(r) = name.strip_prefix(l) {
                return format!("{s}{r}");
            }
        }
        name.into()
    }

    /// Finds the interface or creates a virtual one (subinterface, VLAN, loopback).
    pub fn ensure_iface(&mut self, full: &str) -> usize {
        if let Some(i) = self.iface(full) {
            return i;
        }
        let kind = if let Some(n) = crate::lag::number_of(full) {
            PortKind::Lag(n)
        } else if full.to_lowercase().starts_with("vlan") {
            PortKind::Svi(full.trim_start_matches(|c: char| !c.is_ascii_digit()).parse().unwrap_or(1))
        } else if full.to_lowercase().starts_with("loopback") {
            PortKind::Loopback
        } else if let Some(n) = crate::tunnel::number(full) {
            PortKind::Tunnel(n)
        } else {
            let parent = full.split('.').next().and_then(|p| self.iface(p)).unwrap_or(0);
            PortKind::Sub { parent }
        };
        let mut f = self.blank(full.into(), kind);
        if let PortKind::Sub { parent } = kind {
            f.mac = self.ifaces[parent].mac;
        }
        if let PortKind::Tunnel(_) = kind {
            f.tunnel = Some(crate::tunnel::Tunnel { gre: (self.vendor != Vendor::Huawei).then_some(true), ..Default::default() });
        }
        if let PortKind::Lag(n) = kind {
            f.mac = Mac(f.mac.0 + 0x80 + n as u64 % 0x80);
            self.port_default(&mut f);
            f.shutdown = false;
            if full.starts_with("Route") {
                f.mode = Mode::Routed;
            }
            f.bundle = (self.vendor.family() == Vendor::Huawei).then_some((n, crate::lag::Bond::On));
        }
        self.ifaces.push(f);
        self.ifaces.len() - 1
    }

    /// Removes a virtual interface. ARP entries point at interfaces by position, so they are cleared.
    pub fn drop_iface(&mut self, i: usize) {
        if self.ifaces[i].kind != PortKind::Physical {
            if let PortKind::Lag(n) = self.ifaces[i].kind {
                for k in self.lag_members(n) {
                    self.ifaces[k].bundle = None;
                }
                self.macs.clear();
            }
            self.ifaces.remove(i);
            self.arp.clear();
            self.waiting.clear();
            self.near6.clear();
            self.waiting6.clear();
        }
    }

    pub fn is_switchport(&self, i: usize) -> bool {
        matches!(self.ifaces[i].kind, PortKind::Physical | PortKind::Lag(_)) && self.ifaces[i].mode != Mode::Routed
    }

    pub fn routes_packets(&self) -> bool {
        self.ip_routing && matches!(self.kind, Kind::Router | Kind::L3Switch)
    }

    /// Interfaces in the order a device lists them.
    pub fn ordered(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.ifaces.len()).collect();
        v.sort_by_key(|&i| match self.ifaces[i].kind {
            // Before their members, which refer to them.
            PortKind::Lag(n) => (0, 0, n as u64),
            PortKind::Physical => (0, 1 + i as u64, 0),
            PortKind::Sub { parent } => (0, 1 + parent as u64, tail(&self.ifaces[i].name)),
            PortKind::Loopback => (1, tail(&self.ifaces[i].name), 0),
            PortKind::Svi(n) => (2, n as u64, 0),
            PortKind::Tunnel(n) => (3, n as u64, 0),
        });
        v
    }
}

fn tail(name: &str) -> u64 {
    let n = name.rsplit(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
    n.parse::<u64>().unwrap_or(0) + 1
}

#[derive(Clone, Copy)]
pub struct Link {
    pub a: (usize, usize),
    pub b: (usize, usize),
    pub us: u64,
}

/// One thing that happened, for a trace or an animation.
#[derive(Clone)]
pub struct Event {
    pub seq: u64,
    pub at: u64,
    pub device: String,
    pub iface: String,
    pub kind: &'static str,
    pub text: String,
    pub frame: Option<Frame>,
}

pub struct Lab {
    pub name: String,
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
    /// Simulated time in microseconds.
    pub now: u64,
    pub events: VecDeque<Event>,
    pub next_seq: u64,
    pub next_id: u16,
    pub(crate) sim: crate::sim::Queue,
    /// Notes and coloured areas of a user interface: kept, not understood.
    pub drawings: Vec<serde_json::Value>,
    /// What a planned network was planned from, see `plan`.
    pub plan: serde_json::Value,
    /// The lab of `exam` this is; empty: none.
    pub exam: String,
    /// Number of the last question for an address.
    pub(crate) dhcp_id: u32,
    pub(crate) memo: std::sync::Mutex<crate::proto::Memo>,
    /// The tunnels that count as up while it is worked out which are, each with its other end.
    pub(crate) fixed: Option<BTreeMap<(usize, usize), Option<(usize, usize)>>>,
}

pub const KEEP_EVENTS: usize = 20_000;

impl Lab {
    pub fn new(name: &str) -> Lab {
        Lab {
            name: name.into(),
            devices: vec![],
            links: vec![],
            now: 0,
            events: VecDeque::new(),
            next_seq: 1,
            next_id: 1,
            sim: Default::default(),
            drawings: vec![],
            plan: serde_json::Value::Null,
            exam: String::new(),
            dhcp_id: 0,
            memo: Default::default(),
            fixed: None,
        }
    }

    pub fn find(&self, name: &str) -> Result<usize, String> {
        self.devices
            .iter()
            .position(|d| d.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("there is no device called {name}"))
    }

    pub fn log(&mut self, dev: usize, iface: Option<usize>, kind: &'static str, text: String, frame: Option<&Frame>) {
        let d = &self.devices[dev];
        self.events.push_back(Event {
            seq: self.next_seq,
            at: self.now,
            device: d.name.clone(),
            iface: iface.map(|i| d.ifaces[i].name.clone()).unwrap_or_default(),
            kind,
            text,
            frame: frame.cloned(),
        });
        self.next_seq += 1;
        if self.events.len() > KEEP_EVENTS {
            self.events.pop_front();
        }
    }

    pub fn check_name(&self, name: &str) -> Result<(), String> {
        let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && name.len() <= 63
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok {
            return Err(format!("\"{name}\" cannot be a device name: start with a letter, then letters, digits, - or _"));
        }
        if self.find(name).is_ok() {
            return Err(format!("there is already a device called {name}"));
        }
        Ok(())
    }

    pub fn add_device(&mut self, name: &str, kind: Kind, vendor: Vendor, ports: Option<usize>) -> Result<usize, String> {
        self.check_name(name)?;
        let ports = ports.unwrap_or(kind.default_ports());
        if !(1..=200).contains(&ports) {
            return Err("a device has between 1 and 200 ports".into());
        }
        let mut d = Device::new(name, self.next_id, kind, vendor, ports);
        d.booted = self.now;
        self.next_id = self.next_id.checked_add(1).ok_or("the lab is full")?;
        self.devices.push(d);
        Ok(self.devices.len() - 1)
    }

    pub fn remove_device(&mut self, i: usize) {
        self.links.retain(|l| l.a.0 != i && l.b.0 != i);
        self.devices.remove(i);
        let fix = |x: &mut (usize, usize)| if x.0 > i { x.0 -= 1 };
        for l in &mut self.links {
            fix(&mut l.a);
            fix(&mut l.b);
        }
        self.rewire();
    }

    pub fn rename_device(&mut self, i: usize, name: &str) -> Result<(), String> {
        if !self.devices[i].name.eq_ignore_ascii_case(name) {
            self.check_name(name)?;
        }
        let d = &mut self.devices[i];
        if d.hostname == d.name {
            d.hostname = name.into();
        }
        let old = std::mem::replace(&mut d.name, name.into());
        renamed(&mut self.plan, &old, name);
        let d = &mut self.devices[i];
        if d.vendor.written() && d.kind != Kind::Host {
            let new = d.first_text().swap_remove(0);
            for t in d.text.iter_mut().chain(d.draft.iter_mut().flatten()) {
                if t.split_once(&old).is_some_and(|(a, b)| new.starts_with(a) && b.trim_matches('"').is_empty() && a.contains("name")) {
                    *t = new.clone();
                }
            }
        }
        Ok(())
    }

    fn rewire(&mut self) {
        for d in &mut self.devices {
            for f in &mut d.ifaces {
                f.peer = None;
            }
        }
        for l in self.links.clone() {
            self.devices[l.a.0].ifaces[l.a.1].peer = Some((l.b.0, l.b.1, l.us));
            self.devices[l.b.0].ifaces[l.b.1].peer = Some((l.a.0, l.a.1, l.us));
        }
    }

    /// `R1:g0/0`, or `R1` for its first free port.
    pub fn endpoint(&self, s: &str) -> Result<(usize, usize), String> {
        let (dev, port) = s.split_once(':').unwrap_or((s, ""));
        let d = self.find(dev)?;
        let dv = &self.devices[d];
        if port.is_empty() {
            let i = (0..dv.ports).find(|&i| dv.ifaces[i].peer.is_none());
            return i.map(|i| (d, i)).ok_or_else(|| format!("{} has no free port", dv.name));
        }
        let full = dv.iface_name(port).ok_or_else(|| format!("{} has no port {port}", dv.name))?;
        match dv.iface(&full) {
            Some(i) if i < dv.ports => Ok((d, i)),
            _ => Err(format!("{full} is not a port a cable fits in")),
        }
    }

    pub fn label(&self, e: (usize, usize)) -> String {
        format!("{}:{}", self.devices[e.0].name, self.devices[e.0].ifaces[e.1].name)
    }

    pub fn link(&mut self, a: (usize, usize), b: (usize, usize), us: u64) -> Result<(), String> {
        if a.0 == b.0 {
            return Err("a cable needs two different devices".into());
        }
        for e in [a, b] {
            if self.devices[e.0].ifaces[e.1].peer.is_some() {
                return Err(format!("{} already has a cable", self.label(e)));
            }
        }
        self.fits(a, b)?;
        self.links.push(Link { a, b, us });
        self.rewire();
        Ok(())
    }

    pub fn unlink(&mut self, e: (usize, usize)) -> Result<(), String> {
        let n = self.links.len();
        self.links.retain(|l| l.a != e && l.b != e);
        if n == self.links.len() {
            return Err(format!("{} has no cable", self.label(e)));
        }
        self.rewire();
        Ok(())
    }

    // ---- state derived from the configuration ----

    pub fn up(&self, d: usize, i: usize) -> bool {
        let dev = &self.devices[d];
        let f = &dev.ifaces[i];
        if f.shutdown || !dev.on {
            return false;
        }
        match f.kind {
            PortKind::Loopback => true,
            PortKind::Physical => f.peer.is_some_and(|(pd, pi, _)| {
                let p = &self.devices[pd];
                p.on && !p.ifaces[pi].shutdown && self.bonded(d, i) && self.bonded(pd, pi)
            }),
            PortKind::Tunnel(_) => match &self.fixed {
                Some(f) => f.contains_key(&(d, i)),
                None => self.tunnels().get(&(d, i)).is_some_and(|s| s.up),
            },
            PortKind::Lag(n) => dev.lag_members(n).into_iter().any(|k| self.up(d, k)),
            PortKind::Sub { parent } => self.up(d, parent),
            PortKind::Svi(v) => {
                dev.vlans.contains_key(&v)
                    && (0..dev.ports).any(|p| dev.is_switchport(p) && self.up(d, p) && self.carries(d, p, v))
            }
        }
    }

    /// Is this switch port working as a trunk?
    pub fn trunking(&self, d: usize, i: usize) -> bool {
        let i = self.face(d, i);
        let f = &self.devices[d].ifaces[i];
        let peer = f.peer.map(|(pd, pi, _)| &self.devices[pd].ifaces[pi]).filter(|p| p.negotiate);
        match f.mode {
            Mode::Trunk => true,
            Mode::Hybrid => f.allowed != Vlans::none(),
            Mode::Auto => peer.is_some_and(|p| matches!(p.mode, Mode::Trunk | Mode::Desirable)),
            Mode::Desirable => peer.is_some_and(|p| matches!(p.mode, Mode::Trunk | Mode::Desirable | Mode::Auto)),
            _ => false,
        }
    }

    pub fn carries(&self, d: usize, i: usize, vlan: u16) -> bool {
        let f = &self.devices[d].ifaces[i];
        match f.mode {
            Mode::Hybrid => f.allowed.has(vlan) || f.untagged.has(vlan),
            _ if self.trunking(d, i) => f.allowed.has(vlan),
            _ => f.access == vlan,
        }
    }

    /// The VLAN of frames that arrive without a tag.
    pub fn untagged_vlan(&self, d: usize, i: usize) -> u16 {
        let f = &self.devices[d].ifaces[i];
        if f.mode == Mode::Hybrid || self.trunking(d, i) { f.native } else { f.access }
    }

    /// Does the port send this VLAN with a tag?
    pub fn sends_tagged(&self, d: usize, i: usize, vlan: u16) -> bool {
        let f = &self.devices[d].ifaces[i];
        match f.mode {
            Mode::Hybrid => !f.untagged.has(vlan),
            _ => self.trunking(d, i) && f.native != vlan,
        }
    }

    /// The routing table: the best working route for every prefix.
    pub fn table(&self, d: usize) -> Vec<Route> {
        self.table_with(d, 2)
    }

    /// What there is without BGP: its neighbours have to be reached before it can say anything.
    pub(crate) fn table_without(&self, d: usize) -> Vec<Route> {
        self.table_with(d, 1)
    }

    /// Only what the device knows by itself: its own networks and static routes.
    pub(crate) fn table_alone(&self, d: usize) -> Vec<Route> {
        self.table_with(d, 0)
    }

    fn table_with(&self, d: usize, much: u8) -> Vec<Route> {
        let dev = &self.devices[d];
        let mut out: Vec<Route> = vec![];
        for i in 0..dev.ifaces.len() {
            if dev.ifaces[i].ips.is_empty() || !self.up(d, i) {
                continue;
            }
            for n in &dev.ifaces[i].ips {
                let hop = Some((i, None));
                let name = Some(dev.ifaces[i].name.clone());
                let net = Net::new(n.network(), n.len);
                out.push(Route { code: 'C', sub: "", metric: 0, net, distance: 0, via: None, out: name.clone(), hop });
                if n.len < 32 && dev.kind != Kind::Host {
                    out.push(Route { code: 'L', sub: "", metric: 0, net: Net::new(n.ip, 32), distance: 0, via: None, out: name, hop });
                }
            }
        }
        // A Huawei layer 2 switch reaches other networks through static routes, a Cisco one through its default gateway.
        if dev.routes_packets() || dev.vendor != Vendor::Cisco && dev.kind != Kind::Host {
            // A next hop may itself be reached through a static route, so repeat until nothing is added.
            let mut left: Vec<&Static> = dev.routes.iter().filter(|r| r.distance < 255).collect();
            left.sort_by_key(|r| r.distance);
            if much > 0 && dev.ospf.is_some() {
                out.extend(self.ospf().routes.get(&d).into_iter().flatten().cloned());
            }
            if much > 0 && !dev.igp.is_empty() {
                let st = self.igp();
                out.extend(crate::igp::P::ALL.iter().filter_map(|p| st.routes.get(&(*p, d))).flatten().cloned());
            }
            if much > 1 && dev.bgp.is_some() {
                out.extend(self.bgp().routes.get(&d).into_iter().flatten().cloned());
            }
            loop {
                let mut ready = vec![];
                left.retain(|r| match self.static_hop(d, r, &out) {
                    Some(h) => {
                        ready.push((*r, h));
                        false
                    }
                    None => true,
                });
                if ready.is_empty() {
                    break;
                }
                for (r, hop) in ready {
                    out.push(Route {
                        code: 'S',
                        sub: "",
                        metric: 0,
                        net: r.net,
                        distance: r.distance,
                        via: r.via,
                        out: r.out.clone(),
                        hop,
                    });
                }
            }
        } else if let Some(g) = dev.gateway {
            let hit = out.iter().find(|r| r.net.contains(g)).and_then(|r| r.hop);
            if let Some((i, _)) = hit {
                out.push(Route { code: 'S', sub: "", metric: 0, net: Net::new(Ip::UNSPECIFIED, 0), distance: 1, via: Some(g), out: None, hop: Some((i, Some(g))) });
            }
        }
        let best: BTreeMap<Net, u8> = out.iter().fold(BTreeMap::new(), |mut m, r| {
            let e = m.entry(r.net).or_insert(r.distance);
            *e = (*e).min(r.distance);
            m
        });
        out.retain(|r| best[&r.net] == r.distance);
        out.sort_by_key(|r| (r.net, r.code));
        out
    }

    /// The outer nothing: not usable now. The inner nothing: usable, and discards.
    #[allow(clippy::option_option)]
    fn static_hop(&self, d: usize, r: &Static, have: &[Route]) -> Option<Option<(usize, Option<Ip>)>> {
        let dev = &self.devices[d];
        if let Some(name) = &r.out {
            if name.eq_ignore_ascii_case("null0") || name == dev.vendor.null() {
                return Some(None);
            }
            let i = dev.iface(name)?;
            return (self.up(d, i) && !dev.ifaces[i].ips.is_empty()).then_some(Some((i, r.via)));
        }
        let via = r.via?;
        // Never through the default route, and never through the network this route itself provides.
        let best = have.iter().filter(|h| h.net.len > 0 && h.net != r.net && h.net.contains(via)).max_by_key(|h| h.net.len)?;
        if best.code == 'L' {
            return None;
        }
        best.hop.map(|(i, nh)| Some((i, Some(nh.unwrap_or(via)))))
    }

    /// Longest match. Equal routes share the traffic by source and destination.
    pub fn lookup(&self, d: usize, src: Ip, dst: Ip) -> Option<Route> {
        let mut t = self.table(d);
        let len = t.iter().filter(|r| r.net.contains(dst)).map(|r| r.net.len).max()?;
        t.retain(|r| r.net.len == len && r.net.contains(dst));
        let n = (u32::from(src) ^ u32::from(dst)) as usize % t.len();
        Some(t.swap_remove(n))
    }

    pub fn owns(&self, d: usize, ip: Ip) -> Option<usize> {
        let dev = &self.devices[d];
        (0..dev.ifaces.len()).find(|&i| dev.ifaces[i].ips.iter().any(|n| n.ip == ip) && self.up(d, i)).or_else(|| self.stands_for(d, ip).map(|x| x.0))
    }
}

/// The plan speaks of devices by name.
fn renamed(v: &mut serde_json::Value, old: &str, new: &str) {
    use serde_json::Value;
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| match x {
            Value::String(s) if s == old => *s = new.into(),
            x => renamed(x, old, new),
        }),
        Value::Object(m) => {
            for (k, x) in m.iter_mut().filter(|x| x.0 != "answers" && x.0 != "args") {
                match x {
                    Value::String(s) if ["from", "to", "off", "device"].contains(&k.as_str()) && s == old => *s = new.into(),
                    x => renamed(x, old, new),
                }
            }
        }
        _ => {}
    }
}
