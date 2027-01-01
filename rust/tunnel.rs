//! VPN: tunnels between two routers over a network that connects them already. GRE wraps packets in others, IPsec
//! encrypts them. One model for all vendors: proposals, keys and profiles, as every language has them under its own names.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, PartialEq, Debug)]
pub enum From {
    Ip(Ip),
    Port(String),
}

/// What an interface needs to be the end of a tunnel.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Tunnel {
    pub from: Option<From>,
    pub to: Option<Ip>,
    /// GRE (true), or IPsec alone. Huawei wants it said.
    pub gre: Option<bool>,
    /// The profile that encrypts.
    pub guard: Option<String>,
}

/// How the two ends agree on a key: any of these ways, in the words of `ENC`, `HASH` and the numbers of the groups.
#[derive(Clone, PartialEq, Debug)]
pub struct Ike {
    pub enc: Vec<&'static str>,
    pub hash: Vec<&'static str>,
    pub group: Vec<u8>,
}

/// How the packets themselves are protected.
#[derive(Clone, PartialEq, Debug)]
pub struct Esp {
    pub enc: Vec<&'static str>,
    pub hash: Vec<&'static str>,
    pub transport: bool,
    /// New keys from this group. Only Arista says it here, all others at the profile.
    pub pfs: Option<u8>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Peer {
    pub to: Option<Ip>,
    pub key: Option<String>,
    pub ike: Option<u32>,
    /// Which version of IKE Huawei may not speak here.
    pub not: Option<u8>,
    /// HPE keeps the key in a place of its own.
    pub chain: Option<String>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Profile {
    pub set: Option<String>,
    pub peer: Option<String>,
    pub pfs: Option<u8>,
    /// Only Arista says it here, all others at the proposal.
    pub transport: Option<bool>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Vpn {
    pub ike: BTreeMap<u32, Ike>,
    pub peers: BTreeMap<String, Peer>,
    pub chains: BTreeMap<String, (Option<Ip>, Option<String>)>,
    pub sets: BTreeMap<String, Esp>,
    pub profiles: BTreeMap<String, Profile>,
    /// The names of the proposals where they have names (Arista, Juniper).
    pub titles: BTreeMap<u32, String>,
}

impl Vpn {
    /// How a proposal for keys is called.
    fn title(&self, n: u32) -> String {
        self.titles.get(&n).cloned().unwrap_or(format!("IKE-{n}"))
    }
    /// The number of the proposal with this name; a new one gets the next that is free.
    fn numbered(&mut self, name: &str) -> u32 {
        if let Some((n, _)) = self.titles.iter().find(|x| x.1 == name) {
            return *n;
        }
        let n = name.strip_prefix("IKE-").and_then(|x| x.parse().ok()).filter(|n| !self.ike.contains_key(n)).unwrap_or_else(|| (1..).map(|k| k * 10).find(|n| !self.ike.contains_key(n)).unwrap());
        self.titles.insert(n, name.into());
        n
    }
}

/// How a tunnel stands.
#[derive(Clone, Debug, Default)]
pub struct Stand {
    pub src: Option<Ip>,
    pub dst: Option<Ip>,
    pub up: bool,
    /// Do packets get through?
    pub works: bool,
    pub peer: Option<(usize, usize)>,
    pub problem: Option<String>,
    /// What both ends agreed on: key, packets.
    pub deal: Option<(String, String)>,
}

/// A packet inside another one.
#[derive(Clone, Debug, PartialEq)]
pub struct Wrap {
    pub gre: bool,
    /// The number of the agreement and of the packet, when it is encrypted.
    pub esp: Option<(u32, u32)>,
    pub inner: Packet,
    /// A packet of IPv6 instead; `inner` only has its size then.
    pub six: Option<crate::six::P6>,
}

impl Wrap {
    /// What is inside.
    fn text(&self) -> String {
        self.six.as_ref().map_or_else(|| self.inner.info(), |p| format!("IPv6 {}", p.text()))
    }
    pub fn info(&self) -> String {
        match self.esp {
            Some((_, n)) => format!("encrypted packet, number {n}"),
            None => format!("GRE: {}", self.text()),
        }
    }
}

/// Every cipher and its name at Cisco, Huawei, HPE, MikroTik (key agreement, packets), Arista and Juniper.
const ENC: &[(&str, [&str; 7])] = &[
    ("des", ["des", "des", "des-cbc", "des", "des", "des", "des-cbc"]),
    ("3des", ["3des", "3des", "3des-cbc", "3des", "3des", "3des", "3des-cbc"]),
    ("aes128", ["aes", "aes-128", "aes-cbc-128", "aes-128", "aes-128-cbc", "aes128", "aes-128-cbc"]),
    ("aes192", ["aes 192", "aes-192", "aes-cbc-192", "aes-192", "aes-192-cbc", "aes192", "aes-192-cbc"]),
    ("aes256", ["aes 256", "aes-256", "aes-cbc-256", "aes-256", "aes-256-cbc", "aes256", "aes-256-cbc"]),
];
const HASH: &[(&str, [&str; 7])] = &[
    ("md5", ["md5", "md5", "md5", "md5", "", "md5", "md5"]),
    ("sha1", ["sha", "sha1", "sha", "sha1", "", "sha1", "sha1"]),
    ("sha256", ["sha256", "sha2-256", "sha256", "sha256", "", "sha256", "sha-256"]),
    ("sha384", ["sha384", "sha2-384", "sha384", "sha384", "", "sha384", "sha-384"]),
    ("sha512", ["sha512", "sha2-512", "sha512", "sha512", "", "sha512", "sha-512"]),
];
const GROUPS: &[(u8, &str)] = &[(1, "modp768"), (2, "modp1024"), (5, "modp1536"), (14, "modp2048"), (15, "modp3072"), (16, "modp4096"), (19, "ecp256"), (20, "ecp384"), (21, "ecp521")];

fn column(v: Vendor) -> usize {
    match v {
        Vendor::Huawei => 1,
        Vendor::Comware => 2,
        Vendor::Mikrotik => 3,
        Vendor::Arista => 5,
        Vendor::Juniper => 6,
        _ => 0,
    }
}
fn enc_word(v: Vendor, e: &str) -> &'static str {
    ENC.iter().find(|x| x.0 == e).map(|x| x.1[column(v)]).unwrap_or("")
}
fn hash_word(v: Vendor, e: &str) -> &'static str {
    HASH.iter().find(|x| x.0 == e).map(|x| x.1[column(v)]).unwrap_or("")
}
fn enc_of(v: Vendor, s: &str) -> Option<&'static str> {
    let s = if s == "aes 128" { "aes" } else { s };
    ENC.iter().find(|x| x.1[column(v)] == s).map(|x| x.0)
}
fn hash_of(v: Vendor, s: &str) -> Option<&'static str> {
    HASH.iter().find(|x| x.1[column(v)] == s).map(|x| x.0)
}
fn group_of(s: &str) -> Option<u8> {
    let n = s.trim_start_matches("dh-").trim_start_matches("group").parse().ok()?;
    GROUPS.iter().any(|g| g.0 == n).then_some(n)
}
/// For people: AES-256, SHA-256.
fn plain(e: &str) -> String {
    match e {
        "sha1" => "SHA-1".into(),
        e if e.starts_with("aes") || e.starts_with("sha") => format!("{}-{}", e[..3].to_uppercase(), &e[3..]),
        e => e.to_uppercase(),
    }
}

impl Ike {
    /// What is so when nobody says anything.
    pub fn new(v: Vendor) -> Ike {
        match v {
            Vendor::Huawei | Vendor::Arista => Ike { enc: vec!["aes256"], hash: vec!["sha256"], group: vec![14] },
            Vendor::Mikrotik => Ike { enc: vec!["aes128", "3des"], hash: vec!["sha1"], group: vec![14, 2] },
            _ => Ike { enc: vec!["des"], hash: vec!["sha1"], group: vec![1] },
        }
    }
}
impl Esp {
    pub fn new(v: Vendor) -> Esp {
        match v {
            Vendor::Huawei | Vendor::Arista => Esp { enc: vec!["aes256"], hash: vec!["sha256"], transport: false, pfs: None },
            Vendor::Mikrotik => Esp { enc: vec!["aes256", "aes192", "aes128"], hash: vec!["sha1"], transport: true, pfs: None },
            _ => Esp { enc: vec![], hash: vec![], transport: false, pfs: None },
        }
    }
}

impl Vendor {
    /// The name of tunnel number `n`; None: this vendor has none here.
    pub fn tunnel_name(self, n: u32) -> Option<String> {
        Some(match self {
            Vendor::Cisco | Vendor::Arista | Vendor::Comware | Vendor::Ruijie => format!("Tunnel{n}"),
            Vendor::Huawei => format!("Tunnel0/0/{n}"),
            Vendor::Aruba | Vendor::Dell => format!("tunnel{n}"),
            Vendor::Juniper => format!("gr-0/0/0.{n}"),
            Vendor::Mikrotik => format!("gre{n}"),
            Vendor::Zte => format!("gre_tunnel{n}"),
            Vendor::Nokia | Vendor::Fortinet => return None,
        })
    }
    /// Can it encrypt a tunnel here?
    pub fn encrypts(self) -> bool {
        matches!(self, Vendor::Cisco | Vendor::Huawei | Vendor::Comware | Vendor::Mikrotik | Vendor::Juniper | Vendor::Arista | Vendor::Ruijie)
    }
    /// Does a profile name its other end and the key? Elsewhere the key belongs to the address.
    pub fn paired(self) -> bool {
        matches!(self, Vendor::Huawei | Vendor::Comware | Vendor::Juniper | Vendor::Arista)
    }
}

pub fn number(name: &str) -> Option<u32> {
    let l = name.to_lowercase();
    let r = l.strip_prefix("gre_").unwrap_or(&l).strip_prefix("tunnel")?;
    r.strip_prefix("0/0/").unwrap_or(r).parse().ok()
}

fn ok() -> Reply {
    Reply::default()
}

impl Device {
    pub fn tunneled(&self) -> bool {
        self.ifaces.iter().any(|f| f.tunnel.is_some())
    }

    /// The key for whoever is at the other end.
    fn key_for(&self, p: &Profile, to: Ip) -> Option<(String, Option<u32>, Option<u8>)> {
        let own = self.vendor.paired();
        let x = if own {
            self.vpn.peers.get(p.peer.as_ref()?)
        } else {
            let at = |ip: Ip| self.vpn.peers.values().find(|x| x.to == Some(ip) && x.key.is_some());
            at(to).or_else(|| at(Ip::UNSPECIFIED))
        }?;
        let chain = x.chain.as_ref().filter(|_| self.vendor == Vendor::Comware).map(|c| self.vpn.chains.get(c));
        let (at, key) = match chain {
            Some(c) => c.cloned()?,
            None => (x.to, x.key.clone()),
        };
        if at.is_some_and(|a| a != to && a != Ip::UNSPECIFIED) {
            return None;
        }
        Some((key?, x.ike.filter(|_| own), x.not.filter(|_| self.vendor == Vendor::Huawei)))
    }
}

/// The first thing both know.
fn shared<T: PartialEq + Copy>(a: &[T], b: &[T]) -> Option<T> {
    a.iter().copied().find(|x| b.contains(x))
}

impl Lab {
    pub fn tunnels(&self) -> Arc<BTreeMap<(usize, usize), Stand>> {
        if !self.devices.iter().any(Device::tunneled) {
            return Default::default();
        }
        if let Some(t) = &self.memo.lock().unwrap().tunnels {
            return t.clone();
        }
        let t = Arc::new(self.dig());
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.tunnels = Some(t.clone());
        }
        t
    }

    /// A tunnel needs a way to its other end, and ways may lead through tunnels: first without all of them, then
    /// with those that have a way.
    fn dig(&self) -> BTreeMap<(usize, usize), Stand> {
        let mut out: BTreeMap<(usize, usize), Stand> = BTreeMap::new();
        let mut l = self.copy();
        l.fixed = Some(BTreeMap::new());
        let ends: Vec<(usize, usize)> = self.devices.iter().enumerate().flat_map(|(d, x)| x.ifaces.iter().enumerate().filter(|f| f.1.tunnel.is_some()).map(move |f| (d, f.0))).collect();
        l.hold();
        for &(d, i) in &ends {
            let t = self.devices[d].ifaces[i].tunnel.as_ref().unwrap();
            let mut s = Stand { dst: t.to, ..Default::default() };
            s.src = match &t.from {
                Some(From::Ip(ip)) => l.owns(d, *ip).map(|_| *ip),
                Some(From::Port(p)) => l.devices[d].iface(p).filter(|&k| l.up(d, k)).and_then(|k| l.devices[d].ifaces[k].ips.first()).map(|n| n.ip),
                None => None,
            };
            s.problem = match (&t.from, s.src, t.to) {
                (None, ..) => Some("it has no source yet".into()),
                (_, _, None) => Some("it has no destination yet".into()),
                (_, None, _) => Some("its source is not up or has no address".into()),
                _ if t.gre.is_none() => Some("nobody said whether it speaks GRE or IPsec".into()),
                (_, _, Some(to)) => l.lookup(d, s.src.unwrap(), to).and_then(|r| r.hop).is_none().then(|| format!("there is no route to {to}")),
            };
            s.up = s.problem.is_none();
            out.insert((d, i), s);
        }
        l.release();
        // Neighbours may tell each other through a tunnel where its own end is.
        let live: Vec<((usize, usize), Option<Ip>, Option<Ip>)> = out.iter().filter(|x| x.1.up && !self.devices[x.0 .0].ifaces[x.0 .1].shutdown && self.devices[x.0 .0].on).map(|x| (*x.0, x.1.src, x.1.dst)).collect();
        l.fixed = Some(live.iter().map(|x| (x.0, live.iter().find(|y| y.0 .0 != x.0 .0 && y.1 == x.2 && y.2 == x.1 && self.agree(x.0, y.0).is_ok()).map(|y| y.0))).collect());
        l.hold();
        for (&(d, i), s) in out.iter_mut().filter(|x| x.1.up) {
            let to = s.dst.unwrap();
            if l.lookup(d, s.src.unwrap(), to).and_then(|r| r.hop).is_some_and(|h| h.0 == i) {
                s.up = false;
                s.problem = Some(format!("the way to {to} would lead into the tunnel itself"));
            }
        }
        let back: Vec<((usize, usize), Ip, Ip)> = out.iter().filter(|x| x.1.up && l.fixed.as_ref().unwrap().contains_key(x.0)).map(|x| (*x.0, x.1.src.unwrap(), x.1.dst.unwrap())).collect();
        for (&(d, i), s) in out.iter_mut().filter(|x| x.1.up) {
            let (src, dst) = (s.src.unwrap(), s.dst.unwrap());
            let me = self.devices[d].ifaces[i].tunnel.as_ref().unwrap();
            let Some(e) = (0..self.devices.len()).find(|&e| e != d && l.owns(e, dst).is_some()) else {
                s.problem = Some(format!("nobody here has the address {dst}"));
                s.works = me.guard.is_none() && me.gre == Some(true);
                continue;
            };
            let name = &self.devices[e].name;
            let Some((other, ..)) = back.iter().find(|b| b.0 .0 == e && b.1 == dst && b.2 == src) else {
                s.problem = Some(format!("{name} has no tunnel back to {src}"));
                s.works = me.guard.is_none() && me.gre == Some(true);
                continue;
            };
            s.peer = Some(*other);
            match self.agree((d, i), *other) {
                Ok(deal) => {
                    s.deal = deal;
                    s.works = true;
                    let nets = |e: (usize, usize)| self.devices[e.0].ifaces[e.1].ips.first().copied();
                    if let (Some(a), Some(b)) = (nets((d, i)), nets(*other)) {
                        if !a.contains(b.ip) {
                            s.problem = Some(format!("its two ends are in different networks: {a} here, {b} at {name}"));
                        }
                    }
                }
                Err(e) => s.problem = Some(e),
            }
            // IPsec alone comes up with the agreement, GRE at once.
            s.up = s.works || me.gre == Some(true);
        }
        l.release();
        for ((d, i), s) in out.iter_mut() {
            if self.devices[*d].ifaces[*i].shutdown || !self.devices[*d].on {
                *s = Stand { src: s.src, dst: s.dst, ..Default::default() };
            }
        }
        out
    }

    /// Do two ends understand each other? What they agree on, when they encrypt.
    fn agree(&self, a: (usize, usize), b: (usize, usize)) -> Result<Option<(String, String)>, String> {
        let (x, y) = (&self.devices[a.0], &self.devices[b.0]);
        let (s, t) = (x.ifaces[a.1].tunnel.as_ref().unwrap(), y.ifaces[b.1].tunnel.as_ref().unwrap());
        let name = &y.name;
        let word = |t: &Tunnel| if t.gre == Some(true) { "GRE" } else { "IPsec" };
        if s.gre != t.gre {
            return Err(format!("{name} speaks {} in this tunnel, this device {}", word(t), word(s)));
        }
        let (p, q) = match (&s.guard, &t.guard) {
            (None, None) if s.gre == Some(true) => return Ok(None),
            (None, _) if s.gre != Some(true) => return Err("no IPsec profile is chosen here".into()),
            (None, _) => return Err(format!("{name} encrypts this tunnel, this device does not")),
            (_, None) => return Err(format!("this device encrypts the tunnel, {name} does not")),
            (Some(p), Some(q)) => (p, q),
        };
        type Said<'a> = Result<(&'a Esp, String, Vec<Ike>, Option<u8>, Option<u8>), String>;
        fn read<'a>(d: &'a Device, p: &String, to: Ip, who: &str) -> Said<'a> {
            let profile = d.vpn.profiles.get(p).ok_or(format!("{who}: there is no IPsec profile {p}"))?;
            let set = profile.set.as_ref().and_then(|s| d.vpn.sets.get(s)).filter(|s| !s.enc.is_empty() || !s.hash.is_empty()).ok_or(format!("{who}: the profile {p} does not say how packets are encrypted"))?;
            let (key, ike, not) = d.key_for(profile, to).ok_or(format!("{who}: there is no key for {to}"))?;
            let ways: Vec<Ike> = match ike {
                Some(n) => d.vpn.ike.get(&n).into_iter().cloned().collect(),
                None if matches!(d.vendor, Vendor::Huawei) => vec![Ike::new(d.vendor)],
                None => d.vpn.ike.values().cloned().collect(),
            };
            if ways.is_empty() {
                return Err(format!("{who}: nothing says how the key is agreed on"));
            }
            Ok((set, key, ways, not, profile.pfs))
        }
        let (set, key, ways, not, pfs) = read(x, p, s.to.unwrap(), &x.name)?;
        let (set2, key2, ways2, not2, pfs2) = read(y, q, t.to.unwrap(), name)?;
        // All others speak the first version here.
        let speaks = |d: &Device, not: Option<u8>| -> Vec<u8> { if d.vendor == Vendor::Huawei { [2, 1].into_iter().filter(|v| Some(*v) != not).collect() } else { vec![1] } };
        if shared(&speaks(x, not), &speaks(y, not2)).is_none() {
            return Err(format!("{name} speaks another version of IKE"));
        }
        let way = ways.iter().find_map(|a| ways2.iter().find_map(|b| Some((shared(&a.enc, &b.enc)?, shared(&a.hash, &b.hash)?, shared(&a.group, &b.group)?))));
        let Some(way) = way else {
            return Err(format!("{name} wants to agree on the key in another way (cipher, checksum or group)"));
        };
        if key != key2 {
            return Err(format!("{name} has another key"));
        }
        let none = |l: &[&'static str]| if l.is_empty() { vec![""] } else { l.to_vec() };
        let (Some(enc), Some(hash)) = (shared(&none(&set.enc), &none(&set2.enc)), shared(&none(&set.hash), &none(&set2.hash))) else {
            return Err(format!("{name} encrypts packets in another way (cipher or checksum)"));
        };
        let mode = |d: &Device, p: &String, s: &Esp| d.vpn.profiles.get(p).and_then(|p| p.transport).unwrap_or(s.transport);
        let (mine, theirs) = (mode(x, p, set), mode(y, q, set2));
        if mine != theirs {
            return Err(format!("{name} uses the {} mode, this device the {} mode", if theirs { "transport" } else { "tunnel" }, if mine { "transport" } else { "tunnel" }));
        }
        if pfs.or(set.pfs) != pfs2.or(set2.pfs) {
            return Err(format!("{name} has another group for new keys (PFS)"));
        }
        let list = |l: &[&str]| l.iter().filter(|x| !x.is_empty()).map(|x| plain(x)).collect::<Vec<_>>().join(", ");
        Ok(Some((format!("{}, group {}", list(&[way.0, way.1]), way.2), list(&[enc, hash]))))
    }

    // ---- packets ----

    /// A packet leaves through a tunnel: it travels inside another one.
    pub(crate) fn wrap(&mut self, d: usize, i: usize, p: Packet) {
        self.wrap_up(d, i, p, None);
    }

    /// And one of IPv6, where the tunnel can take it.
    pub(crate) fn wrap6(&mut self, d: usize, i: usize, p: crate::six::P6) {
        if !self.carries6(d, i) {
            return self.log(d, Some(i), "drop", "IPsec without GRE carries only IPv4 here: IPv6 needs GRE inside".into(), None);
        }
        let size = p.bytes().len() as u16;
        let empty = Packet { src: Ip::UNSPECIFIED, dst: Ip::UNSPECIFIED, ttl: p.hop, size, l4: L4::Echo { id: 0, seq: 0 } };
        self.wrap_up(d, i, empty, Some(p));
    }

    /// Does IPv6 go through this tunnel? Through GRE always, through IPsec alone only between two Junos devices.
    pub fn carries6(&self, d: usize, i: usize) -> bool {
        let Some(t) = &self.devices[d].ifaces[i].tunnel else { return true };
        let junos = |d: usize| self.devices[d].vendor == Vendor::Juniper;
        t.gre == Some(true) || junos(d) && self.tunnels().get(&(d, i)).and_then(|s| s.peer).is_some_and(|p| junos(p.0))
    }

    fn wrap_up(&mut self, d: usize, i: usize, p: Packet, six: Option<crate::six::P6>) {
        let Some(s) = self.tunnels().get(&(d, i)).cloned() else { return };
        let (Some(src), Some(dst), true) = (s.src, s.dst, s.works) else {
            let why = s.problem.unwrap_or("it is down".into());
            return self.log(d, Some(i), "drop", format!("the tunnel carries nothing: {why}"), None);
        };
        if matches!(p.l4, L4::Wrap(_)) && (p.src, p.dst) == (src, dst) {
            return self.log(d, Some(i), "drop", format!("the tunnel carries nothing: the way to {dst} would lead into the tunnel itself"), None);
        }
        let gre = self.devices[d].ifaces[i].tunnel.as_ref().is_some_and(|t| t.gre == Some(true));
        let c = &mut self.devices[d].ifaces[i].count;
        c.tx += 1;
        c.tx_bytes += p.size as u64;
        let n = c.tx as u32;
        let mut size = p.size + 20 + if gre { 4 } else { 0 };
        let esp = s.deal.as_ref().map(|(ike, esp)| {
            // Number of the agreement, number of the packet, a random start, filling, checksum.
            size = 20 + 8 + 16 + (size - 20 + 2).div_ceil(16) * 16 + 16;
            let id = 0xc0de_0000 | (self.devices[d].id as u32) << 8 & 0xff00 | i as u32 & 0xff;
            if n == 1 {
                (id, n, Some(format!("both ends agreed: the key with {ike}; packets with {esp}")))
            } else {
                (id, n, None)
            }
        });
        if let Some((.., Some(t))) = &esp {
            self.log(d, Some(i), "vpn", t.clone(), None);
        }
        self.log(d, Some(i), "vpn", format!("goes into the tunnel to {dst}: {}", six.as_ref().map_or_else(|| p.info(), |p| format!("IPv6 {}", p.text()))), None);
        let w = Wrap { gre, esp: esp.map(|e| (e.0, e.1)), inner: p, six };
        self.send_ip(d, Packet { src, dst, ttl: 255, size, l4: L4::Wrap(Box::new(w)) });
    }

    /// The other end: the packet inside goes on as if it had come in here.
    pub(crate) fn unwrap(&mut self, d: usize, src: Ip, dst: Ip, w: Wrap) {
        let st = self.tunnels();
        let hit = st.iter().find(|(k, s)| {
            let t = self.devices[k.0].ifaces[k.1].tunnel.as_ref();
            k.0 == d && s.src == Some(dst) && s.dst == Some(src) && s.up && t.is_some_and(|t| t.gre == Some(w.gre) && t.guard.is_some() == w.esp.is_some())
        });
        let Some((&(_, i), _)) = hit.filter(|h| h.1.works) else {
            return self.log(d, None, "drop", format!("no tunnel here belongs to packets from {src}"), None);
        };
        let c = &mut self.devices[d].ifaces[i].count;
        c.rx += 1;
        c.rx_bytes += w.inner.size as u64;
        self.log(d, Some(i), "vpn", format!("comes out of the tunnel from {src}: {}", w.text()), None);
        match w.six {
            Some(p) => self.six_in(d, i, Mac(0), &p.bytes()),
            None => self.ip_in(d, i, w.inner),
        }
    }

    // ---- commands ----

    pub(crate) fn vpn_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let huawei = v.family() == Vendor::Huawei;
        let no = |t: &str| Reply { out: if huawei { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ip = |k: usize| a.get(k).and_then(|x| x.parse::<Ip>().ok());
        if id.starts_with("tn-") {
            let At::If(names) = &s.at else { return ok() };
            for n in names.clone() {
                let Some(i) = self.devices[d].iface(&n) else { continue };
                let Some(t) = self.devices[d].ifaces[i].tunnel.as_mut() else { return no("This belongs to a tunnel interface.") };
                match id {
                    "tn-src" | "tn-dst" if ip(0).is_none_or(|x| !usable(x)) => return no("This is not an address of a device."),
                    "tn-src" => t.from = ip(0).map(From::Ip),
                    "tn-src-if" if a[0] == n => return no("A tunnel cannot start in itself."),
                    "tn-src-if" => t.from = Some(From::Port(a[0].clone())),
                    "tn-no-src" => t.from = None,
                    "tn-dst" => t.to = ip(0),
                    "tn-no-dst" => t.to = None,
                    "tn-gre" => t.gre = Some(true),
                    "tn-ipsec" => t.gre = Some(false),
                    "tn-no-mode" => t.gre = (v != Vendor::Huawei).then_some(true),
                    "tn-guard" => t.guard = Some(a[0].clone()),
                    "tn-no-guard" => t.guard = None,
                    _ => {}
                }
            }
            return ok();
        }
        // A new interface at HPE and Aruba says what it speaks.
        if let Some(m) = id.strip_prefix("tm-") {
            if self.devices[d].iface(&a[0]).is_some_and(|i| self.devices[d].ifaces[i].tunnel.is_none()) || number(&a[0]).is_none() {
                return no("Only a tunnel has a mode.");
            }
            let i = self.devices[d].ensure_iface(&a[0]);
            self.devices[d].ifaces[i].tunnel.as_mut().unwrap().gre = Some(m == "gre");
            s.at = At::If(vec![a[0].clone()]);
            return ok();
        }
        let vpn = &mut self.devices[d].vpn;
        let first = a.first().cloned().unwrap_or_default();
        let num = first.parse::<u32>().unwrap_or(0);
        // Sections: one is opened, or taken away.
        match id {
            // Arista: names instead of numbers, all in one place.
            "vp-sec" => s.at = At::Vpn('O', String::new()),
            "vp-no-sec" => *vpn = Vpn::default(),
            "vp-ike-name" => {
                let n = vpn.numbered(&first);
                vpn.ike.entry(n).or_insert(Ike::new(v));
                s.at = At::Vpn('K', n.to_string());
            }
            "vp-no-ike-name" => {
                let Some(n) = vpn.titles.iter().find(|x| *x.1 == first).map(|x| *x.0) else { return no("There is no such policy.") };
                vpn.titles.remove(&n);
                vpn.ike.remove(&n);
            }
            "vp-ike" => {
                vpn.ike.entry(num).or_insert(Ike::new(v));
                s.at = At::Vpn('K', first);
            }
            "vp-no-ike" => return if vpn.ike.remove(&num).is_none() { no("There is no such proposal.") } else { ok() },
            "vp-peer" => {
                vpn.peers.entry(first.clone()).or_default();
                s.at = At::Vpn('Z', first);
            }
            "vp-no-peer" => return if vpn.peers.remove(&first).is_none() { no("There is no such name.") } else { ok() },
            "vp-chain" => {
                vpn.chains.entry(first.clone()).or_default();
                s.at = At::Vpn('W', first);
            }
            "vp-no-chain" => return if vpn.chains.remove(&first).is_none() { no("There is no such name.") } else { ok() },
            "vp-set" => {
                let mut e = vpn.sets.get(&first).cloned().unwrap_or(Esp::new(v));
                if let Some(line) = a.get(1) {
                    // esp-aes 256 esp-sha256-hmac
                    (e.enc, e.hash) = (vec![], vec![]);
                    let mut w = line.split_whitespace().peekable();
                    while let Some(x) = w.next() {
                        let Some(x) = x.strip_prefix("esp-") else { return no("Only ESP is simulated: esp-aes 256 esp-sha256-hmac") };
                        if let Some(h) = x.strip_suffix("-hmac").and_then(|h| hash_of(v, h)) {
                            e.hash = vec![h];
                        } else {
                            let more = w.next_if(|n| n.parse::<u16>().is_ok()).map(|n| format!(" {n}")).unwrap_or_default();
                            let Some(c) = enc_of(v, &format!("{x}{more}")) else { return no("This cipher is not simulated; esp-aes 256 esp-sha256-hmac is.") };
                            e.enc = vec![c];
                        }
                    }
                }
                vpn.sets.insert(first.clone(), e);
                s.at = At::Vpn('T', first);
            }
            "vp-no-set" => return if vpn.sets.remove(&first).is_none() { no("There is no such name.") } else { ok() },
            "vp-profile" => {
                vpn.profiles.entry(first.clone()).or_default();
                s.at = At::Vpn('Y', first);
            }
            "vp-no-profile" => {
                if self.devices[d].ifaces.iter().any(|f| f.tunnel.as_ref().and_then(|t| t.guard.as_ref()) == Some(&first)) {
                    return no("A tunnel uses this profile.");
                }
                return if self.devices[d].vpn.profiles.remove(&first).is_none() { no("There is no such name.") } else { ok() };
            }
            // Cisco: a key belongs to an address.
            "vp-key" => {
                let Some(to) = ip(1) else { return no("This is not an address.") };
                if a.get(2).is_some_and(|m| m != "255.255.255.255" && !(to == Ip::UNSPECIFIED && m == "0.0.0.0")) {
                    return no("netzy knows a key for one address, or for all: 0.0.0.0 0.0.0.0");
                }
                let name = vpn.peers.iter().find(|p| p.1.to == Some(to)).map(|p| p.0.clone()).unwrap_or(to.to_string());
                let p = vpn.peers.entry(name).or_default();
                (p.to, p.key) = (Some(to), Some(first));
            }
            "vp-no-key" => {
                let n = vpn.peers.len();
                vpn.peers.retain(|_, p| !(p.to == ip(1) && p.key.as_ref() == Some(&first)));
                return if vpn.peers.len() == n { no("There is no such key.") } else { ok() };
            }
            _ => {}
        }
        let first = a.first().cloned().unwrap_or_default();
        let At::Vpn(_, name) = &s.at else { return ok() };
        let name = name.clone();
        let bad = || no("netzy does not know this value.");
        let vpn = &mut self.devices[d].vpn;
        let (id, value) = match id {
            "vk-aes" => ("vk-enc", a.first().map(|n| format!("aes {n}")).unwrap_or("aes".into())),
            "vk-3des" | "vk-des" => ("vk-enc", id[3..].to_string()),
            _ => (id, first),
        };
        match id {
            "vk-enc" => match enc_of(v, &value) {
                Some(e) => vpn.ike.entry(name.parse().unwrap_or(0)).or_insert(Ike::new(v)).enc = vec![e],
                None => return bad(),
            },
            "vk-hash" => match hash_of(v, &value) {
                Some(e) => vpn.ike.entry(name.parse().unwrap_or(0)).or_insert(Ike::new(v)).hash = vec![e],
                None => return bad(),
            },
            "vk-group" => match group_of(&value) {
                Some(g) => vpn.ike.entry(name.parse().unwrap_or(0)).or_insert(Ike::new(v)).group = vec![g],
                None => return bad(),
            },
            "vt-transport" | "vt-tunnel" => vpn.sets.entry(name).or_insert(Esp::new(v)).transport = id == "vt-transport",
            "vt-enc" => match enc_of(v, &value) {
                Some(e) => vpn.sets.entry(name).or_insert(Esp::new(v)).enc = vec![e],
                None => return bad(),
            },
            "vt-hash" => match hash_of(v, if v == Vendor::Comware && value == "sha1" { "sha" } else { &value }) {
                Some(e) => vpn.sets.entry(name).or_insert(Esp::new(v)).hash = vec![e],
                None => return bad(),
            },
            "vt-pfs" => match group_of(&value) {
                Some(g) => vpn.sets.entry(name).or_insert(Esp::new(v)).pfs = Some(g),
                None => return bad(),
            },
            "vt-no-pfs" => vpn.sets.entry(name).or_insert(Esp::new(v)).pfs = None,
            "vy-transport" | "vy-tunnel" => vpn.profiles.entry(name).or_default().transport = Some(id == "vy-transport"),
            "vy-ike" => {
                let n = vpn.numbered(&value);
                vpn.profiles.entry(name.clone()).or_default().peer = Some(name.clone());
                vpn.peers.entry(name).or_default().ike = Some(n);
            }
            "vy-no-ike" => vpn.peers.entry(name).or_default().ike = None,
            "vy-key" => {
                vpn.profiles.entry(name.clone()).or_default().peer = Some(name.clone());
                vpn.peers.entry(name).or_default().key = Some(value);
            }
            "vy-no-key" => vpn.peers.entry(name).or_default().key = None,
            "vy-set" => vpn.profiles.entry(name).or_default().set = Some(value),
            "vy-no-set" => vpn.profiles.entry(name).or_default().set = None,
            "vy-peer" => vpn.profiles.entry(name).or_default().peer = Some(value),
            "vy-no-peer" => vpn.profiles.entry(name).or_default().peer = None,
            "vy-pfs" => match group_of(&value) {
                Some(g) => vpn.profiles.entry(name).or_default().pfs = Some(g),
                None => return bad(),
            },
            "vy-no-pfs" => vpn.profiles.entry(name).or_default().pfs = None,
            "vz-key" => vpn.peers.entry(name).or_default().key = Some(value),
            "vz-no-key" => vpn.peers.entry(name).or_default().key = None,
            "vz-ike" => vpn.peers.entry(name).or_default().ike = value.parse().ok(),
            "vz-no-ike" => vpn.peers.entry(name).or_default().ike = None,
            "vz-to" => vpn.peers.entry(name).or_default().to = ip(0),
            "vz-no-to" => vpn.peers.entry(name).or_default().to = None,
            "vz-chain" => vpn.peers.entry(name).or_default().chain = Some(value),
            "vz-no-chain" => vpn.peers.entry(name).or_default().chain = None,
            "vz-version" => vpn.peers.entry(name).or_default().not = None,
            "vz-no-version" => vpn.peers.entry(name).or_default().not = value.parse().ok(),
            "vw-key" => {
                vpn.chains.insert(name, (ip(0), a.last().cloned()));
            }
            "vw-no-key" => {
                vpn.chains.insert(name, (None, None));
            }
            _ => {}
        }
        ok()
    }

    pub(crate) fn vpn_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let st = self.tunnels();
        let mine: Vec<(&Iface, &Stand)> = st.iter().filter(|x| x.0 .0 == d).map(|(k, s)| (&dev.ifaces[k.1], s)).filter(|x| x.0.tunnel.as_ref().is_some_and(|t| t.guard.is_some())).collect();
        let on: Vec<&(&Iface, &Stand)> = mine.iter().filter(|x| x.1.deal.is_some()).collect();
        let who = |x: Option<Ip>| x.map(|x| x.to_string()).unwrap_or("-".into());
        let mut t = vec![];
        match (id, dev.vendor) {
            ("vs-ike", Vendor::Cisco | Vendor::Ruijie) => {
                t.push("IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status".into());
                t.extend(on.iter().enumerate().map(|(n, x)| format!("{:<16}{:<16}{:<15}{:>7} ACTIVE", who(x.1.dst), who(x.1.src), "QM_IDLE", 1001 + n)));
            }
            ("vs-esp", Vendor::Cisco | Vendor::Ruijie) => {
                for (f, s) in &mine {
                    let Some((_, esp)) = &s.deal else { continue };
                    t.push(format!("\ninterface: {}\n   local addr {}\n   current_peer {} port 500\n    #pkts encaps: {}, #pkts encrypt: {}\n    #pkts decaps: {}, #pkts decrypt: {}\n    protected with {esp}\n    Status: ACTIVE", f.name, who(s.src), who(s.dst), f.count.tx, f.count.tx, f.count.rx, f.count.rx));
                }
            }
            ("vs-ike", Vendor::Juniper) => {
                t.push("Index   State  Initiator cookie  Responder cookie  Mode           Remote Address".into());
                t.extend(on.iter().enumerate().map(|(n, x)| format!("{:<8}UP     {:016x}  {:016x}  Main           {}", 5000 + n, 0x9c3e_11d0_5b7a_0001u64 + n as u64, 0x41f7_a2c6_08e9_0001u64 + n as u64, who(x.1.dst))));
            }
            ("vs-esp", Vendor::Juniper) => {
                t.push(format!("  Total active tunnels: {}\n  ID      Algorithm                       SPI      Life:sec/kb  Mon lsys Port  Gateway", on.len()));
                for (n, x) in on.iter().enumerate() {
                    for way in ["<", ">"] {
                        t.push(format!("  {way}{:<7}ESP:{:<28}{:08x} 3000/ unlim   -   root 500   {}", 131073 + n, x.1.deal.as_ref().unwrap().1.to_lowercase().replace(", ", "/"), 0xc0de0100u32 + n as u32 * 2 + (way == ">") as u32, who(x.1.dst)));
                    }
                }
            }
            ("vs-ike" | "vs-esp", Vendor::Arista) => {
                t.push(format!("{:<18}{:<18}{:<14}{:<14}{:<14}{}", "Tunnel", "Source", "Dest", "Status", "Input", "Output"));
                t.extend(on.iter().map(|(f, s)| format!("{:<18}{:<18}{:<14}{:<14}{:<14}{}", f.name, who(s.src), who(s.dst), "Established", format!("{} pkts", f.count.rx), format!("{} pkts", f.count.tx))));
            }
            ("vs-ike", _) => {
                t.push(format!("    {:<12}{:<20}{:<8}{}\n    {}", "Conn-ID", "Peer", "Flag", "Phase", "-".repeat(44)));
                t.extend(on.iter().enumerate().map(|(n, x)| format!("    {:<12}{:<20}{:<8}1", n + 1, who(x.1.dst), "RD")));
                t.push(format!("\n    Number of SA entries : {}", on.len()));
            }
            _ => {
                for (f, s) in &on {
                    t.push(format!("===============================\nInterface: {}\n===============================\n  Tunnel local  : {}\n  Tunnel remote : {}\n  Protection    : {}\n  Packets out   : {}\n  Packets in    : {}", f.name, who(s.src), who(s.dst), s.deal.as_ref().unwrap().1, f.count.tx, f.count.rx));
                }
            }
        }
        t.extend(mine.iter().filter_map(|x| x.1.problem.as_ref().map(|p| format!("% netzy: {}: {p}", x.0.name))));
        Reply { out: t.join("\n"), ..Default::default() }
    }

    /// The lines about a tunnel in the details of an interface.
    pub(crate) fn tunnel_lines(&self, d: usize, i: usize) -> Vec<String> {
        let Some(t) = &self.devices[d].ifaces[i].tunnel else { return vec![] };
        let s = self.tunnels().get(&(d, i)).cloned().unwrap_or_default();
        let from = match &t.from {
            Some(From::Port(p)) => format!("{} ({p})", s.src.map(|x| x.to_string()).unwrap_or("0.0.0.0".into())),
            Some(From::Ip(x)) => x.to_string(),
            None => "UNKNOWN".into(),
        };
        let mut l = vec![format!("  Tunnel source {from}, destination {}", t.to.map(|x| x.to_string()).unwrap_or("UNKNOWN".into())), format!("  Tunnel protocol/transport {}", if t.gre == Some(true) { "GRE/IP" } else { "IPSEC/IP" })];
        l.extend(t.guard.as_ref().map(|g| format!("  Tunnel protection via IPSec (profile \"{g}\")")));
        l.extend(s.problem.map(|p| format!("% netzy: {p}")));
        l
    }
}

// ---- configuration text ----

/// The lines under the interface.
pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let Some(t) = &d.ifaces[i].tunnel else { return vec![] };
    let mut l = vec![];
    let v = d.vendor;
    let port = |p: &String| d.iface(p).and_then(|i| d.ifaces[i].ips.first()).map(|n| n.ip.to_string());
    match v {
        Vendor::Huawei | Vendor::Comware => {
            if let (Vendor::Huawei, Some(g)) = (v, t.gre) {
                l.push(format!("tunnel-protocol {}", if g { "gre" } else { "ipsec" }));
            }
            l.extend(t.from.as_ref().map(|f| match f { From::Ip(x) => format!("source {x}"), From::Port(p) => format!("source {p}") }));
            l.extend(t.to.map(|x| format!("destination {x}")));
            l.extend(t.guard.as_ref().map(|g| if v == Vendor::Huawei { format!("ipsec profile {g}") } else { format!("tunnel protection ipsec profile {g}") }));
        }
        Vendor::Zte => {} // in a section of its own
        Vendor::Aruba => {
            l.extend(t.from.as_ref().and_then(|f| match f { From::Ip(x) => Some(x.to_string()), From::Port(p) => port(p) }).map(|x| format!("source ip {x}")));
            l.extend(t.to.map(|x| format!("destination ip {x}")));
        }
        _ => {
            if v == Vendor::Arista {
                l.push(if t.gre == Some(false) { "tunnel mode ipsec" } else { "tunnel mode gre" }.into());
            } else if t.gre == Some(false) {
                l.push("tunnel mode ipsec ipv4".into());
            }
            l.extend(t.from.as_ref().map(|f| match f {
                From::Ip(x) => format!("tunnel source {x}"),
                From::Port(p) if v == Vendor::Arista => format!("tunnel source interface {p}"),
                From::Port(p) => format!("tunnel source {p}"),
            }));
            l.extend(t.to.map(|x| format!("tunnel destination {x}")));
            l.extend(t.guard.as_ref().map(|g| if v == Vendor::Arista { format!("tunnel ipsec profile {g}") } else { format!("tunnel protection ipsec profile {g}") }));
        }
    }
    l
}

/// Keys and profiles, which stand before the interfaces.
pub fn config(d: &Device) -> Vec<String> {
    let (v, x) = (d.vendor, &d.vpn);
    let mut t: Vec<String> = vec![];
    let one = |l: &[&'static str]| l.first().copied().unwrap_or("");
    match v {
        Vendor::Arista if *x != Vpn::default() => {
            t.push("ip security".into());
            for (n, p) in &x.ike {
                t.extend([format!("   ike policy {}", x.title(*n)), "      version 1".into(), format!("      integrity {}", hash_word(v, one(&p.hash))), format!("      encryption {}", enc_word(v, one(&p.enc))), format!("      dh-group {}", p.group[0])]);
            }
            for (n, s) in &x.sets {
                t.push(format!("   sa policy {n}"));
                if !s.hash.is_empty() {
                    t.push(format!("      esp integrity {}", hash_word(v, one(&s.hash))));
                }
                if !s.enc.is_empty() {
                    t.push(format!("      esp encryption {}", enc_word(v, one(&s.enc))));
                }
                t.extend(s.pfs.map(|g| format!("      pfs dh-group {g}")));
            }
            for (n, p) in &x.profiles {
                t.push(format!("   profile {n}"));
                let q = p.peer.as_ref().and_then(|q| x.peers.get(q));
                t.extend(q.and_then(|q| q.ike).map(|k| format!("      ike-policy {}", x.title(k))));
                t.extend(p.set.as_ref().map(|s| format!("      sa-policy {s}")));
                t.push("      connection start".into());
                t.extend(q.and_then(|q| q.key.as_ref()).map(|k| format!("      shared-key {k}")));
                t.push(format!("      mode {}", if p.transport == Some(true) { "transport" } else { "tunnel" }));
            }
            t.push("!".into());
        }
        Vendor::Cisco | Vendor::Ruijie => {
            for (n, p) in &x.ike {
                t.extend([format!("crypto isakmp policy {n}"), format!(" {} {}", if v == Vendor::Ruijie { "encryption" } else { "encr" }, enc_word(v, one(&p.enc))), format!(" hash {}", hash_word(v, one(&p.hash))), " authentication pre-share".into(), format!(" group {}", p.group[0]), "!".into()]);
            }
            for p in x.peers.values() {
                if let (Some(to), Some(k)) = (p.to, &p.key) {
                    t.push(format!("crypto isakmp key {k} address {to}{}", if to == Ip::UNSPECIFIED { " 0.0.0.0" } else { "" }));
                }
            }
            for (n, s) in &x.sets {
                let mut l = format!("crypto ipsec transform-set {n}");
                if !s.enc.is_empty() {
                    l += &format!(" esp-{}", enc_word(v, one(&s.enc)));
                }
                if !s.hash.is_empty() {
                    l += &format!(" esp-{}-hmac", hash_word(v, one(&s.hash)));
                }
                t.extend([l, format!(" mode {}", if s.transport { "transport" } else { "tunnel" }), "!".into()]);
            }
            for (n, p) in &x.profiles {
                t.push(format!("crypto ipsec profile {n}"));
                t.extend(p.set.as_ref().map(|s| format!(" set transform-set {s}")));
                t.extend(p.pfs.map(|g| format!(" set pfs group{g}")));
                t.push("!".into());
            }
        }
        Vendor::Huawei => {
            for (n, s) in &x.sets {
                t.push(format!("ipsec proposal {n}"));
                if s.transport {
                    t.push(" encapsulation-mode transport".into());
                }
                if !s.hash.is_empty() {
                    t.push(format!(" esp authentication-algorithm {}", hash_word(v, one(&s.hash))));
                }
                if !s.enc.is_empty() {
                    t.push(format!(" esp encryption-algorithm {}", enc_word(v, one(&s.enc))));
                }
                t.push("#".into());
            }
            for (n, p) in &x.ike {
                t.extend([format!("ike proposal {n}"), format!(" encryption-algorithm {}", enc_word(v, one(&p.enc))), format!(" dh group{}", p.group[0]), format!(" authentication-algorithm {}", hash_word(v, one(&p.hash))), " authentication-method pre-share".into(), "#".into()]);
            }
            for (n, p) in &x.peers {
                t.push(format!("ike peer {n}"));
                t.extend(p.not.map(|x| format!(" undo version {x}")));
                t.extend(p.key.as_ref().map(|k| format!(" pre-shared-key cipher {k}")));
                t.extend(p.ike.map(|k| format!(" ike-proposal {k}")));
                t.extend(p.to.map(|k| format!(" remote-address {k}")));
                t.push("#".into());
            }
            for (n, p) in &x.profiles {
                t.push(format!("ipsec profile {n}"));
                t.extend(p.peer.as_ref().map(|s| format!(" ike-peer {s}")));
                t.extend(p.set.as_ref().map(|s| format!(" proposal {s}")));
                t.extend(p.pfs.map(|g| format!(" pfs dh-group{g}")));
                t.push("#".into());
            }
        }
        Vendor::Comware => {
            for (n, s) in &x.sets {
                t.push(format!("ipsec transform-set {n}"));
                if s.transport {
                    t.push(" encapsulation-mode transport".into());
                }
                if !s.enc.is_empty() {
                    t.push(format!(" esp encryption-algorithm {}", enc_word(v, one(&s.enc))));
                }
                if !s.hash.is_empty() {
                    let h = hash_word(v, one(&s.hash));
                    t.push(format!(" esp authentication-algorithm {}", if h == "sha" { "sha1" } else { h }));
                }
                t.push("#".into());
            }
            for (n, p) in &x.ike {
                t.extend([format!("ike proposal {n}"), format!(" encryption-algorithm {}", enc_word(v, one(&p.enc))), format!(" dh group{}", p.group[0]), format!(" authentication-algorithm {}", hash_word(v, one(&p.hash))), "#".into()]);
            }
            for (n, (to, k)) in &x.chains {
                t.push(format!("ike keychain {n}"));
                if let (Some(to), Some(k)) = (to, k) {
                    t.push(format!(" pre-shared-key address {to} {} key simple {k}", if *to == Ip::UNSPECIFIED { "0.0.0.0" } else { "255.255.255.255" }));
                }
                t.push("#".into());
            }
            for (n, p) in &x.peers {
                t.push(format!("ike profile {n}"));
                t.extend(p.chain.as_ref().map(|c| format!(" keychain {c}")));
                t.extend(p.to.map(|k| format!(" match remote identity address {k} {}", if k == Ip::UNSPECIFIED { "0.0.0.0" } else { "255.255.255.255" })));
                t.extend(p.ike.map(|k| format!(" proposal {k}")));
                t.push("#".into());
            }
            for (n, p) in &x.profiles {
                t.push(format!("ipsec profile {n} isakmp"));
                t.extend(p.set.as_ref().map(|s| format!(" transform-set {s}")));
                t.extend(p.peer.as_ref().map(|s| format!(" ike-profile {s}")));
                t.extend(p.pfs.map(|g| format!(" pfs dh-group{g}")));
                t.push("#".into());
            }
        }
        _ => {}
    }
    t
}

/// To another vendor. `names`: old and new names of the interfaces.
pub fn convert(n: &mut Device, from: Vendor, names: &[(String, String)], notes: &mut Vec<String>) {
    if n.vendor == Vendor::Zte && n.ifaces.iter().any(|f| f.kind == PortKind::Tunnel(0)) {
        notes.push("gre_tunnel0: ZTE counts its tunnels from 1, give it another number".into());
    }
    if n.vendor == Vendor::Nokia && n.tunneled() {
        notes.push("SR Linux has no GRE tunnels of this kind: they were left out".into());
        let gone: Vec<String> = n.ifaces.iter().filter(|f| f.tunnel.is_some()).map(|f| f.name.clone()).collect();
        n.routes.retain(|r| r.out.as_ref().is_none_or(|o| !gone.contains(o)));
        n.ifaces.retain(|f| f.tunnel.is_none());
    }
    for f in &mut n.ifaces {
        let Some(t) = &mut f.tunnel else { continue };
        if let Some(From::Port(p)) = &mut t.from {
            if let Some(x) = names.iter().find(|x| x.0 == *p) {
                *p = x.1.clone();
            }
        }
        t.gre.get_or_insert(true);
        if n.vendor == Vendor::Juniper && t.guard.is_some() && t.gre == Some(true) {
            notes.push(format!("{}: Junos encrypts at st0, with IPsec alone and without GRE; at the other end it has to be the same (tunnel mode ipsec)", f.name));
            t.gre = Some(false);
        }
        if !n.vendor.encrypts() || n.vendor == Vendor::Mikrotik && t.gre == Some(false) {
            if t.guard.is_some() && !n.vendor.encrypts() {
                notes.push(format!("{}: the tunnel is not encrypted any more: {} has no IPsec for tunnels that netzy knows", f.name, n.vendor.language()));
                t.guard = None;
            }
            if t.gre == Some(false) {
                notes.push(format!("{}: {} has no tunnel of IPsec alone here, it became GRE; at the other end it has to be the same", f.name, n.vendor.language()));
                t.gre = Some(true);
            }
        }
    }
    if !n.vendor.encrypts() {
        n.vpn = Default::default();
        return;
    }
    let to = n.vendor;
    let x = &mut n.vpn;
    if from == Vendor::Comware {
        for p in x.peers.values_mut() {
            if let Some((at, key)) = p.chain.as_ref().and_then(|c| x.chains.get(c)) {
                p.to = p.to.or(*at);
                p.key = key.clone();
            }
        }
    }
    if from == Vendor::Arista && to != from {
        // What Arista says at the one place, the others say at the other.
        for (name, p) in x.profiles.iter_mut() {
            let Some(s) = p.set.as_ref().and_then(|s| x.sets.get(s)).cloned() else { continue };
            let want = Esp { transport: p.transport.take().unwrap_or(false), pfs: None, ..s.clone() };
            p.pfs = s.pfs;
            if want.transport != s.transport {
                let set = p.set.clone().unwrap();
                let own = if x.sets.iter().any(|q| q.0.starts_with(&format!("{set}-")) && *q.1 == want) { format!("{set}-{name}") } else { set };
                x.sets.insert(own.clone(), want);
                p.set = Some(own);
            }
        }
        x.sets.values_mut().for_each(|s| s.pfs = None);
    }
    if !matches!(to, Vendor::Arista | Vendor::Juniper) {
        x.titles.clear();
    }
    // One cipher where only one can be said: the first.
    if to != Vendor::Mikrotik {
        for i in x.ike.values_mut() {
            (i.enc, i.hash, i.group) = (i.enc[..1].to_vec(), i.hash[..1].to_vec(), i.group[..1].to_vec());
        }
        for s in x.sets.values_mut() {
            s.enc.truncate(1);
            s.hash.truncate(1);
        }
    }
    // A key without an address belongs to the tunnel that uses it.
    let uses: Vec<(usize, String, Ip)> = n.ifaces.iter().enumerate().filter_map(|(i, f)| f.tunnel.as_ref().and_then(|t| Some((i, t.guard.clone()?, t.to?)))).collect();
    for (_, g, at) in &uses {
        let Some(name) = x.profiles.get(g).and_then(|p| p.peer.clone()) else { continue };
        let Some(p) = x.peers.get_mut(&name) else { continue };
        if *p.to.get_or_insert(*at) != *at && p.to != Some(Ip::UNSPECIFIED) && from == Vendor::Arista {
            // One profile for several tunnels: the same key for each other end.
            let more = Peer { to: Some(*at), ..p.clone() };
            x.peers.entry(at.to_string()).or_insert(more);
        }
    }
    if to.paired() {
        // Here a profile names its other end: one that serves several tunnels is written once for each.
        let first = x.ike.keys().next().copied();
        let mut taken: BTreeMap<String, Ip> = BTreeMap::new();
        for (i, g, at) in uses {
            let Some(p) = x.profiles.get(&g).cloned() else { continue };
            let Some((peer, _)) = x.peers.iter().find(|q| q.1.to == Some(at)).or_else(|| x.peers.iter().find(|q| q.1.to == Some(Ip::UNSPECIFIED))).map(|q| (q.0.clone(), ())) else { continue };
            let mine = p.peer.as_ref() == Some(&peer) || p.peer.is_none() && taken.get(&g).is_none_or(|x| *x == at);
            let name = if mine { g.clone() } else { (2..).map(|k| format!("{g}-{k}")).find(|n| x.profiles.get(n).is_none_or(|q| q.peer.as_ref() == Some(&peer))).unwrap() };
            taken.insert(name.clone(), at);
            x.profiles.insert(name.clone(), Profile { peer: Some(peer.clone()), ..p });
            n.ifaces[i].tunnel.as_mut().unwrap().guard = Some(name);
            let q = x.peers.get_mut(&peer).unwrap();
            q.ike = q.ike.or(first);
        }
        if to == Vendor::Juniper {
            // Names without dots, and packets that are wrapped whole.
            let word = |s: &str| if s.contains('.') { format!("gw-{}", s.replace('.', "-")) } else { s.to_string() };
            x.peers = std::mem::take(&mut x.peers).into_iter().map(|(k, p)| (word(&k), p)).collect();
            x.profiles.values_mut().for_each(|p| p.peer = p.peer.as_deref().map(word));
            if x.sets.values().any(|s| s.transport) {
                x.sets.values_mut().for_each(|s| s.transport = false);
                notes.push("Junos wraps the whole packet: the mode is tunnel, at the other end it has to be the same".into());
            }
        }
        if to == Vendor::Arista && from != to {
            // Key and proposal stand at the profile itself, under its name.
            for (name, p) in x.profiles.iter_mut() {
                if let Some(q) = p.peer.as_ref().and_then(|q| x.peers.get(q)).cloned() {
                    x.peers.insert(name.clone(), Peer { to: None, not: None, chain: None, ..q });
                    p.peer = Some(name.clone());
                }
                let Some(s) = p.set.as_ref().and_then(|s| x.sets.get(s)).cloned() else { continue };
                p.transport = Some(s.transport);
                let pfs = p.pfs.take();
                if pfs.is_some() && s.pfs != pfs {
                    let set = p.set.clone().unwrap();
                    let own = if s.pfs.is_some() { format!("{set}-{name}") } else { set };
                    x.sets.insert(own.clone(), Esp { pfs, ..s });
                    p.set = Some(own);
                }
            }
            x.sets.values_mut().for_each(|s| s.transport = false);
            x.chains.clear();
            let used: Vec<String> = x.profiles.values().filter_map(|p| p.peer.clone()).collect();
            x.peers.retain(|k, _| used.contains(k));
            // Every policy gets the name it is called by.
            for k in x.ike.keys().copied().collect::<Vec<_>>() {
                let t = x.title(k);
                x.titles.insert(k, t);
            }
        }
        if to == Vendor::Comware {
            for (name, p) in &mut x.peers {
                let c = p.chain.get_or_insert(name.clone()).clone();
                x.chains.insert(c, (p.to, p.key.clone()));
            }
        }
    }
}

// ---- MikroTik ----

type Get<'a> = &'a dyn Fn(&str) -> String;

/// `/interface gre`, `/ip ipsec profile` and `/ip ipsec proposal`: what they say about the device.
pub(crate) fn ros_read(n: &mut Device, gre: &[(usize, BTreeMap<String, String>)], profile: Get, proposal: Get, bad: &mut Vec<(usize, String)>) {
    let v = Vendor::Mikrotik;
    let mut guarded = false;
    for (k, x) in gre {
        let get = |k: &str| x.get(k).cloned().unwrap_or_default();
        let name = get("name");
        let mut m = name.trim_start_matches(|c: char| !c.is_ascii_digit()).parse::<u32>().ok().filter(|m| *m <= 255).unwrap_or(1);
        while n.ifaces.iter().any(|f| f.kind == PortKind::Tunnel(m)) {
            m += 1;
        }
        let mut f = n.blank(name.clone(), PortKind::Tunnel(m));
        (f.desc, f.shutdown) = (get("comment"), get("disabled") == "yes");
        let to = get("remote-address").parse().ok();
        let key = get("ipsec-secret");
        f.tunnel = Some(Tunnel { from: get("local-address").parse().ok().map(From::Ip), to, gre: Some(true), guard: (!key.is_empty()).then(|| "default".into()) });
        n.ifaces.push(f);
        if let (Some(to), false) = (to, key.is_empty()) {
            guarded = true;
            let old = n.vpn.peers.insert(to.to_string(), Peer { to: Some(to), key: Some(key.clone()), ..Default::default() });
            if old.is_some_and(|o| o.key != Some(key)) {
                bad.push((*k, format!("{name}: there is another key for {to} already")));
            }
        }
    }
    let list = |t: String| -> Vec<String> { t.split(',').filter(|x| !x.is_empty()).map(String::from).collect() };
    let (enc, hash, group) = (list(profile("enc-algorithm")), profile("hash-algorithm"), list(profile("dh-group")));
    let (enc2, hash2, pfs) = (list(proposal("enc-algorithms")), list(proposal("auth-algorithms")), proposal("pfs-group"));
    let said = !(enc.is_empty() && hash.is_empty() && group.is_empty() && enc2.is_empty() && hash2.is_empty() && pfs.is_empty());
    if !guarded && !said {
        return;
    }
    let (mut i, mut e) = (Ike::new(v), Esp::new(v));
    if !enc.is_empty() {
        i.enc = enc.iter().filter_map(|x| enc_of(v, x)).collect();
    }
    i.hash = hash_of(v, &hash).map(|h| vec![h]).unwrap_or(i.hash);
    if !group.is_empty() {
        i.group = group.iter().filter_map(|x| GROUPS.iter().find(|g| g.1 == x).map(|g| g.0)).collect();
    }
    if !enc2.is_empty() {
        e.enc = enc2.iter().filter_map(|x| ENC.iter().find(|c| c.1[4] == x).map(|c| c.0)).collect();
    }
    if !hash2.is_empty() {
        e.hash = hash2.iter().filter_map(|x| hash_of(v, x)).collect();
    }
    n.vpn.ike.insert(1, i);
    n.vpn.sets.insert("default".into(), e);
    let pfs = match pfs.as_str() {
        "" => Some(2),
        x => GROUPS.iter().find(|g| g.1 == x).map(|g| g.0),
    };
    n.vpn.profiles.insert("default".into(), Profile { set: Some("default".into()), peer: None, pfs, transport: None });
}

/// Is it a value of these menus?
pub(crate) fn ros_value(k: &str, v: &str) -> bool {
    let all = |good: &dyn Fn(&str) -> bool| !v.is_empty() && v.split(',').all(good);
    match k {
        "enc-algorithm" => all(&|x| ENC.iter().any(|c| c.1[3] == x)),
        "enc-algorithms" => all(&|x| ENC.iter().any(|c| c.1[4] == x)),
        "hash-algorithm" => HASH.iter().any(|c| c.1[3] == v),
        "auth-algorithms" => all(&|x| HASH.iter().any(|c| c.1[3] == x)),
        "dh-group" => all(&|x| GROUPS.iter().any(|c| c.1 == x)),
        "pfs-group" => v == "none" || GROUPS.iter().any(|c| c.1 == v),
        _ => true,
    }
}

pub(crate) fn ros_write(d: &Device, quoted: &dyn Fn(&str) -> String, notes: &mut Vec<String>) -> Vec<String> {
    let v = Vendor::Mikrotik;
    let mut t = vec![];
    let mut used: Option<&String> = None;
    for f in d.ifaces.iter() {
        let Some(x) = &f.tunnel else { continue };
        let mut l = format!("/interface gre add name={}", f.name);
        let from = match &x.from {
            Some(From::Ip(i)) => Some(*i),
            Some(From::Port(p)) => d.iface(p).and_then(|i| d.ifaces[i].ips.first()).map(|n| n.ip),
            None => None,
        };
        l += &from.map(|i| format!(" local-address={i}")).unwrap_or_default();
        l += &x.to.map(|i| format!(" remote-address={i}")).unwrap_or_default();
        if let Some(g) = &x.guard {
            let own = d.vpn.profiles.get(g);
            let key = x.to.and_then(|to| {
                let p = &d.vpn.peers;
                p.values().find(|q| q.to == Some(to)).or_else(|| p.values().find(|q| q.to == Some(Ip::UNSPECIFIED))).or_else(|| p.get(own?.peer.as_ref()?)).and_then(|q| q.key.clone())
            });
            match key {
                // Its fast way goes past IPsec.
                Some(k) => l += &format!(" ipsec-secret={} allow-fast-path=no", quoted(&k)),
                None => notes.push(format!("{}: there is no key for the other end, the tunnel is not encrypted", f.name)),
            }
            if used.is_some_and(|u| u != g && d.vpn.profiles.get(u).map(|p| (&p.set, p.pfs)) != own.map(|p| (&p.set, p.pfs))) {
                notes.push(format!("{}: RouterOS encrypts all tunnels with a key of their own in one way, the one of the first", f.name));
            }
            used = used.or(Some(g));
        }
        if f.shutdown {
            l += " disabled=yes";
        }
        if !f.desc.is_empty() {
            l += &format!(" comment={}", quoted(&f.desc));
        }
        t.push(l);
    }
    let Some(p) = used.and_then(|g| d.vpn.profiles.get(g)) else { return t };
    let set = p.set.as_ref().and_then(|s| d.vpn.sets.get(s)).cloned().unwrap_or(Esp::new(v));
    let ike = p.peer.as_ref().and_then(|q| d.vpn.peers.get(q)).and_then(|q| q.ike).and_then(|k| d.vpn.ike.get(&k)).or(d.vpn.ike.values().next()).cloned().unwrap_or(Ike::new(v));
    if !set.transport {
        notes.push("RouterOS encrypts GRE in transport mode; at the other end it has to be the same".into());
    }
    let (usual, plain) = (Ike::new(v), Esp::new(v));
    let group = |g: &u8| GROUPS.iter().find(|x| x.0 == *g).map(|x| x.1).unwrap_or("modp2048");
    let mut l = String::new();
    if ike.group != usual.group {
        l += &format!(" dh-group={}", ike.group.iter().map(group).collect::<Vec<_>>().join(","));
    }
    if ike.enc != usual.enc {
        l += &format!(" enc-algorithm={}", ike.enc.iter().map(|e| enc_word(v, e)).collect::<Vec<_>>().join(","));
    }
    if ike.hash != usual.hash {
        l += &format!(" hash-algorithm={}", hash_word(v, ike.hash[0]));
    }
    if !l.is_empty() {
        t.push(format!("/ip ipsec profile set [ find default=yes ]{l}"));
    }
    let mut l = String::new();
    if set.hash != plain.hash && !set.hash.is_empty() {
        l += &format!(" auth-algorithms={}", set.hash.iter().map(|e| hash_word(v, e)).collect::<Vec<_>>().join(","));
    }
    if set.enc != plain.enc && !set.enc.is_empty() {
        l += &format!(" enc-algorithms={}", set.enc.iter().filter_map(|e| ENC.iter().find(|x| x.0 == *e)).map(|x| x.1[4]).collect::<Vec<_>>().join(","));
    }
    if p.pfs != Some(2) {
        l += &format!(" pfs-group={}", p.pfs.as_ref().map(group).unwrap_or("none"));
    }
    if !l.is_empty() {
        t.push(format!("/ip ipsec proposal set [ find default=yes ]{l}"));
    }
    t
}

// ---- a VPN between two devices, at once ----

/// A key nobody can guess: 24 letters and digits.
pub fn new_key() -> Result<String, String> {
    if cfg!(target_arch = "wasm32") {
        return Err("say a key for the encryption: --key WORD".into());
    }
    use std::hash::{BuildHasher, Hasher};
    // The seeds of the hash tables of Rust come from the random numbers of the system.
    let mut n = (0..2).fold(0u128, |n, _| n << 64 | std::collections::hash_map::RandomState::new().build_hasher().finish() as u128);
    Ok((0..24)
        .map(|_| {
            let c = b"abcdefghijkmnopqrstuvwxyz23456789"[(n % 33) as usize] as char;
            n /= 33;
            c
        })
        .collect())
}

pub struct Plan {
    pub steps: Vec<(usize, Vec<String>)>,
    pub notes: Vec<(&'static str, String)>,
}

impl Lab {
    /// Whom a router would tell: the networks behind it, without the one that leads to `other`.
    fn behind(&self, d: usize, out: usize) -> Vec<Net> {
        let mut l: Vec<Net> = vec![];
        for r in self.table(d) {
            let Some((i, _)) = r.hop else { continue };
            let f = &self.devices[d].ifaces[i];
            if r.code == 'L' || r.net.len == 0 || i == out || f.tunnel.is_some() || f.ips.iter().any(|_| f.nat_side == Some(false)) || l.contains(&r.net) {
                continue;
            }
            l.push(r.net);
        }
        l
    }

    /// Addresses under which two devices already reach each other: how each of them leaves, and its address there.
    fn common_ground(&self, a: usize, b: usize) -> Option<[(usize, Ip); 2]> {
        let outer = |d: usize| -> Vec<(usize, Ip)> {
            let way = self.table(d).into_iter().find(|r| r.net.len == 0).and_then(|r| r.hop).map(|h| h.0);
            let f = &self.devices[d].ifaces;
            let mut l: Vec<usize> = (0..f.len()).filter(|&i| !f[i].ips.is_empty() && f[i].tunnel.is_none() && self.up(d, i)).collect();
            // The way out first, loopbacks last.
            l.sort_by_key(|&i| (Some(i) != way, f[i].nat_side != Some(false), f[i].kind == PortKind::Loopback, i));
            l.into_iter().map(|i| (i, f[i].ips[0].ip)).collect()
        };
        let mut l = self.copy();
        for x in outer(a) {
            for y in outer(b) {
                let exit = |d: usize, me: Ip, to: Ip, i: usize| self.lookup(d, me, to).and_then(|r| r.hop).is_some_and(|h| h.0 == i && self.devices[d].ifaces[h.0].tunnel.is_none());
                if x.1 == y.1 || !exit(a, x.1, y.1, x.0) || !exit(b, y.1, x.1, y.0) {
                    continue;
                }
                let spec = crate::sim::ProbeSpec { src: Some(x.1), ..crate::sim::ProbeSpec::to(y.1) };
                // The first packets may be lost while addresses are asked for, one at every router. A rule may forbid the ping and not the tunnel.
                let r = l.ping(a, spec, 9);
                let ruled = [(a, x.0), (b, y.0)].iter().any(|e| self.devices[e.0].ifaces[e.1].acl_in.is_some());
                if ruled || r.iter().any(|p| p.answer == crate::sim::Answer::Reply) {
                    return Some([x, y]);
                }
            }
        }
        None
    }

    /// What two devices have to be told, in Cisco's words.
    pub fn vpn(&self, a: usize, b: usize, key: Option<&str>, net: Option<Net>, guard: bool) -> Result<Plan, String> {
        let mut notes = vec![];
        // Junos encrypts without GRE, RouterOS here only with it.
        let pure = guard && [a, b].iter().any(|d| self.devices[*d].vendor == Vendor::Juniper);
        if let Some(d) = [a, b].into_iter().find(|d| pure && self.devices[*d].vendor == Vendor::Mikrotik) {
            return Err(format!("{}: RouterOS encrypts GRE here and Junos has no GRE under IPsec; a tunnel without encryption works: --plain", self.devices[d].name));
        }
        for d in [a, b] {
            let x = &self.devices[d];
            if !matches!(x.kind, Kind::Router | Kind::L3Switch) || !x.routes_packets() {
                return Err(format!("{} is not a router: a VPN joins two routers", x.name));
            }
            if x.vendor.tunnel_name(1).is_none() {
                return Err(format!("{}: {} has no such tunnels here", x.name, x.vendor.language()));
            }
            if guard && !x.vendor.encrypts() {
                return Err(format!("{}: netzy does not know IPsec of {} yet; a tunnel without encryption works: --plain", x.name, x.vendor.language()));
            }
        }
        if a == b {
            return Err("a VPN needs two devices".into());
        }
        let (na, nb) = (&self.devices[a].name, &self.devices[b].name);
        let st = self.tunnels();
        if st.iter().any(|(k, s)| k.0 == a && s.peer.is_some_and(|p| p.0 == b)) {
            return Err(format!("there is a tunnel between {na} and {nb} already"));
        }
        let Some([x, y]) = self.common_ground(a, b) else {
            return Err(format!("{na} and {nb} do not reach each other yet: a VPN runs over a network that connects both, like the internet"));
        };
        // A small network for the tunnel that nobody has.
        let free = |n: &Net| !self.devices.iter().any(|d| d.ifaces.iter().any(|f| f.ips.iter().any(|i| i.overlaps(*n))) || d.routes.iter().any(|r| r.net.len > 0 && r.net.overlaps(*n)));
        let net = match net {
            Some(n) if n.len > 30 || n.len < 8 => return Err("the tunnel needs a network of its own, /30 or larger".into()),
            Some(n) if !free(&Net::new(n.network(), n.len)) => return Err(format!("the network {n} is in use already")),
            Some(n) => Net::new(n.network(), n.len),
            None => (0..16384u32).map(|k| Net::new(Ip::from(0x0aff_0000 + k * 4), 30)).find(free).ok_or("no free network for the tunnel")?,
        };
        let at = |k: u32| Ip::from(u32::from(net.ip) + k);
        let ends = [(a, b, x, y, at(1), at(2)), (b, a, y, x, at(2), at(1))];
        let lans = [self.behind(a, x.0), self.behind(b, y.0)];
        let mut steps = vec![];
        for (k, (d, e, me, it, here, there)) in ends.into_iter().enumerate() {
            let dev = &self.devices[d];
            let n = (1..).find(|n| !dev.ifaces.iter().any(|f| f.kind == PortKind::Tunnel(*n))).unwrap_or(1);
            let mut c: Vec<String> = vec![];
            let mut say = |l: &[&str]| c.extend(l.iter().map(|x| x.to_string()));
            let own = &dev.vpn;
            let mut profile = String::new();
            if guard {
                let strong = Ike { enc: vec!["aes256"], hash: vec!["sha256"], group: vec![14] };
                if !own.ike.values().any(|i| *i == strong) {
                    // The lowest number is asked first, so the good one stands before those that are there.
                    let p = if own.ike.contains_key(&10) { (1..99).find(|n| !own.ike.contains_key(n)).unwrap_or(99) } else { 10 };
                    say(&[&format!("crypto isakmp policy {p}"), "encryption aes 256", "hash sha256", "authentication pre-share", "group 14", "exit"]);
                }
                let key = key.unwrap_or("netzy-lab");
                say(&[&format!("crypto isakmp key {key} address {}", it.1)]);
                let good = Esp { enc: vec!["aes256"], hash: vec!["sha256"], transport: !pure, pfs: None };
                let set = own.sets.iter().find(|s| *s.1 == good).map(|s| s.0.clone()).unwrap_or_else(|| ["VPN".to_string()].into_iter().chain((2..).map(|k| format!("VPN-{k}"))).find(|n| !own.sets.contains_key(n)).unwrap());
                if own.sets.get(&set) != Some(&good) {
                    say(&[&format!("crypto ipsec transform-set {set} esp-aes 256 esp-sha256-hmac"), if pure { "mode tunnel" } else { "mode transport" }, "exit"]);
                }
                profile = own.profiles.iter().find(|p| p.1.set.as_ref() == Some(&set) && p.1.pfs.is_none() && !dev.vendor.paired()).map(|p| p.0.clone()).unwrap_or_else(|| ["VPN".to_string()].into_iter().chain((2..).map(|k| format!("VPN-{k}"))).find(|n| !own.profiles.contains_key(n)).unwrap());
                if !own.profiles.contains_key(&profile) {
                    say(&[&format!("crypto ipsec profile {profile}"), &format!("set transform-set {set}"), "exit"]);
                }
            }
            say(&[&format!("interface Tunnel{n}"), &format!("description VPN to {}", self.devices[e].name), &format!("ip address {here} {}", net.mask())]);
            if pure {
                say(&["tunnel mode ipsec ipv4"]);
            }
            say(&[&format!("tunnel source {}", me.1), &format!("tunnel destination {}", it.1)]);
            if guard {
                say(&[&format!("tunnel protection ipsec profile {profile}")]);
            }
            say(&["exit"]);
            for l in &lans[1 - k] {
                if lans[k].iter().any(|m| m.overlaps(*l)) {
                    notes.push(("twice", l.to_string()));
                    continue;
                }
                say(&[&format!("ip route {} {} {there}", l.ip, l.mask())]);
            }
            // The routers behind learn the new ways, when there are any that listen.
            if let Some(o) = dev.ospf.as_ref().filter(|o| !o.statics && self.ospf().neighbors.get(&d).is_some_and(|n| !n.is_empty())) {
                say(&[&format!("router ospf {}", o.process), "redistribute static subnets", "exit"]);
            }
            // A list at the way in has to let the tunnel through.
            if let Some(list) = dev.ifaces[me.0].acl_in.clone() {
                let kinds: &[(crate::acl::Proto, Option<crate::acl::Ports>, &str)] = if guard { &[(crate::acl::Proto::Esp, None, "esp"), (crate::acl::Proto::Udp, Some((500, 500)), "udp")] } else { &[(crate::acl::Proto::Gre, None, "gre")] };
                let shut: Vec<_> = kinds.iter().filter(|q| !dev.verdict(&list, q.0, it.1, me.1, q.1).map(|r| r.permit).unwrap_or(dev.vendor.acl_rest())).collect();
                if let (Some(l), false) = (dev.acls.get(&list), shut.is_empty()) {
                    let first = l.rules.first().map(|r| r.seq).unwrap_or(100);
                    if l.basic || first <= shut.len() as u32 {
                        notes.push(("list", format!("{}: {list}", dev.name)));
                    } else {
                        say(&[&format!("ip access-list extended {list}")]);
                        for (n, q) in shut.iter().enumerate() {
                            say(&[&format!("{} permit {} host {} host {}{}", first - shut.len() as u32 + n as u32, q.2, it.1, me.1, if q.1.is_some() { " eq 500" } else { "" })]);
                        }
                        say(&["exit"]);
                    }
                }
            }
            steps.push((d, c));
        }
        if lans[0].is_empty() && lans[1].is_empty() {
            notes.push(("empty", String::new()));
        }
        notes.dedup();
        Ok(Plan { steps, notes })
    }

    /// Types it, or with `look` only says what it would type.
    #[allow(clippy::type_complexity)]
    pub fn vpn_make(&mut self, p: Plan, look: bool) -> Result<(Vec<(usize, Vec<String>, Vec<String>)>, Vec<(&'static str, String)>), String> {
        let mut out = vec![];
        for (d, lines) in p.steps {
            let name = self.devices[d].name.clone();
            let w = self.wish(d, &lines)?;
            if let Some((c, e)) = w.refused.first() {
                return Err(format!("{name}: {c}: {}", e.trim()));
            }
            let mut s = Session::default();
            for l in w.commands.iter().filter(|_| !look) {
                let r = self.dev_exec(d, &mut s, l);
                if r.error.is_some() {
                    return Err(format!("{name}: {l}: {}", r.out.trim()));
                }
            }
            out.push((d, w.commands, w.notes));
        }
        Ok((out, p.notes))
    }

    /// Takes the tunnels between two devices away, and the routes that led through them.
    pub fn vpn_unmake(&self, a: usize, b: usize) -> Result<Plan, String> {
        let mut steps: Vec<(usize, Vec<String>)> = vec![];
        for (&(d, i), s) in self.tunnels().iter() {
            let e = if d == a { b } else if d == b { a } else { continue };
            if !s.peer.map(|p| p.0 == e).unwrap_or_else(|| s.dst.is_some_and(|ip| self.owns(e, ip).is_some())) {
                continue;
            }
            let dev = &self.devices[d];
            let f = &dev.ifaces[i];
            let mut c: Vec<String> = dev.routes.iter().filter(|r| r.out.as_ref() == Some(&f.name) || r.via.is_some_and(|v| f.ips.iter().any(|n| n.contains(v)))).map(|r| format!("no ip route {} {}{}", r.net.ip, r.net.mask(), r.via.map(|v| format!(" {v}")).unwrap_or_default())).collect();
            let PortKind::Tunnel(n) = f.kind else { continue };
            c.push(format!("no interface Tunnel{n}"));
            // What only this tunnel used goes with it.
            let others = |g: &String| dev.ifaces.iter().enumerate().any(|(k, x)| k != i && x.tunnel.as_ref().is_some_and(|t| t.guard.as_ref() == Some(g)));
            if let (Some(g), Some(to)) = (f.tunnel.as_ref().and_then(|t| t.guard.as_ref()), s.dst) {
                if let Some(k) = dev.vpn.peers.values().find(|p| p.to == Some(to)).and_then(|p| p.key.as_ref()).or(dev.vpn.chains.values().find(|c| c.0 == Some(to)).and_then(|c| c.1.as_ref())) {
                    c.push(format!("no crypto isakmp key {k} address {to}"));
                }
                if !others(g) {
                    c.push(format!("no crypto ipsec profile {g}"));
                }
            }
            steps.push((d, c));
        }
        if steps.is_empty() {
            return Err(format!("there is no tunnel between {} and {}", self.devices[a].name, self.devices[b].name));
        }
        Ok(Plan { steps, notes: vec![] })
    }
}

// ---- Juniper ----

/// `security ike` and `security ipsec`: keys, proposals, and which st0 they protect.
pub(crate) fn junos_read(n: &mut Device, rows: &[crate::policy::Row], behind: &dyn Fn(&Device, &str) -> Option<usize>, bad: &mut Vec<(usize, String)>) {
    let v = Vendor::Juniper;
    let mine: Vec<&crate::policy::Row> = rows.iter().filter(|r| r.1.starts_with("v-")).collect();
    if mine.is_empty() {
        return;
    }
    let value = |id: &str, name: &str| mine.iter().find(|r| r.1 == id && r.2[0] == name).map(|r| r.2.last().unwrap().clone());
    let names = |ids: &[&str]| { let mut l: Vec<String> = vec![]; mine.iter().filter(|r| ids.contains(&r.1)).for_each(|r| if !l.contains(&r.2[0]) { l.push(r.2[0].clone()) }); l };
    for p in names(&["v-kp", "v-kp-enc", "v-kp-hash", "v-kp-group"]) {
        let k = n.vpn.numbered(&p);
        let mut i = Ike::new(v);
        value("v-kp-enc", &p).and_then(|x| enc_of(v, &x)).into_iter().for_each(|x| i.enc = vec![x]);
        value("v-kp-hash", &p).and_then(|x| hash_of(v, &x)).into_iter().for_each(|x| i.hash = vec![x]);
        value("v-kp-group", &p).and_then(|x| group_of(&x)).into_iter().for_each(|x| i.group = vec![x]);
        n.vpn.ike.insert(k, i);
    }
    for p in names(&["v-sp", "v-sp-enc", "v-sp-hash"]) {
        let mut e = Esp::new(v);
        value("v-sp-enc", &p).and_then(|x| enc_of(v, &x)).into_iter().for_each(|x| e.enc = vec![x]);
        value("v-sp-hash", &p).and_then(|x| HMAC.iter().find(|h| h.1 == x)).into_iter().for_each(|x| e.hash = vec![x.0]);
        n.vpn.sets.insert(p, e);
    }
    for g in names(&["v-gw-pol", "v-gw-to", "v-gw-out", "v-gw-me"]) {
        let policy = value("v-gw-pol", &g).unwrap_or_default();
        let ike = value("v-kq-prop", &policy).filter(|p| n.vpn.titles.values().any(|t| t == p)).map(|p| n.vpn.numbered(&p));
        n.vpn.peers.insert(g.clone(), Peer { to: value("v-gw-to", &g).and_then(|x| x.parse().ok()), key: value("v-kq-key", &policy).map(|k| crate::tree::unquote(&k)), ike, not: None, chain: None });
    }
    for p in names(&["v-vpn-bind", "v-vpn-gw", "v-vpn-pol"]) {
        let policy = value("v-vpn-pol", &p).unwrap_or_default();
        let peer = value("v-vpn-gw", &p);
        n.vpn.profiles.insert(p.clone(), Profile { set: value("v-sq-prop", &policy), peer: peer.clone(), pfs: value("v-sq-pfs", &policy).and_then(|x| group_of(&x)), transport: None });
        let line = mine.iter().find(|r| r.2[0] == p && r.1.starts_with("v-vpn")).map(|r| r.0).unwrap_or(0);
        for (what, id) in [("ike gateway", &peer), ("ike ipsec-policy", &value("v-vpn-pol", &p))] {
            if id.is_none() {
                bad.push((line, format!("vpn {p}: {what} is missing")));
            }
        }
        if let Some(g) = peer.as_ref().filter(|g| !n.vpn.peers.contains_key(*g)) {
            bad.push((line, format!("vpn {p}: gateway {g} is not defined")));
        }
        let Some(bind) = value("v-vpn-bind", &p) else { continue };
        let from = peer.as_ref().and_then(|g| value("v-gw-me", g)).and_then(|x| x.parse().ok()).map(From::Ip).or_else(|| peer.as_ref().and_then(|g| value("v-gw-out", g)).and_then(|x| behind(n, &x)).map(|i| From::Port(n.ifaces[i].name.clone())));
        let to = peer.as_ref().and_then(|g| n.vpn.peers.get(g)).and_then(|g| g.to);
        match n.ifaces.iter_mut().find(|f| f.name == bind) {
            Some(f) => f.tunnel = Some(Tunnel { from, to, gre: Some(false), guard: Some(p) }),
            None => bad.push((line, format!("vpn {p}: {bind} is not configured under interfaces"))),
        }
    }
}

/// Checksums of packets at Junos.
const HMAC: &[(&str, &str)] = &[("md5", "hmac-md5-96"), ("sha1", "hmac-sha1-96"), ("sha256", "hmac-sha-256-128"), ("sha384", "hmac-sha-384"), ("sha512", "hmac-sha-512")];

pub(crate) fn junos_write(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    let (v, x) = (d.vendor, &d.vpn);
    for (n, p) in &x.ike {
        let h = format!("set security ike proposal {}", x.title(*n));
        t.push(format!("{h} authentication-method pre-shared-keys"));
        t.push(format!("{h} dh-group group{}", p.group[0]));
        t.push(format!("{h} authentication-algorithm {}", hash_word(v, p.hash.first().copied().unwrap_or("sha1"))));
        t.push(format!("{h} encryption-algorithm {}", enc_word(v, p.enc.first().copied().unwrap_or("des"))));
    }
    for (n, s) in &x.sets {
        let h = format!("set security ipsec proposal {n}");
        t.push(format!("{h} protocol esp"));
        t.extend(s.hash.first().and_then(|h| HMAC.iter().find(|x| x.0 == *h)).map(|a| format!("{h} authentication-algorithm {}", a.1)));
        t.extend(s.enc.first().map(|e| format!("{h} encryption-algorithm {}", enc_word(v, e))));
    }
    for (g, p) in &x.peers {
        if let Some(k) = &p.key {
            t.push(format!("set security ike policy {g} mode main"));
            t.extend(p.ike.or(x.ike.keys().next().copied()).map(|k| format!("set security ike policy {g} proposals {}", x.title(k))));
            t.push(format!("set security ike policy {g} pre-shared-key ascii-text \"{}\"", k.replace('"', "'")));
        }
        let by = d.ifaces.iter().find_map(|f| f.tunnel.as_ref().filter(|t| t.guard.as_ref().and_then(|g| x.profiles.get(g)).and_then(|p| p.peer.as_ref()) == Some(g)));
        let to = p.to.filter(|i| *i != Ip::UNSPECIFIED).or(by.and_then(|t| t.to));
        let h = format!("set security ike gateway {g}");
        if p.key.is_some() {
            t.push(format!("{h} ike-policy {g}"));
        }
        t.extend(to.map(|a| format!("{h} address {a}")));
        let from = by.and_then(|t| t.from.as_ref());
        let port = match from {
            Some(From::Ip(ip)) => d.ifaces.iter().find(|f| f.ips.iter().any(|n| n.ip == *ip)),
            Some(From::Port(p)) => d.iface(p).map(|i| &d.ifaces[i]),
            None => None,
        };
        t.extend(port.map(|f| format!("{h} external-interface {}", unit(f))));
        if let Some(From::Ip(ip)) = from {
            t.push(format!("{h} local-address {ip}"));
        }
    }
    for (n, p) in &x.profiles {
        t.extend(p.pfs.map(|g| format!("set security ipsec policy {n} perfect-forward-secrecy keys group{g}")));
        t.extend(p.set.as_ref().map(|s| format!("set security ipsec policy {n} proposals {s}")));
        let h = format!("set security ipsec vpn {n}");
        t.extend(d.ifaces.iter().find(|f| f.tunnel.as_ref().is_some_and(|t| t.guard.as_ref() == Some(n))).map(|f| format!("{h} bind-interface {}", unit(f))));
        t.extend(p.peer.as_ref().map(|g| format!("{h} ike gateway {g}")));
        if p.set.is_some() {
            t.push(format!("{h} ike ipsec-policy {n}"));
        }
        t.push(format!("{h} establish-tunnels immediately"));
    }
}
