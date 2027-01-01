//! Templates with values to fill in. A template is written once, over the vendor-neutral device, and comes out in the language of any vendor.
use crate::export::export;
use crate::model::*;
use crate::net::*;
use serde_json::{json, Value};

/// name, example, may stay empty
type Field = (&'static str, &'static str, bool);

pub struct Recipe {
    pub name: &'static str,
    pub kind: Kind,
    pub ports: usize,
    /// Under which heading it stands, the ones of `learn::topic`.
    pub topic: &'static str,
    pub about: &'static str,
    pub fields: &'static [Field],
    pub(crate) write: fn(&Values) -> Result<Vec<String>, String>,
}

pub static RECIPES: &[Recipe] = &[
    Recipe {
        name: "access-switch",
        kind: Kind::Switch,
        ports: 24,
        topic: "vlan",
        about: "a floor switch: VLANs, ports for people, trunks up, an address to manage it",
        fields: &[("hostname", "SW1", false), ("vlans", "10 SALES, 20 IT, 99 MGMT", false), ("access", "1-12 10, 13-20 20", false), ("trunks", "23-24", true), ("manage", "99 192.168.99.11/24", true), ("gateway", "192.168.99.1", true), ("banner", "Authorized access only", true)],
        write: |v| {
            let mut t = v.head()?;
            v.vlans(&mut t)?;
            v.access(&mut t)?;
            v.trunks(&mut t)?;
            if let Some(m) = v.opt("manage") {
                let (id, net) = m.split_once(' ').ok_or_else(|| v.wrong("manage"))?;
                t.extend([format!("interface Vlan{}", v.vlan("manage", id)?), format!(" ip address {}", v.addr("manage", net)?), " no shutdown".into()]);
            }
            if let Some(g) = v.opt("gateway") {
                t.push(format!("ip default-gateway {}", v.ip("gateway", g)?));
            }
            Ok(t)
        },
    },
    Recipe {
        name: "core-switch",
        kind: Kind::L3Switch,
        ports: 24,
        topic: "vlan",
        about: "a layer 3 switch: the gateway of every VLAN, trunks down, a routed line up, root of the spanning tree",
        fields: &[("hostname", "CORE1", false), ("gateways", "10 SALES 192.168.10.1/24, 20 IT 192.168.20.1/24", false), ("trunks", "1-4", true), ("uplink", "24 10.0.0.2/30", true), ("next_hop", "10.0.0.1", true), ("priority", "4096", true), ("banner", "Authorized access only", true)],
        write: |v| {
            let mut t = v.head()?;
            t.push("ip routing".into());
            let list = v.gateways()?;
            for (id, name, _) in &list {
                t.extend([format!("vlan {id}"), format!(" name {name}")]);
            }
            if let Some(p) = v.opt("priority") {
                let p: u32 = p.parse().ok().filter(|p| p % 4096 == 0 && *p <= 61440).ok_or_else(|| v.wrong("priority"))?;
                t.push(format!("spanning-tree vlan 1-4094 priority {p}"));
            }
            v.trunks(&mut t)?;
            for (id, _, net) in &list {
                t.extend([format!("interface Vlan{id}"), format!(" ip address {net}"), " no shutdown".into()]);
            }
            v.line(&mut t, "uplink", "UPLINK")?;
            v.default(&mut t, "next_hop", 1)?;
            Ok(t)
        },
    },
    Recipe {
        name: "branch-router",
        kind: Kind::Router,
        ports: 4,
        topic: "routing",
        about: "a small office: one network inside, one line to the provider",
        fields: &[("hostname", "R1", false), ("lan", "1 192.168.1.1/24", false), ("wan", "2 203.0.113.2/30", false), ("next_hop", "203.0.113.1", false), ("banner", "Authorized access only", true)],
        write: |v| {
            let mut t = v.head()?;
            v.line(&mut t, "lan", "LAN")?;
            v.line(&mut t, "wan", "WAN")?;
            v.default(&mut t, "next_hop", 1)?;
            Ok(t)
        },
    },
    Recipe {
        name: "two-lines",
        kind: Kind::Router,
        ports: 4,
        topic: "routing",
        about: "two providers: the second line takes over when the first one fails",
        fields: &[("hostname", "R1", false), ("lan", "1 192.168.1.1/24", false), ("wan", "2 203.0.113.2/30", false), ("next_hop", "203.0.113.1", false), ("wan2", "3 198.51.100.2/30", false), ("next_hop2", "198.51.100.1", false), ("banner", "", true)],
        write: |v| {
            let mut t = v.head()?;
            v.line(&mut t, "lan", "LAN")?;
            v.line(&mut t, "wan", "WAN 1")?;
            v.line(&mut t, "wan2", "WAN 2")?;
            v.default(&mut t, "next_hop", 1)?;
            v.default(&mut t, "next_hop2", 200)?;
            Ok(t)
        },
    },
    Recipe {
        name: "vlan-router",
        kind: Kind::Router,
        ports: 4,
        topic: "vlan",
        about: "a router on a stick: one cable to the switch, one subinterface for every VLAN",
        fields: &[("hostname", "R1", false), ("trunk_port", "1", false), ("gateways", "10 SALES 192.168.10.1/24, 20 IT 192.168.20.1/24", false), ("wan", "2 203.0.113.2/30", true), ("next_hop", "203.0.113.1", true), ("banner", "", true)],
        write: |v| {
            let mut t = v.head()?;
            let p = v.port("trunk_port", v.get("trunk_port")?)?;
            t.extend([format!("interface {p}"), " description TRUNK".into(), " no shutdown".into()]);
            for (id, name, net) in v.gateways()? {
                t.extend([format!("interface {p}.{id}"), format!(" description {name}"), format!(" encapsulation dot1Q {id}"), format!(" ip address {net}")]);
            }
            v.line(&mut t, "wan", "WAN")?;
            v.default(&mut t, "next_hop", 1)?;
            Ok(t)
        },
    },
    Recipe {
        name: "ospf-router",
        kind: Kind::Router,
        ports: 4,
        topic: "ospf",
        about: "a router that learns its routes with OSPF; ports with computers stay quiet",
        fields: &[("hostname", "R1", false), ("router_id", "1.1.1.1", false), ("links", "1 10.0.12.1/30 0, 2 10.0.13.1/30 0, 3 192.168.1.1/24 0", false), ("passive", "3", true), ("banner", "", true)],
        write: ospf,
    },
    Recipe {
        name: "edge-router",
        kind: Kind::Router,
        ports: 4,
        topic: "ospf",
        about: "OSPF inside, the provider outside: it tells the others that the way out is here",
        fields: &[("hostname", "EDGE1", false), ("router_id", "9.9.9.9", false), ("links", "1 10.0.12.1/30 0, 2 10.0.13.1/30 0", false), ("passive", "", true), ("wan", "4 203.0.113.2/30", false), ("next_hop", "203.0.113.1", false), ("banner", "Authorized access only", true)],
        write: |v| {
            let mut t = ospf(v)?;
            t.push(" default-information originate".into());
            v.line(&mut t, "wan", "WAN")?;
            v.default(&mut t, "next_hop", 1)?;
            Ok(t)
        },
    },
    Recipe {
        name: "ospf-switch",
        kind: Kind::L3Switch,
        ports: 24,
        topic: "ospf",
        about: "a layer 3 switch in the middle: gateways of the VLANs, routed lines up, OSPF everywhere",
        fields: &[("hostname", "DIST1", false), ("router_id", "2.2.2.2", false), ("gateways", "10 SALES 192.168.10.1/24, 20 IT 192.168.20.1/24", false), ("trunks", "1-4", true), ("links", "23 10.0.1.2/30 0, 24 10.0.2.2/30 0", false), ("banner", "", true)],
        write: |v| {
            let list = v.gateways()?;
            let mut t = v.head()?;
            t.push("ip routing".into());
            for (id, name, _) in &list {
                t.extend([format!("vlan {id}"), format!(" name {name}")]);
            }
            v.trunks(&mut t)?;
            let area = v.links()?.first().map(|l| l.2).unwrap_or(0);
            t.extend(ospf(v)?.into_iter().skip(v.head()?.len()));
            for (id, _, net) in &list {
                t.extend([format!("interface Vlan{id}"), format!(" ip address {net}"), format!(" ip ospf 1 area {area}"), " no shutdown".into()]);
            }
            t.push("router ospf 1".into());
            t.extend(list.iter().map(|(id, _, _)| format!(" passive-interface Vlan{id}")));
            Ok(t)
        },
    },
];

pub(crate) fn ospf(v: &Values) -> Result<Vec<String>, String> {
    let mut t = v.head()?;
    let links = v.links()?;
    t.extend(["router ospf 1".into(), format!(" router-id {}", v.ip("router_id", v.get("router_id")?)?)]);
    let quiet = v.ports("passive")?;
    for (p, net, area) in &links {
        t.extend([format!("interface {p}")]);
        if v.kind == Kind::L3Switch {
            t.push(" no switchport".into());
        }
        t.extend([format!(" ip address {net}"), format!(" ip ospf 1 area {area}"), " no shutdown".into()]);
    }
    t.push("router ospf 1".into());
    t.extend(quiet.iter().map(|p| format!(" passive-interface {p}")));
    Ok(t)
}

pub struct Values<'a> {
    fields: &'static [Field],
    kind: Kind,
    count: usize,
    given: &'a Value,
}

/// A problem with one value: the field, a colon, what is wrong. Programs show it beside the field.
impl<'a> Values<'a> {
    pub(crate) fn opt(&self, k: &str) -> Option<&'a str> {
        let given = &self.given[k];
        match given.as_str() {
            Some(s) => Some(s.trim()).filter(|s| !s.is_empty()),
            None => self.fields.iter().find(|f| f.0 == k).map(|f| f.1).filter(|s| !s.is_empty()),
        }
    }
    pub(crate) fn get(&self, k: &str) -> Result<&'a str, String> {
        self.opt(k).ok_or_else(|| format!("{k}: this value is needed"))
    }
    pub(crate) fn wrong(&self, k: &str) -> String {
        let like = self.fields.iter().find(|f| f.0 == k).map(|f| f.1).unwrap_or("");
        format!("{k}: written like this: {}", if like.is_empty() { "1, 2" } else { like })
    }
    pub(crate) fn items(&self, k: &str) -> Vec<Vec<&'a str>> {
        self.opt(k).unwrap_or("").split([',', '\n']).map(|x| x.split_whitespace().collect::<Vec<_>>()).filter(|x| !x.is_empty()).collect()
    }
    pub(crate) fn vlan(&self, k: &str, s: &str) -> Result<u16, String> {
        s.parse().ok().filter(|v| (1..=4094).contains(v)).ok_or_else(|| format!("{k}: {s} is not a VLAN number (1 to 4094)"))
    }
    pub(crate) fn ip(&self, k: &str, s: &str) -> Result<Ip, String> {
        s.parse().map_err(|_| format!("{k}: {s} is not an address"))
    }
    pub(crate) fn addr(&self, k: &str, s: &str) -> Result<String, String> {
        let n = Net::parse(s.trim()).filter(|n| s.contains('/') && n.is_host() && n.len > 0).ok_or_else(|| format!("{k}: {s} is not an address with its length, like 192.168.1.1/24"))?;
        Ok(format!("{} {}", n.ip, n.mask()))
    }
    pub(crate) fn port(&self, k: &str, s: &str) -> Result<String, String> {
        let n: usize = s.parse().map_err(|_| self.wrong(k))?;
        if !(1..=self.count).contains(&n) {
            return Err(format!("{k}: there is no port {n}, this device has {}", self.count));
        }
        Ok(self.kind.port_name(Vendor::Cisco, n - 1))
    }
    pub(crate) fn range(&self, k: &str, s: &str) -> Result<Vec<String>, String> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let (a, b): (usize, usize) = (a.trim().parse().map_err(|_| self.wrong(k))?, b.trim().parse().map_err(|_| self.wrong(k))?);
        if a > b || b > 200 {
            return Err(self.wrong(k));
        }
        (a..=b).map(|n| self.port(k, &n.to_string())).collect()
    }
    pub(crate) fn ports(&self, k: &str) -> Result<Vec<String>, String> {
        let mut out = vec![];
        for x in self.items(k).into_iter().flatten() {
            out.extend(self.range(k, x)?);
        }
        Ok(out)
    }
    pub(crate) fn head(&self) -> Result<Vec<String>, String> {
        let h = self.get("hostname")?;
        if !h.starts_with(|c: char| c.is_ascii_alphabetic()) || h.len() > 63 || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("hostname: letters, digits and - only, and a letter first".into());
        }
        let mut t = vec![format!("hostname {h}")];
        if let Some(b) = self.opt("banner") {
            if b.contains('^') {
                return Err("banner: the sign ^ cannot be in it".into());
            }
            t.push(format!("banner motd ^{b}^"));
        }
        Ok(t)
    }
    pub(crate) fn vlans(&self, t: &mut Vec<String>) -> Result<(), String> {
        for x in self.items("vlans") {
            t.push(format!("vlan {}", self.vlan("vlans", x[0])?));
            if x.len() > 1 {
                t.push(format!(" name {}", x[1..].join("_")));
            }
        }
        Ok(())
    }
    /// VLAN, name, address and mask.
    pub(crate) fn gateways(&self) -> Result<Vec<(u16, String, String)>, String> {
        let k = "gateways";
        self.get(k)?;
        self.items(k)
            .into_iter()
            .map(|x| match x.as_slice() {
                [id, name @ .., net] => {
                    let id = self.vlan(k, id)?;
                    Ok((id, if name.is_empty() { vlan_name(id) } else { name.join("_") }, self.addr(k, net)?))
                }
                _ => Err(self.wrong(k)),
            })
            .collect()
    }
    /// Port, address and mask, area.
    pub(crate) fn links(&self) -> Result<Vec<(String, String, u32)>, String> {
        let k = "links";
        self.get(k)?;
        self.items(k)
            .into_iter()
            .map(|x| match x.as_slice() {
                [p, net, rest @ ..] if rest.len() < 2 => {
                    let area = rest.first().map(|a| a.parse().map_err(|_| self.wrong(k))).transpose()?.unwrap_or(0);
                    Ok((self.port(k, p)?, self.addr(k, net)?, area))
                }
                _ => Err(self.wrong(k)),
            })
            .collect()
    }
    pub(crate) fn access(&self, t: &mut Vec<String>) -> Result<(), String> {
        for x in self.items("access") {
            let [p, v] = x[..] else { return Err(self.wrong("access")) };
            let v = self.vlan("access", v)?;
            for p in self.range("access", p)? {
                t.extend([format!("interface {p}"), " switchport mode access".into(), format!(" switchport access vlan {v}"), " spanning-tree portfast".into()]);
            }
        }
        Ok(())
    }
    pub(crate) fn trunks(&self, t: &mut Vec<String>) -> Result<(), String> {
        for p in self.ports("trunks")? {
            t.push(format!("interface {p}"));
            if self.kind == Kind::L3Switch {
                t.push(" switchport trunk encapsulation dot1q".into());
            }
            t.push(" switchport mode trunk".into());
        }
        Ok(())
    }
    /// "2 10.0.0.1/30": a port with an address.
    pub(crate) fn line(&self, t: &mut Vec<String>, k: &str, about: &str) -> Result<(), String> {
        let Some(x) = self.opt(k) else { return Ok(()) };
        let (p, net) = x.split_once(' ').ok_or_else(|| self.wrong(k))?;
        t.extend([format!("interface {}", self.port(k, p)?), format!(" description {about}")]);
        if self.kind == Kind::L3Switch {
            t.push(" no switchport".into());
        }
        t.extend([format!(" ip address {}", self.addr(k, net)?), " no shutdown".into()]);
        Ok(())
    }
    pub(crate) fn default(&self, t: &mut Vec<String>, k: &str, distance: u8) -> Result<(), String> {
        if let Some(g) = self.opt(k) {
            t.push(format!("ip route 0.0.0.0 0.0.0.0 {}{}", self.ip(k, g)?, if distance > 1 { format!(" {distance}") } else { String::new() }));
        }
        Ok(())
    }
}

pub fn all() -> impl Iterator<Item = &'static Recipe> {
    RECIPES.iter().chain(crate::cookbook::MORE)
}

pub fn list() -> Value {
    json!(all()
        .map(|r| {
            let fields: Vec<Value> = r.fields.iter().map(|f| json!({"name": f.0, "example": f.1, "optional": f.2})).collect();
            json!({"name": r.name, "kind": r.kind.name(), "ports": r.ports, "topic": r.topic, "about": r.about, "fields": fields, "vendors": Vendor::ALL.iter().filter(|v| crate::cookbook::able(r.name, **v)).map(|v| v.name()).collect::<Vec<_>>()})
        })
        .collect::<Vec<_>>())
}

pub struct Filled {
    pub device: Device,
    pub config: Vec<String>,
    pub notes: Vec<String>,
}

/// `values`: an object with the fields; a missing one takes its example. `names`: the real names of the ports, when they are known.
pub fn fill(name: &str, values: &Value, to: Vendor, names: &[String], count: Option<usize>) -> Result<Filled, String> {
    let r = all().find(|r| r.name == name).ok_or_else(|| format!("there is no template {name}"))?;
    if let Some(k) = values.as_object().and_then(|o| o.keys().find(|k| !r.fields.iter().any(|f| f.0 == *k))) {
        return Err(format!("{k}: {name} has no such value; it has {}", r.fields.iter().map(|f| f.0).collect::<Vec<_>>().join(", ")));
    }
    let count = count.unwrap_or(if names.is_empty() { r.ports } else { names.len() }).clamp(1, 200);
    let v = Values { fields: r.fields, kind: r.kind, count, given: values };
    let text = (r.write)(&v)?.join("\n");
    let mut lab = Lab::new("template");
    let d = lab.add_device("device", r.kind, Vendor::Cisco, Some(count))?;
    if let Some(p) = lab.load_config(d, &text, true).first() {
        return Err(format!("{}: {}", p.1.trim(), p.3));
    }
    let device = lab.devices.remove(d);
    let (config, notes) = export(&device, to, names);
    Ok(Filled { device, config, notes })
}

/// A text of one's own with `{{name}}` or `{{name=example}}`: its values, and the text once all of them are there.
pub fn own(text: &str, values: &Value) -> (Vec<(String, String)>, String, Vec<String>) {
    let (mut fields, mut out, mut open): (Vec<(String, String)>, String, Vec<String>) = Default::default();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("{{") {
        out += before;
        let Some((inside, tail)) = after.split_once("}}").filter(|x| !x.0.contains('\n')) else {
            out += "{{";
            rest = after;
            continue;
        };
        let (k, like) = inside.split_once('=').unwrap_or((inside, ""));
        let k = k.trim();
        match fields.iter_mut().find(|f| f.0 == k) {
            Some(f) if f.1.is_empty() => f.1 = like.trim().into(),
            Some(_) => {}
            None => fields.push((k.into(), like.trim().into())),
        }
        let like = &fields.iter().find(|f| f.0 == k).unwrap().1;
        match values[k].as_str().or(Some(like.as_str()).filter(|s| !s.is_empty())) {
            Some(x) => out += x,
            None => {
                out += &format!("{{{{{inside}}}}}");
                if !open.iter().any(|o| o == k) {
                    open.push(k.into());
                }
            }
        }
        rest = tail;
    }
    (fields, out + rest, open)
}
