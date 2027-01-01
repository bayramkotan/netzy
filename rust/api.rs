//! The engine as a program or a user interface sees it: one JSON request in, one JSON answer out.
use crate::ios::{self, At, Session};
use crate::model::*;
use crate::net::*;
use crate::proto::{self, Role};
use crate::sim::*;
use crate::export;
use crate::{console, plan, recipe, convert, dialect, host, vrp};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub struct Engine {
    pub lab: Lab,
    sessions: BTreeMap<(String, String), Session>,
}

type Res = Result<Value, String>;

pub const TEMPLATES: &[(&str, &str, &str)] = &[
    ("two-routers", "two networks behind two routers, joined by static routes", include_str!("templates/two-routers.json")),
    ("vlans", "two switches, two VLANs and a trunk between them", include_str!("templates/vlans.json")),
    ("router-on-a-stick", "one router port routes between two VLANs", include_str!("templates/router-on-a-stick.json")),
    ("l3-switch", "a layer 3 switch routes between VLANs and to a router", include_str!("templates/l3-switch.json")),
    ("backup-route", "three routers; a floating static route takes over when a cable fails", include_str!("templates/backup-route.json")),
    ("loop", "three switches in a ring; spanning tree closes one port and opens it when a cable fails", include_str!("templates/loop.json")),
    ("ospf", "four routers of two vendors find every network and the way around a broken cable by themselves", include_str!("templates/ospf.json")),
    ("company", "a small company with internet, firewall, server, printer, and phone and laptop on the Wi-Fi", include_str!("templates/company.json")),
    ("zones", "a FortiGate between the internet, the office and a public web server: three zones, three policies", include_str!("templates/zones.json")),
    ("three-languages", "RIP, EIGRP and IS-IS in one network; two routers translate between them", include_str!("templates/three-languages.json")),
    ("two-gateways", "two routers stand in for each other in front of one network; OSPF behind them", include_str!("templates/two-gateways.json")),
    ("bundle", "two or three cables between the switches that work as one, and go on when one fails", include_str!("templates/bundle.json")),
    ("vpn", "two offices behind NAT and firewall, a Cisco and a Huawei, joined over the internet by an encrypted tunnel (GRE and IPsec)", include_str!("templates/vpn.json")),
    ("ipv6", "two offices with IPv4 and IPv6 side by side; the routers find the way with OSPF and OSPFv3", include_str!("templates/ipv6.json")),
    ("bgp", "two providers under their own numbers, a company with a line to each, and the way around when one fails", include_str!("templates/bgp.json")),
    ("two-vendors", "a Huawei layer 3 switch between a Cisco router and a Cisco switch", include_str!("templates/two-vendors.json")),
    ("four-vendors", "Cisco, Huawei, Arista and HPE routers in a ring find each other with OSPF", include_str!("templates/four-vendors.json")),
    ("eight-vendors", "Eight routers in a ring, each of another vendor: Cisco, Juniper, Huawei, Nokia, HPE, MikroTik, Arista and Aruba", include_str!("templates/eight-vendors.json")),
];

fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str().ok_or_else(|| format!("\"{k}\" is missing or is not text"))
}

fn ip_of(v: &Value, k: &str) -> Result<Option<Ip>, String> {
    match v.get(k).filter(|x| !x.is_null()) {
        None => Ok(None),
        Some(x) => x.as_str().and_then(|s| s.parse().ok()).map(Some).ok_or(format!("\"{k}\" is not an IP address")),
    }
}

fn delay(v: &Value) -> Result<u64, String> {
    match v.get("latency_ms") {
        None | Some(Value::Null) => Ok(500),
        Some(x) => x.as_f64().filter(|n| (0.0..=60_000.0).contains(n)).map(|n| (n * 1000.0).round() as u64).ok_or("latency_ms is a number between 0 and 60000".into()),
    }
}

impl Default for Engine {
    fn default() -> Engine {
        Engine::new("lab")
    }
}

impl Engine {
    pub fn new(name: &str) -> Engine {
        Engine { lab: Lab::new(name), sessions: BTreeMap::new() }
    }

    pub fn template(name: &str) -> Result<Engine, String> {
        let t = TEMPLATES.iter().find(|t| t.0 == name).ok_or_else(|| {
            format!("there is no template called {name}; there are {}", TEMPLATES.iter().map(|t| t.0).collect::<Vec<_>>().join(", "))
        })?;
        Engine::load(&serde_json::from_str(t.2).map_err(|e| e.to_string())?).map(|r| r.0)
    }

    /// Reads a saved lab. The second part lists configuration lines that did not work.
    pub fn load(v: &Value) -> Result<(Engine, Vec<Value>), String> {
        match v["netzy"].as_u64() {
            Some(1..=19) => {}
            Some(_) => return Err("this lab was written by a newer netzy".into()),
            None => return Err("this is not a netzy lab".into()),
        }
        let mut e = Engine::new(v["name"].as_str().unwrap_or("lab"));
        let mut notes = vec![];
        for x in v["devices"].as_array().unwrap_or(&vec![]) {
            let name = text(x, "name")?;
            let word = x["role"].as_str().unwrap_or(text(x, "kind")?);
            let (kind, role) = crate::gear::read(word).ok_or_else(|| format!("{name}: unknown kind {word}"))?;
            let i = e.lab.add_device(name, kind, vendor(x)?, x["ports"].as_u64().map(|p| p as usize))?;
            e.lab.take_role(i, role);
            if let Some(id) = x["id"].as_u64() {
                let id = u16::try_from(id).ok().filter(|id| *id > 0).ok_or(format!("{name}: the id is not valid"))?;
                if e.lab.devices[..i].iter().any(|d| d.id == id) {
                    return Err(format!("{name}: another device has the same id"));
                }
                e.lab.devices[i].id = id;
                e.lab.devices[i].factory();
                e.lab.next_id = e.lab.next_id.max(id.saturating_add(1));
            }
            let d = &mut e.lab.devices[i];
            d.on = x["power"].as_bool().unwrap_or(true);
            d.pos = x["x"].as_f64().zip(x["y"].as_f64());
            let lines = |k: &str| -> Option<Vec<String>> {
                Some(x[k].as_array()?.iter().filter_map(|l| l.as_str().map(String::from)).collect())
            };
            d.startup = lines("startup");
            if let Some(c) = lines("config") {
                for (n, line, kind, msg) in e.lab.load_config(i, &c.join("\n"), true) {
                    notes.push(json!({"device": name, "line": n, "text": line, "error": kind, "message": msg}));
                }
            }
        }
        for x in v["links"].as_array().unwrap_or(&vec![]) {
            let (a, b) = (e.lab.endpoint(text(x, "a")?)?, e.lab.endpoint(text(x, "b")?)?);
            e.lab.link(a, b, delay(x)?)?;
        }
        e.lab.give_addresses();
        e.lab.plan = v["plan"].clone();
        e.lab.exam = v["exam"].as_str().unwrap_or("").into();
        e.lab.drawings = v["drawings"].as_array().cloned().unwrap_or_default();
        Ok((e, notes))
    }

    pub fn dump(&self) -> Value {
        let l = &self.lab;
        let devices: Vec<Value> = l
            .devices
            .iter()
            .map(|d| {
                let mut m = Map::new();
                m.insert("name".into(), json!(d.name));
                m.insert("kind".into(), json!(d.kind.name()));
                if !d.role.is_empty() {
                    m.insert("role".into(), json!(d.role));
                }
                if d.vendor != Vendor::Cisco && d.kind != Kind::Host {
                    m.insert("vendor".into(), json!(d.vendor.name()));
                }
                m.insert("id".into(), json!(d.id));
                m.insert("ports".into(), json!(d.ports));
                if let Some((x, y)) = d.pos {
                    m.insert("x".into(), json!(x));
                    m.insert("y".into(), json!(y));
                }
                if !d.on {
                    m.insert("power".into(), json!(false));
                }
                m.insert("config".into(), json!(dialect::config(d, true)));
                if let Some(s) = &d.startup {
                    m.insert("startup".into(), json!(s));
                }
                Value::Object(m)
            })
            .collect();
        let links: Vec<Value> = l
            .links
            .iter()
            .map(|k| {
                let mut m = Map::new();
                m.insert("a".into(), json!(l.label(k.a)));
                m.insert("b".into(), json!(l.label(k.b)));
                if k.us != 500 {
                    m.insert("latency_ms".into(), json!(k.us as f64 / 1000.0));
                }
                Value::Object(m)
            })
            .collect();
        // Version 1 knew only Cisco. A lab without other vendors stays readable there.
        let version = l
            .devices
            .iter()
            .filter(|d| d.kind != Kind::Host || d.ifaces[0].client)
            .map(|d| match d.vendor {
                _ if d.kind == Kind::Host => 6,
                // Nor addresses from a server, nor translation.
                _ if d.dhcp_on || !d.pools.is_empty() || !d.nat.is_empty() || d.ifaces.iter().any(|f| !f.relay.is_empty()) => 6,
                // Older versions do not know access lists and would let everybody through.
                _ if !d.acls.is_empty() => 5,
                Vendor::Cisco => 1,
                Vendor::Huawei => 2,
                Vendor::Arista | Vendor::Comware => 3,
                _ => 4,
            })
            .max()
            .unwrap_or(1);
        // Roles and firewalls came later.
        let version = if l.devices.iter().any(|d| !d.role.is_empty() || !d.inspect.is_empty()) { 7 } else { version };
        let ported = |d: &Device| !d.doors.is_empty() || d.acls.values().any(|a| a.rules.iter().any(|r| r.sport.is_some() || r.dport.is_some()));
        let newest = l.devices.iter().any(|d| ported(d) || d.ifaces.iter().any(|f| f.bundle.is_some() || matches!(f.kind, PortKind::Lag(_))));
        let version = if l.devices.iter().any(|d| d.bgp.is_some() || d.ifaces.iter().any(|f| !f.gates.is_empty())) { 8 } else { version };
        let version = if newest { 9 } else { version };
        let version = if l.devices.iter().any(|d| d.speaks6() || (d.vendor.written() || d.vendor == Vendor::Aruba) && (d.bgp.is_some() || d.ifaces.iter().any(|f| !f.gates.is_empty()))) { 10 } else { version };
        let version = if l.devices.iter().any(|d| d.tunneled() || d.vpn != Default::default() || d.acls.values().any(|a| a.rules.iter().any(|r| matches!(r.proto, crate::acl::Proto::Gre | crate::acl::Proto::Esp)))) { 11 } else { version };
        let version = if l.devices.iter().any(|d| d.has_rules() || d.lldp.is_some() || d.no_cdp || d.ifaces.iter().any(|f| f.shy != Default::default()) || d.bgp.as_ref().is_some_and(|b| b.newer())) { 12 } else { version };
        let version = if l.devices.iter().any(|d| d.vendor.is_kin()) { 13 } else { version };
        // What the older brands and ZTE learned with netzy 0.1.9.
        let late = |d: &Device| {
            let ruled = !d.policies.is_empty() || !d.prefixes.is_empty() || d.bgp.as_ref().is_some_and(|b| b.newer());
            let lags = d.ifaces.iter().any(|f| matches!(f.kind, PortKind::Lag(_)));
            match d.vendor {
                Vendor::Zte => ruled || !d.nat.is_empty() || !d.doors.is_empty() || !d.pools.is_empty() || !d.relays.is_empty() || d.tunneled(),
                Vendor::Arista | Vendor::Ruijie => d.vpn != Default::default(),
                Vendor::Aruba | Vendor::Juniper => ruled || lags || d.vpn != Default::default(),
                Vendor::Nokia | Vendor::Mikrotik => ruled || lags || d.ospf6.is_some(),
                _ => false,
            }
        };
        let version = if l.devices.iter().any(late) { 14 } else { version };
        let version = if l.devices.iter().any(|d| !d.igp.is_empty() || d.ifaces.iter().any(|f| f.bandwidth.is_some() || f.delay.is_some())) { 15 } else { version };
        let newer = |d: &Device| d.bgp.as_ref().is_some_and(|b| b.multi != (0, 0)) || d.acls.values().any(|a| a.rules.iter().any(|r| r.log)) || d.text.iter().chain(d.draft.iter().flatten()).any(|l| l.starts_with("deactivate "));
        let version = if l.devices.iter().any(newer) { 16 } else { version };
        let version = if l.devices.iter().any(|d| d.uses_marks() || !d.acls6.is_empty()) { 17 } else { version };
        // What came with netzy 0.2.3: pasted remarks and policies of Junos, and the last vendors with communities, messages and rules for IPv6.
        let last = |d: &Device| {
            let v = d.vendor;
            let marks = matches!(v, Vendor::Aruba | Vendor::Zte | Vendor::Nokia | Vendor::Mikrotik) && d.uses_marks();
            let rules = matches!(v, Vendor::Zte | Vendor::Mikrotik) && !d.acls6.is_empty();
            let logs = !matches!(v, Vendor::Cisco | Vendor::Arista) && d.acls.values().any(|a| a.rules.iter().any(|r| r.log));
            marks || rules || logs || d.text.iter().chain(d.draft.iter().flatten()).any(|l| l.starts_with("annotate ") || l.contains(" ospf3 export ") || l.contains(" export-policy ospf3-"))
        };
        let version = if l.devices.iter().any(last) { 18 } else { version };
        let version = if l.devices.iter().any(|d| d.wall.is_some()) { 19 } else { version };
        let mut v = json!({"netzy": version, "name": l.name, "devices": devices, "links": links});
        if !l.exam.is_empty() {
            v["exam"] = json!(l.exam);
        }
        if !l.plan.is_null() {
            v["plan"] = l.plan.clone();
        }
        if !l.drawings.is_empty() {
            v["drawings"] = json!(l.drawings);
        }
        v
    }

    /// Everything a user interface draws.
    pub fn state(&self) -> Value {
        self.lab.at_rest(|_| self.whole())
    }

    fn whole(&self) -> Value {
        let l = &self.lab;
        let devices: Vec<Value> = (0..l.devices.len()).map(|d| self.device(d)).collect();
        let links: Vec<Value> = l
            .links
            .iter()
            .map(|k| json!({"a": l.label(k.a), "b": l.label(k.b), "latency_ms": k.us as f64 / 1000.0, "up": l.up(k.a.0, k.a.1)}))
            .collect();
        json!({"name": l.name, "time_us": l.now, "devices": devices, "links": links, "drawings": l.drawings, "plan": l.plan, "exam": if l.exam.is_empty() { Value::Null } else { json!(l.exam) }})
    }

    fn device(&self, d: usize) -> Value {
        let l = &self.lab;
        let v = &l.devices[d];
        let trees: Vec<(u16, std::sync::Arc<proto::Tree>)> = if v.kind.switches() { v.vlans.keys().take(64).map(|n| (*n, l.tree(*n))).collect() } else { vec![] };
        let tree = v.kind.switches().then(|| {
            let rows: Vec<Value> = trees
                .iter()
                .filter_map(|(n, t)| {
                    let (root, cost, port) = *t.root.get(&d)?;
                    Some(json!({"vlan": n, "root": l.devices[root].name, "is_root": root == d, "cost": cost, "port": port.map(|p| v.ifaces[p].name.clone()), "priority": v.stp.prio(*n)}))
                })
                .collect();
            json!({"mode": v.stp.mode, "on": v.stp.off != Vlans::all(), "priority": v.stp.prio.values().next(), "vlans": rows})
        });
        let ospf = v.ospf.as_ref().map(|o| {
            let st = l.ospf();
            let name = |i: usize| v.ifaces[i].name.clone();
            json!({
                "process": o.process, "router_id": st.ids.get(&d).map(|i| i.to_string()), "own_id": o.id.map(|i| i.to_string()),
                "networks": o.nets.iter().map(|(ip, w, a)| json!({"address": ip.to_string(), "wildcard": w.to_string(), "area": a})).collect::<Vec<_>>(),
                "passive": o.passive, "default": o.default.map(|a| if a { "always" } else { "known" }), "static": o.statics, "connected": o.connected, "takes": o.share.iter().map(|s| s.name()).collect::<Vec<_>>(),
                "neighbors": st.neighbors.get(&d).into_iter().flatten().map(|n| json!({"interface": name(n.iface), "device": l.devices[n.dev].name, "address": n.ip.to_string(), "id": n.id.to_string(), "area": n.area, "state": n.state})).collect::<Vec<_>>(),
                "problems": st.problems.get(&d).into_iter().flatten().map(|(i, w)| json!({"interface": name(*i), "text": w})).collect::<Vec<_>>(),
            })
        });
        let ifaces: Vec<Value> = v
            .ordered()
            .into_iter()
            .map(|i| {
                let f = &v.ifaces[i];
                let mut m = json!({
                    "name": f.name, "short": Device::short(&f.name), "mac": f.mac.to_string(), "status": l.status(d, i), "up": l.up(d, i),
                    "description": f.desc, "addresses": f.ips.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                    "packets_in": f.count.rx, "packets_out": f.count.tx,
                    "peer": f.peer.map(|(pd, pi, _)| l.label((pd, pi))),
                    "acl_in": f.acl_in, "acl_out": f.acl_out, "acl6_in": f.acl6_in, "acl6_out": f.acl6_out, "kind": match f.kind { PortKind::Physical => "physical", PortKind::Sub { .. } => "sub", PortKind::Svi(_) => "vlan", PortKind::Loopback => "loopback", PortKind::Lag(_) => "lag", PortKind::Tunnel(_) => "tunnel" }, "svi": match f.kind { PortKind::Svi(v) => Some(v), _ => None },
                    "serves": v.kind != Kind::Host && v.serves(i), "relay": f.relay.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "dhcp": f.client, "nat": f.nat_side.map(|x| if x { "inside" } else { "outside" }),
                    "shutdown": f.shutdown, "speed": f.speed, "duplex": f.duplex,
                });
                match (f.kind, f.bundle) {
                    (PortKind::Lag(n), b) => {
                        let on = l.members();
                        let how = v.lag_members(n).first().and_then(|&k| v.ifaces[k].bundle).or(b).map(|b| b.1.name());
                        m["bundle"] = json!({"group": n, "mode": how, "members": v.lag_members(n).iter().map(|&k| json!({"port": v.ifaces[k].name, "works": on.get(&(d, k)).is_some_and(|x| x.works), "problem": on.get(&(d, k)).and_then(|x| x.why.clone())})).collect::<Vec<_>>()});
                    }
                    (_, Some((n, how))) => m["member"] = json!({"works": l.bonded(d, i), "problem": l.members().get(&(d, i)).and_then(|x| x.why.clone()), "group": n, "mode": how.name(), "of": v.lag(n).map(|k| v.ifaces[k].name.clone())}),
                    _ => {}
                }
                if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && v.kind.switches() {
                    // What is configured, whatever the other end made of it.
                    m["layer2"] = json!({
                        "mode": match f.mode { Mode::Routed => "routed", Mode::Access => "access", Mode::Trunk => "trunk", Mode::Auto => "auto", Mode::Desirable => "desirable", Mode::Hybrid => "hybrid" },
                        "access": f.access, "native": f.native, "allowed": f.allowed.to_string(), "untagged": f.untagged.to_string(),
                    });
                }
                if v.is_switchport(i) {
                    let trunk = l.trunking(d, i);
                    m["switchport"] = json!({"trunk": trunk, "vlan": l.untagged_vlan(d, i), "allowed": trunk.then(|| f.allowed.to_string())});
                }
                if let Some((t, native)) = f.tag {
                    m["dot1q"] = json!({"vlan": t, "native": native});
                }
                if v.is_switchport(i) {
                    let of = |want: Role| trees.iter().filter(|(_, t)| t.role.get(&(d, l.face(d, i))) == Some(&want)).map(|x| x.0).collect::<Vec<u16>>();
                    m["tree"] = json!({"blocked": of(Role::Alternate), "root": of(Role::Root), "edge": f.edge, "cost": f.stp_cost, "active": trees.iter().any(|(_, t)| t.role.contains_key(&(d, i)))});
                } else if v.ospf.is_some() {
                    m["ospf"] = json!({"area": l.ospf_area(d, i), "cost": proto::ospf_cost(v, i), "passive": proto::passive(v, i), "own_cost": f.ospf_cost, "own_area": f.ospf_area});
                }
                if v.kind == Kind::Host || f.numbered() {
                    let hand = &f.six.nets;
                    m["six"] = json!({"addresses": hand.iter().map(|n| n.to_string()).collect::<Vec<_>>(), "made": l.addrs6(d, i).iter().filter(|n| !hand.contains(n)).map(|n| n.to_string()).collect::<Vec<_>>(),
                        "auto": f.six.auto, "on": v.has6(i), "local": v.local(i).to_string(), "tells": v.tells6(i), "area": f.six.area, "cost": f.six.cost, "passive": f.six.quiet});
                }
                if let Some(t) = &f.tunnel {
                    let s = l.tunnels().get(&(d, i)).cloned().unwrap_or_default();
                    m["tunnel"] = json!({"from": match &t.from { Some(crate::tunnel::From::Ip(x)) => Some(x.to_string()), Some(crate::tunnel::From::Port(p)) => Some(p.clone()), None => None }, "source": s.src.map(|x| x.to_string()),
                        "to": t.to.map(|x| x.to_string()), "gre": t.gre, "profile": t.guard, "works": s.works, "problem": s.problem, "key": s.deal.as_ref().map(|x| x.0.clone()), "packets": s.deal.as_ref().map(|x| x.1.clone()),
                        "peer": s.peer.map(|p| json!({"device": l.devices[p.0].name, "interface": l.devices[p.0].ifaces[p.1].name}))});
                }
                if !f.gates.is_empty() {
                    let st = l.gates();
                    m["gates"] = json!(f.gates.iter().map(|(n, g)| {
                        let x = st.get(&(d, i, *n));
                        json!({"group": n, "address": g.ip.map(|x| x.to_string()), "priority": g.prio(), "preempt": g.preempts(), "hsrp": g.hsrp, "active": x.is_some_and(|x| x.active), "by": x.and_then(|x| x.first).map(|x| l.devices[x.0].name.clone()), "next": x.and_then(|x| x.next).map(|x| l.devices[x.0].name.clone()), "problem": x.and_then(|x| x.problem.clone())})
                    }).collect::<Vec<_>>());
                }
                m
            })
            .collect();
        let bgp = v.bgp.as_ref().map(|b| {
            let st = l.bgp();
            json!({
                "as": b.asn, "router_id": st.ids.get(&d).map(|i| i.to_string()), "own_id": b.id.map(|i| i.to_string()), "networks": b.nets.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                "connected": b.connected, "static": b.statics, "ospf": b.ospf, "takes": b.share.iter().map(|s| s.name()).collect::<Vec<_>>(),
                "peers": st.talks.get(&d).into_iter().flatten().map(|t| {
                    let p = &b.peers[&t.peer];
                    json!({"address": t.peer.to_string(), "as": t.asn, "device": t.dev.map(|x| l.devices[x].name.clone()), "up": t.why.is_none(), "problem": t.why, "external": t.external, "description": p.desc, "weight": p.weight, "default": p.default, "next_self": p.next_self, "off": p.off, "from": t.mine.map(|x| x.to_string()),
                        "heard": st.paths.get(&d).into_iter().flatten().filter(|x| x.from.is_some_and(|f| f.0 == t.peer)).count()})
                }).collect::<Vec<_>>(),
                "paths": st.paths.get(&d).into_iter().flatten().take(400).map(|p| json!({"network": p.net.to_string(), "next": p.next.to_string(), "path": p.path, "best": p.best, "own": p.from.is_none()})).collect::<Vec<_>>(),
            })
        });
        let routes: Vec<Value> = if v.routes_packets() || v.kind == Kind::Host {
            l.table(d).iter().map(|r| json!({"code": r.code.to_string(), "network": r.net.to_string(), "distance": r.distance, "via": r.via.map(|x| x.to_string()), "interface": r.out, "type": r.sub, "metric": r.metric})).collect()
        } else {
            vec![]
        };
        json!({
            "name": v.name, "hostname": v.hostname, "kind": v.kind.name(), "role": v.role, "services": (v.role == "server").then(|| crate::gear::SERVICES.iter().map(|s| json!({"name": s, "on": l.offers(d, s)})).collect::<Vec<_>>()), "guards": !v.inspect.is_empty(), "vendor": (v.kind != Kind::Host).then(|| v.vendor.name()), "language": (v.kind != Kind::Host).then(|| v.vendor.language()), "power": v.on, "ports": v.ports,
            "x": v.pos.map(|p| p.0), "y": v.pos.map(|p| p.1), "gateway": v.gateway.map(|g| g.to_string()),
            "interfaces": ifaces,
            "vlans": v.vlans.iter().map(|(n, x)| json!({"id": n, "name": x})).collect::<Vec<_>>(),
            "routes": routes, "tree": tree, "ospf": ospf, "bgp": bgp, "igp": l.igp_state(d), "can_route": crate::igp::P::ALL.iter().filter(|p| v.vendor.routes_with(**p)).map(|p| p.name()).collect::<Vec<_>>(),
            "six": self.state6(d), "ip_routing": v.ip_routing, "banner": v.banner, "saved": v.startup.as_ref().is_some_and(|s| *s == dialect::config(v, true)), "startup": v.startup.is_some(),
            "statics": v.routes.iter().map(|r| json!({"network": r.net.to_string(), "via": r.via.map(|x| x.to_string()), "interface": r.out, "distance": r.distance, "name": r.name})).collect::<Vec<_>>(),
            "acls": v.acls.iter().map(|(n, a)| json!({"name": n, "basic": a.basic, "rules": a.rules.iter().map(|r| json!({"seq": r.seq, "permit": r.permit, "protocol": r.proto.name(), "from_port": r.sport.map(crate::acl::ports_text), "to_port": r.dport.map(crate::acl::ports_text),
                "from": r.src.to_string(), "to": r.dst.to_string(), "hits": v.hits.get(&(n.clone(), r.seq)).copied().unwrap_or(0)})).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "acls6": v.acls6.iter().map(|(n, l)| json!({"name": n, "rules": l.iter().map(|r| json!({"seq": r.seq, "permit": r.permit, "protocol": if r.proto == crate::acl::Proto::Any { "ip" } else { r.proto.name() }, "from_port": r.sport.map(crate::acl::ports_text), "to_port": r.dport.map(crate::acl::ports_text),
                "from": r.src.to_string(), "to": r.dst.to_string(), "hits": v.hits6.get(&(n.clone(), r.seq)).copied().unwrap_or(0)})).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "dhcp": {
                "on": v.dhcp_on || !v.pools.is_empty() && matches!(v.vendor.twin(), Vendor::Cisco | Vendor::Arista),
                "pools": v.pools.iter().map(|(n, p)| json!({
                    "name": n, "network": p.net.map(|x| x.to_string()), "gateway": p.gateway.map(|x| x.to_string()), "dns": p.dns.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
                    "free": v.free(p).iter().map(|s| json!([s.0.to_string(), s.1.to_string()])).collect::<Vec<_>>(),
                    "used": v.leases.values().filter(|l| l.1 == *n).count(),
                })).collect::<Vec<_>>(),
                "leases": v.leases.iter().map(|(ip, x)| json!({"address": ip.to_string(), "mac": x.0.to_string(), "pool": x.1,
                    "device": l.devices.iter().find(|d| d.ifaces.iter().any(|f| f.mac == x.0)).map(|d| d.name.clone())})).collect::<Vec<_>>(),
            },
            "can": {"pools": v.vendor.leases(), "nat": v.vendor.translates()},
            "nat": v.nat.iter().map(|r| json!({"list": r.list, "out": r.out, "map": r.map})).collect::<Vec<_>>(),
            "wall": crate::forti::state(v),
            "doors": v.doors.iter().map(|x| json!({"protocol": x.proto.map(|p| p.name()), "outside": x.outside.map(|o| o.to_string()), "outside_port": x.oport, "inside": x.inside.to_string(), "inside_port": x.iport, "interface": v.door_iface(x).map(|i| v.ifaces[i].name.clone())})).collect::<Vec<_>>(),
            "translations": v.nat_table.iter().rev().take(100).map(|x| json!({"inside": x.inside.to_string(), "outside": x.outside.to_string(), "to": x.to.to_string(), "protocol": x.l4})).collect::<Vec<_>>(),
            "arp": v.arp.iter().map(|(ip, a)| json!({"address": ip.to_string(), "mac": a.mac.to_string(), "interface": l.shown(d, a.iface)})).collect::<Vec<_>>(),
            "macs": v.macs.iter().map(|((n, m), a)| json!({"vlan": n, "mac": m.to_string(), "interface": l.shown(d, a.iface)})).collect::<Vec<_>>(),
        })
    }

    fn lines_up(&self) -> Vec<(usize, String, &'static str)> {
        let l = &self.lab;
        (0..l.devices.len()).flat_map(|d| (0..l.devices[d].ifaces.len()).map(move |i| (d, l.devices[d].ifaces[i].name.clone(), l.status(d, i)))).collect()
    }

    /// Runs a change and records which interfaces went up or down.
    fn watch<T>(&mut self, f: impl FnOnce(&mut Engine) -> T) -> (T, Vec<(usize, String)>) {
        let count = self.lab.devices.len();
        let before: BTreeMap<(usize, String), &str> = self.lines_up().into_iter().map(|(d, n, s)| ((d, n), s)).collect();
        let r = f(self);
        let mut log = vec![];
        if count != self.lab.devices.len() {
            return (r, log);
        }
        for (d, name, now) in self.lines_up() {
            let old = before.get(&(d, name.clone())).copied().unwrap_or("down");
            if old == now {
                continue;
            }
            let i = self.lab.devices[d].iface(&name);
            self.lab.log(d, i, "link", format!("{name} is {now}"), None);
            let vendor = self.lab.devices[d].vendor;
            log.extend(dialect::link_log(vendor, &name, old, now).into_iter().map(|l| (d, l)));
        }
        (r, log)
    }

    pub fn session(&mut self, d: usize, id: &str) -> &mut Session {
        let key = (self.lab.devices[d].name.clone(), id.to_string());
        self.sessions.entry(key).or_default()
    }

    pub fn prompt(&mut self, d: usize, id: &str) -> String {
        let s = self.session(d, id).clone();
        dialect::prompt(&self.lab.devices[d], &s)
    }

    /// Is a whole configuration being typed here, until Ctrl D?
    pub fn pasting(&mut self, d: usize, id: &str) -> bool {
        self.session(d, id).paste.is_some()
    }

    /// The command that ends configuration mode, when the session is in it.
    pub fn leave(&mut self, d: usize, id: &str) -> Option<&'static str> {
        let s = self.session(d, id).clone();
        dialect::leave(&self.lab.devices[d], &s)
    }

    /// One command line on one device.
    pub fn exec(&mut self, d: usize, id: &str, line: &str) -> Value {
        let dev = &self.lab.devices[d];
        if !dev.on {
            return json!({"output": format!("{} is switched off", dev.name), "error": "rejected", "prompt": "", "closed": true, "log": []});
        }
        let (host, cisco) = (dev.kind == Kind::Host, matches!(dev.vendor, Vendor::Cisco | Vendor::Arista));
        let mut s = self.session(d, id).clone();
        let inside = !matches!(s.at, At::User | At::Priv);
        let (r, log) = self.watch(|e| e.lab.dev_exec(d, &mut s, line));
        let mut log: Vec<String> = log.into_iter().filter(|l| l.0 == d && !host).map(|l| l.1).collect();
        if inside && cisco && !host && s.at == At::Priv {
            log.push("%SYS-5-CONFIG_I: Configured from console by console".into());
        }
        *self.session(d, id) = s;
        json!({"output": r.out, "error": r.error, "prompt": self.prompt(d, id), "leave": self.leave(d, id), "closed": r.closed, "log": log})
    }

    pub fn help(&mut self, d: usize, id: &str, line: &str) -> String {
        let s = self.session(d, id).clone();
        self.lab.dev_help(d, &s, line)
    }

    pub fn complete(&mut self, d: usize, id: &str, line: &str) -> Option<String> {
        let s = self.session(d, id).clone();
        self.lab.dev_complete(d, &s, line)
    }

    /// An address, or the first working address of a device.
    pub fn target(&self, s: &str) -> Result<Ip, String> {
        if let Ok(ip) = s.parse() {
            return Ok(ip);
        }
        let d = self.lab.find(s)?;
        let dev = &self.lab.devices[d];
        let list = dev.ordered();
        let first = list.iter().filter(|&&i| self.lab.up(d, i)).chain(list.iter()).find_map(|&i| dev.ifaces[i].ips.first());
        first.map(|n| n.ip).ok_or(format!("{} has no IP address", dev.name))
    }

    pub fn target6(&self, s: &str) -> Result<crate::six::Ip6, String> {
        if let Ok(ip) = s.parse() {
            return Ok(ip);
        }
        let d = self.lab.find(s)?;
        self.lab.first6(d).ok_or(format!("{} has no IPv6 address", self.lab.devices[d].name))
    }

    fn ask6(&mut self, d: usize, to: &str, q: &Value) -> Res {
        let dst = self.target6(to)?;
        let since = self.lab.next_seq - 1;
        let probe = |p: &crate::six::Probe6| {
            let r = match p.answer {
                Answer::Reply => "reply",
                Answer::Exceeded => "ttl-exceeded",
                Answer::Unreachable(_) => "unreachable",
                Answer::NoRoute => "no-route",
                Answer::Timeout => "timeout",
            };
            json!({"result": r, "from": p.from.map(|f| f.to_string()), "ttl": p.ttl, "ms": p.us as f64 / 1000.0})
        };
        let mut out = if q["op"] == "ping" {
            let n = q["count"].as_u64().unwrap_or(5);
            if !(1..=1000).contains(&n) {
                return Err("the count is between 1 and 1000".into());
            }
            let r = self.lab.ping6(d, dst, None, n as u16, None, q["size"].as_u64().unwrap_or(100).clamp(48, 1500) as u16);
            json!({"to": dst.to_string(), "sent": n, "received": r.iter().filter(|p| p.answer == Answer::Reply).count(), "probes": r.iter().map(probe).collect::<Vec<_>>()})
        } else {
            let hops = self.lab.trace6(d, dst, 3, 30);
            json!({"to": dst.to_string(), "reached": hops.last().is_some_and(|h| h.iter().any(|p| p.from == Some(dst))), "hops": hops.iter().map(|h| h.iter().map(probe).collect::<Vec<_>>()).collect::<Vec<_>>()})
        };
        out["storm"] = json!(self.lab.sim.storm);
        out["since"] = json!(since);
        if q["trace"] == true {
            out["events"] = json!(self.events(since, KEEP_EVENTS));
        }
        Ok(out)
    }

    /// What the interfaces and the device have of IPv6, for a user interface.
    fn state6(&self, d: usize) -> Value {
        let l = &self.lab;
        let v = &l.devices[d];
        let st = l.six();
        json!({
            "routing": v.six_routing, "can_ospf": crate::six::speaks3(v.vendor), "gateway": v.gateway6.map(|g| g.to_string()),
            "statics": v.routes6.iter().map(|r| json!({"network": r.net.to_string(), "via": r.via.map(|x| x.to_string()), "interface": r.out, "distance": r.distance})).collect::<Vec<_>>(),
            "routes": l.table6(d).iter().map(|r| json!({"code": r.code, "network": r.net.to_string(), "distance": r.distance, "via": r.via.map(|x| x.to_string()), "interface": r.out.map(|i| v.ifaces[i].name.clone()), "metric": r.metric})).collect::<Vec<_>>(),
            "ospf": v.ospf6.as_ref().map(|o| json!({"process": o.process, "router_id": st.ids.get(&d).map(|i| i.to_string()), "own_id": o.id.map(|i| i.to_string()), "default": o.default.is_some(),
                "neighbors": st.neighbors.get(&d).into_iter().flatten().map(|n| json!({"device": l.devices[n.dev].name, "interface": v.ifaces[n.iface].name, "area": n.area, "id": n.id.to_string()})).collect::<Vec<_>>(),
                "problems": st.problems.get(&d).into_iter().flatten().map(|(i, w)| json!({"interface": v.ifaces[*i].name, "text": w})).collect::<Vec<_>>()})),
        })
    }

    pub fn load_config(&mut self, d: usize, text: &str, replace: bool) -> Vec<Value> {
        let (bad, _) = self.watch(|e| e.lab.load_config(d, text, replace));
        bad.into_iter().map(|(n, t, k, m)| json!({"line": n, "text": t, "error": k, "message": m})).collect()
    }

    pub fn events(&self, since: u64, limit: usize) -> Vec<Value> {
        self.lab.events.iter().filter(|e| e.seq > since).take(limit).map(event).collect()
    }

    /// `{"op": "ping", "from": "PC1", "to": "PC2"}` gives `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`.
    pub fn call(&mut self, q: &Value) -> Value {
        let r = self.answer(q);
        // Who asks for an address gets one as soon as somebody can give it.
        let still = ["state", "events", "help", "complete", "prompt", "ping", "traceroute", "dump", "config", "talk", "capture", "advance", "nz", "decode", "protocols", "pair", "traffic", "record", "survey", "certs", "exams", "examples", "example", "words", "commands", "nz-commands", "quiz", "calc"];
        if r.is_ok() && !still.contains(&q["op"].as_str().unwrap_or("")) {
            self.lab.give_addresses();
        }
        match r {
            Ok(r) => json!({"ok": true, "result": r}),
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    pub fn call_text(&mut self, q: &str) -> String {
        match serde_json::from_str(q) {
            Ok(v) => self.call(&v).to_string(),
            Err(e) => json!({"ok": false, "error": format!("not JSON: {e}")}).to_string(),
        }
    }

    fn answer(&mut self, q: &Value) -> Res {
        let dev = |e: &Engine| e.lab.find(text(q, "device")?);
        let id = q["session"].as_str().unwrap_or("default").to_string();
        let done = Ok(json!(null));
        match text(q, "op")? {
            "version" => Ok(json!(env!("CARGO_PKG_VERSION"))),
            "vendors" => Ok(json!(Vendor::ALL.iter().chain(&[Vendor::Fortinet]).map(|t| json!({"name": t.name(), "language": t.language(), "simulated": true})).collect::<Vec<_>>())),
            "recipes" => Ok(recipe::list()),
            "recipe" => {
                let to = Vendor::read(q["to"].as_str().unwrap_or("cisco"))?;
                let f = recipe::fill(text(q, "name")?, &q["values"], to, &names(q), q["count"].as_u64().map(|n| n as usize))?;
                Ok(json!({"config": f.config.join("\n"), "notes": f.notes, "kind": f.device.kind.name()}))
            }
            "fill" => {
                let (fields, text, open) = recipe::own(text(q, "text")?, &q["values"]);
                Ok(json!({"fields": fields.iter().map(|f| json!({"name": f.0, "example": f.1})).collect::<Vec<_>>(), "text": text, "open": open}))
            }
            "whose" => Ok(json!(console::whose(text(q, "text")?).map(Vendor::name))),
            "compare" => {
                let (gone, new) = console::compare(text(q, "old")?, text(q, "new")?);
                Ok(json!({"gone": gone, "new": new}))
            }
            // What would be typed on the command line for this request.
            "nz" => Ok(json!(crate::nz::words(&q["request"], &self.lab))),
            // One line of the command line, on the lab as it is here.
            "cli" if q["complete"] == true => Ok(json!(crate::cli::finish(self, text(q, "line")?))),
            "cli" => Ok(crate::cli::inside(self, text(q, "line")?)),
            "ops" => Ok(json!(OPS.iter().map(|(a, b)| json!({"op": a, "takes": b})).collect::<Vec<_>>())),
            "templates" => Ok(json!(TEMPLATES.iter().map(|t| json!({"name": t.0, "about": t.1})).collect::<Vec<_>>())),
            "new" => {
                *self = match q["template"].as_str() {
                    Some(t) => Engine::template(t)?,
                    None => Engine::new(q["name"].as_str().unwrap_or("lab")),
                };
                if let Some(n) = q["name"].as_str() {
                    self.lab.name = n.into();
                }
                done
            }
            "load" => {
                let (e, notes) = Engine::load(&q["lab"])?;
                *self = e;
                Ok(json!({"problems": notes}))
            }
            // A network from answers. Without "try" it takes the place of the lab.
            "plan" => {
                let p = plan::plan(&plan::Answers::read(&q["answers"])?, &q["words"])?;
                let e = Engine { lab: p.lab, sessions: BTreeMap::new() };
                let mut r = json!({"plan": p.about, "notes": p.notes});
                if q["try"].as_bool() == Some(true) {
                    r["lab"] = e.state();
                } else {
                    *self = e;
                }
                Ok(r)
            }
            // Was it changed by hand since?
            "touched" => Ok(json!(!self.lab.plan.is_null() && self.lab.plan["stamp"] != json!(plan::stamp(&self.lab)))),
            "forget-plan" => {
                self.lab.plan = Value::Null;
                done
            }
            "goals" => {
                let g = self.lab.goals();
                let missed = self.lab.copy().missed(&g);
                Ok(json!(g.iter().enumerate().map(|(k, g)| json!({"from": g.from, "to": g.to, "reach": g.reach, "good": !missed.contains(&k)})).collect::<Vec<_>>()))
            }
            "exams" => Ok(crate::exam::list()),
            "certs" => Ok(json!({"checked": crate::learn::CHECKED, "certs": crate::learn::certs()})),
            "calc" => crate::calc::calc(text(q, "text")?, q["split"].as_u64().map(|n| n.min(255) as u8)),
            "examples" => Ok(crate::learn::list()),
            "example" => crate::learn::example(text(q, "id")?, vendor(q)?),
            "words" => Ok(crate::learn::words(vendor(q)?, text(q, "command")?)),
            "nz-commands" => Ok(json!(crate::cli::COMMANDS.iter().map(|c| json!({"name": c.0, "args": c.1, "about": c.2})).collect::<Vec<_>>())),
            "quiz" => {
                let v = vendor(q)?;
                let n = q["count"].as_u64().unwrap_or(10).clamp(1, 100) as usize;
                Ok(crate::learn::quiz(q["seed"].as_u64().ok_or("\"seed\" is a number the questions are made from")?, n, q["level"].as_u64().unwrap_or(1), v))
            }
            "exam" => match q["id"].as_str() {
                Some(id) => {
                    let to = q["vendor"].as_str().map(Vendor::read).transpose()?;
                    if q["try"] == true {
                        let mut e = Engine::new("x");
                        let r = e.start_exam(id, to)?;
                        return Ok(json!({"exam": r, "lab": e.state()}));
                    }
                    self.start_exam(id, to)
                }
                None => self.exam(),
            },
            "exam-answer" => self.exam_answer(q["task"].as_u64().unwrap_or(0) as usize),
            "exam-do" => {
                let all = self.exam_answer(q["task"].as_u64().unwrap_or(0) as usize)?;
                for a in all.as_array().into_iter().flatten() {
                    for c in a["commands"].as_array().into_iter().flatten() {
                        let r = self.call(&json!({"op": "exec", "device": a["device"], "command": c, "session": "answer"}));
                        if !r["result"]["error"].is_null() {
                            return Err(format!("{}: {c}: {}", a["device"].as_str().unwrap_or(""), r["result"]["output"].as_str().unwrap_or("")));
                        }
                    }
                }
                Ok(all)
            }
            "leave-exam" => {
                self.lab.exam.clear();
                done
            }
            "risks" => Ok(json!(self.lab.risks())),
            "whatif" => {
                let g = self.lab.goals();
                // What fails anyway is not the fault of this.
                let already = if q["all"].as_bool() == Some(true) { vec![] } else { self.lab.copy().missed(&g) };
                let l = self.lab.what_if(&q["risk"], &g)?;
                let lost: Vec<Value> = l.iter().filter(|k| !already.contains(k)).map(|k| json!({"goal": k, "from": g[*k].from, "to": g[*k].to, "reach": g[*k].reach})).collect();
                // Computers with their only cable in the broken device.
                let alone: Vec<&str> = match q["risk"]["off"].as_str().and_then(|n| self.lab.find(n).ok()) {
                    Some(d) => self.lab.devices[d].ifaces.iter().filter_map(|f| f.peer).map(|p| &self.lab.devices[p.0]).filter(|p| p.kind == Kind::Host).map(|p| p.name.as_str()).collect(),
                    None => vec![],
                };
                Ok(json!({"lost": lost, "alone": alone}))
            }
            "check" => Ok(json!(self.lab.at_rest(|l| l.review()))),
            "dump" => Ok(self.dump()),
            "state" => match q["device"].as_str() {
                Some(n) => {
                    let d = self.lab.find(n)?;
                    Ok(self.lab.at_rest(|_| self.device(d)))
                }
                None => Ok(self.state()),
            },
            "add" => {
                let i = self.lab.add_gear(text(q, "name")?, text(q, "kind")?, vendor(q)?, q["ports"].as_u64().map(|p| p as usize))?;
                self.lab.devices[i].pos = q["x"].as_f64().zip(q["y"].as_f64());
                Ok(self.device(i))
            }
            "remove" => {
                let d = dev(self)?;
                let name = self.lab.devices[d].name.clone();
                self.sessions.retain(|k, _| k.0 != name);
                self.lab.remove_device(d);
                done
            }
            "rename" => {
                let d = dev(self)?;
                let old = self.lab.devices[d].name.clone();
                self.lab.rename_device(d, text(q, "name")?)?;
                self.sessions.retain(|k, _| k.0 != old);
                done
            }
            "move" => {
                let d = dev(self)?;
                self.lab.devices[d].pos = Some(q["x"].as_f64().zip(q["y"].as_f64()).ok_or("x and y are numbers")?);
                done
            }
            "draw" => {
                let items = q["items"].as_array().ok_or("\"items\" is a list")?;
                if q["items"].to_string().len() > 1 << 20 {
                    return Err("the drawings are too large".into());
                }
                self.lab.drawings = items.clone();
                done
            }
            "power" => {
                let d = dev(self)?;
                let on = q["on"].as_bool().ok_or("\"on\" is true or false")?;
                self.watch(|e| {
                    if e.lab.devices[d].on && !on {
                        e.lab.devices[d].forget();
                    } else if on && !e.lab.devices[d].on {
                        e.lab.devices[d].booted = e.lab.now;
                    }
                    e.lab.devices[d].on = on;
                });
                done
            }
            "link" => {
                let (a, b, us) = (self.lab.socket(text(q, "a")?, text(q, "b")?)?, self.lab.socket(text(q, "b")?, text(q, "a")?)?, delay(q)?);
                self.watch(|e| e.lab.link(a, b, us)).0?;
                Ok(json!({"a": self.lab.label(a), "b": self.lab.label(b), "up": self.lab.up(a.0, a.1)}))
            }
            "unlink" => {
                let e = self.lab.endpoint(text(q, "a")?)?;
                self.watch(|x| x.lab.unlink(e)).0?;
                done
            }
            "exec" => {
                let d = dev(self)?;
                match &q["command"] {
                    Value::Array(a) => {
                        let lines: Vec<String> = a.iter().filter_map(|l| l.as_str().map(String::from)).collect();
                        Ok(json!(lines.iter().map(|l| self.exec(d, &id, l)).collect::<Vec<_>>()))
                    }
                    _ => Ok(self.exec(d, &id, text(q, "command")?)),
                }
            }
            "record" => crate::record::ask(q),
            "survey" => Ok(crate::survey::draft(q["found"].as_array().ok_or("\"found\" is missing")?)?.dump()),
            "wish" => {
                let d = dev(self)?;
                let lines: Vec<String> = text(q, "text")?.lines().map(|l| l.trim_end().to_string()).collect();
                let w = self.lab.wish(d, &lines)?;
                let refused: Vec<Value> = w.refused.iter().map(|(c, e)| json!({"command": c, "answer": e})).collect();
                Ok(json!({"commands": w.commands, "refused": refused, "notes": w.notes}))
            }
            // IPv6 beside the IPv4 that is there, for every device. With "try" it only says what it would type.
            "six" => {
                let before = self.dump();
                let r = match self.lab.both_run(q["try"].as_bool() == Some(true)) {
                    Ok(r) => r,
                    Err(e) => {
                        *self = Engine::load(&before)?.0;
                        return Err(e);
                    }
                };
                Ok(json!({"devices": r.0.iter().map(|(d, c, n)| json!({"device": self.lab.devices[*d].name, "commands": c, "notes": n})).collect::<Vec<_>>(), "notes": r.1.iter().map(|(k, v)| json!({"key": k, "device": v})).collect::<Vec<_>>()}))
            }
            // A tunnel between two routers, at both ends. With "try" it only says what it would type.
            "vpn" => {
                let (a, b) = (self.lab.find(text(q, "a")?)?, self.lab.find(text(q, "b")?)?);
                let look = q["try"].as_bool() == Some(true);
                let plan = if q["remove"] == true {
                    self.lab.vpn_unmake(a, b)?
                } else {
                    let guard = q["plain"] != true;
                    let key = match q["key"].as_str().filter(|k| !k.is_empty()) {
                        Some(k) if !k.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '?' && c != '|') || k.len() > 63 => return Err("the key is one word of letters, digits and signs, up to 63".into()),
                        Some(k) => k.to_string(),
                        None if guard => crate::tunnel::new_key()?,
                        None => String::new(),
                    };
                    let net = match q["net"].as_str().filter(|n| !n.is_empty()) {
                        Some(n) => Some(crate::net::Net::parse(n).ok_or(format!("{n} is not a network like 10.255.0.0/30"))?),
                        None => None,
                    };
                    self.lab.at_rest(|l| l.vpn(a, b, Some(&key), net, guard))?
                };
                let before = self.dump();
                let r = match self.lab.vpn_make(plan, look) {
                    Ok(r) => r,
                    Err(e) => {
                        *self = Engine::load(&before)?.0;
                        return Err(e);
                    }
                };
                Ok(json!({"devices": r.0.iter().map(|(d, c, n)| json!({"device": self.lab.devices[*d].name, "commands": c, "notes": n})).collect::<Vec<_>>(), "notes": r.1.iter().map(|(k, v)| json!({"key": k, "about": v})).collect::<Vec<_>>()}))
            }
            "tunnels" => Ok(self.lab.at_rest(|l| {
                let st = l.tunnels();
                json!(st.iter().filter(|(k, s)| s.peer.is_none_or(|p| **k < p)).map(|(k, s)| {
                    let end = |e: (usize, usize)| json!({"device": l.devices[e.0].name, "interface": l.devices[e.0].ifaces[e.1].name, "address": l.devices[e.0].ifaces[e.1].ips.first().map(|n| n.to_string())});
                    let other = s.peer.and_then(|p| st.get(&p));
                    let t = l.devices[k.0].ifaces[k.1].tunnel.as_ref().unwrap();
                    json!({"a": end(*k), "b": s.peer.map(end), "to": s.dst.map(|x| x.to_string()), "gre": t.gre, "guarded": t.guard.is_some(), "up": s.up && other.is_none_or(|o| o.up), "works": s.works && s.up, "problem": s.problem.clone().or(other.and_then(|o| o.problem.clone())), "key": s.deal.as_ref().map(|x| x.0.clone()), "packets": s.deal.as_ref().map(|x| x.1.clone())})
                }).collect::<Vec<_>>())
            })),
            "prompt" => {
                let d = dev(self)?;
                Ok(json!(self.prompt(d, &id)))
            }
            "help" => {
                let d = dev(self)?;
                Ok(json!(self.help(d, &id, q["line"].as_str().unwrap_or(""))))
            }
            "complete" => {
                let d = dev(self)?;
                Ok(json!(self.complete(d, &id, q["line"].as_str().unwrap_or(""))))
            }
            "commands" => {
                let mut l = commands(Kind::parse(text(q, "kind")?).ok_or("the kind is router, switch, l3switch or host")?, vendor(q)?);
                for c in &mut l {
                    c["topic"] = json!(crate::learn::topic(c["command"].as_str().unwrap_or("")));
                }
                Ok(json!(l))
            }
            "config" => {
                let d = &self.lab.devices[dev(self)?];
                if let Some(to) = q["to"].as_str() {
                    if d.kind == Kind::Host {
                        return Err("a computer has no vendor configuration".into());
                    }
                    let (lines, notes) = export::export(d, Vendor::read(to)?, &names(q));
                    return Ok(json!({"config": lines.join("\n"), "notes": notes}));
                }
                let lines = dialect::config(d, q["compact"].as_bool().unwrap_or(false));
                Ok(json!(lines.join("\n")))
            }
            "vendor" => {
                let d = dev(self)?;
                let to = vendor(&json!({"vendor": q["to"]}))?;
                let name = self.lab.devices[d].name.clone();
                let (notes, _) = self.watch(|e| e.lab.change_vendor(d, to));
                self.sessions.retain(|k, _| k.0 != name);
                Ok(json!({"notes": notes, "config": dialect::config(&self.lab.devices[d], true).join("\n")}))
            }
            "convert" => {
                let one = |k: &str| -> Result<Option<Vendor>, String> {
                    match q[k].as_str() {
                        None => Ok(None),
                        Some(v) => Vendor::read(v).map(Some),
                    }
                };
                let source = text(q, "text")?;
                let from = one("from")?.unwrap_or_else(|| convert::detect(source));
                let to = match q["to"].as_str() {
                    Some(t) => Vendor::read(t)?,
                    None => if from.family() == Vendor::Cisco { Vendor::Huawei } else { Vendor::Cisco },
                };
                let kind = match q["kind"].as_str() {
                    None => None,
                    Some(k) => Some(Kind::parse(k).ok_or("the kind is router, switch or l3switch")?),
                };
                let c = convert::convert_text(source, Some(from), to, kind, &names(q))?;
                Ok(json!({
                    "from": from.name(), "to": to.name(), "kind": c.kind.name(), "config": c.config.join("\n"), "notes": c.notes,
                    "ports": c.ports.iter().map(|(a, b)| json!({"from": a, "to": b})).collect::<Vec<_>>(),
                    "problems": c.problems.iter().map(|(n, t, k, m)| json!({"line": n, "text": t, "error": k, "message": m})).collect::<Vec<_>>(),
                }))
            }
            "configure" => {
                let d = dev(self)?;
                Ok(json!({"problems": self.load_config(d, text(q, "text")?, q["replace"].as_bool().unwrap_or(false))}))
            }
            "ping" | "traceroute" => {
                let d = self.lab.find(text(q, "from")?)?;
                let to = text(q, "to")?;
                if q["six"] == true || to.parse::<crate::six::Ip6>().is_ok() {
                    return self.ask6(d, to, q);
                }
                let dst = self.target(to)?;
                let since = self.lab.next_seq - 1;
                let mut spec = ProbeSpec { src: ip_of(q, "source")?, ..ProbeSpec::to(dst) };
                if let Some(s) = spec.src {
                    self.lab.owns(d, s).ok_or("\"source\" is not a working address of this device")?;
                }
                if !q["size"].is_null() {
                    spec.size = q["size"].as_u64().filter(|n| (36..=1500).contains(n)).ok_or("the size is between 36 and 1500")? as u16;
                }
                let probe = |p: &Probe| {
                    let r = match p.answer {
                        Answer::Reply => "reply",
                        Answer::Exceeded => "ttl-exceeded",
                        Answer::Unreachable(_) => "unreachable",
                        Answer::NoRoute => "no-route",
                        Answer::Timeout => "timeout",
                    };
                    json!({"result": r, "from": p.from.map(|f| f.to_string()), "ttl": p.ttl, "ms": p.us as f64 / 1000.0})
                };
                let mut out = if q["op"] == "ping" {
                    let n = q["count"].as_u64().unwrap_or(5);
                    if !(1..=1000).contains(&n) {
                        return Err("the count is between 1 and 1000".into());
                    }
                    let r = self.lab.ping(d, spec, n as u16);
                    let good = r.iter().filter(|p| p.answer == Answer::Reply).count();
                    json!({"to": dst.to_string(), "sent": n, "received": good, "probes": r.iter().map(probe).collect::<Vec<_>>()})
                } else {
                    let host = self.lab.devices[d].kind == Kind::Host;
                    let hops = self.lab.traceroute(d, ProbeSpec { udp: !host || q["udp"] == true, ..spec }, 3, 30);
                    let end = hops.last().is_some_and(|h| h.iter().any(|p| p.from == Some(dst)));
                    json!({"to": dst.to_string(), "reached": end, "hops": hops.iter().map(|h| h.iter().map(probe).collect::<Vec<_>>()).collect::<Vec<_>>()})
                };
                out["storm"] = json!(self.lab.sim.storm);
                out["since"] = json!(since);
                if q["trace"].as_bool() == Some(true) {
                    out["events"] = json!(self.events(since, KEEP_EVENTS));
                }
                Ok(out)
            }
            // What devices say to each other: ospf, stp or dhcp. "brief": only what they say all the time.
            "talk" => {
                let since = self.lab.next_seq - 1;
                let only = match q["device"].as_str() {
                    Some(n) => Some(self.lab.find(n)?),
                    None => None,
                };
                let vlan = q["vlan"].as_u64().filter(|v| (1..4095).contains(v)).unwrap_or(1) as u16;
                let brief = q["brief"].as_bool() == Some(true);
                let p = text(q, "protocol")?;
                if crate::apps::is_app(p) {
                    // From one device to another, who plays the server.
                    let (a, to) = match (only, q["to"].as_str()) {
                        (Some(a), Some(b)) => (a, b.to_string()),
                        (None, None) => {
                            let g = self.lab.pair(p).ok_or("two devices with addresses are needed for this")?;
                            (self.lab.find(&g.0)?, g.1)
                        }
                        (Some(a), None) if p == "bgp" && self.lab.bgp().talks.get(&a).is_some_and(|l| l.iter().any(|t| t.why.is_none())) => {
                            let st = self.lab.bgp();
                            let l = &st.talks[&a];
                            (a, l.iter().find(|t| t.why.is_none() && t.external).or(l.iter().find(|t| t.why.is_none())).unwrap().peer.to_string())
                        }
                        _ => return Err("say who asks whom: \"device\" and \"to\"".into()),
                    };
                    // 203.0.113.1:8080 asks at another door.
                    let (to, asked) = match to.rsplit_once(':').and_then(|(h, n)| Some((h.to_string(), n.parse::<u16>().ok()?))) {
                        Some((h, n)) => (h, Some(n)),
                        None => (to, None),
                    };
                    let dst = self.target(&to)?;
                    let usual = crate::apps::PROTOCOLS.iter().find(|x| x.name == p).and_then(|x| x.port.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()).unwrap_or(0);
                    let b = self.lab.behind_door(dst, asked.unwrap_or(usual)).or_else(|| self.lab.owner(dst)).ok_or(format!("nobody has the address {dst}"))?;
                    self.lab.sim.door = asked;
                    let good = self.lab.converse(p, a, b, dst);
                    self.lab.sim.door = None;
                    let good = good?;
                    let name = |d: usize| self.lab.devices[d].name.clone();
                    return Ok(json!({"events": self.events(since, KEEP_EVENTS), "since": since, "storm": self.lab.sim.storm, "from": name(a), "to": name(b), "good": good}));
                }
                match p {
                    "ospf" if brief => self.lab.say_hello(only, true),
                    "ospf" => self.lab.talk_ospf(only),
                    "stp" if brief => self.lab.say_bpdu(vlan),
                    "stp" => self.lab.talk_stp(vlan),
                    "dhcp" => {
                        let ask: Vec<usize> = (0..self.lab.devices.len()).filter(|&d| only.is_none_or(|o| o == d) && self.lab.devices[d].kind == Kind::Host && self.lab.devices[d].ifaces[0].client && self.lab.devices[d].on && self.lab.up(d, 0)).take(if brief { 1 } else { 40 }).collect();
                        for d in ask {
                            let _ = self.lab.ask_address(d);
                        }
                    }
                    "ipv6" => match (only, q["to"].as_str()) {
                        (Some(d), Some(to)) => {
                            let dst = self.target6(to)?;
                            // From the beginning: both have to find their neighbours first.
                            self.lab.devices.iter_mut().for_each(|d| d.near6.clear());
                            self.lab.ping6(d, dst, None, 1, None, 80);
                        }
                        _ => self.lab.talk_ipv6(only),
                    },
                    "vrrp" => self.lab.talk_vrrp(only),
                    "lacp" => self.lab.talk_lacp(only),
                    "wifi" => self.lab.talk_wifi(only),
                    "rip" => self.lab.talk_igp(crate::igp::P::Rip, only, brief),
                    "eigrp" => self.lab.talk_igp(crate::igp::P::Eigrp, only, brief),
                    "isis" => self.lab.talk_igp(crate::igp::P::Isis, only, brief),
                    "lldp" => self.lab.talk_near(false, only),
                    "cdp" => self.lab.talk_near(true, only),
                    p => return Err(format!("there is no protocol {p} here; \"protocols\" lists them")),
                }
                Ok(json!({"events": self.events(since, KEEP_EVENTS), "since": since, "storm": self.lab.sim.storm}))
            }
            "protocols" => Ok(json!(crate::apps::PROTOCOLS.iter().map(|p| json!({"name": p.name, "title": p.title, "group": p.group, "layer": p.layer, "over": p.over, "port": p.port, "rfc": p.rfc, "two": crate::apps::is_app(p.name)})).collect::<Vec<_>>())),
            // Who asks and who answers, and a network where the protocol can be seen when nobody here speaks it.
            "traffic" => Ok(json!(self.lab.traffic().iter().map(|t| json!({"protocol": t.0, "from": t.1, "to": t.2})).collect::<Vec<_>>())),
            "pair" => Ok(json!({"pair": self.lab.pair(text(q, "protocol")?), "sample": crate::near::sample(text(q, "protocol")?)})),
            // One frame of the record, byte by byte.
            "decode" => {
                let n = q["seq"].as_u64().ok_or("\"seq\" is the number of an event")?;
                let f = self.lab.events.iter().find(|e| e.seq == n).and_then(|e| e.frame.as_ref()).ok_or("this frame is not in the record any more")?;
                Ok(crate::decode::read(&crate::chat::frame(f)))
            }
            // Addresses for the computers behind an interface, or one address for all: what to say, in Cisco's words, for "wish".
            "offer" | "share" => {
                let d = &self.lab.devices[dev(self)?];
                let iface = |n: &str| d.iface(n).ok_or(format!("{} has no interface {n}", d.name));
                if q["op"] == "share" {
                    let outs: Vec<usize> = q["interfaces"].as_array().into_iter().flatten().filter_map(Value::as_str).map(iface).collect::<Result<_, _>>()?;
                    return Ok(json!(crate::services::share(d, &outs)));
                }
                let i = iface(text(q, "interface")?)?;
                let range = ip_of(q, "from")?.zip(ip_of(q, "to")?);
                let dns: Vec<Ip> = ip_of(q, "dns")?.into_iter().collect();
                Ok(json!(crate::services::offer(d, i, range, ip_of(q, "gateway")?, &dns)?))
            }
            // Frames for Wireshark: of one device, one port, or each frame once.
            "capture" => {
                let at = match q["device"].as_str() {
                    None => None,
                    Some(n) => {
                        let d = &self.lab.devices[self.lab.find(n)?];
                        let i = match q["interface"].as_str() {
                            Some(i) => d.iface_name(i).ok_or(format!("{} has no interface {i}", d.name))?,
                            None => String::new(),
                        };
                        Some((d.name.clone(), i))
                    }
                };
                let (from, to) = (q["since"].as_u64().unwrap_or(0), q["until"].as_u64().unwrap_or(u64::MAX));
                let (b, n) = crate::chat::pcap(self.lab.events.iter().filter(|e| e.seq > from && e.seq <= to), at.as_ref().map(|a| (a.0.as_str(), a.1.as_str())));
                Ok(json!({"pcap": crate::chat::base64(&b), "frames": n}))
            }
            "events" => {
                let limit = q["limit"].as_u64().unwrap_or(1000) as usize;
                Ok(json!({"events": self.events(q["since"].as_u64().unwrap_or(0), limit), "last": self.lab.next_seq - 1}))
            }
            "advance" => {
                let s = q["seconds"].as_f64().filter(|s| (0.0..=1e9).contains(s)).ok_or("\"seconds\" is a positive number")?;
                self.lab.advance((s * 1e6) as u64);
                Ok(json!({"time_us": self.lab.now}))
            }
            o => Err(format!("unknown op \"{o}\"; {{\"op\": \"ops\"}} lists them")),
        }
    }
}

/// Every operation and what it takes. `?` marks what may be left out.
pub const OPS: &[(&str, &str)] = &[
    ("version", ""), ("ops", ""), ("nz", "request"), ("cli", "line complete?"), ("templates", ""),
    ("new", "name? template?"), ("load", "lab"), ("dump", ""), ("state", "device?"),
    ("add", "kind name vendor? ports? x? y?"), ("remove", "device"), ("rename", "device name"), ("move", "device x y"), ("draw", "items"), ("power", "device on"),
    ("link", "a b latency_ms?"), ("unlink", "a"),
    ("exec", "device command (text or list) session?"), ("prompt", "device session?"), ("help", "device line? session?"),
    ("complete", "device line session?"), ("commands", "kind vendor?"), ("vendor", "device to"), ("convert", "text from? to? kind? ports?"),
    ("vendors", ""), ("wish", "device text (in Cisco's words)"), ("six", "try?"), ("vpn", "a b key? net? plain? try? remove?"), ("tunnels", ""), ("recipes", ""), ("recipe", "name values? to? ports? count?"), ("fill", "text values?"), ("whose", "text"), ("compare", "old new"), ("config", "device compact? to? ports?"), ("configure", "device text replace?"),
    ("plan", "answers words? try?"), ("touched", ""), ("forget-plan", ""), ("goals", ""), ("exams", ""), ("certs", ""), ("examples", ""), ("example", "id vendor?"), ("words", "command vendor?"), ("nz-commands", ""), ("calc", "text split?"), ("quiz", "seed count? level? vendor?"), ("exam", "id? vendor? try?"), ("exam-answer", "task"), ("exam-do", "task"), ("leave-exam", ""), ("risks", ""), ("whatif", "risk all?"), ("check", ""),
    ("ping", "from to count? size? source? trace? six?"), ("traceroute", "from to size? source? trace? udp? six?"),
    ("offer", "device interface from? to? gateway? dns? (Cisco's words for wish)"), ("share", "device interfaces (Cisco's words for wish)"),
    ("protocols", ""), ("pair", "protocol"), ("traffic", ""), ("record", "base64 | packet"), ("survey", "found"), ("decode", "seq"), ("talk", "protocol device? to? vlan? brief?"), ("capture", "since? until? device? interface?"),
    ("events", "since? limit?"), ("advance", "seconds"),
];

pub fn commands(kind: Kind, vendor: Vendor) -> Vec<Value> {
    if kind == Kind::Host {
        return host::HOST_CMDS.iter().map(|(c, h)| json!({"mode": "host", "command": c, "about": h})).collect();
    }
    if vendor == Vendor::Mikrotik {
        return crate::ros::commands(kind).iter().map(|c| json!({"mode": "terminal", "command": c})).collect();
    }
    if vendor == Vendor::Fortinet {
        return crate::forti::commands().iter().map(|(m, c)| json!({"mode": m, "command": c})).collect();
    }
    if vendor.written() {
        return crate::tree::commands(vendor, kind).iter().map(|(m, c)| json!({"mode": m, "command": c})).collect();
    }
    let modes: &[(char, &str)] = match vendor.family() {
        Vendor::Cisco => &[('U', "user"), ('P', "privileged"), ('C', "config"), ('I', "interface"), ('V', "vlan"), ('R', "router"), ('L', "access list"), ('D', "dhcp pool"), ('M', "route map"), ('B', "bgp"), ('X', "ospfv3"), ('K', "ike proposal"), ('T', "ipsec transform"), ('Y', "ipsec profile"), ('O', "ip security"), ('6', "rip"), ('7', "eigrp"), ('8', "isis")],
        _ => &[('U', "user"), ('S', "system"), ('I', "interface"), ('V', "vlan"), ('R', "ospf"), ('A', "ospf area"), ('L', "access list"), ('D', "address pool"), ('B', "bgp"), ('X', "ospfv3"), ('K', "ike proposal"), ('T', "ipsec proposal"), ('Y', "ipsec profile"), ('Z', "ike peer"), ('W', "ike keychain"), ('M', "route policy"), ('6', "rip"), ('8', "isis")],
    };
    let mut own = modes.to_vec();
    if vendor.is_kin() {
        own.extend(crate::kin::MODES);
        own.retain(|m| crate::kin::section(vendor, kind, m.0));
    }
    let modes = &own[..];
    let mut out = vec![];
    for (k, (m, name)) in modes.iter().enumerate().filter(|x| match x.1 .0 {
        'V' => kind.switches(),
        'R' | 'A' | 'B' | 'X' | 'M' => kind != Kind::Switch,
        'W' => kind != Kind::Switch && vendor == Vendor::Comware,
        'O' => kind != Kind::Switch && vendor == Vendor::Arista,
        c @ '6'..='9' => kind != Kind::Switch && crate::igp::commands(vendor).iter().any(|x| x.modes.contains(c)),
        'K' | 'T' | 'Y' | 'Z' => kind != Kind::Switch && vendor.encrypts(),
        _ => true,
    }) {
        let list = match vendor.family() {
            Vendor::Cisco => ios::available(kind, *m, vendor),
            _ => vrp::available(kind, *m, vendor),
        };
        // What an earlier mode offers is listed there and not again.
        let seen = |c: &str| c != "exit" && c != "quit" && modes[..k].iter().any(|x| list.iter().any(|y| y.pat == c && y.modes.contains(x.0)));
        out.extend(list.iter().filter(|c| !seen(c.pat)).map(|c| json!({"mode": name, "command": c.pat})));
    }
    out
}

/// "ports" of a request: the real names of the ports.
fn names(q: &Value) -> Vec<String> {
    q["ports"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
}

/// "vendor" of a request or a saved device; Cisco when nothing is said.
fn vendor(v: &Value) -> Result<Vendor, String> {
    match v["vendor"].as_str() {
        None => Ok(Vendor::Cisco),
        Some(x) => Vendor::read(x),
    }
}

fn event(e: &Event) -> Value {
    let mut v = json!({"seq": e.seq, "time_us": e.at, "device": e.device, "interface": e.iface, "kind": e.kind, "text": e.text});
    if let Some(f) = &e.frame {
        let (a, b) = f.ends();
        v["frame"] = json!({"protocol": f.proto(), "from": a.to_string(), "to": b.to_string(), "source_mac": f.src.to_string(),
            "destination_mac": f.dst.to_string(), "vlan": f.vlan, "bytes": f.size(), "info": f.info()});
        match &f.payload {
            Payload::Ip(p) => v["frame"]["ttl"] = json!(p.ttl),
            Payload::Say(s) if s.proto == "ipv6" => {
                if let Some(p) = crate::six::P6::read(&s.body) {
                    (v["frame"]["from"], v["frame"]["to"], v["frame"]["ttl"]) = (json!(p.src.to_string()), json!(p.dst.to_string()), json!(p.hop));
                }
            }
            _ => {}
        }
    }
    v
}
