//! Labs to practise for an exam: a network that is not finished or not healthy, tasks that are checked by what the network
//! does and not by what was typed, and a solution for each of them in the words of any vendor.
use crate::api::Engine;
use crate::model::*;
use crate::net::*;
use crate::sim::{Answer, ProbeSpec};
use serde_json::{json, Value};
use std::sync::OnceLock;

/// All labs, as they are kept in `exams.json`.
pub fn all() -> &'static [Value] {
    static L: OnceLock<Vec<Value>> = OnceLock::new();
    L.get_or_init(|| serde_json::from_str(include_str!("exams.json")).expect("the labs are valid JSON"))
}

pub const LEVELS: [&str; 3] = ["first steps", "professional", "expert"];

fn find(id: &str) -> Result<&'static Value, String> {
    all().iter().find(|x| x["id"] == id).ok_or_else(|| format!("there is no lab called {id}; there are {}", all().iter().filter_map(|x| x["id"].as_str()).collect::<Vec<_>>().join(", ")))
}

/// What a lab needs that not every vendor has.
fn fits(x: &Value, v: Vendor) -> bool {
    let wants = |t: &str| x["topics"].as_array().is_some_and(|l| l.iter().any(|y| y == t));
    use crate::igp::P;
    let layer2 = x["devices"].as_array().into_iter().flatten().any(|d| matches!(d["kind"].as_str(), Some("switch" | "l3switch")));
    !(wants("rip") && !v.routes_with(P::Rip)
        || wants("eigrp") && !v.routes_with(P::Eigrp)
        || wants("nat") && !v.translates()
        || wants("crypto") && !v.encrypts()
        || wants("isis") && !v.routes_with(P::Isis)
        || layer2 && x["without"].as_array().is_some_and(|l| l.iter().any(|y| y == v.name())))
        && !x["never"].as_array().is_some_and(|l| l.iter().any(|y| y == v.name()))
}

pub fn list() -> Value {
    json!(all()
        .iter()
        .map(|x| json!({"id": x["id"], "level": x["level"], "about": title(x["id"].as_str().unwrap()), "topics": x["topics"], "tasks": x["tasks"].as_array().unwrap().len(),
            "devices": x["devices"], "links": x["links"], "vendors": Vendor::ALL.iter().filter(|v| fits(x, **v)).map(|v| v.name()).collect::<Vec<_>>()}))
        .collect::<Vec<_>>())
}

fn title(id: &str) -> &'static str {
    match id {
        "first-router" => "one router between two networks",
        "vlans" => "two departments on the same switches",
        "between-vlans" => "a layer 3 switch routes between VLANs",
        "static-routes" => "routes by hand over three routers",
        "ospf" => "routers find the way by themselves",
        "home" => "addresses for everybody, and one address for the internet",
        "who-may" => "guests may surf and nothing else",
        "root" => "who leads the spanning tree",
        "repair-office" => "find three mistakes in an office",
        "ospf-areas" => "OSPF in three areas",
        "two-gateways" => "a gateway that does not fail",
        "bundle" => "two cables as one",
        "two-providers" => "two providers, one of them preferred",
        "two-languages" => "RIP and OSPF exchange their routes",
        "ipv6" => "IPv6 beside IPv4, with a rule",
        "marks" => "routes with marks that others obey",
        "isis-levels" => "IS-IS with two levels",
        "repair-providers" => "find four mistakes between two providers",
        "subnets" => "four networks cut out of one",
        "one-port-router" => "a router with one port between VLANs",
        "spare-route" => "a second way for the day the first one fails",
        "far-dhcp" => "addresses from a server in another network",
        "ipv6-first" => "the first steps with IPv6",
        "one-host" => "only one computer may reach the server",
        "repair-home" => "find three mistakes on the way to the internet",
        "repair-switches" => "find three mistakes between two switches",
        "ospf-cost" => "OSPF takes the way you want",
        "rip" => "RIP over three routers",
        "eigrp" => "EIGRP with two ways",
        "ibgp" => "BGP inside and outside of the company",
        "gre" => "a tunnel with OSPF in it",
        "safe-tunnel" => "an encrypted tunnel over the internet",
        "bgp-summary" => "many networks announced as one",
        "repair-ospf" => "find three mistakes in OSPF",
        "repair-bgp" => "find three mistakes in BGP",
        "reflector" => "a route reflector in the middle",
        "no-transit" => "nobody crosses your network",
        "longer-path" => "which way the answers come back",
        "isis-ospf" => "IS-IS and OSPF exchange their routes",
        "eigrp-ospf" => "EIGRP and OSPF exchange their routes",
        "ipv6-tunnel" => "IPv6 over an internet that has none",
        "branch" => "a branch: internet, tunnel, encryption and OSPF",
        "repair-campus" => "find three mistakes in a building with two cores",
        _ => "",
    }
}

/// `%2` and `%1.10` become the ports of the device.
fn named(d: &Device, l: &str) -> String {
    let mut t = l.to_string();
    for k in (1..=d.ports).rev() {
        t = t.replace(&format!("%{k}"), &d.kind.port_name(Vendor::Cisco, k - 1));
    }
    t
}

/// A sentence for people who read English; the keys are for everybody else.
pub fn say(t: &Value) -> String {
    let a = |k: &str| match &t["args"][k] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    };
    let (x, y, z) = (a("a"), a("b"), a("c"));
    match t["key"].as_str().unwrap_or("") {
        "address" => format!("{} of {x} has the address {}", a("port"), a("ip")),
        "vlan" => format!("{} of {x} is in VLAN {}", a("port"), a("n")),
        "trunk" => format!("the cable between {x} and {y} carries all VLANs"),
        "bundle" => format!("the cables between {x} and {y} work as one"),
        "reach" => format!("{x} reaches {y}"),
        "apart" => format!("{x} does not reach {y}"),
        "reach6" => format!("{x} reaches {y} with IPv6"),
        "apart6" => format!("{x} does not reach {y} with IPv6"),
        "still" => format!("{x} reaches {y} even when {z} is switched off"),
        "path" => format!("packets from {x} to {y} go over {z}"),
        "near" => format!("{x} and {y} are neighbours with {}", a("p")),
        "area" => format!("{x} and {y} are OSPF neighbours in area {}", a("n")),
        "knows" => format!("{x} knows the way to {}", a("net")),
        "knowsnot" => format!("{x} does not know {}", a("net")),
        "default" => format!("{x} has a default route it learned or was given"),
        "gate" => format!("{x} answers for the shared address {}", a("ip")),
        "root" => format!("{x} leads the spanning tree of VLAN {}", a("n")),
        "tunnel" => format!("{x} and {y} are connected by a tunnel"),
        "safe" => format!("{x} and {y} are connected by an encrypted tunnel"),
        "auto" => format!("{x} got its address from a server"),
        "mark" => format!("{x} sees the community {} at {}", a("m"), a("net")),
        k => k.into(),
    }
}

impl Lab {
    /// Is this done? Looked at on a copy, where packets may be sent and devices switched off.
    fn done(&mut self, t: &Value, state: &Value) -> bool {
        let s = |k: &str| t["args"][k].as_str().unwrap_or("");
        let dev = |n: &str| state["devices"].as_array().into_iter().flatten().find(|d| d["name"] == n).cloned().unwrap_or(Value::Null);
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let port = |d: &Value, k: &str| list(&d["interfaces"]).into_iter().find(|i| i["name"] == s(k)).unwrap_or(Value::Null);
        let (a, b) = (s("a").to_string(), s("b").to_string());
        let x = dev(&a);
        match t["key"].as_str().unwrap_or("") {
            "address" => port(&x, "port")["up"] == true && list(&port(&x, "port")["addresses"]).iter().any(|i| i == s("ip")),
            "vlan" => port(&x, "port")["switchport"]["trunk"] == false && port(&x, "port")["switchport"]["vlan"] == t["args"]["n"],
            "trunk" => list(&state["devices"]).iter().filter(|d| d["name"] == a || d["name"] == b && d["kind"] != "router").all(|d| {
                let other = if d["name"] == a { &b } else { &a };
                list(&d["interfaces"]).iter().any(|i| i["peer"].as_str().is_some_and(|p| p.starts_with(&format!("{other}:"))) && i["switchport"]["trunk"] == true && i["up"] == true)
            }),
            "bundle" => [&a, &b].iter().all(|n| list(&dev(n)["interfaces"]).iter().any(|i| list(&i["bundle"]["members"]).iter().filter(|m| m["works"] == true).count() > 1)),
            "reach" => self.reaches(&a, &b),
            "apart" => self.find(&a).is_ok() && self.find(&b).is_ok() && !self.reaches(&a, &b),
            k @ ("reach6" | "apart6") => {
                let (Ok(from), Ok(to)) = (self.find(&a), self.find(&b)) else { return false };
                let (Some(dst), Some(_)) = (self.first6(to), self.first6(from)) else { return false };
                let good = self.ping6(from, dst, None, 12, None, 100).iter().any(|p| p.answer == Answer::Reply);
                good == (k == "reach6")
            }
            "still" => {
                let mut y = self.copy();
                let Ok(d) = y.find(s("c")) else { return false };
                y.devices[d].on = false;
                y.reaches(&a, &b)
            }
            "path" => {
                let (Ok(from), Ok(to), Ok(over)) = (self.find(&a), self.find(&b), self.find(s("c"))) else { return false };
                let Some(dst) = self.devices[to].ifaces.iter().find_map(|f| f.ips.first()).map(|n| n.ip) else { return false };
                self.reaches(&a, &b);
                let hops = self.traceroute(from, ProbeSpec { timeout: 200_000, ..ProbeSpec::to(dst) }, 3, 12);
                let own: Vec<Ip> = self.devices[over].ifaces.iter().flat_map(|f| &f.ips).map(|n| n.ip).collect();
                hops.iter().flatten().any(|p| p.from.is_some_and(|i| own.contains(&i))) && hops.last().is_some_and(|h| h.iter().any(|p| p.answer == Answer::Reply))
            }
            "near" => {
                let found = |d: &Value, o: &str| {
                    let l = match s("p") {
                        "OSPF" => &d["ospf"]["neighbors"],
                        "OSPFv3" => &d["six"]["ospf"]["neighbors"],
                        "RIP" => &d["igp"]["rip"]["neighbors"],
                        "EIGRP" => &d["igp"]["eigrp"]["neighbors"],
                        "IS-IS" => &d["igp"]["isis"]["neighbors"],
                        _ => &d["bgp"]["peers"],
                    };
                    list(l).iter().any(|n| n["device"] == o && n["up"] != false)
                };
                found(&x, &b) && found(&dev(&b), &a)
            }
            "area" => list(&x["ospf"]["neighbors"]).iter().any(|n| n["device"] == b && n["area"] == t["args"]["n"]),
            k @ ("knows" | "knowsnot" | "default") => {
                let net = if k == "default" { "0.0.0.0/0" } else { s("net") };
                let has = list(&x["routes"]).iter().any(|r| r["network"] == net);
                x.is_object() && has == (k != "knowsnot")
            }
            k @ ("tunnel" | "safe") => list(&x["interfaces"]).iter().any(|i| i["tunnel"]["works"] == true && i["tunnel"]["peer"]["device"] == b && (k == "tunnel" || !i["tunnel"]["packets"].is_null())),
            "gate" => list(&x["interfaces"]).iter().any(|i| list(&i["gates"]).iter().any(|g| g["address"] == s("ip") && g["active"] == true)),
            "root" => list(&x["tree"]["vlans"]).iter().any(|v| v["vlan"] == t["args"]["n"] && v["is_root"] == true) || x["tree"]["mode"] == "mst" && list(&x["tree"]["vlans"]).iter().any(|v| v["is_root"] == true),
            "auto" => list(&x["interfaces"]).iter().any(|i| i["dhcp"] == true && !list(&i["addresses"]).is_empty()),
            "mark" => {
                let (Ok(d), Some(m), Some(n)) = (self.find(&a), crate::extra::read(s("m")), Net::parse(s("net"))) else { return false };
                self.bgp().paths.get(&d).is_some_and(|l| l.iter().any(|p| p.net == n && p.marks.contains(&m)))
            }
            _ => false,
        }
    }
}

impl Engine {
    /// The lab takes the place of what is open. `vendor`: everything in the words of this one.
    pub fn start_exam(&mut self, id: &str, vendor: Option<Vendor>) -> Result<Value, String> {
        let x = find(id)?;
        let to = vendor.unwrap_or(Vendor::Cisco);
        if !fits(x, to) {
            return Err(format!("{} does not have everything this lab is about", to.language()));
        }
        let mut devices = x["devices"].clone();
        for d in devices.as_array_mut().unwrap() {
            let (kind, _) = crate::gear::read(d["kind"].as_str().unwrap()).unwrap();
            let one = Device::new("x", 1, kind, Vendor::Cisco, d["ports"].as_u64().unwrap_or(1) as usize);
            let mut c: Vec<String> = d["config"].as_array().unwrap().iter().map(|l| named(&one, l.as_str().unwrap())).collect();
            if kind != Kind::Host {
                c.insert(0, format!("hostname {}", d["name"].as_str().unwrap()));
            }
            d["config"] = json!(c);
        }
        let ends = |s: &str| -> String {
            let (n, k) = s.split_once(':').unwrap();
            let d = devices.as_array().unwrap().iter().find(|d| d["name"] == n).unwrap();
            let (kind, _) = crate::gear::read(d["kind"].as_str().unwrap()).unwrap();
            format!("{n}:{}", kind.port_name(Vendor::Cisco, k.parse::<usize>().unwrap() - 1))
        };
        let links: Vec<Value> = x["links"].as_array().unwrap().iter().map(|l| json!({"a": ends(l["a"].as_str().unwrap()), "b": ends(l["b"].as_str().unwrap())})).collect();
        let (mut e, bad) = Engine::load(&json!({"netzy": 17, "name": id, "devices": devices, "links": links}))?;
        if let Some(b) = bad.first() {
            return Err(format!("{id}: {b}"));
        }
        if to != Vendor::Cisco {
            for d in 0..e.lab.devices.len() {
                if e.lab.devices[d].kind != Kind::Host {
                    e.lab.change_vendor(d, to);
                }
            }
            e.lab.give_addresses();
        }
        for d in e.lab.devices.iter_mut().filter(|d| d.kind != Kind::Host) {
            d.startup = Some(crate::dialect::config(d, true));
        }
        e.lab.exam = id.into();
        *self = e;
        self.exam()
    }

    /// The tasks of the open lab, and which of them are done.
    pub fn exam(&self) -> Result<Value, String> {
        if self.lab.exam.is_empty() {
            return Ok(Value::Null);
        }
        let x = find(&self.lab.exam)?;
        let state = self.state();
        let mut copy = self.lab.copy();
        for d in &mut copy.devices {
            d.arp.clear();
            d.macs.clear();
        }
        let tasks: Vec<Value> = x["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let t = self.own_ports(t);
                let good = copy.done(&t, &state);
                json!({"key": t["key"], "args": t["args"], "text": say(&t), "done": good})
            })
            .collect();
        let n = tasks.iter().filter(|t| t["done"] == true).count();
        Ok(json!({"id": x["id"], "level": x["level"], "about": title(&self.lab.exam), "topics": x["topics"], "tasks": tasks, "good": n, "finished": n == tasks.len()}))
    }

    /// Numbers of ports become the names they have at this vendor.
    fn own_ports(&self, t: &Value) -> Value {
        let mut t = t.clone();
        if let (Some(k), Ok(d)) = (t["args"]["port"].as_u64(), self.lab.find(t["args"]["a"].as_str().unwrap_or(""))) {
            let d = &self.lab.devices[d];
            let name = d.kind.port_name(d.vendor, k as usize - 1);
            // Juniper, Nokia and others have addresses at a unit behind the port.
            let at = d.ifaces.iter().find(|f| f.name == name && !f.ips.is_empty()).or(d.ifaces.iter().find(|f| f.name.starts_with(&format!("{name}.")) && !f.ips.is_empty()));
            t["args"]["port"] = json!(at.map(|f| f.name.clone()).unwrap_or(name));
        }
        t
    }

    /// What to type for a task, device by device, for the devices as they are now.
    pub fn exam_answer(&self, k: usize) -> Result<Value, String> {
        let x = find(&self.lab.exam)?;
        let t = x["tasks"].get(k).ok_or("there is no such task")?;
        let mut out = vec![];
        for (name, lines) in t["solve"].as_object().into_iter().flatten() {
            let d = self.lab.find(name)?;
            let dev = &self.lab.devices[d];
            let lines: Vec<String> = lines.as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
            if dev.kind == Kind::Host {
                out.push(json!({"device": name, "commands": lines, "notes": []}));
                continue;
            }
            // Wishes name the ports of the device itself.
            let own = |l: &String| {
                let mut t = l.clone();
                for k in (1..=dev.ports).rev() {
                    t = t.replace(&format!("%{k}"), &dev.kind.port_name(dev.vendor, k - 1));
                }
                t
            };
            let lines: Vec<String> = lines.iter().map(own).collect();
            let w = self.lab.wish(d, &lines)?;
            out.push(json!({"device": name, "commands": w.commands, "notes": w.notes}));
        }
        Ok(json!(out))
    }
}
