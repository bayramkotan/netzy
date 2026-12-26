//! The engine as a program or a user interface sees it: one JSON request in, one JSON answer out.
use crate::ios::{self, At, Session};
use crate::model::*;
use crate::net::*;
use crate::sim::*;
use crate::{host, show};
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
            Some(1) => {}
            Some(_) => return Err("this lab was written by a newer netzy".into()),
            None => return Err("this is not a netzy lab".into()),
        }
        let mut e = Engine::new(v["name"].as_str().unwrap_or("lab"));
        let mut notes = vec![];
        for x in v["devices"].as_array().unwrap_or(&vec![]) {
            let name = text(x, "name")?;
            let kind = Kind::parse(text(x, "kind")?).ok_or_else(|| format!("{name}: unknown kind {}", x["kind"]))?;
            let i = e.lab.add_device(name, kind, x["ports"].as_u64().map(|p| p as usize))?;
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
                m.insert("id".into(), json!(d.id));
                m.insert("ports".into(), json!(d.ports));
                if let Some((x, y)) = d.pos {
                    m.insert("x".into(), json!(x));
                    m.insert("y".into(), json!(y));
                }
                if !d.on {
                    m.insert("power".into(), json!(false));
                }
                m.insert("config".into(), json!(if d.kind == Kind::Host { host::host_config(d) } else { show::config(d, true) }));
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
        json!({"netzy": 1, "name": l.name, "devices": devices, "links": links})
    }

    /// Everything a user interface draws.
    pub fn state(&self) -> Value {
        let l = &self.lab;
        let devices: Vec<Value> = (0..l.devices.len()).map(|d| self.device(d)).collect();
        let links: Vec<Value> = l
            .links
            .iter()
            .map(|k| json!({"a": l.label(k.a), "b": l.label(k.b), "latency_ms": k.us as f64 / 1000.0, "up": l.up(k.a.0, k.a.1)}))
            .collect();
        json!({"name": l.name, "time_us": l.now, "devices": devices, "links": links})
    }

    fn device(&self, d: usize) -> Value {
        let l = &self.lab;
        let v = &l.devices[d];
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
                });
                if v.is_switchport(i) {
                    let trunk = l.trunking(d, i);
                    m["switchport"] = json!({"trunk": trunk, "vlan": if trunk { f.native } else { f.access }, "allowed": trunk.then(|| f.allowed.to_string())});
                }
                if let Some((t, native)) = f.tag {
                    m["dot1q"] = json!({"vlan": t, "native": native});
                }
                m
            })
            .collect();
        let routes: Vec<Value> = if v.routes_packets() || v.kind == Kind::Host {
            l.table(d).iter().map(|r| json!({"code": r.code.to_string(), "network": r.net.to_string(), "distance": r.distance, "via": r.via.map(|x| x.to_string()), "interface": r.out})).collect()
        } else {
            vec![]
        };
        json!({
            "name": v.name, "hostname": v.hostname, "kind": v.kind.name(), "power": v.on, "ports": v.ports,
            "x": v.pos.map(|p| p.0), "y": v.pos.map(|p| p.1), "gateway": v.gateway.map(|g| g.to_string()),
            "interfaces": ifaces,
            "vlans": v.vlans.iter().map(|(n, x)| json!({"id": n, "name": x})).collect::<Vec<_>>(),
            "routes": routes,
            "arp": v.arp.iter().map(|(ip, a)| json!({"address": ip.to_string(), "mac": a.mac.to_string(), "interface": v.ifaces[a.iface].name})).collect::<Vec<_>>(),
            "macs": v.macs.iter().map(|((n, m), a)| json!({"vlan": n, "mac": m.to_string(), "interface": v.ifaces[a.iface].name})).collect::<Vec<_>>(),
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
            if now == "administratively down" {
                log.push((d, format!("%LINK-5-CHANGED: Interface {name}, changed state to administratively down")));
            } else if now == "up" || old == "up" {
                log.push((d, format!("%LINK-3-UPDOWN: Interface {name}, changed state to {now}")));
            }
            if (now == "up") != (old == "up") {
                log.push((d, format!("%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {}", if now == "up" { "up" } else { "down" })));
            }
        }
        (r, log)
    }

    pub fn session(&mut self, d: usize, id: &str) -> &mut Session {
        let key = (self.lab.devices[d].name.clone(), id.to_string());
        self.sessions.entry(key).or_default()
    }

    pub fn prompt(&mut self, d: usize, id: &str) -> String {
        if self.lab.devices[d].kind == Kind::Host {
            return format!("{}> ", self.lab.devices[d].name);
        }
        let s = self.session(d, id).clone();
        ios::prompt(&self.lab.devices[d], &s)
    }

    /// One command line on one device.
    pub fn exec(&mut self, d: usize, id: &str, line: &str) -> Value {
        if !self.lab.devices[d].on {
            return json!({"output": format!("{} is switched off", self.lab.devices[d].name), "error": "rejected", "prompt": "", "closed": true, "log": []});
        }
        if self.lab.devices[d].kind == Kind::Host {
            let (r, _) = self.watch(|e| e.lab.host_exec(d, line));
            return json!({"output": r.out, "error": r.error, "prompt": self.prompt(d, id), "closed": r.closed, "log": []});
        }
        let mut s = self.session(d, id).clone();
        let inside = !matches!(s.at, At::User | At::Priv);
        let (r, log) = self.watch(|e| e.lab.ios_exec(d, &mut s, line));
        let mut log: Vec<String> = log.into_iter().filter(|l| l.0 == d).map(|l| l.1).collect();
        if inside && s.at == At::Priv {
            log.push("%SYS-5-CONFIG_I: Configured from console by console".into());
        }
        *self.session(d, id) = s;
        json!({"output": r.out, "error": r.error, "prompt": self.prompt(d, id), "closed": r.closed, "log": log})
    }

    pub fn help(&mut self, d: usize, id: &str, line: &str) -> String {
        if self.lab.devices[d].kind == Kind::Host {
            return self.lab.host_exec(d, "help").out;
        }
        let s = self.session(d, id).clone();
        self.lab.ios_help(d, &s, line)
    }

    pub fn complete(&mut self, d: usize, id: &str, line: &str) -> Option<String> {
        if self.lab.devices[d].kind == Kind::Host {
            return None;
        }
        let s = self.session(d, id).clone();
        self.lab.ios_complete(d, &s, line)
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

    pub fn load_config(&mut self, d: usize, text: &str, replace: bool) -> Vec<Value> {
        let (bad, _) = self.watch(|e| e.lab.load_config(d, text, replace));
        bad.into_iter().map(|(n, t, k, m)| json!({"line": n, "text": t, "error": k, "message": m})).collect()
    }

    pub fn events(&self, since: u64, limit: usize) -> Vec<Value> {
        self.lab.events.iter().filter(|e| e.seq > since).take(limit).map(event).collect()
    }

    /// `{"op": "ping", "from": "PC1", "to": "PC2"}` gives `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`.
    pub fn call(&mut self, q: &Value) -> Value {
        match self.answer(q) {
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
            "dump" => Ok(self.dump()),
            "state" => match q["device"].as_str() {
                Some(n) => Ok(self.device(self.lab.find(n)?)),
                None => Ok(self.state()),
            },
            "add" => {
                let kind = Kind::parse(text(q, "kind")?).ok_or("the kind is router, switch, l3switch or host")?;
                let i = self.lab.add_device(text(q, "name")?, kind, q["ports"].as_u64().map(|p| p as usize))?;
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
                let (a, b, us) = (self.lab.endpoint(text(q, "a")?)?, self.lab.endpoint(text(q, "b")?)?, delay(q)?);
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
            "commands" => Ok(json!(commands(Kind::parse(text(q, "kind")?).ok_or("the kind is router, switch, l3switch or host")?))),
            "config" => {
                let d = &self.lab.devices[dev(self)?];
                let lines = if d.kind == Kind::Host { host::host_config(d) } else { show::config(d, q["compact"].as_bool().unwrap_or(false)) };
                Ok(json!(lines.join("\n")))
            }
            "configure" => {
                let d = dev(self)?;
                Ok(json!({"problems": self.load_config(d, text(q, "text")?, q["replace"].as_bool().unwrap_or(false))}))
            }
            "ping" | "traceroute" => {
                let d = self.lab.find(text(q, "from")?)?;
                let dst = self.target(text(q, "to")?)?;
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
                    let hops = self.lab.traceroute(d, ProbeSpec { udp: !host, ..spec }, 3, 30);
                    let end = hops.last().is_some_and(|h| h.iter().any(|p| p.from == Some(dst)));
                    json!({"to": dst.to_string(), "reached": end, "hops": hops.iter().map(|h| h.iter().map(probe).collect::<Vec<_>>()).collect::<Vec<_>>()})
                };
                out["storm"] = json!(self.lab.sim.storm);
                if q["trace"].as_bool() == Some(true) {
                    out["events"] = json!(self.events(since, KEEP_EVENTS));
                }
                Ok(out)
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
    ("version", ""), ("ops", ""), ("templates", ""),
    ("new", "name? template?"), ("load", "lab"), ("dump", ""), ("state", "device?"),
    ("add", "kind name ports? x? y?"), ("remove", "device"), ("rename", "device name"), ("move", "device x y"), ("power", "device on"),
    ("link", "a b latency_ms?"), ("unlink", "a"),
    ("exec", "device command (text or list) session?"), ("prompt", "device session?"), ("help", "device line? session?"),
    ("complete", "device line session?"), ("commands", "kind"),
    ("config", "device compact?"), ("configure", "device text replace?"),
    ("ping", "from to count? size? source? trace?"), ("traceroute", "from to size? source? trace?"),
    ("events", "since? limit?"), ("advance", "seconds"),
];

pub fn commands(kind: Kind) -> Vec<Value> {
    if kind == Kind::Host {
        return host::HOST_CMDS.iter().map(|(c, h)| json!({"mode": "host", "command": c, "about": h})).collect();
    }
    let mut out = vec![];
    for (m, name) in [('U', "user"), ('P', "privileged"), ('C', "config"), ('I', "interface"), ('V', "vlan")] {
        // What user mode offers is listed there and not again.
        out.extend(ios::available(kind, m).iter().filter(|c| m != 'P' || !c.modes.contains('U')).map(|c| json!({"mode": name, "command": c.pat})));
    }
    out
}

fn event(e: &Event) -> Value {
    let mut v = json!({"seq": e.seq, "time_us": e.at, "device": e.device, "interface": e.iface, "kind": e.kind, "text": e.text});
    if let Some(f) = &e.frame {
        let (a, b) = f.ends();
        v["frame"] = json!({"protocol": f.proto(), "from": a.to_string(), "to": b.to_string(), "source_mac": f.src.to_string(),
            "destination_mac": f.dst.to_string(), "vlan": f.vlan, "bytes": f.size(), "info": f.info()});
    }
    v
}
