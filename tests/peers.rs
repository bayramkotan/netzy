//! BGP and shared gateways of Aruba, Juniper, Nokia and MikroTik.
use netzy::Engine;
use serde_json::{json, Value};

const FOUR: [&str; 4] = ["aruba", "juniper", "nokia", "mikrotik"];

fn ask(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}
fn config(e: &mut Engine, d: &str) -> String {
    ask(e, json!({"op": "config", "device": d})).as_str().unwrap().to_string()
}
fn wish(e: &mut Engine, d: &str, text: &str) -> Vec<String> {
    let w = ask(e, json!({"op": "wish", "device": d, "text": text}));
    assert_eq!(w["refused"], json!([]), "{d}: {w}");
    let c: Vec<String> = w["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    for l in &c {
        let r = ask(e, json!({"op": "exec", "device": d, "command": l, "session": "w"}));
        assert!(r["error"].is_null(), "{d}: {l}: {r}\n{c:#?}");
    }
    c
}
fn show(e: &mut Engine, d: &str, c: &str) -> String {
    let r = ask(e, json!({"op": "exec", "device": d, "command": c, "session": "s"}));
    assert!(r["error"].is_null(), "{d} {c}: {r}");
    r["output"].as_str().unwrap().to_string()
}
fn reaches(e: &mut Engine) -> bool {
    ask(e, json!({"op": "ping", "from": "PA", "to": "PC", "count": 5}));
    ask(e, json!({"op": "ping", "from": "PA", "to": "PC", "count": 2}))["received"] == 2
}
fn saved(e: &mut Engine, v: &str) {
    let a = e.dump();
    let (b, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{v}: {notes:?}");
    assert_eq!(a, b.dump(), "{v}");
}

/// PA - A - B - C - PC, each router with a number of its own.
fn line(a: &str, b: &str, c: &str) -> Engine {
    let mut e = Engine::new("t");
    for (n, v) in [("A", a), ("B", b), ("C", c)] {
        ask(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v}));
    }
    for n in ["PA", "PC"] {
        ask(&mut e, json!({"op": "add", "kind": "host", "name": n}));
    }
    for (a, b) in [("A", "B"), ("B", "C"), ("PA", "A"), ("PC", "C")] {
        ask(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    let p = |e: &Engine, d: &str| -> [String; 2] { let x = &e.lab.devices[e.lab.find(d).unwrap()]; [x.ifaces[0].name.clone(), x.ifaces[1].name.clone()] };
    let port = |n: &str, ip: &str| format!("interface {n}\nip address {ip} 255.255.255.0\nno shutdown\nexit\n");
    let [w, l] = p(&e, "A");
    wish(&mut e, "A", &format!("{}{}router bgp 65001\nneighbor 10.0.12.2 remote-as 65002\nnetwork 172.16.1.0 mask 255.255.255.0", port(&w, "10.0.12.1"), port(&l, "172.16.1.1")));
    let [w, l] = p(&e, "B");
    wish(&mut e, "B", &format!("{}{}router bgp 65002\nbgp router-id 2.2.2.2\nneighbor 10.0.12.1 remote-as 65001\nneighbor 10.0.23.3 remote-as 65003\nneighbor 10.0.23.3 description to the south\nnetwork 10.0.23.0 mask 255.255.255.0", port(&w, "10.0.12.2"), port(&l, "10.0.23.2")));
    let [w, l] = p(&e, "C");
    wish(&mut e, "C", &format!("{}{}router bgp 65003\nneighbor 10.0.23.2 remote-as 65002\nredistribute connected", port(&w, "10.0.23.3"), port(&l, "172.16.3.1")));
    for (h, a, g) in [("PA", "172.16.1.10/24", "172.16.1.1"), ("PC", "172.16.3.10/24", "172.16.3.1")] {
        show(&mut e, h, &format!("ip {a} {g}"));
    }
    e
}

#[test]
fn bgp_between_every_vendor() {
    for v in FOUR {
        let mut e = line("cisco", v, "huawei");
        assert!(reaches(&mut e), "{v}: {}", config(&mut e, "B"));
        saved(&mut e, v);
        let c = match v {
            "aruba" => "show bgp ipv4 unicast summary",
            "juniper" => "show bgp summary",
            "nokia" => "show network-instance default protocols bgp neighbor",
            _ => "/routing bgp session print",
        };
        let t = show(&mut e, "B", c);
        assert!(t.contains("10.0.12.1") && t.contains("65003") && !t.contains("netzy:"), "{v}: {t}");
        let r = show(&mut e, "B", match v { "aruba" => "show ip route", "juniper" => "show route protocol bgp", "nokia" => "show network-instance default route-table", _ => "/ip route print" });
        assert!(r.contains("172.16.3.0/24"), "{v}: {r}");
        // Switched off, on again, and gone.
        wish(&mut e, "B", "router bgp 65002\nneighbor 10.0.23.3 shutdown");
        assert!(!reaches(&mut e), "{v}");
        wish(&mut e, "B", "router bgp 65002\nno neighbor 10.0.23.3 shutdown\nneighbor 10.0.23.3 default-originate\nneighbor 10.0.23.3 next-hop-self\nneighbor 10.0.23.3 ebgp-multihop 3");
        assert!(reaches(&mut e), "{v}: {}", config(&mut e, "B"));
        saved(&mut e, v);
        wish(&mut e, "B", "router bgp 65002\nno neighbor 10.0.23.3 default-originate\nno neighbor 10.0.23.3 ebgp-multihop\nno neighbor 10.0.12.1");
        assert!(!config(&mut e, "B").contains("10.0.12.1/") && !reaches(&mut e), "{v}");
        wish(&mut e, "B", "no router bgp 65002");
        assert!(!config(&mut e, "B").contains("65002"), "{v}: {}", config(&mut e, "B"));
    }
    let mut e = line("juniper", "mikrotik", "nokia");
    assert!(reaches(&mut e));
    let mut e = line("nokia", "aruba", "juniper");
    assert!(reaches(&mut e));
}

#[test]
fn bgp_goes_round_all_vendors() {
    let mut e = line("cisco", "cisco", "cisco");
    let old = config(&mut e, "B");
    for v in ["juniper", "aruba", "nokia", "huawei", "mikrotik", "arista", "comware", "cisco"] {
        let r = ask(&mut e, json!({"op": "vendor", "device": "B", "to": v}));
        assert!(!r["notes"].to_string().contains("BGP"), "{v}: {r}");
        assert!(reaches(&mut e), "{v}: {}", config(&mut e, "B"));
    }
    assert_eq!(config(&mut e, "B"), old);
}

#[test]
fn a_shared_gateway_on_every_vendor() {
    for (a, b) in [("aruba", "cisco"), ("juniper", "huawei"), ("nokia", "juniper"), ("mikrotik", "nokia"), ("arista", "mikrotik")] {
        let mut e = Engine::template("two-gateways").unwrap();
        for (d, v) in [("R1", a), ("R2", b)] {
            if v != "cisco" {
                ask(&mut e, json!({"op": "vendor", "device": d, "to": v}));
            }
        }
        let gate = |e: &mut Engine, d: &str| -> Value {
            let s = ask(e, json!({"op": "state", "device": d}));
            s["interfaces"].as_array().unwrap().iter().find_map(|i| i["gates"].as_array().filter(|g| !g.is_empty()).map(|g| g[0].clone())).unwrap_or(Value::Null)
        };
        assert_eq!((gate(&mut e, "R1")["active"].clone(), gate(&mut e, "R2")["active"].clone()), (json!(true), json!(false)), "{a} {b}: {}", config(&mut e, "R1"));
        let good = |e: &mut Engine| {
            ask(e, json!({"op": "ping", "from": "PC1", "to": "SRV1", "count": 6}));
            ask(e, json!({"op": "ping", "from": "PC1", "to": "SRV1", "count": 3}))["received"] == 3
        };
        assert!(good(&mut e), "{a} {b}");
        saved(&mut e, a);
        let c = match a { "aruba" => "show vrrp brief", "juniper" => "show vrrp", "mikrotik" => "/interface vrrp print", _ => "" };
        if !c.is_empty() {
            let t = show(&mut e, "R1", c);
            assert!(t.contains("aster") || t.contains("RM"), "{a}: {t}");
        }
        ask(&mut e, json!({"op": "power", "device": "R1", "on": false}));
        assert_eq!(gate(&mut e, "R2")["active"], true, "{a} {b}");
        assert!(good(&mut e), "{a} {b}: the other one takes over");
        ask(&mut e, json!({"op": "power", "device": "R1", "on": true}));
        // Another priority, and nothing shared any more.
        let i = { let s = ask(&mut e, json!({"op": "state", "device": "R2"})); s["interfaces"].as_array().unwrap().iter().find(|i| i["gates"].as_array().is_some_and(|g| !g.is_empty())).unwrap()["name"].as_str().unwrap().to_string() };
        let n = gate(&mut e, "R2")["group"].as_u64().unwrap();
let more = format!("interface {i}\nvrrp {n} {} 200", if b == "arista" { "priority-level" } else { "priority" });
        wish(&mut e, "R2", &more);
        assert_eq!(gate(&mut e, "R2")["active"], true, "{b}: the higher number wins");
        saved(&mut e, b);
    }
}
