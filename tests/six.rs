//! IPv6: addresses, neighbours, routes and OSPFv3 on every vendor.
use netzy::Engine;
use serde_json::{json, Value};

const ALL: [&str; 8] = ["cisco", "huawei", "arista", "aruba", "comware", "juniper", "mikrotik", "nokia"];

fn ok(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

fn wish(e: &mut Engine, d: &str, text: &str) -> Vec<String> {
    let w = ok(e, json!({"op": "wish", "device": d, "text": text}));
    assert_eq!(w["refused"], json!([]), "{d}: {w}");
    let c: Vec<String> = w["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    for l in &c {
        let r = ok(e, json!({"op": "exec", "device": d, "command": l}));
        assert!(r["error"].is_null(), "{d}: {l}: {r}\n{c:#?}");
    }
    let v = e.lab.devices[e.lab.find(d).unwrap()].vendor.name();
    let _ = e.call(&json!({"op": "exec", "device": d, "command": if v == "nokia" { "enter running" } else { "end" }}));
    c
}

fn got(e: &mut Engine, a: &str, b: &str) -> u64 {
    ok(e, json!({"op": "ping", "from": a, "to": b, "count": 3, "six": true}))["received"].as_u64().unwrap()
}

/// PC1 - R1 - R2 - PC2, with IPv4 as well so that OSPFv3 has names for its routers.
fn two(v: &str) -> Engine {
    let mut e = Engine::new("six");
    for (n, k) in [("R1", "router"), ("R2", "router"), ("PC1", "host"), ("PC2", "host")] {
        ok(&mut e, json!({"op": "add", "kind": k, "name": n, "vendor": if k == "router" { v } else { "cisco" }}));
    }
    for (a, b) in [("PC1", "R1"), ("PC2", "R2"), ("R1", "R2")] {
        ok(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    e
}

fn ports(e: &Engine, d: &str) -> (String, String) {
    let x = &e.lab.devices[e.lab.find(d).unwrap()];
    (x.ifaces[0].name.clone(), x.ifaces[1].name.clone())
}

#[test]
fn static_routes_on_every_vendor() {
    for v in ALL {
        let mut e = two(v);
        for (d, n, o) in [("R1", 1, 2), ("R2", 2, 1)] {
            let (lan, wan) = ports(&e, d);
            wish(&mut e, d, &format!("ipv6 unicast-routing\ninterface {lan}\nno shutdown\nipv6 address 2001:db8:{n}::1/64\nno ipv6 nd ra suppress\ninterface {wan}\nno shutdown\nipv6 address 2001:db8:12::{n}/64\nexit\nipv6 route 2001:db8:{o}::/64 2001:db8:12::{o}"));
        }
        assert_eq!(got(&mut e, "PC1", "PC2"), 3, "{v}: {}", ok(&mut e, json!({"op": "config", "device": "R1"})).as_str().unwrap());
        assert_eq!(got(&mut e, "R1", "PC2"), 3, "{v}");
        let t = ok(&mut e, json!({"op": "traceroute", "from": "PC1", "to": "PC2", "six": true}));
        assert_eq!((t["reached"].clone(), t["hops"].as_array().unwrap().len()), (json!(true), 3), "{v}: {t}");
        // Saved and opened again it is the same.
        let saved = ok(&mut e, json!({"op": "dump"}));
        assert_eq!(saved["netzy"], 10);
        let mut again = Engine::load(&saved).unwrap();
        assert!(again.1.is_empty(), "{v}: {:?}", again.1);
        assert_eq!(ok(&mut again.0, json!({"op": "dump"})), saved, "{v}");
        assert_eq!(got(&mut again.0, "PC1", "PC2"), 3, "{v}");
        // Taken back it is gone.
        let (lan, wan) = ports(&e, "R1");
        wish(&mut e, "R1", &format!("no ipv6 route 2001:db8:2::/64 2001:db8:12::2\ninterface {lan}\nno ipv6 address 2001:db8:1::1/64\ninterface {wan}\nno ipv6 address 2001:db8:12::1/64"));
        let c = ok(&mut e, json!({"op": "config", "device": "R1"}));
        assert!(!c.as_str().unwrap().contains("2001:"), "{v}: {c}");
        assert_eq!(ok(&mut e, json!({"op": "state", "device": "PC1"}))["interfaces"][0]["six"]["made"], json!([]), "{v}");
    }
}

#[test]
fn from_one_vendor_to_the_next() {
    let mut e = two("cisco");
    for (d, n, o) in [("R1", 1, 2), ("R2", 2, 1)] {
        let (lan, wan) = ports(&e, d);
        wish(&mut e, d, &format!("ipv6 unicast-routing\ninterface {lan}\nno shutdown\nipv6 address 2001:db8:{n}::1/64\ninterface {wan}\nno shutdown\nipv6 address 2001:db8:12::{n}/64\nexit\nipv6 route 2001:db8:{o}::/64 2001:db8:12::{o}\nipv6 route 2001:db8:dead::/48 Null0"));
    }
    for v in ["huawei", "juniper", "aruba", "nokia", "comware", "mikrotik", "arista", "cisco"] {
        for d in ["R1", "R2"] {
            ok(&mut e, json!({"op": "vendor", "device": d, "to": v}));
        }
        assert_eq!(got(&mut e, "PC1", "PC2"), 3, "{v}: {}", ok(&mut e, json!({"op": "config", "device": "R1"})).as_str().unwrap());
    }
    let c = ok(&mut e, json!({"op": "config", "device": "R1"}));
    assert!(c.as_str().unwrap().contains("ipv6 route 2001:db8:dead::/48 Null0"), "{c}");
}

#[test]
fn ospf3_finds_the_way_and_another_one() {
    for v in ["cisco", "huawei", "arista", "aruba", "comware", "juniper"] {
        let mut e = two(v);
        ok(&mut e, json!({"op": "add", "kind": "router", "name": "R3", "vendor": v}));
        for (a, b) in [("R1", "R3"), ("R3", "R2")] {
            ok(&mut e, json!({"op": "link", "a": a, "b": b}));
        }
        for (d, n) in [("R1", 1u8), ("R2", 2), ("R3", 3)] {
            let names: Vec<String> = e.lab.devices[e.lab.find(d).unwrap()].ifaces.iter().take(3).map(|f| f.name.clone()).collect();
            let own = |k: usize| match (n, k) { (1, 0) => "2001:db8:1::1", (2, 0) => "2001:db8:2::1", (1, 1) => "2001:db8:12::1", (2, 1) => "2001:db8:12::2", (1, 2) => "2001:db8:13::1", (2, 2) => "2001:db8:23::2", (3, 0) => "2001:db8:13::3", (3, 1) => "2001:db8:23::3", _ => "" };
            let mut t = format!("ipv6 unicast-routing\nipv6 router ospf 1\nrouter-id {n}.{n}.{n}.{n}\nexit\n");
            for (k, p) in names.iter().enumerate().filter(|x| !own(x.0).is_empty()) {
                t += &format!("interface {p}\nno shutdown\nipv6 address {}/64\nno ipv6 nd ra suppress\nipv6 ospf 1 area 0\n", own(k));
            }
            wish(&mut e, d, &t);
        }
        assert_eq!(got(&mut e, "PC1", "PC2"), 3, "{v}: {}", ok(&mut e, json!({"op": "config", "device": "R1"})).as_str().unwrap());
        let near = &ok(&mut e, json!({"op": "state", "device": "R1"}))["six"]["ospf"]["neighbors"];
        assert_eq!(near.as_array().unwrap().len(), 2, "{v}: {near}");
        // The direct cable is pulled: the way goes over R3.
        let w = ports(&e, "R1").1;
        ok(&mut e, json!({"op": "unlink", "a": format!("R1:{w}")}));
        let t = ok(&mut e, json!({"op": "traceroute", "from": "PC1", "to": "PC2", "six": true}));
        assert_eq!((t["reached"].clone(), t["hops"].as_array().unwrap().len()), (json!(true), 4), "{v}: {t}");
    }
}

#[test]
fn areas_meet_in_the_backbone_only() {
    // R1 (area 1) - R2 (area 0) ... R3 behind area 2: over the backbone. Without it there is no way.
    let mut e = Engine::new("areas");
    for n in 1..=4 {
        ok(&mut e, json!({"op": "add", "kind": "router", "name": format!("R{n}")}));
    }
    let areas = |mid: u32| [(1, 2, 1u32), (2, 3, mid), (3, 4, 2)];
    for (a, b, _) in areas(0) {
        ok(&mut e, json!({"op": "link", "a": format!("R{a}:g0/1"), "b": format!("R{b}:g0/0")}));
    }
    for mid in [0, 5] {
        for (a, b, area) in areas(mid) {
            for (d, p) in [(a, "g0/1"), (b, "g0/0")] {
                wish(&mut e, &format!("R{d}"), &format!("ipv6 unicast-routing\nipv6 router ospf 1\nrouter-id {d}.{d}.{d}.{d}\ninterface {p}\nno shutdown\nipv6 address 2001:db8:{a}{b}::{d}/64\nipv6 ospf 1 area {area}"));
            }
        }
        let r = e.lab.find("R1").unwrap();
        let far = e.lab.table6(r).into_iter().find(|r| r.net.to_string() == "2001:db8:34::/64");
        assert_eq!(far.map(|r| r.code), (mid == 0).then_some("OI"));
    }
}

#[test]
fn mistakes_are_named() {
    let mut e = two("cisco");
    // Addresses, but the router was not told to pass IPv6 on.
    wish(&mut e, "R1", "interface g0/0\nno shutdown\nipv6 address 2001:db8:1::1/64");
    let keys = |e: &mut Engine| ok(e, json!({"op": "check"})).as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert!(keys(&mut e).contains(&"six_off".into()));
    wish(&mut e, "R1", "ipv6 unicast-routing\ninterface g0/0\nipv6 nd ra suppress");
    assert!(keys(&mut e).contains(&"six_silent".into()));
    wish(&mut e, "R1", "interface g0/0\nno ipv6 nd ra suppress\nno ipv6 address 2001:db8:1::1/64\nipv6 address 2001:db8:1::1/80");
    assert!(keys(&mut e).contains(&"six_length".into()));
    for (d, line) in [("R1", "ipv6 route 2001:db8:5::/64 fe80::1"), ("R1", "ipv6 route 2001:db8:5::1/64 2001:db8:1::2")] {
        let r = ok(&mut e, json!({"op": "exec", "device": d, "command": ["enable", "conf t", line]}));
        assert_eq!(r[2]["error"], "rejected", "{line}");
    }
    let r = ok(&mut e, json!({"op": "exec", "device": "R1", "session": "x", "command": ["enable", "conf t", "int g0/1", "ipv6 address 2001:db8:1::9/64"]}));
    assert!(r[3]["output"].as_str().unwrap().contains("overlaps"), "{r}");
}

#[test]
fn nobody_there_and_no_way() {
    let mut e = two("cisco");
    wish(&mut e, "R1", "ipv6 unicast-routing\ninterface g0/0\nno shutdown\nipv6 address 2001:db8:1::1/64");
    let r = ok(&mut e, json!({"op": "ping", "from": "PC1", "to": "2001:db8:1::99", "count": 1}));
    assert_eq!(r["probes"][0]["result"], "unreachable", "{r}");
    let r = ok(&mut e, json!({"op": "ping", "from": "PC1", "to": "2001:db8:77::1", "count": 1, "trace": true}));
    assert_eq!((r["probes"][0]["result"].clone(), r["probes"][0]["from"].clone()), (json!("unreachable"), json!("2001:db8:1::1")), "{r}");
    // By hand on a computer, and off.
    for (c, n) in [("ip6 2001:db8:1::5/64 2001:db8:1::1", "2001:db8:1::5"), ("ip6 auto", "2001:db8:1:0:")] {
        ok(&mut e, json!({"op": "exec", "device": "PC1", "command": c}));
        assert!(ok(&mut e, json!({"op": "exec", "device": "PC1", "command": "ipconfig"}))["output"].as_str().unwrap().contains(n));
        assert_eq!(got(&mut e, "PC1", "R1"), 3);
    }
    ok(&mut e, json!({"op": "exec", "device": "PC1", "command": "no ip6"}));
    assert!(e.call(&json!({"op": "ping", "from": "R1", "to": "PC1", "six": true}))["ok"] == false);
}

/// Who reaches whom, with IPv4 or IPv6.
fn reach(e: &mut Engine, six: bool) -> Vec<(String, String)> {
    let hosts: Vec<(String, bool)> = e.state()["devices"].as_array().unwrap().iter().filter(|d| d["kind"] == "host").map(|d| (d["name"].as_str().unwrap().to_string(), d["interfaces"][0]["addresses"][0].is_string())).collect();
    let mut out = vec![];
    for (a, _) in &hosts {
        for (b, _) in hosts.iter().filter(|x| x.0 != *a) {
            let r = e.call(&json!({"op": "ping", "from": a, "to": b, "count": 3, "six": six}));
            if r["result"]["received"].as_u64().unwrap_or(0) > 0 {
                out.push((a.clone(), b.clone()));
            }
        }
    }
    out
}

#[test]
fn ipv6_beside_ipv4_everywhere() {
    for (t, _, _) in netzy::TEMPLATES {
        for v in ["own", "huawei", "juniper", "nokia", "mikrotik", "aruba"] {
            let mut e = Engine::template(t).unwrap();
            let routers: Vec<String> = e.state()["devices"].as_array().unwrap().iter().filter(|d| d["kind"] == "router" || d["kind"] == "l3switch").map(|d| d["name"].as_str().unwrap().to_string()).collect();
            if routers.is_empty() || *t == "eight-vendors" && v != "own" {
                continue;
            }
            if v != "own" {
                for r in &routers {
                    ok(&mut e, json!({"op": "vendor", "device": r, "to": v}));
                }
            }
            let look = ok(&mut e, json!({"op": "six", "try": true}));
            let before = e.dump();
            let r = ok(&mut e, json!({"op": "six"}));
            assert_eq!(look, r, "{t} {v}: what is shown is what is typed");
            assert!(before != e.dump() || *t == "ipv6", "{t} {v}");
            let (four, new) = (reach(&mut e, false), reach(&mut e, true));
            for p in &four {
                // Behind rules and NAT nothing is opened by itself.
                assert!(new.contains(p) || r["notes"].to_string().contains("closed"), "{t} {v}: {p:?} with IPv4 only: {r:#}");
            }
            // A second time there is nothing left to do.
            let again = ok(&mut e, json!({"op": "six"}));
            assert_eq!(again["devices"], json!([]), "{t} {v}");
            let saved = e.dump();
            let read = Engine::load(&saved).unwrap().0.dump();
            for (a, b) in saved["devices"].as_array().unwrap().iter().zip(read["devices"].as_array().unwrap()) {
                assert_eq!(a["config"], b["config"], "{t} {v} {}", a["name"]);
            }
            assert_eq!(read, saved, "{t} {v}");
        }
    }
}

#[test]
fn a_planned_network_with_ipv6() {
    for v in ["cisco", "huawei", "juniper", "mikrotik", "mixed"] {
        let mut e = Engine::default();
        ok(&mut e, json!({"op": "plan", "answers": {"groups": [{"name": "Sales", "people": 9}, {"name": "Office", "people": 20}], "branches": [{"name": "Izmir", "people": 5}], "guests": true, "sturdy": true, "six": true, "vendor": v}}));
        assert_eq!(ok(&mut e, json!({"op": "check"})), json!([]), "{v}");
        assert!(ok(&mut e, json!({"op": "goals"})).as_array().unwrap().iter().all(|g| g["good"] == true), "{v}");
        let (four, new) = (reach(&mut e, false), reach(&mut e, true));
        assert!(new.len() > 1 && new.iter().all(|p| four.contains(p)), "{v}: IPv6 opens nothing that was closed: {new:?} {four:?}");
        // What everybody may reach inside is reached the new way too.
        assert!(new.iter().any(|p| p.0.to_uppercase().contains("SALES") && p.1.to_uppercase().contains("IZMIR")), "{v}: {new:?}");
    }
}
