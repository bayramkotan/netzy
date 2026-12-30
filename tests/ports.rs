//! Ports in access lists, doors opened in a translation, and cables bundled into one.
use netzy::Engine;
use serde_json::{json, Value};

fn ask(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}
fn say(e: &mut Engine, d: &str, text: &str) {
    let r = ask(e, json!({"op": "configure", "device": d, "text": text}));
    assert_eq!(r["problems"], json!([]), "{d}");
}
fn config(e: &mut Engine, d: &str) -> String {
    ask(e, json!({"op": "config", "device": d, "compact": true})).as_str().unwrap().to_string()
}
/// Does a conversation of this program come to its end?
fn talks(e: &mut Engine, p: &str, a: &str, b: &str) -> bool {
    ask(e, json!({"op": "talk", "protocol": p, "device": a, "to": b}));
    ask(e, json!({"op": "talk", "protocol": p, "device": a, "to": b}))["good"] == true
}
const ALL: [&str; 8] = ["cisco", "arista", "aruba", "huawei", "comware", "juniper", "nokia", "mikrotik"];

#[test]
fn a_door_for_one_program() {
    for v in ALL {
        let mut e = Engine::new("t");
        ask(&mut e, json!({"op": "add", "kind": "router", "name": "R"}));
        for (h, k) in [("PC", "host"), ("SRV", "server")] {
            ask(&mut e, json!({"op": "add", "kind": k, "name": h}));
            ask(&mut e, json!({"op": "link", "a": "R", "b": h}));
        }
        say(&mut e, "R", "ip access-list extended DOOR\n permit tcp any host 10.0.2.10 eq www\n permit tcp any any range 8000 8010\n permit udp any gt 1023 any eq 53\n deny tcp any eq 7 any\n permit tcp any any lt 21\ninterface g0/0\n ip address 10.0.1.1 255.255.255.0\n no shutdown\n ip access-group DOOR in\ninterface g0/1\n ip address 10.0.2.1 255.255.255.0\n no shutdown\n");
        ask(&mut e, json!({"op": "exec", "device": "PC", "command": "ip 10.0.1.10/24 10.0.1.1"}));
        ask(&mut e, json!({"op": "exec", "device": "SRV", "command": "ip 10.0.2.10/24 10.0.2.1"}));
        if v != "cisco" {
            ask(&mut e, json!({"op": "vendor", "device": "R", "to": v}));
        }
        let c = config(&mut e, "R");
        assert!(talks(&mut e, "http", "PC", "10.0.2.10"), "{v}\n{c}");
        assert!(!talks(&mut e, "ssh", "PC", "10.0.2.10"), "{v}\n{c}");
        assert!(!talks(&mut e, "smtp", "PC", "10.0.2.10"), "{v}\n{c}");
        // The text says the same again, and back at Cisco nothing is lost.
        let kept = ask(&mut e, json!({"op": "dump"}));
        let (mut f, bad) = Engine::load(&kept).unwrap();
        assert!(bad.is_empty(), "{v} {bad:?}");
        assert!(talks(&mut f, "http", "PC", "10.0.2.10") && !talks(&mut f, "ssh", "PC", "10.0.2.10"), "{v}");
        ask(&mut f, json!({"op": "vendor", "device": "R", "to": "cisco"}));
        let c = config(&mut f, "R");
        for l in ["permit tcp any host 10.0.2.10 eq www", "permit tcp any any range 8000 8010", "permit udp any gt 1023 any eq domain", "deny tcp any eq 7 any", "permit tcp any any lt 21"] {
            assert!(c.contains(l), "{v}: {l}\n{c}");
        }
    }
}

/// A server behind a router: a door at another port, and an address of its own.
#[test]
fn doors_from_outside() {
    for v in ["cisco", "arista", "huawei", "comware", "mikrotik"] {
        let mut e = Engine::new("t");
        ask(&mut e, json!({"op": "add", "kind": "router", "name": "R"}));
        ask(&mut e, json!({"op": "add", "kind": "switch", "name": "S"}));
        for (h, k) in [("SRV", "server"), ("MAIL", "server"), ("OUT", "host")] {
            ask(&mut e, json!({"op": "add", "kind": k, "name": h}));
        }
        for (a, b) in [("R:g0/0", "S"), ("R:g0/1", "OUT"), ("S", "SRV"), ("S", "MAIL")] {
            ask(&mut e, json!({"op": "link", "a": a, "b": b}));
        }
        say(&mut e, "R", "interface g0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n ip nat inside\ninterface g0/1\n ip address 203.0.113.1 255.255.255.0\n no shutdown\n ip nat outside\nip access-list standard IN\n permit 10.0.0.0 0.0.0.255\nip nat inside source list IN interface g0/1 overload\nip nat inside source static tcp 10.0.0.10 80 interface g0/1 8080\nip nat inside source static 10.0.0.20 203.0.113.20\n");
        for (h, a, g) in [("SRV", "10.0.0.10/24", "10.0.0.1"), ("MAIL", "10.0.0.20/24", "10.0.0.1"), ("OUT", "203.0.113.99/24", "")] {
            ask(&mut e, json!({"op": "exec", "device": h, "command": format!("ip {a} {g}").trim()}));
        }
        if v != "cisco" {
            let r = ask(&mut e, json!({"op": "vendor", "device": "R", "to": v}));
            assert!(!r["notes"].to_string().contains("left out"), "{v} {r}");
        }
        let c = config(&mut e, "R");
        let all = |e: &mut Engine, w: &str| {
            assert!(talks(e, "http", "OUT", "203.0.113.1:8080"), "{w} {v}\n{c}");
            assert!(talks(e, "smtp", "OUT", "203.0.113.20"), "{w} {v}\n{c}");
            assert!(!talks(e, "http", "OUT", "203.0.113.1:8081"), "{w} {v}: nothing else is open");
            assert_eq!(ask(e, json!({"op": "ping", "from": "OUT", "to": "203.0.113.20", "count": 5}))["received"].as_u64().unwrap() >= 3, true, "{w} {v}");
            assert!(ask(e, json!({"op": "ping", "from": "MAIL", "to": "203.0.113.99", "count": 5}))["received"].as_u64().unwrap() >= 3, "{w} {v}");
            // Whoever has an address of its own goes out with it.
            assert!(ask(e, json!({"op": "ping", "from": "MAIL", "to": "203.0.113.99", "count": 1, "trace": true})).to_string().contains("goes out as 203.0.113.20"), "{w} {v}");
        };
        all(&mut e, "typed");
        let kept = ask(&mut e, json!({"op": "dump"}));
        let (mut f, bad) = Engine::load(&kept).unwrap();
        assert!(bad.is_empty(), "{v} {bad:?}");
        all(&mut f, "loaded");
        for to in ["huawei", "cisco", "mikrotik", "arista", "comware", v] {
            ask(&mut f, json!({"op": "vendor", "device": "R", "to": to}));
            all(&mut f, to);
        }
        if v != "mikrotik" {
            let w = ask(&mut e, json!({"op": "wish", "device": "R", "text": "no ip nat inside source static 10.0.0.20 203.0.113.20\nip nat inside source static udp 10.0.0.10 53 interface GigabitEthernet0/1 53"}));
            assert_eq!(w["refused"], json!([]), "{v}");
            for c in w["commands"].as_array().unwrap() {
                let r = ask(&mut e, json!({"op": "exec", "device": "R", "session": "w", "command": c}));
                assert_eq!(r["error"], Value::Null, "{v} {c} {r}");
            }
            assert!(talks(&mut e, "dns", "OUT", "203.0.113.1") && ask(&mut e, json!({"op": "ping", "from": "OUT", "to": "203.0.113.20"}))["received"] == 0, "{v}");
        }
    }
}

fn iface(e: &mut Engine, d: &str, kind: &str) -> Value {
    let s = ask(e, json!({"op": "state", "device": d}));
    s["interfaces"].as_array().unwrap().iter().find(|i| i["kind"] == kind).cloned().unwrap_or(Value::Null)
}

/// Two switches with three cables, as one.
#[test]
fn cables_become_one() {
    for (v, w) in [("cisco", "cisco"), ("cisco", "huawei"), ("arista", "comware"), ("comware", "cisco"), ("huawei", "arista")] {
        let mut e = Engine::new("t");
        for d in ["A", "B"] {
            ask(&mut e, json!({"op": "add", "kind": "switch", "name": d, "ports": 8}));
        }
        for h in ["P1", "P2", "Q1", "Q2"] {
            ask(&mut e, json!({"op": "add", "kind": "host", "name": h}));
        }
        for n in 1..=3 {
            ask(&mut e, json!({"op": "link", "a": format!("A:g0/{n}"), "b": format!("B:g0/{n}")}));
        }
        for (h, d, p) in [("P1", "A", 5), ("P2", "A", 6), ("Q1", "B", 5), ("Q2", "B", 6)] {
            ask(&mut e, json!({"op": "link", "a": h, "b": format!("{d}:g0/{p}")}));
        }
        for d in ["A", "B"] {
            say(&mut e, d, "vlan 10\ninterface range g0/1 - 3\n switchport mode trunk\n channel-group 1 mode active\ninterface port-channel 1\n switchport trunk allowed vlan 1,10\ninterface range g0/5 - 6\n switchport mode access\n switchport access vlan 10\n");
        }
        for (d, v) in [("A", v), ("B", w)] {
            if v != "cisco" {
                let r = ask(&mut e, json!({"op": "vendor", "device": d, "to": v}));
                assert!(!r["notes"].to_string().contains("left out"), "{r}");
            }
        }
        for (h, n) in [("P1", 1), ("P2", 2), ("Q1", 11), ("Q2", 12)] {
            ask(&mut e, json!({"op": "exec", "device": h, "command": format!("ip 10.0.0.{n}/24")}));
        }
        let c = config(&mut e, "A") + &config(&mut e, "B");
        let all = |e: &mut Engine, w: &str| {
            for p in ["P1", "P2"] {
                for q in ["Q1", "Q2"] {
                    assert_eq!(ask(e, json!({"op": "ping", "from": p, "to": q, "count": 2}))["received"], 2, "{w} {v}\n{c}");
                }
            }
        };
        all(&mut e, "bundled");
        let l = iface(&mut e, "A", "lag");
        assert!(l["bundle"]["members"].as_array().unwrap().iter().all(|m| m["works"] == true), "{v} {w} {l}");
        // No port is closed: spanning tree sees one cable.
        let s = ask(&mut e, json!({"op": "state"})).to_string();
        assert!(!s.contains("\"blocked\":[1"), "{v} {w}");
        // Different conversations take different cables.
        let mut used = std::collections::BTreeSet::new();
        for p in ["P1", "P2"] {
            for q in ["Q1", "Q2"] {
                let r = ask(&mut e, json!({"op": "ping", "from": p, "to": q, "count": 1, "trace": true}));
                for x in r["events"].as_array().unwrap().iter().filter(|x| x["device"] == "A" && x["kind"] == "send") {
                    used.insert(x["interface"].as_str().unwrap().to_string());
                }
            }
        }
        assert!(used.len() >= 4, "two hosts and at least two cables: {used:?}");
        // One cable after the other fails, the network does not.
        for n in 1..=2 {
            let l = ask(&mut e, json!({"op": "state"}))["links"][0]["a"].clone();
            ask(&mut e, json!({"op": "unlink", "a": l}));
            all(&mut e, &format!("without {n}"));
        }
        let kept = ask(&mut e, json!({"op": "dump"}));
        let (mut f, bad) = Engine::load(&kept).unwrap();
        assert!(bad.is_empty(), "{v} {bad:?}");
        all(&mut f, "loaded");
        assert_eq!(ask(&mut f, json!({"op": "dump"})), kept, "{v} {w}");
        for to in ["huawei", "comware", "arista", "cisco", v] {
            ask(&mut f, json!({"op": "vendor", "device": "A", "to": to}));
            all(&mut f, to);
        }
        // Where there are no bundles yet spanning tree has to help.
        ask(&mut f, json!({"op": "vendor", "device": "A", "to": "juniper"}));
    }
}

#[test]
fn a_bundle_that_does_not_come_up_says_why() {
    let mut e = Engine::new("t");
    for d in ["A", "B"] {
        ask(&mut e, json!({"op": "add", "kind": "l3switch", "name": d}));
    }
    for n in 1..=2 {
        ask(&mut e, json!({"op": "link", "a": format!("A:g1/0/{n}"), "b": format!("B:g1/0/{n}")}));
    }
    let two = "ip routing\ninterface range g1/0/1 - 2\n no switchport\n channel-group 5 mode ";
    let why = |e: &mut Engine, a: &str, b: &str, want: &str| {
        say(e, "A", &format!("{two}{a}\ninterface po5\n no switchport\n ip address 10.0.0.1 255.255.255.0\n"));
        say(e, "B", &if b.is_empty() { "interface range g1/0/1 - 2\n no channel-group\n".to_string() } else { format!("{two}{b}\ninterface po5\n no switchport\n ip address 10.0.0.2 255.255.255.0\n") });
        let l = iface(e, "A", "lag").to_string();
        assert!(if want.is_empty() { l.contains("\"works\":true") } else { l.contains(want) }, "{a} {b}: {l}");
        let shown = ask(e, json!({"op": "exec", "device": "A", "session": "s", "command": "show etherchannel summary"}))["output"].as_str().unwrap().to_string();
        assert!(shown.contains(if want.is_empty() { "(P)" } else { "(s)" }), "{shown}");
        assert_eq!(ask(e, json!({"op": "check"})).to_string().contains("bundle_problem"), !want.is_empty());
        let n = ask(e, json!({"op": "ping", "from": "A", "to": "10.0.0.2", "count": 5}))["received"].as_u64().unwrap();
        assert_eq!(n >= 3, want.is_empty(), "{a} {b}");
    };
    why(&mut e, "active", "", "is in no bundle");
    why(&mut e, "active", "passive", "");
    why(&mut e, "passive", "passive", "both sides wait");
    why(&mut e, "on", "active", "only one side speaks LACP");
    why(&mut e, "on", "on", "");
    // A member follows its bundle, and says so.
    let r = ask(&mut e, json!({"op": "exec", "device": "A", "session": "m", "command": "enable"}));
    assert_eq!(r["error"], Value::Null);
    for c in ["conf t", "interface g1/0/1"] {
        ask(&mut e, json!({"op": "exec", "device": "A", "session": "m", "command": c}));
    }
    let r = ask(&mut e, json!({"op": "exec", "device": "A", "session": "m", "command": "switchport"}));
    assert!(r["output"].as_str().unwrap().contains("decides for its members"), "{r}");
    // OSPF over the bundle, and a cable less.
    for d in ["A", "B"] {
        say(&mut e, d, "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n");
    }
    assert!(ask(&mut e, json!({"op": "state", "device": "A"}))["ospf"]["neighbors"].as_array().unwrap().len() == 1);
}
