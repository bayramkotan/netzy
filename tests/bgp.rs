//! BGP and shared gateways (VRRP, HSRP), in four languages.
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
fn out(e: &mut Engine, d: &str, c: &str) -> String {
    let r = ask(e, json!({"op": "exec", "device": d, "session": "t", "command": c}));
    assert_eq!(r["error"], Value::Null, "{d} {c}: {r}");
    r["output"].as_str().unwrap().to_string()
}
fn device(e: &mut Engine, d: &str) -> Value {
    let s = ask(e, json!({"op": "state"}));
    s["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap().clone()
}
fn reaches(e: &mut Engine, a: &str, b: &str) -> bool {
    ask(e, json!({"op": "ping", "from": a, "to": b, "count": 5}));
    ask(e, json!({"op": "ping", "from": a, "to": b, "count": 2}))["received"] == 2
}

/// Three AS in a line, the middle one of any vendor, and a second way from A to C.
fn line(vendor: &str) -> Engine {
    let mut e = Engine::new("t");
    for (n, v) in [("A", "cisco"), ("B", vendor), ("C", "cisco")] {
        ask(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v, "ports": 4}));
    }
    for n in ["PA", "PC"] {
        ask(&mut e, json!({"op": "add", "kind": "host", "name": n}));
    }
    for (a, b) in [("A", "B"), ("B", "C"), ("PA", "A"), ("PC", "C")] {
        ask(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    say(&mut e, "A", "interface g0/0\n ip address 10.0.12.1 255.255.255.0\n no shutdown\ninterface g0/1\n ip address 172.16.1.1 255.255.255.0\n no shutdown\nrouter bgp 65001\n neighbor 10.0.12.2 remote-as 65002\n network 172.16.1.0 mask 255.255.255.0\n");
    say(&mut e, "C", "interface g0/0\n ip address 10.0.23.3 255.255.255.0\n no shutdown\ninterface g0/1\n ip address 172.16.3.1 255.255.255.0\n no shutdown\nrouter bgp 65003\n neighbor 10.0.23.2 remote-as 65002\n network 172.16.3.0 mask 255.255.255.0\n");
    if vendor == "arista" {
        say(&mut e, "B", "interface Ethernet1\n ip address 10.0.12.2/24\ninterface Ethernet2\n ip address 10.0.23.2/24\nrouter bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n neighbor 10.0.23.3 remote-as 65003\n neighbor 10.0.23.3 description to the south\n neighbor 10.0.23.3 weight 30\n network 10.0.23.0/24\n");
    } else {
        let w = ask(&mut e, json!({"op": "wish", "device": "B", "text": "interface GigabitEthernet0/0\nip address 10.0.12.2 255.255.255.0\nno shutdown\nexit\ninterface GigabitEthernet0/1\nip address 10.0.23.2 255.255.255.0\nno shutdown\nexit\nrouter bgp 65002\nneighbor 10.0.12.1 remote-as 65001\nneighbor 10.0.23.3 remote-as 65003\nneighbor 10.0.23.3 description to the south\nneighbor 10.0.23.3 weight 30\nnetwork 10.0.23.0 mask 255.255.255.0"}));
        assert_eq!(w["refused"], json!([]), "{vendor}");
        for c in w["commands"].as_array().unwrap() {
            out(&mut e, "B", c.as_str().unwrap());
        }
    }
    for (h, a, g) in [("PA", "172.16.1.10/24", "172.16.1.1"), ("PC", "172.16.3.10/24", "172.16.3.1")] {
        out(&mut e, h, &format!("ip {a} {g}"));
    }
    e
}

#[test]
fn networks_of_different_owners_find_each_other() {
    for v in ["arista", "huawei", "comware"] {
        let mut e = line(v);
        let b = device(&mut e, "B")["bgp"].clone();
        assert!(b["peers"].as_array().unwrap().iter().all(|p| p["up"] == true), "{v} {b:#}");
        assert!(reaches(&mut e, "PA", "PC"), "{v}");
        let t = out(&mut e, "A", "show ip bgp");
        assert!(t.contains("172.16.3.0/24") && t.contains("65002 65003 i"), "{t}");
        let t = out(&mut e, "A", "show ip route");
        assert!(t.contains("B        172.16.3.0 [20/0] via 10.0.12.2") || t.contains("172.16.3.0/24 [20/0] via 10.0.12.2"), "{t}");
        let (sum, table, route) = if v == "arista" { ("show ip bgp summary", "show ip bgp", "show ip route bgp") } else { ("display bgp peer", "display bgp routing-table", "display ip routing-table protocol bgp") };
        assert!(out(&mut e, "B", sum).contains("65003"), "{v}");
        assert!(out(&mut e, "B", table).contains("172.16.1.0"), "{v}");
        assert!(out(&mut e, "B", route).contains("172.16.3.0"), "{v}");
        // The text of the configuration leads to the same place, here and at any other of the four.
        let kept = ask(&mut e, json!({"op": "dump"}));
        let (mut f, bad) = Engine::load(&kept).unwrap();
        assert!(bad.is_empty(), "{bad:?}");
        assert!(reaches(&mut f, "PA", "PC"), "{v} loaded");
        for to in ["cisco", "huawei", "arista", "comware", v] {
            ask(&mut f, json!({"op": "vendor", "device": "B", "to": to}));
            assert!(device(&mut f, "A")["routes"].to_string().contains("10.0.23.0/24"), "{v} to {to}");
            assert!(reaches(&mut f, "PA", "PC"), "{v} to {to}\n{}", ask(&mut f, json!({"op": "config", "device": "B", "compact": true})));
        }
        // Without the middle nobody knows the way.
        ask(&mut e, json!({"op": "power", "device": "B", "on": false}));
        assert!(!out(&mut e, "A", "show ip route").contains("172.16.3.0"), "{v}");
    }
}

#[test]
fn the_shorter_way_wins_and_weight_turns_it() {
    let mut e = line("huawei");
    // Straight from A to C.
    ask(&mut e, json!({"op": "link", "a": "A:g0/2", "b": "C:g0/2"}));
    say(&mut e, "A", "interface g0/2\n ip address 10.0.13.1 255.255.255.0\n no shutdown\nrouter bgp 65001\n neighbor 10.0.13.3 remote-as 65003\n");
    say(&mut e, "C", "interface g0/2\n ip address 10.0.13.3 255.255.255.0\n no shutdown\nrouter bgp 65003\n neighbor 10.0.13.1 remote-as 65001\n");
    let via = |e: &mut Engine| device(e, "A")["routes"].as_array().unwrap().iter().find(|r| r["network"] == "172.16.3.0/24").unwrap()["via"].clone();
    assert_eq!(via(&mut e), "10.0.13.3");
    say(&mut e, "A", "router bgp 65001\n neighbor 10.0.12.2 weight 200\n");
    assert_eq!(via(&mut e), "10.0.12.2");
    say(&mut e, "A", "router bgp 65001\n no neighbor 10.0.12.2 weight\n");
    ask(&mut e, json!({"op": "unlink", "a": "A:GigabitEthernet0/2"}));
    assert_eq!(via(&mut e), "10.0.12.2");
    assert!(reaches(&mut e, "PA", "PC"));
}

#[test]
fn inside_one_as() {
    // E is the edge, I inside; both talk between loopbacks that OSPF knows.
    let mut e = Engine::new("t");
    for n in ["X", "E", "M", "I"] {
        ask(&mut e, json!({"op": "add", "kind": "router", "name": n}));
    }
    for (a, b) in [("X", "E"), ("E", "M"), ("M", "I")] {
        ask(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    say(&mut e, "X", "interface g0/0\n ip address 10.9.0.1 255.255.255.252\n no shutdown\ninterface loopback0\n ip address 8.8.8.8 255.255.255.255\nrouter bgp 100\n neighbor 10.9.0.2 remote-as 65000\n neighbor 10.9.0.2 default-originate\n network 8.8.8.8 mask 255.255.255.255\n");
    say(&mut e, "E", "interface g0/0\n ip address 10.9.0.2 255.255.255.252\n no shutdown\ninterface g0/1\n ip address 10.0.1.1 255.255.255.0\n no shutdown\n ip ospf 1 area 0\ninterface loopback0\n ip address 1.1.1.1 255.255.255.255\n ip ospf 1 area 0\nrouter bgp 65000\n neighbor 10.9.0.1 remote-as 100\n neighbor 3.3.3.3 remote-as 65000\n neighbor 3.3.3.3 update-source loopback0\n");
    say(&mut e, "M", "interface g0/0\n ip address 10.0.1.2 255.255.255.0\n no shutdown\n ip ospf 1 area 0\ninterface g0/1\n ip address 10.0.2.2 255.255.255.0\n no shutdown\n ip ospf 1 area 0\n");
    say(&mut e, "I", "interface g0/0\n ip address 10.0.2.3 255.255.255.0\n no shutdown\n ip ospf 1 area 0\ninterface loopback0\n ip address 3.3.3.3 255.255.255.255\n ip ospf 1 area 0\nrouter bgp 65000\n neighbor 1.1.1.1 remote-as 65000\n");
    // The other side speaks from the wrong address.
    let p = |e: &mut Engine, d: &str| device(e, d)["bgp"]["peers"].as_array().unwrap().iter().find(|p| p["as"] == 65000).unwrap().clone();
    assert!(p(&mut e, "I")["problem"].as_str().unwrap().contains("has no neighbour 10.0.2.3"), "{}", p(&mut e, "I"));
    assert!(p(&mut e, "E")["problem"].as_str().unwrap().contains("update-source"), "{}", p(&mut e, "E"));
    say(&mut e, "I", "router bgp 65000\n neighbor 1.1.1.1 update-source loopback0\n");
    assert_eq!(p(&mut e, "I")["up"], true);
    // The next hop outside is unknown inside until the edge says: to me.
    let has = |e: &mut Engine| device(e, "I")["routes"].as_array().unwrap().iter().any(|r| r["network"] == "8.8.8.8/32");
    assert!(!has(&mut e));
    say(&mut e, "E", "router bgp 65000\n neighbor 3.3.3.3 next-hop-self\n");
    assert!(has(&mut e));
    let t = out(&mut e, "I", "show ip bgp");
    assert!(t.contains(" *>i 8.8.8.8/32") && t.contains("0.0.0.0/0"), "{t}");
    assert!(out(&mut e, "I", "show ip route").contains("[200/0] via 1.1.1.1"));
}

#[test]
fn mistakes_are_explained() {
    let mut e = line("huawei");
    say(&mut e, "C", "router bgp 65003\n no neighbor 10.0.23.2\n neighbor 10.0.23.2 remote-as 65009\n network 9.9.9.0 mask 255.255.255.0\n");
    let t = out(&mut e, "C", "show ip bgp summary");
    assert!(t.contains("B is AS 65002, not 65009") && t.contains("9.9.9.0/24 is not announced"), "{t}");
    let c = ask(&mut e, json!({"op": "check"})).to_string();
    assert!(c.contains("bgp_problem"), "{c}");
    for (l, w) in [("neighbor 10.0.0.9 weight 3", "remote-as"), ("neighbor 172.16.3.1 remote-as 5", "local system")] {
        ask(&mut e, json!({"op": "exec", "device": "C", "session": "m", "command": ["enable", "configure terminal", "router bgp 65003"]}));
        let r = ask(&mut e, json!({"op": "exec", "device": "C", "session": "m", "command": l}));
        assert!(r["output"].as_str().unwrap().contains(w), "{r}");
    }
}

/// Two routers of any vendors in front of one network, a third behind them.
#[test]
fn one_gateway_stands_in_for_the_other() {
    for (one, two) in [("cisco", "cisco"), ("huawei", "comware"), ("arista", "huawei"), ("comware", "cisco")] {
        let mut e = Engine::template("two-gateways").unwrap();
        for (d, v) in [("R1", one), ("R2", two)] {
            if v != "cisco" {
                ask(&mut e, json!({"op": "vendor", "device": d, "to": v}));
            }
        }
        assert!(!ask(&mut e, json!({"op": "check"})).to_string().contains("gateway_alone"));
        let gate = |e: &mut Engine, d: &str| device(e, d)["interfaces"].as_array().unwrap().iter().find_map(|i| i["gates"].as_array().map(|g| g[0].clone())).unwrap();
        assert_eq!((gate(&mut e, "R1")["active"].clone(), gate(&mut e, "R2")["active"].clone()), (json!(true), json!(false)), "{one} {two}");
        assert_eq!(gate(&mut e, "R1")["next"], "R2");
        assert!(reaches(&mut e, "PC1", "SRV1"), "{one} {two}");
        assert!(reaches(&mut e, "PC1", "192.168.1.254"));
        ask(&mut e, json!({"op": "power", "device": "R1", "on": false}));
        assert_eq!(gate(&mut e, "R2")["active"], true);
        let r = ask(&mut e, json!({"op": "ping", "from": "PC1", "to": "SRV1", "count": 5, "trace": true}));
        assert!(r["received"].as_u64().unwrap() >= 3, "{one} {two} {r}");
        assert!(r.to_string().contains("takes over the gateway 192.168.1.254"), "{one} {two}");
        ask(&mut e, json!({"op": "power", "device": "R1", "on": true}));
        assert_eq!(gate(&mut e, "R1")["active"], true);
        assert!(reaches(&mut e, "PC2", "SRV1"));
        let kept = ask(&mut e, json!({"op": "dump"}));
        let (mut f, bad) = Engine::load(&kept).unwrap();
        assert!(bad.is_empty() && reaches(&mut f, "PC1", "SRV1"), "{one} {two} {bad:?}");
        let c = |v: &str| if v == "cisco" { "show vrrp brief" } else if v == "arista" { "show vrrp" } else { "display vrrp brief" };
        assert!(out(&mut e, "R1", c(one)).contains("Master"), "{one}");
        assert!(out(&mut e, "R2", c(two)).contains("Backup"), "{two}");
    }
}

#[test]
fn hsrp_and_layer_three_switches() {
    let mut e = Engine::new("t");
    for (n, k) in [("D1", "l3switch"), ("D2", "l3switch"), ("S", "switch"), ("PC", "host")] {
        ask(&mut e, json!({"op": "add", "kind": k, "name": n}));
    }
    for (a, b) in [("D1", "S"), ("D2", "S"), ("PC", "S")] {
        ask(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    for (d, n, p) in [("D1", 2, 110), ("D2", 3, 100)] {
        say(&mut e, d, &format!("ip routing\nvlan 10\ninterface vlan 10\n ip address 10.10.10.{n} 255.255.255.0\n no shutdown\n standby 10 ip 10.10.10.1\n standby 10 priority {p}\n standby 10 preempt\ninterface g1/0/1\n switchport mode trunk\n"));
    }
    say(&mut e, "S", "vlan 10\ninterface range g0/1 - 2\n switchport mode trunk\ninterface g0/3\n switchport mode access\n switchport access vlan 10\n");
    out(&mut e, "PC", "ip 10.10.10.50/24 10.10.10.1");
    assert!(reaches(&mut e, "PC", "10.10.10.1"));
    let t = out(&mut e, "D1", "show standby brief");
    assert!(t.contains("Active") && t.contains("10.10.10.3"), "{t}");
    assert!(out(&mut e, "D2", "show standby").contains("0000.0c07.ac0a"));
    ask(&mut e, json!({"op": "power", "device": "D1", "on": false}));
    assert!(reaches(&mut e, "PC", "10.10.10.1"));
    assert!(out(&mut e, "D2", "show standby brief").contains("Active"));
    ask(&mut e, json!({"op": "power", "device": "D1", "on": true}));
    // Another address for the same group.
    say(&mut e, "D2", "interface vlan 10\n standby 10 ip 10.10.10.9\n");
    assert!(out(&mut e, "D2", "show standby").contains("D1 has the address 10.10.10.1"));
    // To Huawei: VRRP, and it says so.
    let r = ask(&mut e, json!({"op": "vendor", "device": "D1", "to": "huawei"}));
    assert!(r["notes"].to_string().contains("became VRRP"), "{r}");
    assert!(ask(&mut e, json!({"op": "config", "device": "D1", "compact": true})).as_str().unwrap().contains("vrrp vrid 10 virtual-ip 10.10.10.1"));
}

/// What is watched is what is configured: numbers, the way, the networks.
#[test]
fn the_conversation_tells_the_truth() {
    let mut e = Engine::template("bgp").unwrap();
    let r = ask(&mut e, json!({"op": "talk", "protocol": "bgp", "device": "EDGE1"}));
    let said: Vec<&str> = r["events"].as_array().unwrap().iter().filter(|x| x["kind"] == "send").map(|x| x["text"].as_str().unwrap()).filter(|t| t.contains("UPDATE") || t.contains("OPEN")).collect();
    assert_eq!(said, ["OPEN: I am AS 65010", "OPEN: I am AS 64501", "UPDATE: I reach 198.51.100.0/24", "UPDATE: I reach 203.0.113.0/24"].map(|t| said.iter().copied().find(|s| s.ends_with(t)).unwrap_or(t)));
    // Everybody who can be watched, and the film that opens by itself.
    for d in ["EDGE2", "ISP1", "ISP2", "WORLD"] {
        ask(&mut e, json!({"op": "talk", "protocol": "bgp", "device": d}));
    }
    ask(&mut e, json!({"op": "talk", "protocol": "bgp"}));
    let v = ask(&mut e, json!({"op": "talk", "protocol": "vrrp"})).to_string();
    assert!(v.contains("198.51.100.1, priority 120") && v.contains("198.51.100.1, priority 100"));
}
