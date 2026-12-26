use netzy::{Engine, TEMPLATES};
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q} -> {r}");
    r["result"].clone()
}
fn say(e: &mut Engine, d: &str, line: &str) -> String {
    call(e, json!({"op": "exec", "device": d, "command": line}))["output"].as_str().unwrap().to_string()
}
fn ok(e: &mut Engine, d: &str, lines: &[&str]) {
    for l in lines {
        let r = call(e, json!({"op": "exec", "device": d, "command": l}));
        assert_eq!(r["error"], Value::Null, "{d}: {l}: {}", r["output"]);
    }
}
fn ping(e: &mut Engine, a: &str, b: &str) -> u64 {
    call(e, json!({"op": "ping", "from": a, "to": b}))["received"].as_u64().unwrap()
}
fn reasons(e: &mut Engine, a: &str, b: &str) -> String {
    call(e, json!({"op": "ping", "from": a, "to": b, "count": 2, "trace": true}))["events"]
        .as_array().unwrap().iter().filter(|x| x["kind"] == "drop").map(|x| x["text"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
}

#[test]
fn every_template_connects() {
    for (name, a, b, least) in [
        ("two-routers", "PC1", "PC2", 3), ("vlans", "PC1", "PC3", 5), ("vlans", "PC2", "PC4", 5),
        ("router-on-a-stick", "PC1", "PC2", 4), ("l3-switch", "PC1", "PC2", 4), ("l3-switch", "PC1", "203.0.113.1", 4), ("backup-route", "PC1", "PC2", 3),
    ] {
        assert!(TEMPLATES.iter().any(|t| t.0 == name));
        let mut e = Engine::template(name).unwrap();
        let got = ping(&mut e, a, b);
        assert!(got >= least, "{name}: {got}");
        assert_eq!(ping(&mut e, a, b), 5, "{name}: everybody has learned by now");
    }
}

#[test]
fn a_saved_lab_is_the_same_lab() {
    for t in TEMPLATES {
        let mut e = Engine::template(t.0).unwrap();
        for d in ["R1", "SW1", "DSW1"] {
            if e.call(&json!({"op": "state", "device": d}))["ok"] == true {
                ok(&mut e, d, &["enable", "write memory"]);
            }
        }
        let a = e.dump();
        let (f, notes) = Engine::load(&a).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(a, f.dump(), "{}", t.0);
        assert_eq!(e.state()["devices"][0]["interfaces"][0]["mac"], f.state()["devices"][0]["interfaces"][0]["mac"]);
    }
}

#[test]
fn every_setting_survives_saving() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "S1"}));
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R1"}));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "PC1", "x": 1.5, "y": 2}));
    call(&mut e, json!({"op": "link", "a": "S1:g1/0/1", "b": "R1:g0/0", "latency_ms": 20}));
    ok(&mut e, "S1", &["en", "conf t", "hostname core", "ip routing", "no ip domain-lookup", "vlan 10,20-22", "vlan 10", "name SALES",
        "int g1/0/1", "switchport mode trunk", "switchport nonegotiate", "switchport trunk native vlan 20", "switchport trunk allowed vlan 10,20-22", "description to R1: main",
        "int g1/0/2", "switchport mode dynamic desirable", "int g1/0/3", "switchport access vlan 21", "speed 100", "duplex full", "shutdown",
        "int g1/0/4", "no switchport", "ip address 10.9.0.1 255.255.255.252", "int vlan 10", "ip address 10.1.0.1 255.255.0.0", "ip address 10.2.0.1 255.255.0.0 secondary",
        "int vlan 1", "no shut", "int lo5", "ip address 5.5.5.5 255.255.255.255", "ip route 0.0.0.0 0.0.0.0 10.9.0.2 name UP", "ip route 9.0.0.0 255.0.0.0 null0 250",
        "banner motd #one", " two", "three#", "end"]);
    ok(&mut e, "R1", &["en", "conf t", "int g0/0", "no shut", "int g0/0.10", "encapsulation dot1q 10", "ip address 10.1.0.2 255.255.0.0", "int g0/0.20", "encapsulation dot1Q 20 native", "end"]);
    ok(&mut e, "PC1", &["ip 1.2.3.4/8 1.0.0.1", "shutdown"]);
    let a = e.dump();
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
    assert!(e.state()["devices"][0]["interfaces"].to_string().contains("10.2.0.1/16"));
    // The full running-config is as good as the compact one.
    let run = say(&mut e, "S1", "show running-config");
    let r = call(&mut e, json!({"op": "configure", "device": "S1", "text": run, "replace": true}));
    assert_eq!(r["problems"], json!([]));
    assert_eq!(a, e.dump());
}

#[test]
fn reload_returns_to_the_startup_configuration() {
    let mut e = Engine::template("two-routers").unwrap();
    ok(&mut e, "R1", &["en", "wr", "conf t", "no ip route 192.168.2.0 255.255.255.0", "int g0/0", "shut", "end"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 0);
    ok(&mut e, "R1", &["reload"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5 - 2);
}

#[test]
fn vlans_keep_traffic_apart() {
    let mut e = Engine::template("vlans").unwrap();
    ok(&mut e, "PC4", &["ip 192.168.10.14/24"]); // the right network, the wrong VLAN
    assert_eq!(ping(&mut e, "PC1", "PC4"), 0);
    assert_eq!(ping(&mut e, "PC1", "PC3"), 5);
    let macs = say(&mut e, "SW1", "show mac address-table");
    assert!(macs.contains("  10    024e.5a00.0101    DYNAMIC     Gi0/1") && macs.contains("Gi0/24"), "{macs}");
    ok(&mut e, "SW1", &["en", "conf t", "int g0/24", "switchport trunk allowed vlan remove 10"]);
    assert_eq!(ping(&mut e, "PC1", "PC3"), 0);
    assert_eq!(ping(&mut e, "PC3", "PC1"), 0);
    assert!(reasons(&mut e, "PC3", "PC1").contains("VLAN 10 is not allowed on this trunk"));
    ok(&mut e, "SW1", &["switchport trunk allowed vlan add 10"]);
    assert_eq!(ping(&mut e, "PC1", "PC3"), 5);
    ok(&mut e, "SW2", &["en", "conf t", "no vlan 10"]);
    assert!(reasons(&mut e, "PC1", "PC3").contains("VLAN 10 does not exist"));
}

#[test]
fn trunks_are_negotiated() {
    let mut e = Engine::new("x");
    for n in ["A", "B"] {
        call(&mut e, json!({"op": "add", "kind": "switch", "name": n}));
        ok(&mut e, n, &["en", "conf t", "int g0/1"]);
    }
    call(&mut e, json!({"op": "link", "a": "A:g0/1", "b": "B:g0/1"}));
    let trunk = |e: &mut Engine, n: &str| say(e, n, "do show interfaces trunk").contains("trunking");
    assert!(!trunk(&mut e, "A"), "auto and auto stay access");
    ok(&mut e, "A", &["switchport mode dynamic desirable"]);
    assert!(trunk(&mut e, "A") && trunk(&mut e, "B"));
    ok(&mut e, "A", &["switchport mode trunk", "switchport nonegotiate"]);
    assert!(trunk(&mut e, "A") && !trunk(&mut e, "B"));
    ok(&mut e, "B", &["switchport mode access"]);
    assert!(!trunk(&mut e, "B"));
}

#[test]
fn a_loop_ends_as_a_storm() {
    let mut e = Engine::new("x");
    for n in ["A", "B", "C"] {
        call(&mut e, json!({"op": "add", "kind": "switch", "name": n}));
    }
    for (i, n) in ["P", "Q"].iter().enumerate() {
        call(&mut e, json!({"op": "add", "kind": "host", "name": n}));
        ok(&mut e, n, &[&format!("ip 10.0.0.{}/24", i + 1)]);
    }
    for (a, b) in [("A", "B"), ("B", "C"), ("C", "A"), ("A", "P"), ("B", "Q")] {
        call(&mut e, json!({"op": "link", "a": a, "b": b}));
    }
    let r = call(&mut e, json!({"op": "ping", "from": "P", "to": "Q", "count": 1}));
    assert_eq!(r["storm"], true);
    call(&mut e, json!({"op": "unlink", "a": "C:g0/2"}));
    call(&mut e, json!({"op": "advance", "seconds": 301}));
    let r = call(&mut e, json!({"op": "ping", "from": "P", "to": "Q"}));
    assert_eq!((r["storm"].clone(), r["received"].clone()), (json!(false), json!(5)));
}

#[test]
fn routing_details() {
    let mut e = Engine::template("two-routers").unwrap();
    let r = call(&mut e, json!({"op": "ping", "from": "PC1", "to": "8.8.8.8", "count": 2}));
    assert_eq!(r["probes"][1]["result"], "unreachable");
    assert_eq!(r["probes"][1]["from"], "192.168.1.1");
    let t = call(&mut e, json!({"op": "traceroute", "from": "PC1", "to": "PC2"}));
    let hops: Vec<&str> = t["hops"].as_array().unwrap().iter().map(|h| h[2]["from"].as_str().unwrap()).collect();
    assert_eq!(hops, ["192.168.1.1", "10.0.0.2", "192.168.2.10"]);
    // Two routers pointing at each other: the TTL ends it.
    ok(&mut e, "R1", &["en", "conf t", "ip route 0.0.0.0 0.0.0.0 10.0.0.2", "end"]);
    ok(&mut e, "R2", &["en", "conf t", "ip route 0.0.0.0 0.0.0.0 10.0.0.1", "end"]);
    let r = call(&mut e, json!({"op": "ping", "from": "PC1", "to": "8.8.8.8", "count": 3}));
    assert_eq!(r["probes"][2]["result"], "ttl-exceeded");
    assert!(say(&mut e, "R1", "show ip route").contains("S*      0.0.0.0/0 [1/0] via 10.0.0.2"));
    // The next hop of a next hop, and a route that hangs on its own network.
    ok(&mut e, "R1", &["conf t", "ip route 7.0.0.0 255.0.0.0 192.168.2.5", "ip route 6.0.0.0 255.0.0.0 6.1.1.1", "end"]);
    let t = say(&mut e, "R1", "show ip route static");
    assert!(t.contains("7.0.0.0/8 [1/0] via 192.168.2.5") && !t.contains("6.0.0.0"), "{t}");
    // Through an interface: the neighbour answers ARP on behalf of the destination.
    ok(&mut e, "R1", &["conf t", "no ip route 192.168.2.0 255.255.255.0", "ip route 192.168.2.0 255.255.255.0 g0/1", "end"]);
    ping(&mut e, "PC1", "PC2");
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    assert!(say(&mut e, "R1", "show ip arp").contains("192.168.2.10"));
}

#[test]
fn the_backup_route_takes_over_and_steps_back() {
    let mut e = Engine::template("backup-route").unwrap();
    assert!(ping(&mut e, "PC1", "PC2") >= 3);
    call(&mut e, json!({"op": "unlink", "a": "R1:g0/1"}));
    ping(&mut e, "PC1", "PC2");
    let t = call(&mut e, json!({"op": "traceroute", "from": "PC1", "to": "PC2"}));
    assert_eq!(t["hops"][1][2]["from"], "10.0.13.2");
    assert!(say(&mut e, "R1", "show ip route").contains("[200/0] via 10.0.13.2"));
    call(&mut e, json!({"op": "link", "a": "R1:g0/1", "b": "R2:g0/1"}));
    let t = say(&mut e, "R1", "show ip route");
    assert!(t.contains("192.168.2.0/24 [1/0] via 10.0.12.2") && !t.contains("[200/0]"), "{t}");
}

#[test]
fn cisco_messages() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R1"}));
    let x = |e: &mut Engine, l: &str| call(e, json!({"op": "exec", "device": "R1", "command": l}));
    assert_eq!(x(&mut e, "conf t")["error"], "invalid");
    let r = x(&mut e, "en");
    assert_eq!(r["prompt"], "R1#");
    assert_eq!(x(&mut e, "c")["error"], "ambiguous");
    assert_eq!(x(&mut e, "show ip")["error"], "incomplete");
    assert_eq!(x(&mut e, "show ip ospf neighbor")["error"], "unsupported");
    assert_eq!(x(&mut e, "show vlan brief")["error"], "invalid", "a router has no VLAN table");
    assert_eq!(x(&mut e, "conf t")["prompt"], "R1(config)#");
    let r = x(&mut e, "interface gi 0/0");
    assert_eq!(r["prompt"], "R1(config-if)#");
    // The caret stands under the first wrong word: 14 characters of prompt, 11 of command.
    let r = x(&mut e, "ip address 10.0.0.300 255.0.0.0");
    assert_eq!(r["output"].as_str().unwrap().lines().next().unwrap().find('^'), Some(25));
    assert_eq!(x(&mut e, "ip address 10.0.0.255 255.255.255.0")["output"], "Bad mask /24 for address 10.0.0.255");
    assert_eq!(x(&mut e, "ip address 10.0.0.1 255.255.255.0")["error"], Value::Null);
    assert_eq!(x(&mut e, "int g0/1")["error"], Value::Null, "a global command leaves the section");
    assert_eq!(x(&mut e, "ip address 10.0.0.2 255.255.255.0")["output"], "% 10.0.0.0 overlaps with GigabitEthernet0/0");
    assert_eq!(x(&mut e, "ip nat inside")["error"], "unsupported");
    assert_eq!(x(&mut e, "int g0/1.5")["prompt"], "R1(config-subif)#");
    assert_eq!(x(&mut e, "ip address 10.5.0.1 255.255.0.0")["error"], "rejected");
    assert_eq!(x(&mut e, "router ospf 1")["prompt"], "R1(config-router)#");
    assert_eq!(x(&mut e, "network 10.0.0.0 0.0.0.255 area 0")["error"], "unsupported");
    assert_eq!(x(&mut e, "hostname Core")["prompt"], "Core(config)#");
    let r = x(&mut e, "end");
    assert_eq!(r["log"], json!(["%SYS-5-CONFIG_I: Configured from console by console"]));
    let h = |e: &mut Engine, l: &str| call(e, json!({"op": "help", "device": "R1", "line": l})).as_str().unwrap().to_string();
    assert_eq!(h(&mut e, "sh ip r"), "route");
    assert!(h(&mut e, "show ip route ").contains("<cr>"));
    assert_eq!(call(&mut e, json!({"op": "complete", "device": "R1", "line": "sh ip ro"})), "sh ip route ");
}

#[test]
fn pasted_configuration_never_lands_in_the_wrong_place() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R1"}));
    let text = "Building configuration...\n\nversion 15.1\nhostname R9\n!\ninterface GigabitEthernet0/0\n ip address 1.1.1.1 255.255.255.0\n!\ninterface Serial0/0/0\n ip address 2.2.2.2 255.0.0.0\n!\nrouter ospf 1\n network 1.1.1.0 0.0.0.255 area 0\n passive-interface default\n!\nline con 0\n password x\n login\n!\nip route 0.0.0.0 0.0.0.0 1.1.1.2\nend\n";
    let r = call(&mut e, json!({"op": "configure", "device": "R1", "text": text, "replace": true}));
    let lines: Vec<u64> = r["problems"].as_array().unwrap().iter().map(|p| p["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, [9, 10, 12, 13, 14, 16, 17, 18]);
    let c = call(&mut e, json!({"op": "config", "device": "R1", "compact": true}));
    let c = c.as_str().unwrap();
    assert!(c.contains("1.1.1.1") && !c.contains("2.2.2.2") && c.contains("ip route 0.0.0.0"), "{c}");
}

#[test]
fn every_command_runs_and_is_explained() {
    for (kind, mode) in [("router", "R"), ("switch", "S"), ("l3switch", "L")] {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": kind, "name": mode}));
        let list = call(&mut e, json!({"op": "commands", "kind": kind}));
        assert!(list.as_array().unwrap().len() > 60);
        for c in list.as_array().unwrap() {
            let port = if kind == "l3switch" { "g1/0/1" } else { "g0/1" };
            let line: Vec<&str> = c["command"].as_str().unwrap().split(' ').map(|w| match w {
                "A.B.C.D" => "255.255.255.0", "WORD" => "abc", "LINE" => "show clock", "IFACE" => port, "VLANS" => "30",
                w if w.starts_with('<') => &w[1..w.find('-').unwrap()], w => w,
            }).collect();
            let line = line.join(" ");
            let into: &[&str] = match c["mode"].as_str().unwrap() {
                "user" => &["exit"], "privileged" => &["enable"], "config" => &["enable", "conf t"],
                "interface" => &["enable", "conf t", if kind == "l3switch" { "int g1/0/1" } else { "int g0/1" }], _ => &["enable", "conf t", "vlan 9"],
            };
            let id = format!("s{line}{}", c["mode"]);
            for l in into {
                call(&mut e, json!({"op": "exec", "device": mode, "command": l, "session": id}));
            }
            let r = call(&mut e, json!({"op": "exec", "device": mode, "command": line, "session": id}));
            assert!(!matches!(r["error"].as_str(), Some("invalid" | "incomplete" | "ambiguous")), "{kind}: {line}: {r}");
            assert!(r["error"] != "unsupported" || r["output"].as_str().unwrap().contains("not simulate"), "{line}");
            // Every word on the way has a line in the help.
            let words: Vec<&str> = line.split(' ').collect();
            for n in 0..words.len() {
                let at = words[..n].iter().map(|w| format!("{w} ")).collect::<String>();
                let s = format!("h{}", c["mode"]);
                for l in into {
                    call(&mut e, json!({"op": "exec", "device": mode, "command": l, "session": s}));
                }
                let h = call(&mut e, json!({"op": "help", "device": mode, "line": at, "session": s}));
                for l in h.as_str().unwrap().lines() {
                    assert!(l.trim() == "<cr>" || l.trim().contains("  ") , "{kind}: \"{at}?\" does not explain {l}");
                }
                call(&mut e, json!({"op": "exec", "device": mode, "command": "end", "session": s}));
                call(&mut e, json!({"op": "exec", "device": mode, "command": "disable", "session": s}));
            }
        }
    }
}

#[test]
fn wrong_requests_are_answered() {
    let mut e = Engine::default();
    for q in [json!(null), json!({"op": "fly"}), json!({"op": "add", "kind": "toaster", "name": "T"}), json!({"op": "add", "kind": "host", "name": "a b"}),
        json!({"op": "exec", "device": "R1", "command": "x"}), json!({"op": "load", "lab": {"netzy": 2}}), json!({"op": "load", "lab": 5}), json!({"op": "new", "template": "x"})] {
        assert_eq!(e.call(&q)["ok"], false, "{q}");
    }
    assert!(e.call_text("{").contains("not JSON"));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "A"}));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "B"}));
    call(&mut e, json!({"op": "link", "a": "A", "b": "B"}));
    assert_eq!(e.call(&json!({"op": "link", "a": "A:eth0", "b": "B"}))["ok"], false);
    ok(&mut e, "A", &["ip 10.0.0.1/24"]);
    ok(&mut e, "B", &["ip 10.0.0.2/24"]);
    assert_eq!(ping(&mut e, "A", "B"), 5);
    call(&mut e, json!({"op": "power", "device": "B", "on": false}));
    assert_eq!(ping(&mut e, "A", "10.0.0.2"), 0);
    call(&mut e, json!({"op": "remove", "device": "A"}));
    assert_eq!(e.dump()["links"], json!([]));
}
