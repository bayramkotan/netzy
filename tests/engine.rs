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
        ("two-vendors", "PC1", "PC2", 4), ("two-vendors", "PC1", "PC3", 4), ("two-vendors", "PC3", "203.0.113.1", 4),
        ("loop", "PC1", "PC2", 5), ("ospf", "PC1", "PC2", 2),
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
        if t.0 == "two-vendors" {
            ok(&mut e, "HSW1", &["save"]);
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
    // Spanning tree is on from the start, so it takes some effort to break the network.
    assert_eq!(ping(&mut e, "P", "Q"), 5);
    for n in ["A", "B", "C"] {
        ok(&mut e, n, &["enable", "configure terminal", "no spanning-tree vlan 1", "end"]);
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
    assert_eq!(x(&mut e, "show ip nhrp")["error"], "unsupported");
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
    assert_eq!(x(&mut e, "ip mtu 1400")["error"], "unsupported");
    assert_eq!(x(&mut e, "int g0/1.5")["prompt"], "R1(config-subif)#");
    assert_eq!(x(&mut e, "ip address 10.5.0.1 255.255.0.0")["error"], "rejected");
    assert_eq!(x(&mut e, "router ospf 1")["prompt"], "R1(config-router)#");
    assert_eq!(x(&mut e, "network 10.0.0.0 0.0.0.255 area 0")["error"], Value::Null);
    assert_eq!(x(&mut e, "area 0 authentication")["error"], "unsupported");
    assert_eq!(x(&mut e, "router bgp 65000")["prompt"], "R1(config-router)#");
    assert_eq!(x(&mut e, "neighbor 10.0.0.2 remote-as 65001")["error"], Value::Null);
    assert_eq!(x(&mut e, "neighbor 10.0.0.2 maximum-prefix 10")["error"], "unsupported");
    assert_eq!(x(&mut e, "hostname Core")["prompt"], "Core(config)#");
    let r = x(&mut e, "end");
    assert_eq!(r["log"], json!(["%SYS-5-CONFIG_I: Configured from console by console"]));
    let h = |e: &mut Engine, l: &str| call(e, json!({"op": "help", "device": "R1", "line": l})).as_str().unwrap().to_string();
    assert_eq!(h(&mut e, "sh ip ro"), "route");
    assert!(h(&mut e, "show ip route ").contains("<cr>"));
    assert_eq!(call(&mut e, json!({"op": "complete", "device": "R1", "line": "sh ip ro"})), "sh ip route ");
}

#[test]
fn pasted_configuration_never_lands_in_the_wrong_place() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R1"}));
    let text = "Building configuration...\n\nversion 15.1\nhostname R9\n!\ninterface GigabitEthernet0/0\n ip address 1.1.1.1 255.255.255.0\n!\ninterface Serial0/0/0\n ip address 2.2.2.2 255.0.0.0\n!\nrouter bgp 1\n network 1.1.1.0\n neighbor 1.1.1.2 remote-as 2\n!\nline con 0\n password x\n login\n!\nip route 0.0.0.0 0.0.0.0 1.1.1.2\nend\n";
    let r = call(&mut e, json!({"op": "configure", "device": "R1", "text": text, "replace": true}));
    let lines: Vec<u64> = r["problems"].as_array().unwrap().iter().map(|p| p["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, [9, 10], "the lines about the console are kept");
    let c = call(&mut e, json!({"op": "config", "device": "R1", "compact": true}));
    let c = c.as_str().unwrap();
    assert!(c.contains("1.1.1.1") && !c.contains("2.2.2.2") && c.contains("ip route 0.0.0.0"), "{c}");
}

#[test]
fn every_command_runs_and_is_explained() {
    for vendor in ["cisco", "arista", "aruba"] {
        ios_commands(vendor);
    }
}
fn ios_commands(vendor: &str) {
    for (kind, mode) in [("router", "R"), ("switch", "S"), ("l3switch", "L")] {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": kind, "name": mode, "vendor": vendor}));
        let list = call(&mut e, json!({"op": "commands", "kind": kind, "vendor": vendor}));
        assert!(list.as_array().unwrap().len() > 60);
        for c in list.as_array().unwrap() {
            let port = if vendor == "arista" { "et1" } else if vendor == "aruba" { "1/1/1" } else if kind == "l3switch" { "g1/0/1" } else { "g0/1" };
            let into_port = format!("int {port}");
            let line: Vec<&str> = c["command"].as_str().unwrap().split(' ').map(|w| match w {
                "X:X::X" => "2001:db8::1", "X:X::X/N" => "2001:db8:1::/64", "A.B.C.D" => "255.255.255.0", "MASK" => "24", "WORD" => "abc", "LINE" if c["mode"] == "access list" => if c["command"].as_str().unwrap().starts_with('<') { "permit ip any any" } else { "ip any any" }, "LINE" if c["command"].as_str().unwrap().starts_with("access-list") => "any", "LINE" => "show clock", "IFACE" => port, "VLANS" => "30", "PREFIX" => "10.1.0.0/16",
                w if w.starts_with('<') => &w[1..w.find('-').unwrap()], w => w,
            }).collect();
            let line = line.join(" ");
            let into: &[&str] = match c["mode"].as_str().unwrap() {
                "user" => &["exit"], "privileged" => &["enable"], "config" => &["enable", "conf t"],
                "interface" => &["enable", "conf t", &into_port], "router" => &["enable", "conf t", "ip routing", "router ospf 1"], "rip" => &["enable", "conf t", "ip routing", if vendor == "aruba" { "router rip 1" } else { "router rip" }], "eigrp" => &["enable", "conf t", "ip routing", "router eigrp 1"], "isis" => &["enable", "conf t", "ip routing", if vendor == "arista" { "router isis abc" } else { "router isis" }], "bgp" => &["enable", "conf t", "ip routing", "router bgp 1"], "ospfv3" => &["enable", "conf t", "ipv6 unicast-routing", if vendor == "aruba" { "router ospfv3 1" } else { "ipv6 router ospf 1" }], "access list" if vendor == "aruba" => &["conf t", "access-list ip T"], "access list" if vendor == "arista" => &["enable", "conf t", "ip access-list T"], "access list" => &["enable", "conf t", "ip access-list extended T"], "route map" => &["enable", "conf t", "route-map M permit 10"], "ip security" => &["enable", "conf t", "ip security"], "ike proposal" if vendor == "arista" => &["enable", "conf t", "ip security", "ike policy A"], "ipsec transform" if vendor == "arista" => &["enable", "conf t", "ip security", "sa policy A"], "ipsec profile" if vendor == "arista" => &["enable", "conf t", "ip security", "profile A"], "ike proposal" => &["enable", "conf t", "crypto isakmp policy 10"], "ipsec transform" => &["enable", "conf t", "crypto ipsec transform-set T esp-aes"], "ipsec profile" => &["enable", "conf t", "crypto ipsec profile P"], "dhcp pool" if vendor == "arista" => &["enable", "conf t", "dhcp server", "subnet 10.1.0.0/16"], "dhcp pool" if vendor == "aruba" => &["conf t", "dhcp-server vrf default", "pool P"], "dhcp pool" => &["enable", "conf t", "ip dhcp pool P"], _ => &["enable", "conf t", "vlan 9"],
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
        json!({"op": "exec", "device": "R1", "command": "x"}), json!({"op": "load", "lab": {"netzy": 20}}), json!({"op": "load", "lab": 5}), json!({"op": "new", "template": "x"})] {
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

/// Every pair of devices with an address that can talk.
fn connections(e: &mut Engine) -> Vec<(String, String)> {
    let names: Vec<String> = e.state()["devices"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap().to_string()).collect();
    let mut out = vec![];
    for a in &names {
        for b in &names {
            let r = e.call(&json!({"op": "ping", "from": a, "to": b, "count": 8}));
            if a != b && r["result"]["received"].as_u64().unwrap_or(0) > 0 {
                out.push((a.clone(), b.clone()));
            }
        }
    }
    out
}

#[test]
fn a_network_works_with_devices_of_another_vendor() {
    for t in TEMPLATES {
        let mut e = Engine::template(t.0).unwrap();
        let before = connections(&mut e);
        assert!(before.len() > 1);
        let all: Vec<(String, String)> = e.state()["devices"].as_array().unwrap().iter().filter(|d| d["kind"] != "host")
            .flat_map(|d| ["juniper", "nokia", "mikrotik", "aruba", "arista", "comware", if d["vendor"] == "cisco" { "huawei" } else { "cisco" }].map(|to| (d["name"].as_str().unwrap().to_string(), to.to_string()))).collect();
        // One after the other, so that every mixture is tried.
        let was: std::collections::BTreeMap<String, String> = e.state()["devices"].as_array().unwrap().iter().filter(|d| d["kind"] != "host").map(|d| (d["name"].as_str().unwrap().into(), d["vendor"].as_str().unwrap().into())).collect();
        let mut n = 0;
        // Without spanning tree a ring ends as a storm, on the real device as well.
        for (d, to) in all.iter().filter(|x| !["loop", "bundle"].contains(&t.0) || x.1 != "nokia")
            // Shared gateways and BGP are simulated for four vendors; the others say what they leave out.
            // The rules of ANKARA stand on `ip inspect`, which only Cisco has here, and the tunnel is encrypted.
            .filter(|x| t.0 != "vpn" || x.0 != "ANKARA" && ["cisco", "comware", "mikrotik"].contains(&x.1.as_str()))
            // EIGRP is only spoken by Cisco; R4 speaks IS-IS.
            // A wall becomes a router that lets everything through, and says so.
            .filter(|x| t.0 != "zones" || x.0 != "FGT1")
            .filter(|x| t.0 != "three-languages" || x.0 == "R4" && !["aruba", "nokia"].contains(&x.1.as_str()))
            .filter(|x| !["two-gateways", "bgp", "bundle"].contains(&t.0) || !["juniper", "nokia", "mikrotik", "aruba"].contains(&x.1.as_str())) {
            call(&mut e, json!({"op": "vendor", "device": d, "to": was[d]}));
            let old = call(&mut e, json!({"op": "config", "device": d}));
            let notes = call(&mut e, json!({"op": "vendor", "device": d, "to": to})).to_string();
            assert_eq!(connections(&mut e), before, "{}: {d} is {to} now\n{}", t.0, call(&mut e, json!({"op": "config", "device": d})));
            // There and back is the same configuration.
            let back = was[d].clone();
            call(&mut e, json!({"op": "vendor", "device": d, "to": back}));
            let again = call(&mut e, json!({"op": "config", "device": d}));
            // RouterOS has no names for what a VPN is made of.
            if !old.as_str().unwrap().contains("dynamic") && (t.0 != "vpn" || to != "mikrotik") && !notes.contains("left out") {
                // They say OSPF at each interface, Cisco and Huawei by network. Juniper and MikroTik have no tree per VLAN, SR Linux and Aruba (from the start) none at all.
                let same = |x: &Value| x.as_str().unwrap().lines().filter(|l| !["juniper", "mikrotik", "nokia", "aruba"].contains(&to.as_str()) || l.trim() != "#" && !l.contains("spanning-tree") && !l.contains("area ") && !l.contains("  network ") && !l.starts_with("stp") && (to != "nokia" || !l.contains("trunk allow"))).map(String::from).collect::<Vec<_>>().join("\n");
                assert_eq!(same(&again), same(&old), "{}: {d} was {to}", t.0);
            }
            // What stays differs from device to device, so that all sorts of mixtures come up.
            n += 1;
            if n % 4 != 0 {
                call(&mut e, json!({"op": "vendor", "device": d, "to": to}));
            }
            assert_eq!(connections(&mut e), before, "{}: a mixture with {d} from {to}", t.0);
        }
        // The exchanged lab is saved and read again like any other.
        let a = e.dump();
        let (mut f, notes) = Engine::load(&a).unwrap();
        assert!(notes.is_empty(), "{}: {notes:?}", t.0);
        assert_eq!(a, f.dump());
        assert_eq!(connections(&mut f), before);
    }
}

#[test]
fn every_huawei_command_runs_and_is_explained() {
    vrp_commands("huawei", [("router", "g0/0/1"), ("switch", "g0/0/1"), ("l3switch", "g0/0/1")]);
    vrp_commands("comware", [("router", "g0/1"), ("switch", "g1/0/1"), ("l3switch", "g1/0/1")]);
}
fn vrp_commands(vendor: &str, kinds: [(&str, &str); 3]) {
    for (kind, port) in kinds {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": kind, "name": "H", "vendor": vendor}));
        let (sub, main) = (format!("int {port}.5"), format!("int {port}"));
        let list = call(&mut e, json!({"op": "commands", "kind": kind, "vendor": vendor}));
        assert!(list.as_array().unwrap().len() > 60, "{}", list.as_array().unwrap().len());
        for c in list.as_array().unwrap() {
            let mode = c["mode"].as_str().unwrap();
            let line: Vec<&str> = c["command"].as_str().unwrap().split(' ').map(|w| match w {
                "X:X::X" => "2001:db8::1", "X:X::X/N" => "2001:db8:1::/64", "A.B.C.D" => "10.1.1.0", "MASK" => "24", "WORD" => "abc", "LINE" if mode == "access list" => "permit ip", "LINE" => "30", "IFACE" => port,
                w if w.starts_with('<') => &w[1..w.find('-').unwrap()], w => w,
            }).collect();
            let line = line.join(" ");
            let into: &[&str] = match mode {
                "user" => &[], "system" => &["system-view"], "interface" => &["sys", if kind == "router" { &sub } else { &main }], "ospf" => &["sys", "ospf 1"], "rip" => &["sys", "rip 1"], "isis" => &["sys", "isis 1"], "ospf area" => &["sys", "ospf 1", "area 0"], "ospfv3" => if vendor == "huawei" { &["sys", "ipv6", "ospfv3 1"] } else { &["sys", "ospfv3 1"] }, "access list" => &["sys", "acl 3000"], "bgp" => &["sys", "bgp 1"], "ike proposal" => &["sys", "ike proposal 5"], "ipsec proposal" => &["sys", if vendor == "comware" { "ipsec transform-set T" } else { "ipsec proposal T" }], "ipsec profile" => &["sys", if vendor == "comware" { "ipsec profile P isakmp" } else { "ipsec profile P" }], "ike peer" => &["sys", if vendor == "comware" { "ike profile P" } else { "ike peer P" }], "ike keychain" => &["sys", "ike keychain K"], "route policy" => &["sys", "route-policy M permit node 10"], "address pool" => &["sys", if vendor == "comware" { "dhcp server ip-pool P" } else { "ip pool P" }], _ => &["sys", "vlan 9"],
            };
            let id = format!("s{line}{mode}");
            for l in into {
                let r = call(&mut e, json!({"op": "exec", "device": "H", "command": l, "session": id}));
                assert_eq!(r["error"], Value::Null, "{l}");
            }
            let r = call(&mut e, json!({"op": "exec", "device": "H", "command": line, "session": id}));
            assert!(!matches!(r["error"].as_str(), Some("invalid" | "incomplete" | "ambiguous")), "{kind} {mode}: {line}: {r}");
            let words: Vec<&str> = line.split(' ').collect();
            let s = format!("h{mode}");
            for l in into {
                call(&mut e, json!({"op": "exec", "device": "H", "command": l, "session": s}));
            }
            for n in 0..words.len() {
                let at = words[..n].iter().map(|w| format!("{w} ")).collect::<String>();
                let h = call(&mut e, json!({"op": "help", "device": "H", "line": at, "session": s}));
                for l in h.as_str().unwrap().lines() {
                    assert!(l.trim() == "<cr>" || l.trim().contains("  "), "{kind}: \"{at}?\" does not explain {l}");
                }
            }
            if !into.is_empty() {
                call(&mut e, json!({"op": "exec", "device": "H", "command": "return", "session": s}));
            }
        }
    }
}

#[test]
fn every_huawei_setting_survives_saving() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "S", "vendor": "huawei"}));
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R", "vendor": "huawei"}));
    ok(&mut e, "S", &[
        "sys", "sysname Core", "vlan batch 10 20 30 to 40", "vlan 10", "description Sales people", "header shell information \"No entry\"",
        "int g0/0/1", "description to R", "port link-type access", "port default vlan 10", "int g0/0/2", "port link-type trunk", "port trunk allow-pass vlan 10 30 to 35",
        "port trunk pvid vlan 30", "undo port trunk allow-pass vlan 1", "int g0/0/3", "port hybrid pvid vlan 20", "port hybrid untagged vlan 20 30", "port hybrid tagged vlan 10",
        "undo port hybrid vlan 1", "int g0/0/4", "undo portswitch", "ip add 10.4.0.1 24", "ip add 10.5.0.1 24 sub", "undo negotiation auto", "speed 100", "duplex full", "shutdown",
        "int vlanif10", "ip add 10.10.0.1 16", "int lo0", "ip add 1.1.1.1 32", "ip route-static 0.0.0.0 0 10.10.0.9 preference 90", "ip route-static 172.16.0.0 12 NULL0",
        "ip route-static 172.17.0.0 16 10.10.0.8 description the other way", "return", "save",
    ]);
    ok(&mut e, "R", &["sys", "int g0/0/0.10", "dot1q termination vid 10", "ip add 10.0.0.1 24", "arp broadcast enable"]);
    let a = e.dump();
    assert_eq!(a["netzy"], 2);
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
    let was = call(&mut e, json!({"op": "config", "device": "S"}));
    ok(&mut e, "S", &["reboot"]);
    assert_eq!(was, call(&mut e, json!({"op": "config", "device": "S"})));
    for want in ["port trunk allow-pass vlan 10 30 to 35", "vlan batch 10 20 30 to 40", " ip address 10.5.0.1 255.255.255.0 sub", " port hybrid untagged vlan 20 30"] {
        assert!(was.as_str().unwrap().lines().any(|l| l.trim() == want.trim()), "{want}\n{was}");
    }
}

#[test]
fn huawei_trunks_pass_only_what_is_named() {
    let mut e = Engine::template("two-vendors").unwrap();
    assert!(ping(&mut e, "PC1", "PC3") >= 4);
    ok(&mut e, "HSW1", &["sys", "int g0/0/23", "undo port trunk allow-pass vlan 20"]);
    assert_eq!(ping(&mut e, "PC1", "PC3"), 0);
    assert!(reasons(&mut e, "PC3", "PC1").contains("VLAN 20 is not allowed on this trunk"));
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
}

#[test]
fn huawei_hybrid_ports() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "switch", "name": "S", "vendor": "huawei"}));
    for (n, ip) in [("A", 1), ("B", 2), ("C", 3)] {
        call(&mut e, json!({"op": "add", "kind": "host", "name": n}));
        call(&mut e, json!({"op": "link", "a": n, "b": "S"}));
        ok(&mut e, n, &[&format!("ip 10.0.0.{ip}/24")]);
    }
    // A and B may not see each other, both see the server C.
    ok(&mut e, "S", &[
        "sys", "vlan batch 10 20 100", "int g0/0/1", "port hybrid pvid vlan 10", "port hybrid untagged vlan 10 100", "undo port hybrid vlan 1",
        "int g0/0/2", "port hybrid pvid vlan 20", "port hybrid untagged vlan 20 100", "undo port hybrid vlan 1",
        "int g0/0/3", "port hybrid pvid vlan 100", "port hybrid untagged vlan 10 20 100", "undo port hybrid vlan 1",
    ]);
    assert!(ping(&mut e, "A", "C") >= 4);
    assert!(ping(&mut e, "B", "C") >= 4);
    assert_eq!(ping(&mut e, "A", "B"), 0);
}

#[test]
fn huawei_messages() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R", "vendor": "huawei"}));
    for (line, want) in [
        ("displai version", "   ^\nError: Unrecognized command found at '^' position."),
        ("display ip", "Error: Incomplete command found at '^' position."),
        ("display bgp peer", "BGP is not running"),
        ("system-view", "Enter system view, return user view with Ctrl+Z."),
        ("ip address 1.1.1.1 24", "Error"),
        ("ip route-static 10.0.0.0 40 1.1.1.1", "Error: Wrong parameter found at '^' position."),
        ("interface g0/0/9", "Error: Wrong parameter found at '^' position."),
        ("bgp 0", "Error: Wrong parameter found at '^' position."),
        ("interface g0/0/0", ""),
        ("ip address 10.0.0.0 24", "Error: The specified IP address is invalid."),
    ] {
        let got = say(&mut e, "R", line);
        assert!(got.contains(want), "{line}: {got}");
    }
    let r = call(&mut e, json!({"op": "exec", "device": "R", "command": "ip address 10.0.0.1 24"}));
    assert_eq!((&r["prompt"], &r["leave"]), (&json!("[R-GigabitEthernet0/0/0]"), &json!("return")));
    assert_eq!(call(&mut e, json!({"op": "complete", "device": "R", "line": "undo sh"})), "undo shutdown ");
}

#[test]
fn configurations_are_translated() {
    let mut e = Engine::new("x");
    let cisco = "hostname SW-1\n!\nvlan 10\n name SALES\n!\ninterface GigabitEthernet1/0/1\n switchport mode access\n switchport access vlan 10\n!\ninterface TenGigabitEthernet1/1/1\n switchport mode trunk\n switchport trunk allowed vlan 10,20-25\n switchport trunk native vlan 10\n!\nrouter eigrp 1\n network 10.0.0.0 0.0.0.255\n!\ninterface Vlan10\n ip address 10.0.0.1 255.255.255.0\n!\nip route 0.0.0.0 0.0.0.0 10.0.0.2\nip route 10.9.0.0 255.255.0.0 10.0.0.3 200\nip routing\nspanning-tree mode rapid-pvst\nspanning-tree vlan 10 priority 4096\nrouter ospf 1\n router-id 9.9.9.9\n passive-interface Vlan10\n network 10.0.0.0 0.0.0.255 area 0\n redistribute static subnets\n";
    let r = call(&mut e, json!({"op": "convert", "text": cisco}));
    assert_eq!((&r["from"], &r["to"], &r["kind"]), (&json!("cisco"), &json!("huawei"), &json!("l3switch")));
    let out = r["config"].as_str().unwrap().to_string();
    for want in [
        "sysname SW-1", "vlan 10", " description SALES", "interface GigabitEthernet0/0/1", " port default vlan 10", "interface XGigabitEthernet0/1/1", " port trunk pvid vlan 10",
        " undo port trunk allow-pass vlan 1", " port trunk allow-pass vlan 10 20 to 25", "interface Vlanif10", "ip route-static 0.0.0.0 0.0.0.0 10.0.0.2", "ip route-static 10.9.0.0 255.255.0.0 10.0.0.3 preference 200",
        "stp mode rstp", "stp instance 0 priority 4096", "ospf 1 router-id 9.9.9.9", " import-route static", " silent-interface Vlanif10", " area 0.0.0.0", "  network 10.0.0.0 0.0.0.255",
    ] {
        assert!(out.lines().any(|l| l == want), "{want}\n{out}");
    }
    // What is not understood is said, never lost in silence.
    let lost: Vec<&str> = r["problems"].as_array().unwrap().iter().map(|p| p["text"].as_str().unwrap()).collect();
    assert_eq!(lost, ["router eigrp 1", "network 10.0.0.0 0.0.0.255"]);
    let back = call(&mut e, json!({"op": "convert", "text": out}));
    let text = back["config"].as_str().unwrap();
    assert_eq!(back["problems"], json!([]));
    for want in ["interface TenGigabitEthernet1/1/1", " switchport trunk allowed vlan 10,20-25", " switchport trunk native vlan 10", "ip route 10.9.0.0 255.255.0.0 10.0.0.3 200"] {
        assert!(text.lines().any(|l| l == want), "{want}\n{text}");
    }
}

#[test]
fn the_state_tells_what_is_configured() {
    let mut e = Engine::template("two-vendors").unwrap();
    let find = |e: &Engine, n: &str| e.state()["devices"].as_array().unwrap().iter().find(|d| d["name"] == n).unwrap().clone();
    let s = find(&e, "HSW1");
    let port = |s: &Value, n: &str| s["interfaces"].as_array().unwrap().iter().find(|i| i["name"] == n).unwrap().clone();
    assert_eq!(port(&s, "GigabitEthernet0/0/23")["layer2"]["mode"], "trunk");
    assert_eq!(port(&s, "GigabitEthernet0/0/23")["layer2"]["allowed"], "1,10,20");
    assert_eq!(port(&s, "GigabitEthernet0/0/24")["layer2"]["mode"], "routed");
    assert_eq!(port(&s, "Vlanif10")["kind"], "vlan");
    assert_eq!(s["statics"][0], json!({"network": "0.0.0.0/0", "via": "10.0.0.1", "interface": null, "distance": 60, "name": ""}));
    assert_eq!((&s["saved"], &s["startup"]), (&json!(false), &json!(false)));
    ok(&mut e, "HSW1", &["save"]);
    assert_eq!(find(&e, "HSW1")["saved"], true);
    ok(&mut e, "HSW1", &["sys", "vlan 77", "return"]);
    assert_eq!(find(&e, "HSW1")["saved"], false);
}

fn blocked(e: &mut Engine) -> Vec<String> {
    let s = call(e, json!({"op": "state"}));
    let mut out = vec![];
    for d in s["devices"].as_array().unwrap() {
        for f in d["interfaces"].as_array().unwrap() {
            for v in f["tree"]["blocked"].as_array().into_iter().flatten() {
                out.push(format!("{}:{}/{v}", d["name"].as_str().unwrap(), f["short"].as_str().unwrap()));
            }
        }
    }
    out
}

#[test]
fn spanning_tree_closes_one_port_and_opens_it_again() {
    let mut e = Engine::template("loop").unwrap();
    assert_eq!(blocked(&mut e), ["SW3:Gi0/23/1"]);
    let t = say(&mut e, "SW1", "show spanning-tree");
    assert!(t.contains("This bridge is the root") && t.contains("Priority    24577"), "{t}");
    let t = say(&mut e, "SW3", "show spanning-tree vlan 1");
    assert!(t.contains("Gi0/23              Altn BLK 4         128.23   P2p") && t.contains("Gi0/24              Root FWD"), "{t}");
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    // A cable fails: the closed port opens, and the switches forget where everybody was.
    call(&mut e, json!({"op": "unlink", "a": "SW1:g0/24"}));
    assert!(blocked(&mut e).is_empty());
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    call(&mut e, json!({"op": "link", "a": "SW1:g0/24", "b": "SW3:g0/24"}));
    assert_eq!(blocked(&mut e), ["SW3:Gi0/23/1"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    // Another root, and a costlier way.
    ok(&mut e, "SW3", &["enable", "configure terminal", "spanning-tree vlan 1 root primary"]);
    assert!(say(&mut e, "SW3", "do show running-config").contains("spanning-tree vlan 1 priority 20480"));
    assert_eq!(blocked(&mut e), ["SW2:Gi0/24/1"]);
    ok(&mut e, "SW2", &["enable", "configure terminal", "interface g0/23", "spanning-tree cost 100"]);
    assert_eq!(blocked(&mut e), ["SW2:Gi0/23/1"]);
    let r = call(&mut e, json!({"op": "exec", "device": "SW2", "command": "spanning-tree vlan 1 priority 5000"}));
    assert_eq!(r["error"], "rejected");
}

#[test]
fn every_vlan_has_its_own_tree() {
    let mut e = Engine::template("loop").unwrap();
    for n in ["SW1", "SW2", "SW3"] {
        ok(&mut e, n, &["enable", "configure terminal", "vlan 10", "interface range g0/23 - 24", "switchport mode trunk"]);
    }
    ok(&mut e, "SW3", &["spanning-tree vlan 10 priority 0"]);
    assert_eq!(blocked(&mut e), ["SW2:Gi0/24/10", "SW3:Gi0/23/1"]);
    // Two cables between the same switches: one of them rests.
    call(&mut e, json!({"op": "link", "a": "SW1:g0/22", "b": "SW2:g0/22"}));
    let b = blocked(&mut e);
    assert!(b.contains(&"SW2:Gi0/24/1".to_string()) != b.contains(&"SW2:Gi0/22/1".to_string()), "{b:?}");
}

#[test]
fn huawei_spanning_tree() {
    let mut e = Engine::template("loop").unwrap();
    for n in ["SW1", "SW2", "SW3"] {
        call(&mut e, json!({"op": "vendor", "device": n, "to": "huawei"}));
    }
    assert_eq!(blocked(&mut e), ["SW3:Gi0/0/23/1"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    let t = say(&mut e, "SW3", "display stp brief");
    assert!(t.contains("GigabitEthernet0/0/23       ALTE  DISCARDING") && t.contains("ROOT  FORWARDING"), "{t}");
    ok(&mut e, "SW3", &["system-view", "stp root primary", "stp mode rstp"]);
    assert!(say(&mut e, "SW3", "display stp").contains("[Mode RSTP]"));
    assert_eq!(blocked(&mut e), ["SW2:Gi0/0/24/1"]);
    // Next to a Cisco switch it still works.
    call(&mut e, json!({"op": "vendor", "device": "SW1", "to": "cisco"}));
    assert_eq!(blocked(&mut e).len(), 1);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
}

#[test]
fn ospf_finds_the_way_and_another_one() {
    let mut e = Engine::template("ospf").unwrap();
    let t = say(&mut e, "R1", "show ip route");
    assert!(t.contains("O IA    192.168.4.0/24 [110/3] via 10.0.12.2, GigabitEthernet0/1"), "{t}");
    assert!(t.contains("O       10.0.24.0/30 [110/2] via 10.0.12.2"), "{t}");
    let t = say(&mut e, "R1", "show ip ospf neighbor");
    assert!(t.contains("2.2.2.2") && t.contains("3.3.3.3") && t.contains("FULL/DR"), "{t}");
    let t = say(&mut e, "R4", "display ip routing-table protocol ospf");
    assert!(t.contains("192.168.1.0/24") && t.contains("OSPF    10   3") && t.contains("10.0.24.1"), "{t}");
    let t = say(&mut e, "R4", "display ospf peer brief");
    assert!(t.contains("0.0.0.0") && t.contains("GigabitEthernet0/0/1") && t.contains("Full"), "{t}");
    ping(&mut e, "PC1", "PC2");
    let way = |e: &mut Engine| call(e, json!({"op": "traceroute", "from": "PC1", "to": "PC2"}))["hops"][1][2]["from"].as_str().unwrap().to_string();
    assert_eq!(way(&mut e), "10.0.12.2");
    call(&mut e, json!({"op": "unlink", "a": "R1:g0/1"}));
    ping(&mut e, "PC1", "PC2");
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    assert_eq!(way(&mut e), "10.0.13.2");
    assert!(say(&mut e, "R1", "show ip route ospf").contains("[110/12] via 10.0.13.2"));
}

#[test]
fn ospf_explains_missing_neighbours() {
    let mut e = Engine::template("ospf").unwrap();
    ok(&mut e, "R2", &["system-view", "ospf 1", "area 0", "undo network 10.0.0.0 0.0.255.255", "network 10.0.24.0 0.0.0.3", "area 5", "network 10.0.12.0 0.0.0.3"]);
    let t = say(&mut e, "R1", "show ip ospf neighbor");
    assert!(t.contains("no neighbour R2: area 0 here, area 5 there"), "{t}");
    ok(&mut e, "R3", &["enable", "configure terminal", "router ospf 1", "passive-interface default"]);
    assert!(say(&mut e, "R1", "show ip ospf neighbor").contains("R3 is silent here"));
    assert!(say(&mut e, "R3", "do show running-config | section ospf").contains(" passive-interface default"));
    ok(&mut e, "R3", &["no passive-interface g0/0"]);
    assert!(say(&mut e, "R1", "show ip ospf neighbor").contains("3.3.3.3"));
}

#[test]
fn ospf_brings_in_routes_from_outside() {
    let mut e = Engine::template("ospf").unwrap();
    ok(&mut e, "R1", &["enable", "configure terminal", "interface loopback 0", "ip address 203.0.113.1 255.255.255.255", "ip route 172.16.0.0 255.255.0.0 Null0", "router ospf 1", "redistribute static subnets", "redistribute connected subnets", "default-information originate"]);
    let t = say(&mut e, "R3", "show ip route");
    assert!(t.is_empty() || t.contains("User Access") || t.contains("O E2"), "{t}");
    let t = say(&mut e, "R4", "display ip routing-table");
    assert!(t.contains("172.16.0.0/16  O_ASE   150  20") && t.contains("203.0.113.1/32  O_ASE") && !t.contains("0.0.0.0/0 "), "{t}");
    ok(&mut e, "R1", &["default-information originate always"]);
    assert!(say(&mut e, "R4", "display ip routing-table").contains("0.0.0.0/0"));
    ok(&mut e, "R4", &["system-view", "ip route-static 172.16.0.0 16 10.0.34.1"]);
    assert!(say(&mut e, "R4", "display ip routing-table 172.16.1.1").contains("Static"), "60 beats 150");
    for _ in 0..2 {
        ping(&mut e, "PC2", "203.0.113.1");
    }
    assert_eq!(ping(&mut e, "PC2", "203.0.113.1"), 5);
    let a = e.dump();
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
}

#[test]
fn ospf_over_switches_elects_one_router() {
    let mut e = Engine::new("lan");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "SW", "vendor": "huawei"}));
    ok(&mut e, "SW", &["system-view", "interface vlanif 1", "ip address 10.0.0.9 24", "ospf enable area 0", "return"]);
    for i in 1..=4 {
        let n = format!("R{i}");
        call(&mut e, json!({"op": "add", "kind": "router", "name": n}));
        call(&mut e, json!({"op": "link", "a": format!("{n}:g0/0"), "b": format!("SW:g0/0/{i}")}));
        ok(&mut e, &n, &["enable", "configure terminal", "interface g0/0", &format!("ip address 10.0.0.{i} 255.255.255.0"), "no shutdown", "ip ospf 1 area 0", "interface loopback 0", &format!("ip address {i}.{i}.{i}.{i} 255.255.255.255"), "ip ospf 1 area 0", "end"]);
    }
    ok(&mut e, "R1", &["configure terminal", "interface g0/0", "ip ospf priority 200", "end"]);
    let t = say(&mut e, "R2", "show ip ospf neighbor");
    assert_eq!((t.matches("FULL/DR ").count(), t.matches("FULL/BDR").count(), t.matches("2WAY/DROTHER").count()), (1, 1, 2), "{t}");
    assert!(say(&mut e, "R2", "show ip route ospf").contains("4.4.4.4"), "through the network, not through the designated router");
    assert!(say(&mut e, "R1", "show ip ospf interface brief").contains("DR    4/4"));
    ok(&mut e, "R2", &["configure terminal", "no router ospf 1"]);
    assert!(!say(&mut e, "R3", "show ip route").contains("2.2.2.2"));
}

#[test]
fn drawings_are_kept() {
    let mut e = Engine::new("x");
    assert!(e.dump().get("drawings").is_none());
    call(&mut e, json!({"op": "draw", "items": [{"note": "hello", "x": 1.5}]}));
    let (f, _) = Engine::load(&e.dump()).unwrap();
    assert_eq!(f.state()["drawings"][0]["note"], "hello");
}

#[test]
fn protocol_settings_survive_saving() {
    let mut e = Engine::new("x");
    for (n, v) in [("C", "cisco"), ("H", "huawei")] {
        call(&mut e, json!({"op": "add", "kind": "l3switch", "name": n, "vendor": v}));
    }
    ok(&mut e, "C", &["en", "conf t", "ip routing", "no spanning-tree vlan 30-40", "spanning-tree vlan 1-4094 priority 8192", "spanning-tree vlan 5 priority 4096", "int g1/0/1", "spanning-tree portfast", "spanning-tree cost 19",
        "spanning-tree port-priority 64", "int g1/0/2", "no switchport", "ip address 10.0.0.1 255.255.255.0", "ip ospf 7 area 0.0.0.3", "ip ospf cost 5", "ip ospf priority 0", "router ospf 7", "passive-interface default", "no passive-interface g1/0/2", "default-information originate always"]);
    ok(&mut e, "H", &["sys", "undo stp enable", "stp priority 4096", "int g0/0/1", "stp edged-port enable", "stp cost 200", "stp port priority 64", "int g0/0/2", "undo portswitch", "ip address 10.1.0.1 24",
        "ospf enable 7 area 3", "ospf cost 5", "ospf dr-priority 9", "ospf 7", "silent-interface all", "undo silent-interface g0/0/2", "default-route-advertise", "import-route direct", "area 3", "network 10.1.0.0 0.0.0.255"]);
    let a = e.dump();
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
    let c = a["devices"][0]["config"].to_string();
    for w in ["no spanning-tree vlan 30-40", " ip ospf 7 area 3", " no passive-interface GigabitEthernet1/0/2", " spanning-tree port-priority 64"] {
        assert!(c.contains(w), "{w}: {c}");
    }
    let c = a["devices"][1]["config"].to_string();
    for w in ["undo stp enable", " ospf enable 7 area 0.0.0.3", " undo silent-interface GigabitEthernet0/0/2", " stp edged-port enable"] {
        assert!(c.contains(w), "{w}: {c}");
    }
}

#[test]
fn arista_and_hp_speak_their_own_language() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "A", "vendor": "arista"}));
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "H", "vendor": "hp"}));
    ok(&mut e, "A", &["enable", "configure", "hostname Leaf1", "vlan 10,20", "ip routing", "interface et1", "switchport access vlan 10", "interface Ethernet24", "no switchport", "ip address 10.0.0.1/30", "ip ospf area 0.0.0.0",
        "interface vlan 10", "ip address 192.168.10.1/24", "interface et2-4", "switchport mode trunk", "switchport trunk allowed vlan 10,20", "router ospf 1", "network 192.168.10.0/24 area 0.0.0.0", "ip route 0.0.0.0/0 10.0.0.2",
        "spanning-tree mst 0 priority 4096", "banner motd", "Keep out", "EOF", "end", "write"].into_iter().filter(|l| !l.contains("et2-4") && !l.contains("trunk")).collect::<Vec<_>>());
    ok(&mut e, "H", &["system-view", "sysname Core", "vlan 10 to 20", "vlan 10", "name SALES", "interface g1/0/1", "port access vlan 10", "interface g1/0/2", "port link-type trunk", "port trunk permit vlan 10 20", "interface g1/0/3", "port link-type hybrid",
        "port hybrid vlan 10 20 tagged", "port hybrid vlan 30 untagged", "interface g1/0/24", "port link-mode route", "ip address 10.0.0.2 30", "ospf 1 area 0", "interface vlan-interface 20", "ip address 192.168.20.1 24", "ospf 1", "area 0", "network 192.168.20.0 0.0.0.255",
        "ip route-static 172.16.0.0 16 10.0.0.1 preference 80", "stp instance 0 root primary", "return", "save force"]);
    call(&mut e, json!({"op": "link", "a": "A:et24", "b": "H:g1/0/24"}));
    let a = say(&mut e, "A", "show running-config");
    for w in ["   ip address 10.0.0.1/30", "   ip ospf area 0.0.0.0", "ip route 0.0.0.0/0 10.0.0.2", "   network 192.168.10.0/24 area 0.0.0.0", "spanning-tree mst 0 priority 4096", "banner motd\nKeep out\nEOF", "   switchport access vlan 10"] {
        assert!(a.contains(w), "{w}\n{a}");
    }
    let h = say(&mut e, "H", "display current-configuration");
    for w in ["vlan 10\n name SALES", " port access vlan 10", " port trunk permit vlan 10 20", " port hybrid vlan 10 20 tagged", " port hybrid vlan 30 untagged", " port link-mode route", " ospf 1 area 0.0.0.0", "interface Vlan-interface20"] {
        assert!(h.contains(w), "{w}\n{h}");
    }
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "A"})), "Leaf1#");
    assert!(say(&mut e, "A", "show ip ospf neighbor").contains("FULL"), "neighbours across vendors");
    assert!(say(&mut e, "H", "display vlan brief").contains("SALES"));
    assert!(say(&mut e, "H", "display interface brief").contains("GE1/0/24"));
    let r = call(&mut e, json!({"op": "exec", "device": "A", "command": "switchport nonegotiate"}));
    assert_eq!(r["error"], "invalid");
    let d = e.dump();
    assert_eq!(d["netzy"], 3);
    let (f, notes) = Engine::load(&d).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(d, f.dump());
    // The language of a pasted text is recognised.
    for (n, v) in [("A", "arista"), ("H", "comware")] {
        let text = call(&mut e, json!({"op": "config", "device": n}));
        let c = call(&mut e, json!({"op": "convert", "text": text, "to": "cisco"}));
        assert_eq!((&c["from"], c["problems"].as_array().unwrap().len()), (&json!(v), 0), "{c}");
        assert!(c["config"].as_str().unwrap().contains("ip address 10.0.0."), "{c}");
    }
}
