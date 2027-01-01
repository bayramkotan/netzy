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
fn fails(e: &mut Engine, d: &str, line: &str, kind: &str) -> String {
    let r = call(e, json!({"op": "exec", "device": d, "command": line}));
    assert_eq!(r["error"], kind, "{line}: {r}");
    r["output"].as_str().unwrap().into()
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
fn has(text: &str, want: &[&str]) {
    want.iter().for_each(|w| assert!(text.contains(w), "{w} is not in\n{text}"));
}

/// Every command in the list of a vendor is understood, and Tab and ? lead to it.
#[test]
fn every_command_of_the_new_vendors_is_understood() {
    for v in ["juniper", "nokia", "mikrotik"] {
        for kind in ["router", "switch", "l3switch"] {
            let port = match v { "juniper" => "ge-0/0/1", "nokia" => "ethernet-1/2", _ => "ether2" };
            let list = call(&mut Engine::default(), json!({"op": "commands", "kind": kind, "vendor": v}));
            assert!(list.as_array().unwrap().len() > 50, "{v} {kind}");
            for c in list.as_array().unwrap() {
                let mut e = Engine::new("x");
                call(&mut e, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
                let line = c["command"].as_str().unwrap().split(' ').map(|w| match w {
                    "X:X::X" => "2001:db8::1".into(), "X:X::X/N" => "2001:db8:1::/64".into(), "A.B.C.D" => "10.0.0.1".into(), "PREFIX" => "10.1.0.0/16".into(), "IFACE" => port.into(), "WORD" => "abc".into(), "ITEM" => "0".into(), "count=N" => "count=2".into(),
                    "LINE" => match c["command"].as_str().unwrap() { "run LINE" => "show version", "edit LINE" | "info LINE" => "system", "rename LINE" | "copy LINE" => "interfaces ge-0/0/1 to ge-0/0/2", "insert LINE" => "interfaces ge-0/0/1 before ge-0/0/2", "annotate LINE" => "interfaces \"text\"", "deactivate LINE" | "activate LINE" => "interfaces ge-0/0/1", l if l.starts_with("show") => "system", _ => "abc" }.into(),
                    w if w.starts_with('<') => w[1..].split('-').next().unwrap().to_string(),
                    w => w.to_string(),
                }).collect::<Vec<_>>().join(" ");
                let into: &[&str] = match (c["mode"].as_str().unwrap(), v) {
                    ("configuration" | "statement", "juniper") => &["configure"],
                    ("candidate" | "statement", _) => &["enter candidate"],
                    _ => &[],
                };
                if v == "mikrotik" && line.contains('=') && !line.starts_with("/ping") {
                    continue; // looked at in the test of its own
                }
                ok(&mut e, "D", into);
                let r = call(&mut e, json!({"op": "exec", "device": "D", "command": line}));
                assert!(!matches!(r["error"].as_str(), Some("invalid" | "incomplete" | "ambiguous")), "{v} {kind}: {line}: {r}");
                let first = &line[..line.find(' ').unwrap_or(line.len())];
                let mut e = Engine::new("x");
                call(&mut e, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
                ok(&mut e, "D", into);
                let h = call(&mut e, json!({"op": "help", "device": "D", "line": first}));
                assert!(h.as_str().unwrap().contains(first.trim_start_matches('/')), "{v}: {first}? says {h}");
            }
        }
    }
}

#[test]
fn junos_changes_nothing_before_the_commit() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "J", "vendor": "juniper"}));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "PC1"}));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "PC2"}));
    call(&mut e, json!({"op": "link", "a": "J:ge-0/0/0", "b": "PC1"}));
    call(&mut e, json!({"op": "link", "a": "J:ge-0/0/1", "b": "PC2"}));
    ok(&mut e, "PC1", &["ip 192.168.10.5/24 192.168.10.1"]);
    ok(&mut e, "PC2", &["ip 192.168.20.5/24 192.168.20.1"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "J"})), "admin@J> ");
    ok(&mut e, "J", &["configure", "set vlans SALES vlan-id 10", "set vlans SALES l3-interface irb.10", "set vlans IT vlan-id 20", "set vlans IT l3-interface irb.20",
        "set interfaces irb unit 10 family inet address 192.168.10.1/24", "set interfaces irb unit 20 family inet address 192.168.20.1/24",
        "edit interfaces ge-0/0/0", "set unit 0 family ethernet-switching vlan members SALES", "top", "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members 20"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "J"})), "[edit]\nadmin@J# ");
    assert_eq!(ping(&mut e, "PC1", "PC2"), 0, "nothing is committed yet");
    has(&say(&mut e, "J", "show | compare"), &["[edit vlans SALES]", "+  vlan-id 10;"]);
    has(&say(&mut e, "J", "commit"), &["commit complete"]);
    assert!(ping(&mut e, "PC1", "PC2") >= 3);
    has(&say(&mut e, "J", "run show ethernet-switching table"), &["SALES", "ge-0/0/0.0"]);
    has(&say(&mut e, "J", "run show arp"), &["192.168.10.5"]);
    has(&say(&mut e, "J", "run show route"), &["192.168.10.0/24", "*[Direct/0]", "> via irb.10"]);
    // A mistake stops the commit, and nothing of the draft gets through.
    ok(&mut e, "J", &["delete vlans IT", "set interfaces ge-0/0/5 unit 0 family ethernet-switching vlan members NOPE"]);
    has(&fails(&mut e, "J", "commit", "rejected"), &["NOPE", "error: commit failed"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    ok(&mut e, "J", &["rollback", "delete vlans IT l3-interface", "commit"]);
    assert_eq!(ping(&mut e, "PC1", "PC2"), 0);
    ok(&mut e, "J", &["rollback 1", "commit and-quit"]);
    assert!(ping(&mut e, "PC1", "PC2") >= 3, "the way back");
    assert!(fails(&mut e, "J", "configur x", "invalid").contains('^'));
    // Blocks and set lines are the same configuration.
    let blocks = say(&mut e, "J", "show configuration");
    let lines = say(&mut e, "J", "show configuration | display set");
    let mut f = Engine::new("y");
    call(&mut f, json!({"op": "add", "kind": "l3switch", "name": "J", "vendor": "juniper"}));
    let r = call(&mut f, json!({"op": "configure", "device": "J", "text": blocks, "replace": true}));
    assert_eq!(r["problems"], json!([]), "{r}");
    assert_eq!(say(&mut f, "J", "show configuration | display set"), lines);
    // commit confirmed is gone after a restart.
    ok(&mut e, "J", &["configure", "set system host-name X", "commit confirmed 5", "exit", "request system reboot"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "J"})), "admin@J> ");
}

#[test]
fn sr_linux_walks_through_its_tree() {
    let mut e = Engine::new("x");
    for (n, v) in [("A", "nokia"), ("B", "nokia")] {
        call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v}));
    }
    call(&mut e, json!({"op": "link", "a": "A:ethernet-1/1", "b": "B:ethernet-1/1"}));
    for (n, k) in [("A", 1), ("B", 2)] {
        let lo = format!("set / interface lo0 subinterface 0 ipv4 address {k}.{k}.{k}.{k}/32");
        let id = format!("router-id {k}.{k}.{k}.{k}");
        let ip = format!("ipv4 address 10.0.0.{k}/30");
        ok(&mut e, n, &["enter candidate", "interface ethernet-1/1", "admin-state enable", "subinterface 0", &ip, "/", &lo, "network-instance default", "interface ethernet-1/1.0", "/ network-instance default interface lo0.0", "/",
            "network-instance default protocols ospf instance main", "version ospf-v2", "admin-state enable", &id, "area 0.0.0.0 interface ethernet-1/1.0", "/", "network-instance default protocols ospf instance main area 0.0.0.0 interface lo0.0"]);
        assert!(call(&mut e, json!({"op": "prompt", "device": n})).as_str().unwrap().contains("* candidate"));
        ok(&mut e, n, &["commit now", "save startup"]);
        assert_eq!(call(&mut e, json!({"op": "prompt", "device": n})), format!("--{{ running }}--[  ]--\nA:{n}# "));
    }
    has(&say(&mut e, "A", "show network-instance default protocols ospf neighbor"), &["2.2.2.2", "full"]);
    has(&say(&mut e, "A", "show network-instance default route-table ipv4-unicast summary"), &["2.2.2.2/32", "ospfv2"]);
    ping(&mut e, "A", "2.2.2.2");
    has(&say(&mut e, "A", "ping 2.2.2.2 network-instance default -c 3"), &["3 packets transmitted, 3 received, 0% packet loss"]);
    fails(&mut e, "A", "interface ethernet-1/1 admin-state disable", "rejected");
    // An address only works in a network-instance.
    ok(&mut e, "A", &["enter candidate", "delete / network-instance default interface ethernet-1/1.0"]);
    ok(&mut e, "A", &["commit now"]);
    assert_eq!(ping(&mut e, "A", "10.0.0.2"), 0);
    ok(&mut e, "A", &["tools platform chassis reboot"]);
    assert!(ping(&mut e, "A", "10.0.0.2") >= 3, "back to what was saved");
}

#[test]
fn routeros_works_at_once() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "M", "vendor": "mikrotik"}));
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R", "vendor": "routeros"}));
    for (n, ip, p) in [("PC1", "ip 192.168.10.5/24 192.168.10.1", "M:ether1"), ("PC2", "ip 192.168.20.5/24 192.168.20.1", "M:ether2")] {
        call(&mut e, json!({"op": "add", "kind": "host", "name": n}));
        call(&mut e, json!({"op": "link", "a": p, "b": n}));
        ok(&mut e, n, &[ip]);
    }
    call(&mut e, json!({"op": "link", "a": "M:ether24", "b": "R:ether1"}));
    ok(&mut e, "M", &["/interface/bridge/port", "set [find interface=ether1] pvid=10", "set [ find interface=ether2 ] pvid=20", "remove [find interface=ether24]", "/interface bridge vlan",
        "add bridge=bridge1 tagged=bridge1 vlan-ids=10", "add bridge=bridge1 tagged=bridge1 vlan-ids=20", "/interface vlan add interface=bridge1 name=vlan10 vlan-id=10", "/interface vlan add interface=bridge1 name=vlan20 vlan-id=20",
        "/ip address add address=192.168.10.1/24 interface=vlan10", "/ip address add address=192.168.20.1/24 interface=vlan20", "/interface bridge set bridge1 vlan-filtering=yes"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "M"})), "[admin@M] /interface/bridge/vlan> ");
    assert!(ping(&mut e, "PC1", "PC2") >= 3);
    ok(&mut e, "M", &["/ip address add address=10.0.0.1/30 interface=ether24", "/routing ospf instance add name=ospf1 router-id=1.1.1.1", "/routing ospf area add name=backbone instance=ospf1 area-id=0.0.0.0",
        "/routing ospf interface-template add area=backbone networks=10.0.0.0/30", "/routing ospf interface-template add area=backbone interfaces=vlan10,vlan20 passive"]);
    ok(&mut e, "R", &["/ip address add address=10.0.0.2/30 interface=ether1", "/routing ospf instance add name=o router-id=2.2.2.2", "/routing ospf area add name=b instance=o area-id=0.0.0.0", "/routing ospf interface-template add area=b interfaces=ether1"]);
    has(&say(&mut e, "R", "/routing ospf neighbor print"), &["router-id=1.1.1.1", "state=\"Full\""]);
    has(&say(&mut e, "R", "/ip route print"), &["DAo", "192.168.10.0/24", "10.0.0.1%ether1"]);
    assert!(ping(&mut e, "R", "192.168.20.5") >= 3);
    has(&say(&mut e, "R", "/ping 192.168.20.5 count=3"), &["sent=3 received=3 packet-loss=0%"]);
    // Mistakes and what is not there.
    has(&fails(&mut e, "R", "/ip address add address=10.0.0.9/30 interface=ether99", "rejected"), &["input does not match any value of interface"]);
    has(&fails(&mut e, "R", "/ip adress print", "invalid"), &["bad command name"]);
    has(&fails(&mut e, "R", "/ip address add interface=ether2", "incomplete"), &["missing value"]);
    fails(&mut e, "R", "/ip firewall raw print", "unsupported");
    has(&fails(&mut e, "R", "/ip address remove 7", "rejected"), &["no such item"]);
    // Names of ports, switching off, and nothing has to be saved.
    ok(&mut e, "R", &["/interface ethernet set ether1 name=wan comment=\"to M\"", "/ip address print"]);
    has(&say(&mut e, "R", "/export"), &["set [ find default-name=ether1 ] name=wan comment=\"to M\"", "add address=10.0.0.2/30 interface=wan", "add area=b interfaces=wan"]);
    assert!(ping(&mut e, "R", "192.168.20.5") >= 3);
    ok(&mut e, "R", &["/interface ethernet disable wan"]);
    assert_eq!(ping(&mut e, "R", "10.0.0.1"), 0);
    ok(&mut e, "R", &["/interface ethernet enable wan", "/system reboot"]);
    assert!(ping(&mut e, "R", "10.0.0.1") >= 3, "kept without saving");
    assert_eq!(call(&mut e, json!({"op": "complete", "device": "R", "line": "/ip addr"})), "/ip address ");
    let a = e.dump();
    assert_eq!(a["netzy"], 4);
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
}

#[test]
fn aruba_speaks_aos_cx() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "A", "vendor": "aruba"}));
    call(&mut e, json!({"op": "add", "kind": "host", "name": "PC"}));
    call(&mut e, json!({"op": "link", "a": "A:1/1/1", "b": "PC"}));
    ok(&mut e, "PC", &["ip 192.168.10.5/24 192.168.10.1"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "A"})), "A#");
    ok(&mut e, "A", &["configure terminal", "vlan 10", "name SALES", "interface 1/1/1", "vlan access 10", "interface vlan 10", "ip address 192.168.10.1/24"]);
    assert_eq!(call(&mut e, json!({"op": "prompt", "device": "A"})), "A(config-if-vlan)#");
    ok(&mut e, "A", &["interface 1/1/2", "vlan trunk native 1", "vlan trunk allowed 10", "spanning-tree port-priority 4", "spanning-tree", "spanning-tree priority 2", "interface 1/1/24", "routing", "ip address 10.0.0.1/30", "ip ospf 1 area 0", "ip ospf passive",
        "ip route 0.0.0.0/0 10.0.0.2 distance 9", "end"]);
    assert!(ping(&mut e, "PC", "192.168.10.1") >= 4);
    has(&say(&mut e, "A", "show running-config"), &["    vlan access 10", "    vlan trunk allowed 10", "spanning-tree priority 2", "    ip ospf 1 area 0.0.0.0", "    ip ospf passive", "ip route 0.0.0.0/0 10.0.0.2 distance 9"]);
    has(&say(&mut e, "A", "show vlan"), &["SALES", "1/1/1,1/1/2"]);
    has(&say(&mut e, "A", "show mac-address-table"), &["dynamic", "1/1/1"]);
    has(&say(&mut e, "A", "show spanning-tree"), &["8192", "Designated"]);
    has(&fails(&mut e, "A", "switchport mode access", "invalid"), &["Invalid input: switchport"]);
    let a = e.dump();
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
}

/// What the app's simple mode asks for in Cisco's words becomes commands of the device, and they work.
#[test]
fn a_wish_becomes_commands_of_the_vendor() {
    let wishes: &[(&str, &str)] = &[
        ("l3switch", "hostname Core"),
        ("l3switch", "vlan 10\nname SALES\nvlan 20"),
        ("l3switch", "interface PORT\nswitchport mode access\nswitchport access vlan 10\ndescription Desk 4"),
        ("l3switch", "interface PORT2\nswitchport mode trunk\nswitchport trunk allowed vlan 10,20\nswitchport trunk native vlan 1"),
        ("l3switch", "interface vlan 10\nip address 192.168.10.1 255.255.255.0\nno shutdown"),
        ("l3switch", "ip routing\ninterface PORT3\nno switchport\nip address 10.0.0.1 255.255.255.252\nno shutdown"),
        ("l3switch", "ip route 0.0.0.0 0.0.0.0 10.0.0.2"),
        ("l3switch", "router ospf 1\nrouter-id 1.1.1.1\nexit\ninterface vlan 10\nip ospf 1 area 0\nrouter ospf 1\npassive-interface vlan10"),
        ("l3switch", "interface PORT3\nip ospf 1 area 0\nip ospf cost 50"),
        ("l3switch", "spanning-tree vlan 1-4094 priority 4096"),
        ("l3switch", "interface PORT\nspanning-tree portfast"),
        ("l3switch", "interface PORT\nshutdown"),
        ("l3switch", "interface PORT\nno shutdown\nno description"),
        ("l3switch", "interface vlan 10\nip address 192.168.11.1 255.255.255.0"),
        ("l3switch", "no ip route 0.0.0.0 0.0.0.0 10.0.0.2"),
        ("l3switch", "no router ospf 1"),
        ("l3switch", "no interface vlan 10\ninterface PORT\nno switchport access vlan\nno vlan 10"),
        ("router", "interface PORT\nip address 10.1.0.1 255.255.255.0\nno shutdown"),
        ("router", "interface PORT2\nno shutdown\ninterface PORT2.10\nencapsulation dot1Q 10\nip address 10.2.0.1 255.255.255.0"),
        ("router", "interface loopback 0\nip address 1.1.1.1 255.255.255.255"),
        ("router", "no interface PORT2.10"),
        ("router", "router ospf 1\nnetwork 10.1.0.0 0.0.0.255 area 0\ndefault-information originate always\nredistribute static subnets"),
        ("router", "interface PORT\nno ip address"),
    ];
    for v in ["aruba", "juniper", "mikrotik", "nokia", "huawei", "comware", "arista"] {
        for kind in ["l3switch", "router"] {
            let mut e = Engine::new("x");
            call(&mut e, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
            // The same on a Cisco device beside it, to compare.
            call(&mut e, json!({"op": "add", "kind": kind, "name": "C"}));
            let names = |e: &mut Engine, d: &str| -> Vec<String> { call(e, json!({"op": "state", "device": d}))["interfaces"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap().into()).collect() };
            for (k, w) in wishes.iter().filter(|w| w.0 == kind) {
                let real = |n: &[String]| w.replace("PORT2", &n[1]).replace("PORT3", &n[2]).replace("PORT", &n[0]);
                let (dn, cn) = (names(&mut e, "D"), names(&mut e, "C"));
                let r = call(&mut e, json!({"op": "wish", "device": "D", "text": real(&dn)}));
                assert_eq!(r["refused"], json!([]), "{v} {k}: {w}: {r}");
                let c: Vec<&str> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
                let none = v == "nokia" && w.contains("spanning-tree") || w.starts_with("ip routing") && c.is_empty();
                assert!(none || !c.is_empty(), "{v}: {w}");
                assert!(c.len() < 24, "{v}: only what is needed: {w}\n{}", c.join("\n"));
                if std::env::var("SHOW").is_ok() {
                    println!("--- {v}: {w}\n{}", c.join("\n"));
                }
                ok(&mut e, "D", &c);
                ok(&mut e, "C", &["enable", "conf t"]);
                ok(&mut e, "C", &real(&cn).lines().collect::<Vec<_>>());
                ok(&mut e, "C", &["end"]);
                // Both ways lead to the same addresses and VLANs.
                let facts = |e: &mut Engine, d: &str| -> Vec<String> {
                    let s = call(e, json!({"op": "state", "device": d}));
                    let mut f: Vec<String> = s["interfaces"].as_array().unwrap().iter().flat_map(|f| f["addresses"].as_array().cloned().unwrap_or_default()).map(|a| a.to_string()).collect();
                    f.sort();
                    f.push(s["vlans"].to_string());
                    f
                };
                assert_eq!(facts(&mut e, "D"), facts(&mut e, "C"), "{v}: {w}\n{}", c.join("\n"));
            }
        }
    }
}

/// Every ready-made lab with all its devices from one vendor.
#[test]
fn whole_networks_of_one_vendor() {
    for t in TEMPLATES {
        for v in ["aruba", "juniper", "mikrotik", "nokia"] {
            if ["two-gateways", "bgp", "bundle", "vpn", "three-languages", "zones"].contains(&t.0) {
                continue; // these four do not simulate shared gateways, bundles and BGP yet, and not all of them IPsec
            }
            if ["loop", "bundle"].contains(&t.0) && v != "juniper" && v != "mikrotik" {
                continue; // needs spanning tree
            }
            let mut e = Engine::template(t.0).unwrap();
            let names = |e: &Engine, host: bool| -> Vec<String> { e.state()["devices"].as_array().unwrap().iter().filter(|d| (d["kind"] == "host") == host).map(|d| d["name"].as_str().unwrap().into()).collect() };
            let hosts = names(&e, true);
            let mut before = vec![];
            for a in &hosts {
                for b in hosts.iter().filter(|b| *b != a) {
                    ping(&mut e, a, b);
                    before.push(ping(&mut e, a, b));
                }
            }
            for d in names(&e, false) {
                call(&mut e, json!({"op": "vendor", "device": d, "to": v}));
            }
            let mut after = vec![];
            for a in &hosts {
                for b in hosts.iter().filter(|b| *b != a) {
                    ping(&mut e, a, b);
                    after.push(ping(&mut e, a, b));
                }
            }
            assert_eq!(before, after, "{} with {v}", t.0);
            let a = e.dump();
            let (f, notes) = Engine::load(&a).unwrap();
            assert!(notes.is_empty(), "{} {v}: {notes:?}", t.0);
            assert_eq!(a, f.dump());
        }
    }
}

/// Eight routers in a ring, eight languages: everybody finds everybody, and the ring heals.
#[test]
fn eight_vendors_in_one_network() {
    let mut e = Engine::template("eight-vendors").unwrap();
    let vendors: std::collections::BTreeSet<String> = e.state()["devices"].as_array().unwrap().iter().filter(|d| d["kind"] == "router").map(|d| d["vendor"].as_str().unwrap().to_string()).collect();
    assert_eq!(vendors.len(), 8);
    let all: Vec<String> = (1..=8).map(|n| format!("{n}.{n}.{n}.{n}")).collect();
    for a in 1..=8 {
        for b in &all {
            for _ in 0..4 {
                ping(&mut e, &format!("R{a}"), b);
            }
            assert_eq!(ping(&mut e, &format!("R{a}"), b), 5, "R{a} to {b}");
        }
    }
    for (d, show, want) in [
        ("R1", "show ip ospf neighbor", ["2.2.2.2", "8.8.8.8"]), ("R2", "show ospf neighbor", ["1.1.1.1", "3.3.3.3"]), ("R3", "display ospf peer brief", ["2.2.2.2", "4.4.4.4"]),
        ("R4", "show network-instance default protocols ospf neighbor", ["3.3.3.3", "5.5.5.5"]), ("R5", "display ospf peer", ["4.4.4.4", "6.6.6.6"]), ("R6", "/routing ospf neighbor print", ["5.5.5.5", "7.7.7.7"]),
        ("R7", "show ip ospf neighbor", ["6.6.6.6", "8.8.8.8"]), ("R8", "show ip ospf neighbors", ["7.7.7.7", "1.1.1.1"]),
    ] {
        if d == "R1" || d == "R7" {
            ok(&mut e, d, &["enable"]);
        }
        has(&say(&mut e, d, show), &want);
    }
    ping(&mut e, "PC1", "PC2");
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5);
    call(&mut e, json!({"op": "power", "device": "R3", "on": false}));
    for _ in 0..6 {
        ping(&mut e, "PC1", "PC2");
    }
    assert_eq!(ping(&mut e, "PC1", "PC2"), 5, "the other way round");
}

/// A list at an interface stops what it says, in every language, and keeps doing so when the device is exchanged.
#[test]
fn access_lists_in_eight_languages() {
    let all = ["cisco", "huawei", "arista", "aruba", "comware", "juniper", "mikrotik", "nokia"];
    let own: &[(&str, &[&str], &str)] = &[
        ("cisco", &["enable", "conf t", "ip access-list extended GUEST", "deny icmp 10.0.1.0 0.0.0.255 10.0.2.0 0.0.0.255", "permit ip any any", "interface PORT0", "ip access-group GUEST in"], "show access-lists"),
        ("arista", &["enable", "conf t", "ip access-list GUEST", "deny icmp 10.0.1.0/24 10.0.2.0/24", "permit ip any any", "interface PORT0", "ip access-group GUEST in"], "show ip access-lists"),
        ("aruba", &["conf t", "access-list ip GUEST", "10 deny icmp 10.0.1.0/24 10.0.2.0/24", "20 permit any any any", "interface PORT0", "apply access-list ip GUEST in"], "show access-list"),
        ("huawei", &["system-view", "acl 3000", "rule 5 deny icmp source 10.0.1.0 0.0.0.255 destination 10.0.2.0 0.0.0.255", "quit", "interface PORT0", "traffic-filter inbound acl 3000"], "display acl 3000"),
        ("comware", &["system-view", "acl advanced name GUEST", "rule deny icmp source 10.0.1.0 0.0.0.255 destination 10.0.2.0 0.0.0.255", "quit", "interface PORT0", "packet-filter name GUEST inbound"], "display acl name GUEST"),
        ("juniper", &["configure", "set firewall family inet filter GUEST term no from source-address 10.0.1.0/24", "set firewall family inet filter GUEST term no from destination-address 10.0.2.0/24", "set firewall family inet filter GUEST term no from protocol icmp",
            "set firewall family inet filter GUEST term no then discard", "set firewall family inet filter GUEST term rest then accept", "set interfaces PORT0 unit 0 family inet filter input GUEST", "commit and-quit"], "show configuration firewall"),
        ("mikrotik", &["/ip firewall filter add chain=forward in-interface=PORT0 src-address=10.0.1.0/24 dst-address=10.0.2.0/24 protocol=icmp action=drop"], "/ip firewall filter print"),
        ("nokia", &["enter candidate", "set / acl acl-filter GUEST type ipv4 entry 10 match ipv4 source-ip prefix 10.0.1.0/24", "set / acl acl-filter GUEST type ipv4 entry 10 match ipv4 destination-ip prefix 10.0.2.0/24", "set / acl acl-filter GUEST type ipv4 entry 10 match ipv4 protocol icmp",
            "set / acl acl-filter GUEST type ipv4 entry 10 action drop", "set / acl interface PORT0.0 input acl-filter GUEST type ipv4", "commit now"], "info acl"),
    ];
    let build = |v: &str| -> (Engine, Vec<String>) {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": "router", "name": "R"}));
        ok(&mut e, "R", &["enable", "conf t"]);
        for k in 1..=3 {
            let (pc, port) = (format!("PC{k}"), format!("R:g0/{}", k - 1));
            call(&mut e, json!({"op": "add", "kind": "host", "name": pc}));
            call(&mut e, json!({"op": "link", "a": port, "b": pc}));
            ok(&mut e, &pc, &[&format!("ip 10.0.{k}.5/24 10.0.{k}.1")]);
            ok(&mut e, "R", &[&format!("int g0/{}", k - 1), &format!("ip address 10.0.{k}.1 255.255.255.0"), "no shutdown"]);
        }
        ok(&mut e, "R", &["end", "disable"]);
        call(&mut e, json!({"op": "vendor", "device": "R", "to": v}));
        let names = call(&mut e, json!({"op": "state", "device": "R"}))["interfaces"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap().to_string()).collect();
        (e, names)
    };
    // 1 to 2 is closed, everything else is open.
    let closed = |e: &mut Engine, what: &str| {
        for (a, b, open) in [("PC1", "PC2", false), ("PC2", "PC1", false), ("PC1", "PC3", true), ("PC3", "PC2", true), ("PC1", "10.0.1.1", true)] {
            ping(e, a, b);
            ping(e, a, b);
            assert_eq!(ping(e, a, b) == 5, open, "{what}: {a} to {b}\n{}", call(e, json!({"op": "config", "device": "R"})));
        }
    };
    for (v, lines, show) in own {
        let (mut e, names) = build(v);
        assert_eq!(ping(&mut e, "PC1", "PC2") + ping(&mut e, "PC1", "PC2") + ping(&mut e, "PC1", "PC2") > 4, true, "{v}");
        let lines: Vec<String> = lines.iter().map(|l| l.replace("PORT0", &names[0])).collect();
        ok(&mut e, "R", &lines.iter().map(String::as_str).collect::<Vec<_>>());
        closed(&mut e, v);
        if *v == "cisco" {
            ok(&mut e, "R", &["end"]);
        }
        let t = if *v == "arista" || *v == "aruba" { say(&mut e, "R", &format!("do {show}")) } else { say(&mut e, "R", show) };
        assert!(t.contains("10.0.1.0"), "{v}: {t}");
        let why = call(&mut e, json!({"op": "ping", "from": "PC1", "to": "PC2", "count": 1, "trace": true}))["events"].to_string();
        assert!(why.contains("10.0.1.5 to 10.0.2.5 is not allowed: rule"), "{v}: {why}");
        // One after the other through all vendors, and saved in between.
        for to in all.iter().filter(|t| *t != v) {
            call(&mut e, json!({"op": "vendor", "device": "R", "to": to}));
            closed(&mut e, &format!("{v} as {to}"));
            let a = e.dump();
            let (f, notes) = Engine::load(&a).unwrap();
            assert!(notes.is_empty(), "{to}: {notes:?}");
            assert_eq!(a, f.dump(), "{to}");
        }
    }
    // The simple mode's words: a rule in front of another one.
    for v in ["aruba", "juniper", "mikrotik", "nokia", "huawei", "comware", "arista"] {
        let (mut e, names) = build(v);
        for text in [format!("ip access-list extended GUEST\n10 permit ip any any\ninterface {}\nip access-group GUEST in", names[0]), "ip access-list extended GUEST\n5 deny icmp 10.0.1.0 0.0.0.255 10.0.2.0 0.0.0.255".to_string()] {
            let r = call(&mut e, json!({"op": "wish", "device": "R", "text": text}));
            assert_eq!(r["refused"], json!([]), "{v}: {r}");
            let c: Vec<String> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
            ok(&mut e, "R", &c.iter().map(String::as_str).collect::<Vec<_>>());
        }
        closed(&mut e, &format!("{v} by wish"));
        let r = call(&mut e, json!({"op": "wish", "device": "R", "text": format!("interface {}\nno ip access-group GUEST in\nno ip access-list extended GUEST", names[0])}));
        let c: Vec<String> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
        ok(&mut e, "R", &c.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(ping(&mut e, "PC1", "PC2"), 5, "{v}: open again: {c:?}");
    }
}
