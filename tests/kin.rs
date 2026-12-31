//! Ruijie, Dell and ZTE: their own words, their own texts, and what becomes of Cisco's.
use netzy::Engine;
use serde_json::{json, Value};

const KIN: [&str; 3] = ["ruijie", "dell", "zte"];

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}
fn try_line(e: &mut Engine, d: &str, l: &str) -> Value {
    call(e, json!({"op": "exec", "device": d, "command": l, "session": "t"}))
}
fn run(e: &mut Engine, d: &str, lines: &[&str]) -> String {
    let mut last = String::new();
    for l in lines {
        let r = try_line(e, d, l);
        assert_eq!(r["error"], Value::Null, "{d}: {l}: {r}\n{}", text(e, d));
        last = r["output"].as_str().unwrap_or("").to_string();
    }
    last
}
fn text(e: &mut Engine, d: &str) -> String {
    call(e, json!({"op": "config", "device": d})).as_str().unwrap().into()
}
fn has(t: &str, want: &[&str]) {
    want.iter().for_each(|w| assert!(t.contains(w), "{w} is not in\n{t}"));
}
fn ping(e: &mut Engine, a: &str, b: &str) -> u64 {
    call(e, json!({"op": "ping", "from": a, "to": b}))["received"].as_u64().unwrap()
}

#[test]
fn every_command_in_the_list_is_understood() {
    for v in KIN {
        for kind in ["router", "l3switch", "switch"] {
            let port = match v { "ruijie" => "g0/1", "dell" => "ethernet1/1/1", _ => if kind == "router" { "gei-0/1/0/1" } else { "gei-0/1/1/1" } };
            let list = call(&mut Engine::default(), json!({"op": "commands", "kind": kind, "vendor": v}));
            assert!(list.as_array().unwrap().len() > 100, "{v} {kind}");
            for c in list.as_array().unwrap() {
                let mut e = Engine::new("x");
                call(&mut e, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
                let i = format!("interface {port}");
                let i = i.as_str();
                let mode = c["mode"].as_str().unwrap();
                let into: Vec<&str> = match mode {
                    "user" => vec![],
                    "privileged" => vec!["enable"],
                    "config" => vec!["enable", "configure terminal"],
                    "interface" => vec!["enable", "configure terminal", if c["command"].as_str().unwrap().contains("vlan-name") { "interface vlan 7" } else if c["command"].as_str().unwrap().contains("gre") { "interface tunnel 1" } else { i }],
                    "vlan" => if v == "zte" { vec!["enable", "configure terminal", "switchvlan-configuration", "vlan 7"] } else { vec!["enable", "configure terminal", "vlan 7"] },
                    "router" => vec!["enable", "configure terminal", "router ospf 1"],
                    "bgp" => vec!["enable", "configure terminal", "router bgp 1"],
                    "ospfv3" => vec!["enable", "configure terminal", if v == "dell" { "router ospfv3 1" } else { "ipv6 router ospf 1" }],
                    "access list" => vec!["enable", "configure terminal", match v { "ruijie" => "ip access-list extended A", "dell" => "ip access-list A", _ => "ipv4-access-list A" }],
                    "dhcp pool" => if v == "dell" { vec!["enable", "configure terminal", "ip dhcp server", "pool P"] } else { vec!["enable", "configure terminal", "ip dhcp pool P"] },
                    "route map" => vec!["enable", "configure terminal", "route-map M permit 10"],
                    "switchvlan" => vec!["enable", "configure terminal", "switchvlan-configuration"],
                    "switchvlan port" => vec!["enable", "configure terminal", "switchvlan-configuration", i],
                    "spantree" => vec!["enable", "configure terminal", "spantree"],
                    "spantree port" => vec!["enable", "configure terminal", "spantree", i],
                    "lacp" => vec!["enable", "configure terminal", "lacp"],
                    "lacp port" => vec!["enable", "configure terminal", "lacp", i],
                    "vrrp" => vec!["enable", "configure terminal", "vrrp"],
                    "vrrp port" => vec!["enable", "configure terminal", "vrrp", i],
                    "vlan tags" => vec!["enable", "configure terminal", "vlan-configuration"],
                    "vlan tags port" => vec!["enable", "configure terminal", "vlan-configuration", "interface gei-0/1/0/1.5"],
                    "lldp port" => vec!["enable", "configure terminal", "lldp", i],
                    "lldp" => vec!["enable", "configure terminal", "lldp"],
                    "ike proposal" => vec!["enable", "configure terminal", "crypto isakmp policy 1"],
                    "ipsec transform" => vec!["enable", "configure terminal", "crypto ipsec transform-set T esp-aes"],
                    "ipsec profile" => vec!["enable", "configure terminal", "crypto ipsec profile Y"],
                    "dhcp" => vec!["enable", "configure terminal", "dhcp"],
                    "dhcp interface" => vec!["enable", "configure terminal", "dhcp", i],
                    "gre-config" => vec!["enable", "configure terminal", "gre-config"],
                    "gre-config interface" => vec!["enable", "configure terminal", "interface gre_tunnel1", "exit", "gre-config", "interface gre_tunnel1"],
                    "dhcp relay group" => vec!["enable", "configure terminal", "ip dhcp relay server group 1"],
                    "bgp neighbor" => vec!["enable", "configure terminal", "router bgp 1", "neighbor 1.1.1.1"],
                    "bgp neighbor ipv4" => vec!["enable", "configure terminal", "router bgp 1", "neighbor 1.1.1.1", "remote-as 2", "address-family ipv4 unicast"],
                    "rip" => vec!["enable", "configure terminal", "router rip"],
                    "isis" => vec!["enable", "configure terminal", "router isis"],
                    "vrrp group" => vec!["enable", "configure terminal", i, "vrrp-group 1"],
                    m => panic!("{v}: what is {m}? {c}"),
                };
                if v != "dell" && mode == "vrrp group" {
                    panic!("{c}");
                }
                run(&mut e, "D", &into);
                let line: Vec<String> = c["command"].as_str().unwrap().split(' ').map(|w| match w {
                    "A.B.C.D" => "10.1.1.1".into(),
                    "MASK" => "255.255.255.0".into(),
                    "PREFIX" => "10.1.1.0/24".into(),
                    "IFACE" => port.to_string(),
                    "VLANS" => "7".into(),
                    "X:X::X" => "2001:db8::1".into(),
                    "X:X::X/N" => "2001:db8:1::/64".into(),
                    "WORD" => "abc".into(),
                    "LINE" => {
                        let c = c["command"].as_str().unwrap();
                        if c.starts_with("do ") { "show version" } else if c.contains("prepend") { "65001" } else if c.starts_with("access-list") { "any" } else if c.ends_with("permit LINE") || c.ends_with("deny LINE") { "ip any any" } else if c.contains("range") { port } else { "permit ip any any" }.into()
                    }
                    w if w.starts_with('<') => w[1..].split('-').next().unwrap().to_string(),
                    w => w.to_string(),
                }).collect();
                let r = try_line(&mut e, "D", &line.join(" "));
                assert!(!matches!(r["error"].as_str(), Some("invalid" | "incomplete" | "ambiguous" | "unsupported")), "{v} {kind} {mode}: {}: {r}", line.join(" "));
            }
        }
    }
}

/// VLANs, a trunk, a router between networks, OSPF and BGP, typed in the words of each.
#[test]
fn each_builds_a_network_in_its_own_words() {
    let sw = |v: &str| -> Vec<&'static str> {
        match v {
            "ruijie" => vec!["enable", "configure terminal", "vlan 10", "name OFFICE", "exit", "vlan 20", "exit", "interface GigabitEthernet 0/1", "switchport access vlan 10", "interface g0/2", "switchport access vlan 20", "interface VLAN 10", "ip address 10.0.10.1 255.255.255.0", "interface vlan 20", "ip address 10.0.20.1 255.255.255.0", "interface g0/24", "no switchport", "ip address 10.9.0.1 255.255.255.252", "router ospf 1", "network 10.0.0.0 0.255.255.255 area 0", "end", "write"],
            "dell" => vec!["configure terminal", "interface vlan 10", "vlan-name OFFICE", "ip address 10.0.10.1/24", "ip ospf 1 area 0", "interface vlan 20", "ip address 10.0.20.1/24", "exit", "interface ethernet 1/1/1", "switchport access vlan 10", "interface ethernet 1/1/2", "switchport access vlan 20", "router ospf 1", "exit", "interface vlan 10", "ip ospf 1 area 0", "interface vlan 20", "ip ospf 1 area 0", "interface ethernet 1/1/24", "no switchport", "ip address 10.9.0.1/30", "ip ospf 1 area 0", "end", "write memory"],
            _ => vec!["enable", "configure terminal", "switchvlan-configuration", "vlan 10", "name OFFICE", "exit", "vlan 20", "exit", "interface gei-0/1/1/1", "switchport access vlan 10", "exit", "interface gei-0/1/1/2", "switchport access vlan 20", "exit", "exit", "interface vlan10", "ip address 10.0.10.1 255.255.255.0", "interface vlan20", "ip address 10.0.20.1 255.255.255.0", "interface gei-0/1/1/24", "switch attribute disable", "ip address 10.9.0.1 255.255.255.252", "router ospf 1", "network 10.0.0.0 0.255.255.255 area 0", "end", "write"],
        }
    };
    for v in KIN {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": "l3switch", "name": "SW", "vendor": v}));
        call(&mut e, json!({"op": "add", "kind": "router", "name": "R"}));
        for (h, p) in [("A", "1"), ("B", "2")] {
            call(&mut e, json!({"op": "add", "kind": "host", "name": h}));
            let port = match v { "ruijie" => format!("SW:g0/{p}"), "dell" => format!("SW:ethernet1/1/{p}"), _ => format!("SW:gei-0/1/1/{p}") };
            call(&mut e, json!({"op": "link", "a": format!("{h}:eth0"), "b": port}));
        }
        let up = match v { "ruijie" => "SW:g0/24", "dell" => "SW:ethernet1/1/24", _ => "SW:gei-0/1/1/24" };
        call(&mut e, json!({"op": "link", "a": "R:g0/0", "b": up}));
        run(&mut e, "SW", &sw(v));
        run(&mut e, "R", &["enable", "conf t", "interface g0/0", "ip address 10.9.0.2 255.255.255.252", "no shutdown", "interface lo0", "ip address 172.16.0.1 255.255.255.0", "ip ospf network point-to-point"][..7]);
        run(&mut e, "R", &["router ospf 1", "network 0.0.0.0 255.255.255.255 area 0", "exit", "lldp run", "end"]);
        run(&mut e, "A", &["ip 10.0.10.5/24 10.0.10.1"]);
        run(&mut e, "B", &["ip 10.0.20.5/24 10.0.20.1"]);
        assert!(ping(&mut e, "A", "B") > 3, "{v}\n{}", text(&mut e, "SW"));
        assert!(ping(&mut e, "A", "172.16.0.1") > 3, "{v}\n{}", text(&mut e, "SW"));
        let (near, routes, lldp) = match v {
            "ruijie" => ("show ip ospf neighbor", "show ip route", "show lldp neighbors"),
            "dell" => ("show ip ospf neighbor", "show ip route", "show lldp neighbors"),
            _ => ("show ip ospf neighbor", "show ip forwarding route", "show lldp neighbor brief"),
        };
        let t = run(&mut e, "SW", &[near]);
        has(&t, &["FULL", "10.9.0.2"]);
        let t2 = run(&mut e, "SW", &[routes]);
        has(&t2, &["172.16.0.1", "10.0.10.0/24"]);
        let t3 = run(&mut e, "SW", &[lldp]);
        has(&t3, &["R"]);
        println!("---- {v}\n{}\n{t}\n{t2}\n{t3}", text(&mut e, "SW"));
        for s in match v { "ruijie" => vec!["show vlan", "show interface status", "show ip interface brief", "show mac-address-table", "show spanning-tree"], "dell" => vec!["show vlan", "show interface status", "show ip interface brief", "show mac address-table", "show ip arp", "show spanning-tree"], _ => vec!["show vlan", "show interface brief", "show ip interface brief", "show mac table", "show arp", "show spantree instance 0"] } {
            println!("{s}\n{}", run(&mut e, "SW", &[s]).lines().take(14).collect::<Vec<_>>().join("\n"));
        }
    }
}

const ROUTER: &[&str] = &[
    "description to the world", "interface g0/0|ip address 10.0.0.1 255.255.255.0|no shutdown", "interface g0/1|ip address 10.0.1.1 255.255.255.0|ip address 10.0.2.1 255.255.255.0 secondary|no shutdown|description LAN", "interface lo0|ip address 1.1.1.1 255.255.255.255",
    "router ospf 1|router-id 1.1.1.1|network 10.0.0.0 0.0.255.255 area 0|redistribute static|default-information originate always", "interface g0/1|ip ospf cost 50|ip ospf priority 7", "ip route 192.168.0.0 255.255.0.0 10.0.0.9", "ip route 0.0.0.0 0.0.0.0 10.0.0.254 200",
    "ip access-list extended WEB|permit tcp 10.0.1.0 0.0.0.255 any eq 80|permit udp any host 8.8.8.8 eq 53|deny ip any any", "interface g0/1|ip access-group WEB in", "interface g0/1|vrrp 5 ip 10.0.1.254|vrrp 5 priority 120|no vrrp 5 preempt",
    "router bgp 65001|neighbor 10.0.0.2 remote-as 65002|neighbor 10.0.0.2 description ISP|neighbor 1.1.1.2 remote-as 65001|neighbor 1.1.1.2 update-source lo0|neighbor 1.1.1.2 next-hop-self|network 10.0.1.0 mask 255.255.255.0|redistribute connected",
    "ipv6 router ospf 1|router-id 1.1.1.1", "interface g0/1|ipv6 address 2001:db8:1::1/64|ipv6 ospf 1 area 0", "ipv6 route 2001:db8:9::/48 2001:db8:1::9", "interface g0/2|shutdown", "interface g0/2|no shutdown", "interface g0/2.30|encapsulation dot1Q 30|ip address 10.0.30.1 255.255.255.0",
    "interface g0/1|no ip address 10.0.2.1 255.255.255.0 secondary", "interface g0/1|ip address 10.0.1.2 255.255.255.0", "interface g0/1|no ip ospf cost", "router ospf 1|no redistribute static|passive-interface g0/1", "router bgp 65001|no neighbor 1.1.1.2", "router bgp 65001|no network 10.0.1.0 mask 255.255.255.0",
    "interface g0/1|no ip access-group WEB in", "no ip access-list extended WEB", "no ip route 192.168.0.0 255.255.0.0 10.0.0.9", "interface g0/1|no vrrp 5", "no interface lo0", "no router ospf 1", "no router bgp 65001", "no interface g0/2.30", "hostname EDGE", "no lldp run",
];
const RULES: &[&str] = &[
    "ip prefix-list P seq 5 permit 10.0.0.0/8 le 24", "route-map M permit 10|match ip address prefix-list P|set local-preference 200", "router bgp 65001|neighbor 10.0.0.2 password geheim|neighbor 10.0.0.2 route-map M in|neighbor 10.0.0.2 prefix-list P out|neighbor 10.0.0.2 timers 10 30|aggregate-address 10.0.0.0 255.255.0.0 summary-only",
    "router bgp 65001|no neighbor 10.0.0.2 route-map M in|no neighbor 10.0.0.2 password", "route-map M permit 10|set local-preference 300", "router bgp 65001|no aggregate-address 10.0.0.0 255.255.0.0", "no route-map M",
    "ip dhcp pool LAN|network 10.0.1.0 255.255.255.0|default-router 10.0.1.2|dns-server 8.8.8.8", "ip dhcp pool LAN|dns-server 9.9.9.9", "interface g0/1|ip helper-address 10.0.0.77", "interface g0/1|no ip helper-address 10.0.0.77", "no ip dhcp pool LAN",
    "interface tunnel1|ip address 10.5.0.1 255.255.255.252|tunnel source g0/0|tunnel destination 10.0.0.2", "no interface tunnel1",
];
const NAT: &[&str] = &["ip access-list standard INSIDE|permit 10.0.1.0 0.0.0.255", "interface g0/1|ip nat inside", "interface g0/0|ip nat outside", "ip nat inside source list INSIDE interface g0/0 overload", "ip nat inside source static tcp 10.0.1.5 80 interface g0/0 8080", "no ip nat inside source static tcp 10.0.1.5 80 interface g0/0 8080", "no ip nat inside source list INSIDE interface g0/0 overload"];
const SWITCH: &[&str] = &[
    "vlan 10|name OFFICE", "vlan 20,30", "interface g1/0/1|switchport mode access|switchport access vlan 10|spanning-tree portfast|description PC", "interface g1/0/24|switchport mode trunk", "interface g1/0/23|switchport mode trunk|switchport trunk allowed vlan 10,20|switchport trunk native vlan 99",
    "interface vlan10|ip address 10.0.10.1 255.255.255.0|no shutdown", "interface g1/0/23|switchport trunk allowed vlan 10,30", "interface g1/0/23|switchport trunk allowed vlan remove 30", "spanning-tree vlan 1-4094 priority 4096", "interface range g1/0/3-4|channel-group 1 mode active", "interface port-channel1|switchport mode trunk|switchport trunk allowed vlan 10,20",
    "interface g1/0/5|no switchport|ip address 10.7.0.1 255.255.255.0", "interface g1/0/5|no ip address|switchport", "interface g1/0/1|no spanning-tree portfast|no description", "interface g1/0/23|switchport mode access|no switchport trunk allowed vlan|no switchport trunk native vlan", "vlan 10|name DESK", "interface g1/0/4|no channel-group", "no interface vlan10", "no vlan 30", "spanning-tree mode rapid-pvst",
];

fn wishes(v: &str, kind: &str, all: &[&str]) {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
    call(&mut e, json!({"op": "add", "kind": kind, "name": "C"}));
    for w in all {
        let lines: Vec<&str> = w.split('|').collect();
        // Names of the ports of this device: the words are Cisco's.
        let own: Vec<String> = lines.iter().map(|l| {
            let mut l = l.to_string();
            for k in (0..=24).rev() {
                let (r, s) = (format!("g0/{k}"), format!("g1/0/{k}"));
                let port = |n: usize| match v { "ruijie" => if kind == "router" { format!("GigabitEthernet0/{k}") } else { format!("GigabitEthernet0/{n}") }, "dell" => if kind == "router" { format!("ethernet1/1/{}", k + 1) } else { format!("ethernet1/1/{n}") }, _ => if kind == "router" { format!("gei-0/1/0/{}", k + 1) } else { format!("gei-0/1/1/{n}") } };
                l = if kind == "router" { l.replace(&r, &port(k)) } else { l.replace(&s, &port(k)) };
            }
            l.replace("lo0", match v { "ruijie" => "Loopback0", _ => "loopback0" })
        }).collect();
        if own[0].starts_with("interface range") {
            let port = |n: usize| match v { "ruijie" => format!("GigabitEthernet0/{n}"), "dell" => format!("ethernet1/1/{n}"), _ => format!("gei-0/1/1/{n}") };
            for n in [3, 4] {
                one(&mut e, v, &[format!("interface {}", port(n)), own[1].clone()]);
            }
        } else {
            one(&mut e, v, &own);
        }
    }
}

fn one(e: &mut Engine, v: &str, own: &[String]) {
    let before = text(e, "D");
    let r = call(e, json!({"op": "wish", "device": "D", "text": own.join("\n")}));
    let cmds: Vec<String> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    for c in &cmds {
        let x = try_line(e, "D", c);
        assert_eq!(x["error"], Value::Null, "{v}: {own:?}\n{c}: {x}\nof {cmds:#?}\nbefore\n{before}");
    }
    let again = call(e, json!({"op": "wish", "device": "D", "text": own.join("\n")}));
    // Taking away twice is refused by Cisco; adding twice changes nothing.
    assert!(again["commands"].as_array().unwrap().is_empty(), "{v}: {own:?}\nsent {cmds:#?}\nstill {again}\nnow\n{}", text(e, "D"));
    // The text alone builds the same device.
    let t = text(e, "D");
    let kind = call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|d| d["name"] == "D").unwrap()["kind"].as_str().unwrap().to_string();
    let mut f = Engine::new("y");
    call(&mut f, json!({"op": "add", "kind": kind, "name": "D", "vendor": v}));
    let bad = call(&mut f, json!({"op": "configure", "device": "D", "text": t, "replace": true}));
    let u = text(&mut f, "D");
    assert_eq!(t, u, "{v}: {own:?}: {bad}");
}

#[test]
fn what_cisco_would_be_told_is_said_in_their_words() {
    for v in KIN {
        wishes(v, "router", ROUTER);
        wishes(v, "l3switch", SWITCH);
        if v != "zte" {
            wishes(v, "router", &[&ROUTER[..12], RULES].concat());
        }
    }
    wishes("ruijie", "router", &[&ROUTER[..12], NAT].concat());
}

/// BGP from Dell to ZTE over Ruijie, bundles and a shared gateway, all typed by hand.
#[test]
fn bgp_bundles_and_gateways_work_between_them() {
    let mut e = Engine::new("x");
    for (n, v) in [("D", "dell"), ("R", "ruijie"), ("Z", "zte")] {
        call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v}));
    }
    call(&mut e, json!({"op": "link", "a": "D:ethernet1/1/1", "b": "R:g0/0"}));
    call(&mut e, json!({"op": "link", "a": "R:g0/1", "b": "Z:gei-0/1/0/1"}));
    run(&mut e, "D", &["configure terminal", "interface ethernet 1/1/1", "ip address 10.0.0.1/30", "interface loopback 1", "ip address 10.1.0.1/24", "exit", "router bgp 65001", "router-id 1.1.1.1", "neighbor 10.0.0.2", "remote-as 65002"]);
    run(&mut e, "R", &["enable", "configure terminal", "interface g0/0", "ip address 10.0.0.2 255.255.255.252", "interface g0/1", "ip address 10.0.0.5 255.255.255.252", "router bgp 65002", "neighbor 10.0.0.1 remote-as 65001", "neighbor 10.0.0.6 remote-as 65003", "end"]);
    run(&mut e, "Z", &["enable", "configure terminal", "interface gei-0/1/0/1", "ip address 10.0.0.6 255.255.255.252", "interface loopback1", "ip address 10.3.0.1 255.255.255.0", "router bgp 65003", "neighbor 10.0.0.5 remote-as 65002", "network 10.3.0.0 255.255.255.0", "end"]);
    // Dell waits for the word.
    assert!(!run(&mut e, "R", &["show ip route"]).contains("10.1.0.0"));
    run(&mut e, "D", &["no shutdown", "exit", "address-family ipv4 unicast", "network 10.1.0.0/24", "end"]);
    has(&run(&mut e, "Z", &["show ip forwarding route bgp"]), &["10.1.0.0/24", "BGP"]);
    has(&run(&mut e, "D", &["show ip route"]), &["10.3.0.0/24"]);
    has(&run(&mut e, "D", &["show ip bgp summary"]), &["65002"]);
    // Two cables as one between the three kinds of switches.
    let mut e = Engine::new("y");
    let port = |v: &str, k: u32| match v { "ruijie" => format!("g0/{k}"), "dell" => format!("ethernet1/1/{k}"), _ => format!("gei-0/1/1/{k}") };
    for v in KIN {
        call(&mut e, json!({"op": "add", "kind": "l3switch", "name": v, "vendor": v}));
    }
    for (a, b, x, y) in [("ruijie", "dell", 1, 1), ("dell", "zte", 3, 1)] {
        for k in 0..2 {
            call(&mut e, json!({"op": "link", "a": format!("{a}:{}", port(a, x + k)), "b": format!("{b}:{}", port(b, y + k))}));
        }
    }
    run(&mut e, "ruijie", &["enable", "conf t", "interface range g0/1-2", "port-group 1 mode active", "end"]);
    run(&mut e, "dell", &["conf t", "interface ethernet1/1/1", "channel-group 1 mode active", "interface ethernet1/1/2", "channel-group 1 mode active", "interface ethernet1/1/3", "channel-group 2 mode active", "interface ethernet1/1/4", "channel-group 2 mode active", "end"]);
    run(&mut e, "zte", &["enable", "conf t", "interface smartgroup1", "exit", "lacp", "interface smartgroup1", "lacp mode 802.3ad", "exit", "interface gei-0/1/1/1", "smartgroup 1 mode active", "exit", "interface gei-0/1/1/2", "smartgroup 1 mode active", "end"]);
    has(&run(&mut e, "ruijie", &["show aggregateport summary"]), &["Ag1", "Gi 0/1,Gi 0/2"]);
    has(&run(&mut e, "dell", &["show port-channel summary"]), &["(P)"]);
    has(&run(&mut e, "zte", &["show lacp 1 internal"]), &["[*SA]", "ACTIVE"]);
    // One gateway of two.
    run(&mut e, "ruijie", &["conf t", "interface vlan 1", "ip address 10.0.0.2 255.255.255.0", "vrrp 1 ip 10.0.0.1", "end"]);
    run(&mut e, "dell", &["conf t", "interface vlan 1", "ip address 10.0.0.3/24", "vrrp-group 1", "virtual-address 10.0.0.1", "priority 150", "end"]);
    run(&mut e, "zte", &["conf t", "interface vlan1", "ip address 10.0.0.4 255.255.255.0", "exit", "vrrp", "interface vlan1", "vrrp 1 ipv4 10.0.0.1", "vrrp 1 priority 120", "end"]);
    has(&run(&mut e, "dell", &["show vrrp brief"]), &["Master"]);
    has(&run(&mut e, "zte", &["show vrrp brief"]), &["Backup"]);
    has(&run(&mut e, "ruijie", &["show vrrp brief"]), &["Backup"]);
}
