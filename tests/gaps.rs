//! What the older brands did not have yet: bundles, OSPFv3, BGP rules, tunnels, and the rest of ZTE.
use netzy::Engine;
use serde_json::{json, Value};

const ALL: [&str; 11] = ["cisco", "arista", "huawei", "comware", "aruba", "juniper", "nokia", "mikrotik", "ruijie", "dell", "zte"];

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
fn add(e: &mut Engine, kind: &str, name: &str, v: &str) {
    call(e, json!({"op": "add", "kind": kind, "name": name, "vendor": v}));
}
/// The nth port of a device, from one.
fn port(e: &mut Engine, d: &str, n: usize) -> String {
    call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["interfaces"][n - 1]["name"].as_str().unwrap().into()
}

/// Sends what comes out of a wish in Cisco's words. `%1` is the first port.
fn wish(e: &mut Engine, d: &str, w: &str) -> Vec<String> {
    let mut own = w.replace('|', "\n");
    for k in (1..=4).rev() {
        let p = port(e, d, k);
        own = own.replace(&format!("%{k}"), &p);
    }
    let before = text(e, d);
    let r = call(e, json!({"op": "wish", "device": d, "text": own}));
    let cmds: Vec<String> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    for c in &cmds {
        let x = try_line(e, d, c);
        assert_eq!(x["error"], Value::Null, "{d}: {own}\n{c}: {x}\nof {cmds:#?}\nbefore\n{before}");
    }
    let again = call(e, json!({"op": "wish", "device": d, "text": own}));
    let as_is = cmds.iter().skip(2).take(cmds.len().saturating_sub(3)).map(|s| s.trim()).eq(own.lines().map(|s| s.trim()));
    assert!(as_is || again["commands"].as_array().unwrap().is_empty(), "{d}: {own}\nsent {cmds:#?}\nstill {again}\nnow\n{}", text(e, d));
    // The text alone builds the same device.
    let t = text(e, d);
    let s = call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap().clone();
    let mut f = Engine::new("y");
    add(&mut f, s["kind"].as_str().unwrap(), d, s["vendor"].as_str().unwrap());
    let bad = call(&mut f, json!({"op": "configure", "device": d, "text": t, "replace": true}));
    assert_eq!(t, text(&mut f, d), "{d}: {own}: {bad}");
    cmds
}
fn wishes(v: &str, kind: &str, all: &[&str]) -> (Engine, Vec<String>) {
    let mut e = Engine::new("x");
    add(&mut e, kind, "D", v);
    let mut sent = vec![];
    for w in all {
        sent.extend(wish(&mut e, "D", w));
    }
    (e, sent)
}

#[test]
fn bundles_are_wished_for() {
    for v in &ALL[1..] {
        wishes(v, "l3switch", &[
            "vlan 10,20", "interface %1|channel-group 1 mode active", "interface %2|channel-group 1 mode active",
            "interface port-channel1|switchport mode trunk|switchport trunk allowed vlan 10,20", "interface port-channel1|description UP",
            "interface %3|channel-group 2 mode on", "interface %4|channel-group 2 mode on", "interface port-channel2|switchport mode access|switchport access vlan 10",
            "interface %2|no channel-group",
        ]);
    }
}

#[test]
fn everybody_bundles_with_everybody() {
    for (a, b) in [("aruba", "juniper"), ("juniper", "nokia"), ("nokia", "mikrotik"), ("mikrotik", "cisco"), ("aruba", "zte")] {
        let mut e = Engine::new("x");
        for v in [a, b] {
            add(&mut e, "l3switch", v, v);
        }
        for k in 1..3 {
            let (x, y) = (port(&mut e, a, k), port(&mut e, b, k));
            call(&mut e, json!({"op": "link", "a": format!("{a}:{x}"), "b": format!("{b}:{y}")}));
        }
        for (v, ip) in [(a, "10.0.10.1"), (b, "10.0.10.2")] {
            for w in ["vlan 10", "interface %1|channel-group 1 mode active", "interface %2|channel-group 1 mode active", "interface port-channel1|switchport mode trunk|switchport trunk allowed vlan 1,10"] {
                wish(&mut e, v, w);
            }
            wish(&mut e, v, &format!("interface vlan10|ip address {ip} 255.255.255.0|no shutdown"));
        }
        assert!(ping(&mut e, a, "10.0.10.2") > 2, "{a} {b}\n{}\n{}", text(&mut e, a), text(&mut e, b));
        for v in [a, b] {
            match v {
                "aruba" => has(&run(&mut e, v, &["show lacp interfaces"]), &["lag1", "ALFNCD"]),
                "juniper" => has(&run(&mut e, v, &["show lacp interfaces"]), &["Aggregated interface: ae1", "Collecting distributing"]),
                "nokia" => has(&run(&mut e, v, &["show lag lacp-state"]), &["LACP State for lag1", "IN_SYNC/True"]),
                "mikrotik" => has(&run(&mut e, v, &["/interface/bonding/monitor bond1"]), &["mode: 802.3ad", "active-ports"]),
                _ => {}
            }
        }
    }
}

#[test]
fn bundles_in_their_own_words() {
    let mut e = Engine::new("x");
    add(&mut e, "switch", "A", "aruba");
    run(&mut e, "A", &["configure terminal", "vlan 10", "interface lag 1", "no shutdown", "no routing", "vlan trunk allowed 10", "lacp mode active", "interface 1/1/1", "no shutdown", "lag 1", "interface 1/1/2", "lag 1", "end"]);
    has(&text(&mut e, "A"), &["interface lag 1", "lacp mode active", "    lag 1"]);
    add(&mut e, "switch", "J", "juniper");
    run(&mut e, "J", &["configure", "set chassis aggregated-devices ethernet device-count 2", "set interfaces ge-0/0/1 ether-options 802.3ad ae0", "set interfaces ge-0/0/2 ether-options 802.3ad ae0", "set interfaces ae0 aggregated-ether-options lacp active", "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk", "set interfaces ae0 unit 0 family ethernet-switching vlan members all", "commit"]);
    add(&mut e, "switch", "N", "nokia");
    run(&mut e, "N", &["enter candidate", "set / interface lag3 admin-state enable", "set / interface lag3 lag lag-type lacp", "set / interface lag3 lag lacp lacp-mode ACTIVE", "set / interface ethernet-1/1 admin-state enable", "set / interface ethernet-1/1 ethernet aggregate-id lag3", "commit now"]);
    add(&mut e, "router", "M", "mikrotik");
    run(&mut e, "M", &["/interface/bonding/add name=lan slaves=ether2,ether3 mode=802.3ad", "/ip/address/add address=10.0.0.1/24 interface=lan"]);
    has(&text(&mut e, "M"), &["/interface bonding add name=lan slaves=ether2,ether3 mode=802.3ad"]);
}

#[test]
fn ospfv3_between_nokia_mikrotik_and_the_rest() {
    for (a, b) in [("nokia", "mikrotik"), ("mikrotik", "cisco"), ("juniper", "nokia")] {
        let mut e = Engine::new("x");
        for (n, (v, me)) in [(a, "1"), (b, "2")].into_iter().enumerate() {
            add(&mut e, "router", v, v);
            wish(&mut e, v, "ipv6 unicast-routing");
            wish(&mut e, v, &format!("ipv6 router ospf 1|router-id {me}.{me}.{me}.{me}|exit|interface %1|no shutdown|ipv6 address 2001:db8:12::{}/64|ipv6 ospf 1 area 0", n + 1));
            wish(&mut e, v, &format!("interface %2|no shutdown|ipv6 address 2001:db8:{me}::1/64|ipv6 ospf 1 area 0"));
            wish(&mut e, v, "interface %1|ipv6 ospf cost 7");
        }
        let (x, y) = (port(&mut e, a, 1), port(&mut e, b, 1));
        call(&mut e, json!({"op": "link", "a": format!("{a}:{x}"), "b": format!("{b}:{y}")}));
        for v in [a, b] {
            let s = format!("s{v}");
            add(&mut e, "pc", &s, "cisco");
            let p = port(&mut e, v, 2);
            let q = port(&mut e, &s, 1);
            call(&mut e, json!({"op": "link", "a": format!("{v}:{p}"), "b": format!("{s}:{q}")}));
        }
        assert!(ping(&mut e, a, "2001:db8:2::1") > 2, "{a} {b}\n{}\n{}", text(&mut e, a), text(&mut e, b));
        for (v, other) in [(a, "2.2.2.2"), (b, "1.1.1.1")] {
            match v {
                "nokia" => has(&run(&mut e, v, &["show network-instance default protocols ospf neighbor"]), &[other]),
                "mikrotik" => has(&run(&mut e, v, &["/routing ospf neighbor print"]), &[other]),
                _ => {}
            }
        }
    }
}

#[test]
fn both_ospfs_side_by_side() {
    for v in ["nokia", "mikrotik"] {
        // The second does not push the first out.
        let (mut e, _) = wishes(v, "router", &["interface %1|no shutdown|ip address 10.0.0.1 255.255.255.0|ipv6 address 2001:db8::1/64", "router ospf 1|network 10.0.0.0 0.0.0.255 area 0", "ipv6 router ospf 1|exit|interface %1|ipv6 ospf 1 area 0"]);
        let t = into(&mut e, "D", "cisco");
        has(&t, &["ip ospf 1 area 0", "ipv6 ospf 1 area 0"]);
        let (mut e, _) = wishes(v, "router", &[
            "interface %1|no shutdown|ip address 10.0.0.1 255.255.255.0", "router ospf 1|network 10.0.0.0 0.0.0.255 area 0",
            "ipv6 unicast-routing", "interface %1|ipv6 address 2001:db8::1/64", "ipv6 router ospf 1|router-id 3.3.3.3", "interface %1|ipv6 ospf 1 area 5",
            "router ospf 1|router-id 4.4.4.4", "interface %1|ip ospf cost 30", "interface %1|ipv6 ospf cost 40", "no ipv6 router ospf 1",
        ]);
        let t = text(&mut e, "D");
        assert!(t.contains("4.4.4.4") && !t.contains("3.3.3.3") && !t.contains("ospf-v3") && !t.contains("version=3"), "{t}");
    }
    let mut e = Engine::new("x");
    add(&mut e, "router", "M", "mikrotik");
    run(&mut e, "M", &["/ipv6/address/add address=2001:db8::1/64 interface=ether1 advertise=no", "/routing/ospf/instance/add name=v3 version=3 router-id=1.1.1.1", "/routing/ospf/area/add name=bb instance=v3 area-id=0.0.0.0", "/routing/ospf/interface-template/add interfaces=ether1 area=bb cost=5"]);
}

const RULES: &[&str] = &[
    "interface %1|no shutdown|ip address 10.0.0.1 255.255.255.0",
    "router bgp 65001|neighbor 10.0.0.2 remote-as 65002|network 10.1.0.0 mask 255.255.0.0",
    "ip prefix-list MINE seq 5 permit 10.1.0.0/16|ip prefix-list MINE seq 10 permit 10.2.0.0/16 le 24",
    "ip prefix-list DEEP seq 5 permit 10.0.0.0/8 ge 20 le 28",
    "router bgp 65001|neighbor 10.0.0.2 prefix-list MINE out",
    "ip prefix-list MINE seq 7 permit 10.7.0.0/16",
    "route-map IN permit 10|match ip address prefix-list DEEP|set local-preference 200",
    "route-map IN permit 20|set metric 50",
    "router bgp 65001|neighbor 10.0.0.2 route-map IN in",
    "route-map IN permit 15|match ip address prefix-list MINE|set as-path prepend 65001 65001",
    "route-map IN deny 5|match ip address prefix-list MINE",
    "router bgp 65001|neighbor 10.0.0.2 password Secret1|neighbor 10.0.0.2 timers 10 30",
    "router bgp 65001|neighbor 10.0.0.9 remote-as 65001|neighbor 10.0.0.9 route-reflector-client",
    "router bgp 65001|neighbor 10.0.0.9 next-hop-self|neighbor 10.0.0.2 default-originate",
    "router bgp 65001|no neighbor 10.0.0.2 prefix-list MINE out|neighbor 10.0.0.2 route-map IN out",
    "router bgp 65001|no neighbor 10.0.0.2 route-map IN in|no neighbor 10.0.0.2 password|no neighbor 10.0.0.2 timers",
    "no route-map IN permit 20", "router bgp 65001|no neighbor 10.0.0.2 route-map IN out", "no route-map IN", "no ip prefix-list DEEP",
];

#[test]
fn rules_for_routes_are_wished_for() {
    for v in ["aruba", "juniper", "nokia", "mikrotik", "zte"] {
        let kind = if v == "aruba" { "l3switch" } else { "router" };
        let first = if v == "aruba" { "interface %1|no switchport|ip address 10.0.0.1 255.255.255.0" } else { RULES[0] };
        wishes(v, kind, &[&[first], &RULES[1..]].concat());
        if v != "mikrotik" {
            wishes(v, kind, &[&[first, RULES[1]], &["router bgp 65001|aggregate-address 10.8.0.0 255.248.0.0 summary-only|network 10.9.0.0 mask 255.255.0.0", "router bgp 65001|no aggregate-address 10.8.0.0 255.248.0.0"][..]].concat());
        }
    }
}

/// D tells and takes under rules, C is a Cisco router on the other side.
#[test]
fn rules_for_routes_work() {
    for v in ["cisco", "aruba", "juniper", "nokia", "mikrotik", "zte", "dell"] {
        let mut e = Engine::new("x");
        let kind = if v == "aruba" { "l3switch" } else { "router" };
        add(&mut e, kind, "D", v);
        add(&mut e, "router", "C", "cisco");
        let (a, b) = (port(&mut e, "D", 1), port(&mut e, "C", 1));
        call(&mut e, json!({"op": "link", "a": format!("D:{a}"), "b": format!("C:{b}")}));
        run(&mut e, "C", &["enable", "conf t", "interface g0/0", "ip address 10.0.0.2 255.255.255.0", "no shutdown", "ip route 20.1.0.0 255.255.0.0 Null0", "ip route 20.2.0.0 255.255.0.0 Null0", "ip route 30.0.0.0 255.0.0.0 Null0", "router bgp 65002", "neighbor 10.0.0.1 remote-as 65001", "neighbor 10.0.0.1 password Secret1", "redistribute static", "end"]);
        for w in [
            if v == "aruba" { "interface %1|no switchport|ip address 10.0.0.1 255.255.255.0" } else { RULES[0] },
            "ip route 10.1.0.0 255.255.0.0 Null0|ip route 10.2.0.0 255.255.0.0 Null0",
            "router bgp 65001|neighbor 10.0.0.2 remote-as 65002|network 10.1.0.0 mask 255.255.0.0|network 10.2.0.0 mask 255.255.0.0",
        ] {
            wish(&mut e, "D", w);
        }
        assert!(!run(&mut e, "C", &["show ip route bgp"]).contains("10.1.0.0"), "{v}: without the password");
        wish(&mut e, "D", "router bgp 65001|neighbor 10.0.0.2 password Secret1");
        has(&run(&mut e, "C", &["show ip route bgp"]), &["10.1.0.0", "10.2.0.0"]);
        wish(&mut e, "D", "ip prefix-list ONE seq 5 permit 10.1.0.0/16|router bgp 65001|neighbor 10.0.0.2 prefix-list ONE out");
        let t = run(&mut e, "C", &["show ip route bgp"]);
        assert!(t.contains("10.1.0.0") && !t.contains("10.2.0.0"), "{v}: {t}\n{}", text(&mut e, "D"));
        wish(&mut e, "D", "ip prefix-list TWENTY seq 5 permit 20.0.0.0/8 le 24|route-map IN permit 10|match ip address prefix-list TWENTY|set local-preference 250|set metric 77|exit|router bgp 65001|neighbor 10.0.0.2 route-map IN in");
        let nets = |e: &mut Engine| run(e, "D", &[match v { "juniper" => "show route protocol bgp", "nokia" => "show network-instance default route-table ipv4-unicast summary", "mikrotik" => "/ip route print", "zte" => "show ip forwarding route", _ => "show ip route" }]);
        run(&mut e, "D", if matches!(v, "cisco" | "arista" | "zte") { &["enable"] } else { &[] });
        let t = nets(&mut e);
        assert!(t.contains("20.1.0.0") && t.contains("20.2.0.0") && !t.contains("30.0.0.0"), "{v}: {t}\n{}", text(&mut e, "D"));
        wish(&mut e, "D", "route-map OUT permit 10|match ip address prefix-list ONE|set metric 33|set as-path prepend 65001 65001|exit|router bgp 65001|no neighbor 10.0.0.2 prefix-list ONE out|neighbor 10.0.0.2 route-map OUT out");
        let t = run(&mut e, "C", &["show ip bgp"]);
        let line = t.lines().find(|l| l.contains("10.1.0.0")).unwrap_or("");
        assert!(line.contains("33") && line.contains("65001 65001 65001") && !t.contains("10.2.0.0"), "{v}: {t}\n{}", text(&mut e, "D"));
    }
}

#[test]
fn rules_in_their_own_words() {
    let mut e = Engine::new("x");
    add(&mut e, "router", "J", "juniper");
    run(&mut e, "J", &["configure", "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24", "set routing-options autonomous-system 65001", "set protocols bgp group up type external", "set protocols bgp group up peer-as 65002", "set protocols bgp group up neighbor 10.0.0.2 import TAKE", "set protocols bgp group up hold-time 30",
        "set policy-options policy-statement TAKE term good from route-filter 20.0.0.0/8 upto /24", "set policy-options policy-statement TAKE term good from route-filter 40.0.0.0/8 orlonger", "set policy-options policy-statement TAKE term good then local-preference 150", "set policy-options policy-statement TAKE term good then accept", "set policy-options policy-statement TAKE then reject", "commit and-quit"]);
    let c = into(&mut e, "J", "cisco");
    has(&c, &["ip prefix-list TAKE-10 seq 5 permit 20.0.0.0/8 le 24", "seq 10 permit 40.0.0.0/8 le 32", "route-map TAKE permit 10", "set local-preference 150", "neighbor 10.0.0.2 route-map TAKE in", "timers 10 30"]);
    add(&mut e, "router", "N", "nokia");
    run(&mut e, "N", &["enter candidate", "set / network-instance default type default", "set / network-instance default protocols bgp admin-state enable", "set / network-instance default protocols bgp autonomous-system 65001", "set / network-instance default protocols bgp group up peer-as 65002", "set / network-instance default protocols bgp group up import-policy [ take ]", "set / network-instance default protocols bgp neighbor 10.0.0.2 peer-group up",
        "set / routing-policy prefix-set good prefix 20.0.0.0/8 mask-length-range 16..24", "set / routing-policy policy take default-action policy-result reject", "set / routing-policy policy take statement a match prefix-set good", "set / routing-policy policy take statement a action policy-result accept", "set / routing-policy policy take statement a action bgp local-preference set 150", "commit now"]);
    has(&into(&mut e, "N", "cisco"), &["ip prefix-list good seq 5 permit 20.0.0.0/8 ge 16 le 24", "route-map take permit 10", "neighbor 10.0.0.2 route-map take in"]);
    add(&mut e, "router", "M", "mikrotik");
    run(&mut e, "M", &["/ip/address/add address=10.0.0.1/24 interface=ether1", "/routing/filter/rule/add chain=in rule=\"if (dst in 20.0.0.0/8 && dst-len<=24) {set bgp-local-pref 150; accept;}\"", "/routing/filter/rule/add chain=in rule=\"reject\"", "/routing/bgp/connection/add name=up remote.address=10.0.0.2 remote.as=65002 as=65001 local.role=ebgp input.filter=in hold-time=3m"]);
    has(&into(&mut e, "M", "cisco"), &["route-map in permit 10", "set local-preference 150", "neighbor 10.0.0.2 route-map in in", "timers 60 180"]);
    let r = try_line(&mut e, "M", "/routing/filter/rule/add chain=in rule=\"if (bgp-as-path ~ 5) {accept}\"");
    assert_ne!(r["error"], Value::Null, "{r}");
    // What a list refuses, where lists only allow.
    for v in ["nokia", "mikrotik"] {
        let t = call(&mut e, json!({"op": "convert", "to": v, "text": "hostname X\nip prefix-list P seq 5 deny 10.1.0.0/16\nip prefix-list P seq 10 permit 10.0.0.0/8 le 24\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 prefix-list P in\n"}))["config"].as_str().unwrap().to_string();
        has(&t, &[if v == "nokia" { "policy map-P statement 5 action policy-result reject" } else { "if (dst == 10.1.0.0/16) { reject }" }]);
    }
}
fn into(e: &mut Engine, d: &str, to: &str) -> String {
    let t = text(e, d);
    call(e, json!({"op": "convert", "to": to, "text": t}))["config"].as_str().unwrap().into()
}

#[test]
fn zte_translates_hands_out_addresses_and_digs() {
    let out = &[
        "interface %1|no shutdown|ip address 10.1.0.1 255.255.255.0|ip nat inside", "interface %2|no shutdown|ip address 100.0.0.1 255.255.255.0|ip nat outside",
        "ip access-list standard INSIDE|permit 10.0.0.0 0.255.255.255|exit|ip nat inside source list INSIDE interface %2 overload",
        "ip nat inside source static tcp 10.1.0.20 80 100.0.0.1 8080", "ip nat inside source static 10.1.0.30 100.0.0.30",
        "ip dhcp excluded-address 10.1.0.1 10.1.0.9|ip dhcp pool LAN|network 10.1.0.0 255.255.255.0|default-router 10.1.0.1|dns-server 8.8.8.8",
        "ip dhcp pool LAN|dns-server 9.9.9.9 8.8.8.8", "ip dhcp pool ALPHA|network 10.9.0.0 255.255.255.0|default-router 10.9.0.1",
        "interface %3|no shutdown|ip address 10.3.0.1 255.255.255.0|ip helper-address 10.1.0.77", "interface %4|no shutdown|ip address 10.4.0.1 255.255.255.0|ip helper-address 10.1.0.78",
        "interface %3|no ip helper-address 10.1.0.77", "no ip dhcp pool ALPHA",
        "interface Tunnel1|ip address 10.255.0.1 255.255.255.252|tunnel source %2|tunnel destination 100.0.0.2", "interface Tunnel1|ip mtu 1400|tunnel destination 100.0.0.3",
        "no ip nat inside source static tcp 10.1.0.20 80 100.0.0.1 8080", "interface Tunnel1|no tunnel destination", "no interface Tunnel1", "no ip dhcp pool LAN", "no ip nat inside source list INSIDE interface %2 overload", "interface %4|no ip helper-address",
    ];
    let (_, sent) = wishes("zte", "router", out);
    let sent = sent.join("\n");
    has(&sent, &["ip nat start", "ip nat inside source static tcp 100.0.0.1 8080 10.1.0.20 80", "ip pool LAN", "range 10.1.0.10 10.1.0.254 255.255.255.0", "ip dhcp policy 1 1", "mode server", "ip dhcp relay server group 1", "server 1 10.1.0.77", "gre-config", "tunnel source ipv4 100.0.0.1"]);

    // By hand, and it works.
    let mut e = Engine::new("x");
    for (n, v) in [("Z", "zte"), ("C", "cisco")] {
        add(&mut e, "router", n, v);
    }
    add(&mut e, "pc", "PC", "cisco");
    call(&mut e, json!({"op": "link", "a": "Z:gei-0/1/0/1", "b": "PC:eth0"}));
    call(&mut e, json!({"op": "link", "a": "Z:gei-0/1/0/2", "b": "C:g0/0"}));
    run(&mut e, "C", &["enable", "conf t", "interface g0/0", "ip address 100.0.0.2 255.255.255.0", "no shutdown", "interface lo0", "ip address 10.77.0.1 255.255.255.0", "interface tunnel1", "ip address 10.255.0.2 255.255.255.252", "tunnel source g0/0", "tunnel destination 100.0.0.1", "end"]);
    run(&mut e, "Z", &["enable", "configure terminal", "interface gei-0/1/0/1", "ip address 10.1.0.1 255.255.255.0", "ip nat inside", "exit", "interface gei-0/1/0/2", "ip address 100.0.0.1 255.255.255.0", "ip nat outside", "exit", "ip nat start", "ipv4-access-list IN", "rule 10 permit ip 10.0.0.0 0.255.255.255 any", "exit", "ip nat inside source list IN interface gei-0/1/0/2 overload",
        "ip pool 1", "range 10.1.0.50 10.1.0.60 255.255.255.0", "exit", "ip dhcp pool LAN", "ip-pool 1", "default-router 10.1.0.1", "dns-server 8.8.8.8", "exit", "ip dhcp policy 2 5", "dhcp-pool LAN", "exit", "dhcp", "enable", "interface gei-0/1/0/1", "mode server", "policy 2", "exit", "exit",
        "interface gre_tunnel1", "ip address 10.255.0.1 255.255.255.252", "exit", "gre-config", "interface gre_tunnel1", "tunnel mode ip", "tunnel source ipv4 100.0.0.1", "tunnel destination ipv4 100.0.0.2", "exit", "exit", "ip route 10.77.0.0 255.255.255.0 10.255.0.2", "end"]);
    call(&mut e, json!({"op": "exec", "device": "PC", "command": "ip dhcp", "session": "p"}));
    has(&run(&mut e, "Z", &["show ip dhcp server user"]), &["10.1.0.50"]);
    assert!(ping(&mut e, "PC", "100.0.0.2") > 2, "{}", text(&mut e, "Z"));
    has(&run(&mut e, "Z", &["show ip nat translations"]), &["100.0.0.1"]);
    assert!(ping(&mut e, "Z", "10.255.0.2") > 2, "{}", text(&mut e, "Z"));
    assert!(ping(&mut e, "Z", "10.77.0.1") > 2);
}

const IPSEC: &[&str] = &[
    "interface %1|no shutdown|ip address 100.0.0.1 255.255.255.0",
    "crypto isakmp policy 10|encryption aes 256|hash sha256|authentication pre-share|group 14|exit|crypto isakmp key K3y address 100.0.0.2|crypto ipsec transform-set VPN esp-aes 256 esp-sha256-hmac|mode tunnel|exit|crypto ipsec profile VPN|set transform-set VPN|exit|interface Tunnel1|ip address 10.255.0.1 255.255.255.252|tunnel mode ipsec ipv4|tunnel source %1|tunnel destination 100.0.0.2|tunnel protection ipsec profile VPN",
    "crypto ipsec profile VPN|set pfs group14",
    "crypto isakmp policy 10|group 19", "interface Tunnel1|description HEAD",
    "crypto isakmp policy 20|encryption aes 128|hash sha256|authentication pre-share|group 14",
    "crypto isakmp key 0ther address 100.0.0.3|interface Tunnel2|ip address 10.255.0.5 255.255.255.252|tunnel mode ipsec ipv4|tunnel source %1|tunnel destination 100.0.0.3|tunnel protection ipsec profile VPN",
    "no interface Tunnel2", "no crypto isakmp policy 20", "crypto ipsec profile VPN|no set pfs", "interface Tunnel1|ip address 10.255.0.9 255.255.255.252", "no interface Tunnel1",
];

#[test]
fn encryption_is_wished_for() {
    for v in ["juniper", "arista", "ruijie", "huawei", "comware"] {
        wishes(v, "router", IPSEC);
    }
}

#[test]
fn vpn_between_all_that_encrypt() {
    let all = ["cisco", "arista", "huawei", "comware", "juniper", "mikrotik", "ruijie"];
    for a in all {
        for b in all {
            if a >= b {
                continue;
            }
            let mut e = Engine::new("x");
            add(&mut e, "router", "A", a);
            add(&mut e, "router", "B", b);
            let (x, y) = (port(&mut e, "A", 1), port(&mut e, "B", 1));
            call(&mut e, json!({"op": "link", "a": format!("A:{x}"), "b": format!("B:{y}")}));
            for (d, n) in [("A", 1), ("B", 2)] {
                wish(&mut e, d, &format!("interface %1|no shutdown|ip address 100.0.0.{n} 255.255.255.0"));
                wish(&mut e, d, &format!("interface %2|no shutdown|ip address 10.{n}.0.1 255.255.255.0"));
            }
            let r = e.call(&json!({"op": "vpn", "a": "A", "b": "B", "key": "Secret1"}));
            if [a, b].contains(&"juniper") && [a, b].contains(&"mikrotik") {
                assert!(r["error"].as_str().unwrap().contains("--plain"), "{r}");
                continue;
            }
            assert_eq!(r["ok"], true, "{a} {b}: {r}");
            let t = call(&mut e, json!({"op": "tunnels"}));
            assert!(t[0]["works"] == true && t[0]["guarded"] == true, "{a} {b}: {t}\n{}\n{}", text(&mut e, "A"), text(&mut e, "B"));
            assert!(ping(&mut e, "A", "10.255.0.2") > 2, "{a} {b}");
            // Another key, and it is over.
            call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "remove": true}));
            assert!(call(&mut e, json!({"op": "tunnels"})).as_array().unwrap().is_empty(), "{a} {b}\n{}\n{}", text(&mut e, "A"), text(&mut e, "B"));
        }
    }
}

#[test]
fn ipsec_in_their_own_words() {
    let mut e = Engine::new("x");
    add(&mut e, "router", "J", "juniper");
    add(&mut e, "router", "S", "arista");
    let q = port(&mut e, "S", 1);
    call(&mut e, json!({"op": "link", "a": "J:ge-0/0/0", "b": format!("S:{q}")}));
    run(&mut e, "J", &["configure", "set interfaces ge-0/0/0 unit 0 family inet address 100.0.0.1/24", "set interfaces st0 unit 0 family inet address 10.9.0.1/30",
        "set security ike proposal GOOD authentication-method pre-shared-keys", "set security ike proposal GOOD dh-group group14", "set security ike proposal GOOD authentication-algorithm sha-256", "set security ike proposal GOOD encryption-algorithm aes-256-cbc",
        "set security ike policy P proposals GOOD", "set security ike policy P pre-shared-key ascii-text \"abc\"", "set security ike gateway G ike-policy P", "set security ike gateway G address 100.0.0.2", "set security ike gateway G external-interface ge-0/0/0.0",
        "set security ipsec proposal E protocol esp", "set security ipsec proposal E authentication-algorithm hmac-sha-256-128", "set security ipsec proposal E encryption-algorithm aes-256-cbc", "set security ipsec policy E perfect-forward-secrecy keys group14", "set security ipsec policy E proposals E",
        "set security ipsec vpn V bind-interface st0.0", "set security ipsec vpn V ike gateway G", "set security ipsec vpn V ike ipsec-policy E", "set security ipsec vpn V establish-tunnels immediately", "commit and-quit"]);
    run(&mut e, "S", &["enable", "configure terminal", "interface Ethernet1", "no switchport", "ip address 100.0.0.2/24", "exit", "ip security", "ike policy ours", "version 1", "integrity sha256", "encryption aes256", "dh-group 14", "exit", "sa policy pack", "esp integrity sha256", "esp encryption aes256", "pfs dh-group 14", "exit",
        "profile up", "ike-policy ours", "sa-policy pack", "connection start", "shared-key abc", "mode tunnel", "exit", "exit", "interface Tunnel5", "ip address 10.9.0.2/30", "tunnel mode ipsec", "tunnel source 100.0.0.2", "tunnel destination 100.0.0.1", "tunnel ipsec profile up", "end"]);
    assert!(ping(&mut e, "J", "10.9.0.2") > 2, "{}\n{}\n{}", call(&mut e, json!({"op": "tunnels"})), text(&mut e, "J"), text(&mut e, "S"));
    has(&run(&mut e, "J", &["show security ike security-associations"]), &["100.0.0.2", "UP"]);
    has(&run(&mut e, "J", &["show security ipsec security-associations"]), &["Total active tunnels: 1", "aes-256/sha-256"]);
    has(&run(&mut e, "S", &["show ip security connection"]), &["Tunnel5", "Established"]);
    has(&into(&mut e, "J", "cisco"), &["crypto isakmp key abc address 100.0.0.2", "set pfs group14", "tunnel mode ipsec ipv4"]);
    has(&into(&mut e, "S", "cisco"), &["crypto isakmp key abc address 100.0.0.1", "set pfs group14", "esp-aes 256 esp-sha256-hmac", "tunnel protection ipsec profile up"]);
}


const MARKS: &[&str] = &["cisco", "arista", "ruijie", "dell", "huawei", "comware", "juniper", "aruba", "zte", "nokia", "mikrotik"];

#[test]
fn communities_are_wished_for() {
    for v in MARKS.iter().filter(|v| !matches!(**v, "cisco" | "arista")) {
        let n = if *v == "zte" { "5" } else { "GOOD" };
        let lines: Vec<String> = [
            "ip community-list standard GOOD permit 65002:100|ip community-list standard GOOD permit 65002:200 no-export",
            "route-map IN permit 10|match community GOOD|set local-preference 200",
            "route-map IN permit 20|set community 65001:7 65001:8 additive",
            "ip community-list standard GOOD permit 65002:300",
            "route-map IN permit 20|set community 65001:9",
            "route-map IN permit 20|no set community",
            "route-map IN permit 10|no match community",
            "no route-map IN",
        ].iter().map(|l| l.replace("standard GOOD", if *v == "zte" { "5" } else { "standard GOOD" }).replace("GOOD", n)).collect();
        wishes(v, if *v == "aruba" { "l3switch" } else { "router" }, &lines.iter().map(String::as_str).collect::<Vec<_>>());
    }
}

/// C marks its routes, D prefers the marked one, and what is not to be exported goes no further.
#[test]
fn communities_work() {
    for v in MARKS {
        let mut e = Engine::new("x");
        add(&mut e, if *v == "aruba" { "l3switch" } else { "router" }, "D", v);
        add(&mut e, "router", "C", "cisco");
        add(&mut e, "router", "E", "cisco");
        let (a, a2, b) = (port(&mut e, "D", 1), port(&mut e, "D", 2), port(&mut e, "C", 1));
        call(&mut e, json!({"op": "link", "a": format!("D:{a}"), "b": format!("C:{b}")}));
        call(&mut e, json!({"op": "link", "a": format!("D:{a2}"), "b": format!("E:{b}")}));
        run(&mut e, "C", &["enable", "conf t", "interface g0/0", "ip address 10.0.0.2 255.255.255.0", "no shutdown", "exit", "ip route 20.1.0.0 255.255.0.0 Null0", "ip route 20.2.0.0 255.255.0.0 Null0", "ip prefix-list ONE permit 20.1.0.0/16", "route-map OUT permit 10", "match ip address prefix-list ONE", "set community 65002:100 no-export", "route-map OUT permit 20", "set community 65002:200", "router bgp 65002", "neighbor 10.0.0.1 remote-as 65001", "neighbor 10.0.0.1 send-community", "neighbor 10.0.0.1 route-map OUT out", "redistribute static", "end"]);
        run(&mut e, "E", &["enable", "conf t", "interface g0/0", "ip address 10.0.9.2 255.255.255.0", "no shutdown", "router bgp 65003", "neighbor 10.0.9.1 remote-as 65001", "end"]);
        for w in [
            "interface %1|no shutdown|ip address 10.0.0.1 255.255.255.0",
            "interface %2|no shutdown|ip address 10.0.9.1 255.255.255.0",
            "router bgp 65001|neighbor 10.0.0.2 remote-as 65002|neighbor 10.0.9.2 remote-as 65003|neighbor 10.0.9.2 send-community",
            "ip community-list standard SEEN permit 65002:200|route-map IN permit 10|match community SEEN|set local-preference 250|set community 65001:5 additive|exit|route-map IN permit 20|exit|router bgp 65001|neighbor 10.0.0.2 route-map IN in",
        ] {
            let up = if *v == "aruba" { "no switchport" } else { "no shutdown" };
            wish(&mut e, "D", &w.replace("no shutdown", up));
        }
        let t = run(&mut e, "E", &["show ip bgp", "show ip bgp 20.2.0.0"]);
        assert!(!t.contains("20.1.0.0"), "{v}: no-export: {t}\n{}", text(&mut e, "D"));
        has(&t, &["20.2.0.0", "Community: 65001:5 65002:200"]);
    }
}

const FENCES: &[&str] = &["cisco", "arista", "ruijie", "dell", "huawei", "comware", "aruba", "juniper", "nokia", "zte", "mikrotik"];

#[test]
fn lists_for_ipv6_are_wished_for() {
    for v in FENCES.iter().filter(|v| !matches!(**v, "cisco" | "arista")) {
        let (kind, first) = if *v == "aruba" { ("l3switch", "interface %1|no switchport|ip address 10.0.0.1 255.255.255.0|ipv6 address 2001:db8:1::1/64") } else { ("router", "interface %1|no shutdown|ip address 10.0.0.1 255.255.255.0|ipv6 address 2001:db8:1::1/64") };
        wishes(v, kind, &[
            first,
            "ipv6 access-list SIX|deny ipv6 2001:db8:5::/64 any|permit tcp any host 2001:db8:2::2 eq 443|permit udp any gt 1023 any range 100 200|deny icmp any any|permit ipv6 any any",
            "interface %1|ipv6 traffic-filter SIX in",
            "ipv6 access-list SIX|no deny icmp any any",
            "ipv6 access-list SIX|sequence 15 deny tcp any any eq 23",
            "ip access-list extended FOUR|deny tcp any any eq 23|permit ip any any|exit|interface %1|ip access-group FOUR in",
            "interface %1|no ipv6 traffic-filter SIX in",
            "no ipv6 access-list SIX",
        ]);
    }
}

#[test]
fn lists_for_ipv6_work() {
    for v in FENCES {
        let mut e = Engine::new("x");
        let kind = if *v == "aruba" { "l3switch" } else { "router" };
        add(&mut e, kind, "D", v);
        for (k, pc) in ["A", "B"].iter().enumerate() {
            call(&mut e, json!({"op": "add", "kind": "host", "name": pc}));
            let (a, b) = (port(&mut e, "D", k + 1), port(&mut e, pc, 1));
            call(&mut e, json!({"op": "link", "a": format!("D:{a}"), "b": format!("{pc}:{b}")}));
            let up = if *v == "aruba" { "no switchport" } else { "no shutdown" };
            wish(&mut e, "D", &format!("ipv6 unicast-routing|interface %{}|{up}|ipv6 address 2001:db8:{}::1/64", k + 1, k + 1));
            run(&mut e, pc, &[&format!("ipv6 2001:db8:{}::2/64 2001:db8:{}::1", k + 1, k + 1)]);
        }
        let go = |e: &mut Engine| { ping(e, "A", "2001:db8:2::2"); ping(e, "A", "2001:db8:2::2") };
        assert!(go(&mut e) >= 4, "{v}\n{}", text(&mut e, "D"));
        wish(&mut e, "D", "ipv6 access-list SIX|deny icmp host 2001:db8:1::2 any|permit ipv6 any any|exit|interface %1|ipv6 traffic-filter SIX in");
        assert_eq!(go(&mut e), 0, "{v}\n{}", text(&mut e, "D"));
        wish(&mut e, "D", "interface %1|no ipv6 traffic-filter SIX in|interface %2|ipv6 traffic-filter SIX out");
        assert_eq!(go(&mut e), 0, "{v} out\n{}", text(&mut e, "D"));
        wish(&mut e, "D", "interface %2|no ipv6 traffic-filter SIX out");
        assert!(go(&mut e) >= 4, "{v} again");
        for to in FENCES.iter().filter(|t| (**t == "aruba") == (*v == "aruba")) {
            let mut f = Engine::new("y");
            let lab = call(&mut e, json!({"op": "dump"}));
            call(&mut f, json!({"op": "load", "lab": lab}));
            // RouterOS keeps rules only where they are used.
            wish(&mut f, "D", "ipv6 access-list SIX|deny icmp host 2001:db8:1::2 any|permit ipv6 any any|exit|interface %1|ipv6 traffic-filter SIX in");
            call(&mut f, json!({"op": "vendor", "device": "D", "to": to}));
            assert_eq!(go(&mut f), 0, "{v} to {to}\n{}", text(&mut f, "D"));
        }
    }
}
