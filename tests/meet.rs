//! LLDP and CDP; the rules of BGP: prefix lists, route policies, groups, passwords, summaries, route reflectors.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

fn run(e: &mut Engine, d: &str, lines: &[&str]) -> String {
    let mut last = String::new();
    for l in lines {
        let r = call(e, json!({"op": "exec", "device": d, "command": l, "session": "t"}));
        assert_eq!(r["error"], Value::Null, "{d}: {l}: {r}");
        last = r["output"].as_str().unwrap_or("").to_string();
    }
    last
}

fn lab(vendors: &[(&str, &str)]) -> Engine {
    let mut e = Engine::new("x");
    for (n, v) in vendors {
        call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v}));
    }
    e
}

const ON: &[(&str, &[&str])] = &[("cisco", &["enable", "conf t", "lldp run"]), ("arista", &["enable", "conf t", "lldp run"]), ("aruba", &["conf t", "lldp"]), ("huawei", &["system-view", "lldp enable"]), ("comware", &["system-view", "lldp global enable"])];
const OFF: &[(&str, &[&str])] = &[("cisco", &["no lldp run"]), ("arista", &["no lldp run"]), ("aruba", &["no lldp"]), ("huawei", &["undo lldp enable"]), ("comware", &["undo lldp global enable"])];
fn see(v: &str) -> &'static str {
    match v {
        "aruba" => "show lldp neighbor-info",
        "huawei" => "display lldp neighbor brief",
        "comware" => "display lldp neighbor-information list",
        _ => "show lldp neighbors",
    }
}

#[test]
fn every_vendor_finds_every_other() {
    for (a, on) in ON {
        for (b, onb) in ON {
            let mut e = lab(&[("ONE", a), ("TWO", b)]);
            call(&mut e, json!({"op": "link", "a": "ONE", "b": "TWO"}));
            for (d, l) in [("ONE", on), ("TWO", onb)] {
                run(&mut e, d, l);
                let port = call(&mut e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["interfaces"][0]["name"].as_str().unwrap().to_string();
                let v = if d == "ONE" { a } else { b };
                run(&mut e, d, &[&format!("interface {port}"), if ["huawei", "comware"].contains(v) { "undo shutdown" } else { "no shutdown" }, if ["huawei", "comware"].contains(v) { "return" } else { "end" }]);
            }
            assert!(run(&mut e, "ONE", &[see(a)]).contains("TWO"), "{a} {b}");
            assert!(run(&mut e, "TWO", &[see(b)]).contains("ONE"), "{a} {b}");
            // The configuration says it, and says it again after loading.
            let saved = e.dump();
            assert_eq!(Engine::load(&saved).unwrap().0.dump(), saved);
            // Silence is explained.
            let off = OFF.iter().find(|x| x.0 == *b).unwrap().1;
            run(&mut e, "TWO", if ["huawei", "comware"].contains(b) { &["system-view"] } else { &["conf t"] });
            run(&mut e, "TWO", off);
            let t = run(&mut e, "ONE", &[see(a)]);
            assert!(t.contains("TWO at ") && t.contains("does not speak LLDP"), "{a} {b}: {t}");
        }
    }
}

#[test]
fn cdp_is_for_cisco() {
    let mut e = lab(&[("R1", "cisco"), ("R2", "cisco"), ("H", "huawei")]);
    call(&mut e, json!({"op": "link", "a": "R1:g0/0", "b": "R2:g0/0"}));
    call(&mut e, json!({"op": "link", "a": "R1:g0/1", "b": "H:g0/0/0"}));
    for d in ["R1", "R2"] {
        run(&mut e, d, &["enable", "conf t", "int g0/0", "no shut", "int g0/1", "no shut", "end"]);
    }
    let t = run(&mut e, "R1", &["show cdp neighbors"]);
    assert!(t.contains("R2 ") && !t.contains("H  ") && t.contains("displayed : 1"), "{t}");
    assert!(run(&mut e, "R1", &["show cdp neighbors detail"]).contains("Device ID: R2"));
    run(&mut e, "R2", &["conf t", "int g0/0", "no cdp enable", "end"]);
    assert!(run(&mut e, "R1", &["show cdp neighbors"]).contains("displayed : 0"));
    run(&mut e, "R1", &["conf t", "no cdp run", "end"]);
    assert!(call(&mut e, json!({"op": "exec", "device": "R1", "command": "show cdp neighbors", "session": "t"}))["output"].as_str().unwrap().contains("not enabled"));
}

/// Two routers of AS 65001 and 65002; the second announces 172.16.1.0/24, 172.16.2.0/24 and 192.168.9.0/24.
fn pair(a: &str, b: &str) -> Engine {
    let mut e = lab(&[("A", a), ("B", b)]);
    call(&mut e, json!({"op": "link", "a": "A", "b": "B"}));
    for (d, v, ip, other, asn, far) in [("A", a, "10.0.0.1", "10.0.0.2", 65001, 65002), ("B", b, "10.0.0.2", "10.0.0.1", 65002, 65001)] {
        let port = call(&mut e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["interfaces"][0]["name"].as_str().unwrap().to_string();
        let mut l: Vec<String> = vec![format!("interface {port}"), format!("ip address {ip} 255.255.255.0"), "no shutdown".into()];
        for (k, n) in ["172.16.1.0", "172.16.2.0", "192.168.9.0"].iter().enumerate().filter(|_| d == "B") {
            l.extend([format!("interface Loopback{}", k + 1), format!("ip address {} 255.255.255.0", n.trim_end_matches(".0").to_string() + ".1")]);
        }
        l.extend([format!("router bgp {asn}"), format!("neighbor {other} remote-as {far}")]);
        if d == "B" {
            l.extend(["172.16.1.0", "172.16.2.0", "192.168.9.0"].iter().map(|n| format!("network {n} mask 255.255.255.0")));
        }
        wish(&mut e, d, v, &l.iter().map(String::as_str).collect::<Vec<_>>());
    }
    e
}

/// The words of Cisco, typed as the commands of the vendor.
fn wish(e: &mut Engine, d: &str, _v: &str, l: &[&str]) {
    let r = call(e, json!({"op": "wish", "device": d, "text": l.join("\n")}));
    assert!(r["refused"].as_array().unwrap().is_empty(), "{d}: {r}");
    let text: Vec<String> = r["commands"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    run(e, d, &text.iter().map(String::as_str).collect::<Vec<_>>());
}

fn routes(e: &mut Engine, d: &str) -> Vec<String> {
    let s = call(e, json!({"op": "state"}));
    let mut l: Vec<String> = s["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["routes"].as_array().unwrap().iter().filter(|r| r["code"] == "B").map(|r| r["network"].as_str().unwrap().to_string()).collect();
    l.sort();
    l
}

const FOUR: [&str; 4] = ["cisco", "arista", "huawei", "comware"];
const ALL: [&str; 3] = ["172.16.1.0/24", "172.16.2.0/24", "192.168.9.0/24"];

#[test]
fn rules_choose_routes_in_all_languages() {
    for a in FOUR {
        for b in FOUR {
            let mut e = pair(a, b);
            assert_eq!(routes(&mut e, "A"), ALL, "{a} {b}");
            wish(&mut e, "A", a, &["ip prefix-list NET seq 5 permit 172.16.0.0/16 ge 24 le 24", "router bgp 65001", "neighbor 10.0.0.2 prefix-list NET in"]);
            assert_eq!(routes(&mut e, "A"), ALL[..2], "{a} {b}: prefix list");
            wish(&mut e, "B", b, &["ip prefix-list ONE seq 5 permit 172.16.1.0/24", "route-map TELL deny 10", "match ip address prefix-list ONE", "route-map TELL permit 20", "set metric 50", "set as-path prepend 65002 65002", "router bgp 65002", "neighbor 10.0.0.1 route-map TELL out"]);
            assert_eq!(routes(&mut e, "A"), ALL[1..2], "{a} {b}: route map");
            let st = e.dump();
            let (mut f, notes) = Engine::load(&st).unwrap();
            assert!(notes.is_empty(), "{a} {b}: {notes:?}");
            assert_eq!(f.dump(), st);
            assert_eq!(routes(&mut f, "A"), ALL[1..2]);
            // Taken away again, everything is as it was.
            wish(&mut e, "A", a, &["router bgp 65001", "no neighbor 10.0.0.2 prefix-list NET in", "no ip prefix-list NET"]);
            wish(&mut e, "B", b, &["router bgp 65002", "no neighbor 10.0.0.1 route-map TELL out", "no route-map TELL", "no ip prefix-list ONE"]);
            assert_eq!(routes(&mut e, "A"), ALL, "{a} {b}: without rules");
            for d in e.dump()["devices"].as_array().unwrap() {
                let t = d["config"].to_string();
                assert!(!t.contains("TELL") && !t.contains("ONE ") && !t.contains("NET "), "{a} {b}: {t}");
            }
        }
    }
}

#[test]
fn passwords_summaries_and_groups() {
    for a in FOUR {
        for b in FOUR {
            let mut e = pair(a, b);
            wish(&mut e, "B", b, &["router bgp 65002", "neighbor 10.0.0.1 password Secret1"]);
            assert!(routes(&mut e, "A").is_empty(), "{a} {b}");
            assert!(call(&mut e, json!({"op": "check"})).to_string().contains("asks for a password"), "{a} {b}");
            wish(&mut e, "A", a, &["router bgp 65001", "neighbor 10.0.0.2 password Secret2"]);
            assert!(call(&mut e, json!({"op": "check"})).to_string().contains("has another password"), "{a} {b}");
            wish(&mut e, "A", a, &["router bgp 65001", "neighbor 10.0.0.2 password Secret1"]);
            assert_eq!(routes(&mut e, "A"), ALL, "{a} {b}");
            wish(&mut e, "B", b, &["router bgp 65002", "aggregate-address 172.16.0.0 255.255.0.0 summary-only"]);
            assert_eq!(routes(&mut e, "A"), ["172.16.0.0/16", "192.168.9.0/24"], "{a} {b}");
            wish(&mut e, "B", b, &["router bgp 65002", "no aggregate-address 172.16.0.0 255.255.0.0", "aggregate-address 172.16.0.0 255.255.0.0"]);
            assert_eq!(routes(&mut e, "A").len(), 4, "{a} {b}");
            wish(&mut e, "A", a, &["router bgp 65001", "neighbor UP peer-group", "neighbor UP remote-as 65002", "neighbor UP timers 10 30", "neighbor 10.0.0.2 peer-group UP"]);
            assert_eq!(routes(&mut e, "A").len(), 4, "{a} {b}");
            let st = e.dump();
            let (mut f, notes) = Engine::load(&st).unwrap();
            assert!(notes.is_empty(), "{a} {b}: {notes:?}");
            assert_eq!(f.dump(), st, "{a} {b}");
            assert_eq!(routes(&mut f, "A").len(), 4, "{a} {b}");
        }
    }
}

#[test]
fn rules_go_along_to_another_vendor() {
    for to in ["aruba", "juniper", "nokia", "mikrotik", "zte"] {
        let mut e = pair("cisco", "cisco");
        run(&mut e, "A", &["enable", "conf t", "ip prefix-list P permit 172.16.0.0/16 le 24", "route-map M permit 10", "match ip address prefix-list P", "set local-preference 200", "set weight 7", "router bgp 65001", "neighbor 10.0.0.2 route-map M in", "end"]);
        let before = routes(&mut e, "A");
        assert_ne!(before, ALL, "the rule keeps something back");
        let n = call(&mut e, json!({"op": "vendor", "device": "A", "to": to}))["notes"].to_string();
        // Only what a language really has no word for is left out, and said.
        assert_eq!(n.contains("weight was left out"), !matches!(to, "aruba" | "zte"), "{to}: {n}");
        assert_eq!(routes(&mut e, "A"), before, "{to}");
    }
}

#[test]
fn a_route_reflector_passes_on() {
    // R2 in the middle of R1 and R3, all AS 65000. Inside to inside is only told by a reflector.
    let mut e = lab(&[("R1", "cisco"), ("R2", "cisco"), ("R3", "huawei")]);
    call(&mut e, json!({"op": "link", "a": "R1:g0/0", "b": "R2:g0/0"}));
    call(&mut e, json!({"op": "link", "a": "R2:g0/1", "b": "R3:g0/0/0"}));
    run(&mut e, "R1", &["enable", "conf t", "int g0/0", "no shut", "ip address 10.0.1.1 255.255.255.0", "int lo1", "ip address 1.1.1.1 255.255.255.0", "router bgp 65000", "neighbor 10.0.1.2 remote-as 65000", "network 1.1.1.0 mask 255.255.255.0", "end"]);
    run(&mut e, "R2", &["enable", "conf t", "int g0/0", "no shut", "ip address 10.0.1.2 255.255.255.0", "int g0/1", "no shut", "ip address 10.0.2.2 255.255.255.0", "router bgp 65000", "no bgp default ipv4-unicast", "neighbor 10.0.1.1 remote-as 65000", "neighbor 10.0.2.3 remote-as 65000", "address-family ipv4 unicast", "neighbor 10.0.1.1 activate", "neighbor 10.0.2.3 next-hop-self", "end"]);
    run(&mut e, "R3", &["system-view", "interface g0/0/0", "ip address 10.0.2.3 24", "bgp 65000", "peer 10.0.2.2 as-number 65000", "return"]);
    assert!(routes(&mut e, "R3").is_empty());
    run(&mut e, "R2", &["conf t", "router bgp 65000", "neighbor 10.0.2.3 route-reflector-client", "end"]);
    assert!(routes(&mut e, "R3").is_empty(), "not activated yet");
    run(&mut e, "R2", &["conf t", "router bgp 65000", "address-family ipv4", "neighbor 10.0.2.3 activate", "end"]);
    assert_eq!(routes(&mut e, "R3"), ["1.1.1.0/24"]);
}

#[test]
fn a_layer_2_switch_says_why_it_has_no_bgp() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "switch", "name": "S"}));
    call(&mut e, json!({"op": "add", "kind": "switch", "name": "H", "vendor": "h3c"}));
    for (d, first, l) in [("S", vec!["enable", "conf t"], "router bgp 65001"), ("H", vec!["system-view"], "bgp 65001")] {
        run(&mut e, d, &first);
        let r = call(&mut e, json!({"op": "exec", "device": d, "command": l, "session": "t"}));
        assert!(r["output"].as_str().unwrap().contains("layer 2 switch"), "{r}");
    }
}
