//! What was still open: whole configurations pasted at Junos, remarks, communities, lists and routes of the last vendors.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}\n{r}");
    r["result"].clone()
}
fn run(e: &mut Engine, d: &str, lines: &[&str]) -> String {
    let mut t = String::new();
    for l in lines {
        let r = call(e, json!({"op": "exec", "device": d, "command": l}));
        assert!(r["error"].is_null(), "{d}: {l}\n{r}");
        t += r["output"].as_str().unwrap();
        t.push('\n');
    }
    t
}
fn no(e: &mut Engine, d: &str, line: &str) -> String {
    let r = call(e, json!({"op": "exec", "device": d, "command": line}));
    assert!(!r["error"].is_null(), "{line}\n{r}");
    r["output"].as_str().unwrap().into()
}
fn pings(e: &mut Engine, a: &str, b: &str) -> u64 {
    call(e, json!({"op": "ping", "from": a, "to": b}))["received"].as_u64().unwrap()
}

#[test]
fn junos_takes_a_pasted_configuration() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "new", "template": "two-routers"}));
    call(&mut e, json!({"op": "vendor", "device": "R1", "to": "juniper"}));
    let whole = run(&mut e, "R1", &["show configuration"]);
    // Everything gone and back again.
    run(&mut e, "R1", &["configure", "load override terminal", "system {", "    host-name R1;", "}", "^D", "commit"]);
    assert_eq!(pings(&mut e, "PC1", "PC2"), 0);
    run(&mut e, "R1", &["load override terminal"]);
    for l in whole.lines() {
        run(&mut e, "R1", &[l]);
    }
    assert!(run(&mut e, "R1", &["\u{4}"]).contains("load complete"));
    run(&mut e, "R1", &["commit"]);
    assert!(pings(&mut e, "PC1", "PC2") >= 3);
    assert_eq!(run(&mut e, "R1", &["run show configuration"]), whole);

    // Beside what is there, seen from one place, and with a remark.
    let t = run(&mut e, "R1", &["edit interfaces", "load merge terminal relative", "/* to the lab */", "ge-0/0/5 {", "    description LAB;", "}", "^D", "top", "show interfaces"]);
    assert!(t.contains("/* to the lab */\nge-0/0/5 {"), "{t}");
    run(&mut e, "R1", &["load set terminal", "set interfaces ge-0/0/6 description MORE", "delete interfaces ge-0/0/5 description", "^D"]);
    let t = run(&mut e, "R1", &["show | display set"]);
    assert!(t.contains("ge-0/0/6 description MORE") && !t.contains("LAB") && !t.contains("annotate"), "{t}");
    run(&mut e, "R1", &["load replace terminal", "interfaces {", "    replace: ge-0/0/6 {", "        disable;", "    }", "}", "^D"]);
    let t = run(&mut e, "R1", &["show interfaces ge-0/0/6"]);
    assert!(t.contains("disable") && !t.contains("MORE"), "{t}");

    // What is wrong is named with its line, and the rest is taken.
    run(&mut e, "R1", &["load merge terminal", "interfaces {", "    ge-0/0/7 {", "        nonsense 5;", "        description OK;", "    }", "}"]);
    let t = no(&mut e, "R1", "^D");
    assert!(t.contains("terminal:3") && t.contains("1 error"), "{t}");
    assert!(run(&mut e, "R1", &["show interfaces ge-0/0/7"]).contains("description OK"));
    no(&mut e, "R1", "load merge /var/tmp/x.conf");
}

#[test]
fn junos_keeps_remarks() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "new", "template": "two-routers"}));
    call(&mut e, json!({"op": "vendor", "device": "R1", "to": "juniper"}));
    run(&mut e, "R1", &["configure", "edit interfaces", "annotate ge-0/0/0 \"the office, first floor\"", "top", "commit"]);
    let t = run(&mut e, "R1", &["show", "run show configuration"]);
    assert_eq!(t.matches("    /* the office, first floor */\n    ge-0/0/0 {").count(), 2, "{t}");
    let lab = call(&mut e, json!({"op": "dump"}));
    call(&mut e, json!({"op": "load", "lab": lab}));
    assert!(pings(&mut e, "PC1", "PC2") >= 3);
    let blocks = run(&mut e, "R1", &["show configuration"]);
    call(&mut e, json!({"op": "configure", "device": "R1", "text": blocks}));
    assert_eq!(run(&mut e, "R1", &["show configuration"]), blocks);
    run(&mut e, "R1", &["configure", "deactivate interfaces ge-0/0/0", "edit interfaces"]);
    assert!(run(&mut e, "R1", &["show"]).contains("/* the office, first floor */\ninactive: ge-0/0/0 {"));
    run(&mut e, "R1", &["annotate ge-0/0/0 \"\""]);
    assert!(!run(&mut e, "R1", &["show"]).contains("office"));
    no(&mut e, "R1", "annotate ge-0/0/33 \"none\"");
}

/// What a wish sends to a device, line by line.
fn wish(e: &mut Engine, d: &str, text: &str) {
    let s = call(e, json!({"op": "state", "device": d}));
    let mut t = text.replace('|', "\n");
    for k in (1..9).rev() {
        if let Some(n) = s["interfaces"][k - 1]["name"].as_str() {
            t = t.replace(&format!("%{k}"), n);
        }
    }
    let w = call(e, json!({"op": "wish", "device": d, "text": t}));
    assert_eq!(w["refused"], json!([]), "{d}: {t}");
    for c in w["commands"].as_array().unwrap() {
        run(e, d, &[c.as_str().unwrap()]);
    }
}

#[test]
fn ospfv3_tells_what_else_there_is() {
    for v in ["juniper", "nokia", "mikrotik", "arista"] {
        let mut e = Engine::new("x");
        for (n, who) in [("D", v), ("C", "cisco")] {
            call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": who}));
        }
        let name = |e: &mut Engine, d: &str, k: usize| call(e, json!({"op": "state", "device": d}))["interfaces"][k]["name"].as_str().unwrap().to_string();
        let (a, b) = (name(&mut e, "D", 0), name(&mut e, "C", 0));
        call(&mut e, json!({"op": "link", "a": format!("D:{a}"), "b": format!("C:{b}")}));
        for (d, ip) in [("D", 1), ("C", 2)] {
            wish(&mut e, d, &format!("ipv6 unicast-routing|interface %1|no shutdown|ip address 10.0.0.{ip} 255.255.255.0|ipv6 address 2001:db8:1::{ip}/64|ipv6 ospf 1 area 0|exit|ipv6 router ospf 1|router-id {ip}.{ip}.{ip}.{ip}"));
        }
        wish(&mut e, "D", "interface %2|no shutdown|ipv6 address 2001:db8:22::1/64|exit|ipv6 route 2001:db8:77::/48 Null0|ipv6 route ::/0 Null0");
        let learned = |e: &mut Engine| run(e, "C", &["enable", "show ipv6 route"]);
        assert!(!learned(&mut e).contains("db8:77"), "{v}");
        wish(&mut e, "D", "ipv6 router ospf 1|redistribute static");
        let t = learned(&mut e);
        assert!(t.contains("2001:db8:77::/48") && !t.contains("::/0 ["), "{v}\n{t}");
        wish(&mut e, "D", "ipv6 router ospf 1|redistribute connected|default-information originate");
        let t = learned(&mut e);
        assert!(t.contains("2001:db8:77::/48") && t.contains("::/0 ["), "{v}\n{t}");
        let lab = call(&mut e, json!({"op": "dump"}));
        call(&mut e, json!({"op": "load", "lab": lab}));
        assert_eq!(learned(&mut e).matches("2001:db8:77::/48").count(), 1, "{v}");
        for to in ["nokia", "juniper", "cisco"] {
            call(&mut e, json!({"op": "vendor", "device": "D", "to": to}));
            let t = learned(&mut e);
            assert!(t.contains("2001:db8:77::/48") && t.contains("::/0 ["), "{v} to {to}\n{t}");
        }
        call(&mut e, json!({"op": "vendor", "device": "D", "to": v}));
        wish(&mut e, "D", "ipv6 router ospf 1|no redistribute static|no default-information originate");
        let t = learned(&mut e);
        assert!(!t.contains("db8:77") && !t.contains("::/0 ["), "{v}\n{t}");
    }
}

#[test]
fn ipv6_through_a_tunnel() {
    for v in ["cisco", "arista", "ruijie", "dell", "zte", "huawei", "comware", "juniper", "mikrotik"] {
        let mut e = Engine::new("x");
        for (n, who) in [("D", v), ("C", "cisco")] {
            call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": who}));
        }
        let name = |e: &mut Engine, d: &str, k: usize| call(e, json!({"op": "state", "device": d}))["interfaces"][k]["name"].as_str().unwrap().to_string();
        let (a, b) = (name(&mut e, "D", 0), name(&mut e, "C", 0));
        call(&mut e, json!({"op": "link", "a": format!("D:{a}"), "b": format!("C:{b}")}));
        for (d, me, you) in [("D", 1, 2), ("C", 2, 1)] {
            wish(&mut e, d, &format!("ipv6 unicast-routing|interface %1|no shutdown|ip address 100.0.0.{me} 255.255.255.0"));
            wish(&mut e, d, &format!("interface Tunnel1|ip address 10.255.0.{me} 255.255.255.252|tunnel source 100.0.0.{me}|tunnel destination 100.0.0.{you}"));
            wish(&mut e, d, &format!("interface Tunnel1|ipv6 address 2001:db8:ff::{me}/64"));
            wish(&mut e, d, &format!("interface %2|no shutdown|ipv6 address 2001:db8:{me}{me}::1/64"));
        }
        wish(&mut e, "D", "ipv6 route 2001:db8:22::/64 2001:db8:ff::2");
        wish(&mut e, "C", "ipv6 route 2001:db8:11::/64 2001:db8:ff::1");
        // The second interface has no cable: the address of the tunnel itself answers, and the route leads into it.
        let t = run(&mut e, "C", &["enable", "ping 2001:db8:ff::1"]);
        assert!(t.contains("!!!!"), "{v}\n{t}\n{}", if v == "juniper" { run(&mut e, "D", &["show configuration", "show interfaces terse"]) } else { String::new() });
        let r = call(&mut e, json!({"op": "events", "since": 0}));
        assert!(r.to_string().contains("goes into the tunnel to 100.0.0.1: IPv6 echo request"), "{v}");
        wish(&mut e, "D", "ipv6 router ospf 1|router-id 1.1.1.1|exit|interface Tunnel1|ipv6 ospf 1 area 0");
        wish(&mut e, "C", "ipv6 router ospf 1|router-id 2.2.2.2|exit|interface Tunnel1|ipv6 ospf 1 area 0");
        let t = run(&mut e, "C", &["show ipv6 ospf neighbor"]);
        assert!(t.contains("1.1.1.1"), "{v}\n{t}");
    }
}

/// Branches over the internet: every design with them keeps what it promises, at every vendor that can encrypt.
#[test]
fn branches_come_over_the_internet() {
    for v in ["cisco", "arista", "ruijie", "huawei", "comware", "mikrotik", "juniper"] {
        for shape in 0..4 {
            let mut e = Engine::new("x");
            let a = json!({"groups": [{"name": "Sales", "people": 12}, {"name": "IT", "people": 4}], "branches": [{"name": "Izmir", "people": 6}, {"name": "Bursa", "people": 5}], "vpn": true, "vendor": v, "guests": shape == 1, "lines": if shape > 1 { 2 } else { 1 }, "sturdy": shape == 3, "six": shape == 1});
            let r = call(&mut e, json!({"op": "plan", "answers": a}));
            let what = format!("{v} {shape}");
            assert_eq!(r["notes"], json!([]), "{what}");
            for g in call(&mut e, json!({"op": "goals"})).as_array().unwrap() {
                assert_eq!(g["good"], true, "{what}: {g}");
            }
            assert_eq!(call(&mut e, json!({"op": "check"})), json!([]), "{what}");
            for t in r["plan"]["trials"].as_array().unwrap() {
                let lost = call(&mut e, json!({"op": "whatif", "risk": t}))["lost"].clone();
                assert_eq!(lost.as_array().unwrap().is_empty(), t["holds"] == true, "{what}: {t}: {lost}");
            }
        }
    }
    let mut e = Engine::new("x");
    let r = e.call(&json!({"op": "plan", "answers": {"branches": [{"name": "A", "people": 5}], "vpn": true, "vendor": "nokia"}}));
    assert!(r["error"].as_str().unwrap().contains("choose another vendor"), "{r}");
}
