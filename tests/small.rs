//! Junos: another name, a copy, another place, switched off. Cisco: rules that write a message.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, v: Value) -> Value {
    let r = e.call(&v);
    assert_eq!(r["ok"], true, "{v}: {r}");
    r["result"].clone()
}
fn run(e: &mut Engine, d: &str, l: &[&str]) -> String {
    l.iter().map(|c| { let r = call(e, json!({"op": "exec", "device": d, "command": c})); assert!(r["error"].is_null(), "{c}: {r}"); r["output"].as_str().unwrap().to_string() + "\n" }).collect()
}
fn no(e: &mut Engine, d: &str, c: &str) -> String {
    let r = call(e, json!({"op": "exec", "device": d, "command": c}));
    assert!(!r["error"].is_null(), "{c}: {r}");
    r["output"].as_str().unwrap().into()
}
fn pings(e: &mut Engine, a: &str, b: &str) -> u64 {
    call(e, json!({"op": "ping", "from": a, "to": b, "count": 5}))["received"].as_u64().unwrap()
}

#[test]
fn junos_rework() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "new", "template": "two-routers"}));
    call(&mut e, json!({"op": "vendor", "device": "R1", "to": "juniper"}));
    assert!(pings(&mut e, "PC1", "PC2") >= 3);
    run(&mut e, "R1", &["configure", "deactivate interfaces ge-0/0/0 unit 0 family inet", "commit"]);
    assert_eq!(pings(&mut e, "PC1", "PC2"), 0);
    let t = run(&mut e, "R1", &["show interfaces ge-0/0/0", "show | display set", "run show configuration interfaces ge-0/0/0"]);
    for x in ["inactive: family inet {", "deactivate interfaces ge-0/0/0 unit 0 family inet"] {
        assert!(t.contains(x), "{x}\n{t}");
    }
    assert!(!t.contains("set deactivate"), "{t}");
    // Saved and loaded, as a file and as text, it is still asleep.
    let lab = call(&mut e, json!({"op": "dump"}));
    call(&mut e, json!({"op": "load", "lab": lab}));
    assert!(run(&mut e, "R1", &["show configuration | display set"]).contains("\ndeactivate interfaces ge-0/0/0 unit 0 family inet"));
    let blocks = run(&mut e, "R1", &["show configuration"]);
    call(&mut e, json!({"op": "configure", "device": "R1", "text": blocks}));
    assert_eq!(pings(&mut e, "PC1", "PC2"), 0);
    assert_eq!(run(&mut e, "R1", &["show configuration"]), blocks);
    run(&mut e, "R1", &["configure", "activate interfaces ge-0/0/0 unit 0 family inet", "commit"]);
    assert!(pings(&mut e, "PC1", "PC2") >= 3);
    no(&mut e, "R1", "activate interfaces ge-0/0/0 unit 0 family inet");

    run(&mut e, "R1", &["set interfaces ge-0/0/3 description SPARE", "set interfaces ge-0/0/3 unit 0 family inet address 10.9.9.1/24", "rename interfaces ge-0/0/3 to ge-0/0/4", "copy interfaces ge-0/0/4 to ge-0/0/5", "replace pattern 10.9.9 with 10.8.8"]);
    let t = run(&mut e, "R1", &["show | display set"]);
    for x in ["set interfaces ge-0/0/4 description SPARE", "set interfaces ge-0/0/5 unit 0 family inet address 10.8.8.1/24"] {
        assert!(t.contains(x), "{x}\n{t}");
    }
    assert!(!t.contains("ge-0/0/3 desc"), "{t}");
    no(&mut e, "R1", "rename interfaces ge-0/0/4 to ge-0/0/5");
    no(&mut e, "R1", "rename interfaces ge-0/0/3 to ge-0/0/6");

    run(&mut e, "R1", &["set firewall family inet filter F term A then accept", "set firewall family inet filter F term B then reject", "insert firewall family inet filter F term B before term A"]);
    let t = run(&mut e, "R1", &["show firewall"]);
    assert!(t.find("term B").unwrap() < t.find("term A").unwrap(), "{t}");
    run(&mut e, "R1", &["edit firewall family inet filter F", "insert term B after term A"]);
    let t = run(&mut e, "R1", &["show"]);
    assert!(t.find("term B").unwrap() > t.find("term A").unwrap(), "{t}");
}

#[test]
fn rules_that_write_a_message() {
    for v in ["cisco", "arista", "ruijie", "dell", "zte", "huawei", "comware", "juniper", "mikrotik", "nokia"] {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "new", "template": "two-routers"}));
        if v != "cisco" {
            call(&mut e, json!({"op": "vendor", "device": "R1", "to": v}));
        }
        let port = call(&mut e, json!({"op": "state", "device": "R1"}))["interfaces"][0]["name"].as_str().unwrap().to_string();
        let list = if v == "zte" { "150" } else { "WATCH" };
        let w = call(&mut e, json!({"op": "wish", "device": "R1", "text": format!("ip access-list extended {list}\ndeny icmp any any log\npermit ip any any\nexit\ninterface {port}\nip access-group {list} in")}));
        for c in w["commands"].as_array().unwrap() {
            run(&mut e, "R1", &[c.as_str().unwrap()]);
        }
        assert_eq!(pings(&mut e, "PC1", "PC2"), 0, "{v}");
        let show: &[&str] = match v {
            "huawei" | "comware" => &["display logbuffer", "display current-configuration"],
            "juniper" => &["show log messages", "show configuration"],
            "mikrotik" => &["/log print", "/export"],
            "nokia" => &["show system logging buffer messages", "info"],
            _ => &["show logging", "show running-config"],
        };
        if show[1] == "show running-config" {
            let r = call(&mut e, json!({"op": "exec", "device": "R1", "command": "enable"}));
            assert!(r["error"].is_null() || v == "aruba");
        }
        let seen = run(&mut e, "R1", &show[..1]);
        assert!(seen.contains("192.168.1.") && seen.to_lowercase().contains("icmp"), "{v}\n{seen}\n{w}");
        let text = run(&mut e, "R1", &show[1..]);
        assert!(text.contains(match v { "huawei" | "comware" => "logging", "juniper" => "syslog", "mikrotik" => "log=yes", "nokia" => "log true", _ => " log" }), "{v}\n{text}");
        let lab = call(&mut e, json!({"op": "dump"}));
        call(&mut e, json!({"op": "load", "lab": lab}));
        if show[1] == "show running-config" {
            run(&mut e, "R1", &["enable"]);
        }
        assert_eq!(run(&mut e, "R1", &show[1..]), text, "{v}");
        // Another vendor writes it in its own words.
        for to in ["huawei", "juniper", "cisco"] {
            call(&mut e, json!({"op": "vendor", "device": "R1", "to": to}));
            let text = if to == "huawei" { run(&mut e, "R1", &["display current-configuration"]) } else if to == "juniper" { run(&mut e, "R1", &["show configuration"]) } else { run(&mut e, "R1", &["enable", "show running-config"]) };
            assert!(text.contains(match to { "huawei" => "logging", "juniper" => "syslog", _ => " log" }), "{v} to {to}\n{text}");
        }
    }
}
