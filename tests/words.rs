//! Every click has a command, and the command does the same as the click.
use netzy::Engine;
use serde_json::{json, Value};

fn ask(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

#[test]
fn a_command_does_what_the_click_does() {
    let clicks = [
        json!({"op": "new", "template": "two-routers"}),
        json!({"op": "add", "kind": "router", "vendor": "huawei", "name": "R9", "x": 120.0, "y": -80.0}),
        json!({"op": "add", "kind": "host", "vendor": "cisco", "name": "PC9", "x": 1.0, "y": 2.0}),
        json!({"op": "add", "kind": "switch", "vendor": "cisco", "name": "SW9", "ports": 8}),
        json!({"op": "add", "kind": "server", "vendor": "cisco", "name": "SRV9", "x": 1.0, "y": 9.0}),
        json!({"op": "add", "kind": "firewall", "vendor": "huawei", "name": "FW9", "x": 3.0, "y": 9.0}),
        json!({"op": "add", "kind": "ap", "vendor": "cisco", "name": "AP9", "x": 5.0, "y": 9.0}),
        json!({"op": "add", "kind": "internet", "vendor": "cisco", "name": "NET9", "x": 7.0, "y": 9.0}),
        json!({"op": "add", "kind": "phone", "vendor": "cisco", "name": "PHONE9", "x": 8.0, "y": 9.0}),
        json!({"op": "add", "kind": "laptop", "vendor": "cisco", "name": "LAP9", "x": 9.0, "y": 9.0}),
        json!({"op": "add", "kind": "printer", "vendor": "cisco", "name": "PRN9", "x": 9.0, "y": 19.0}),
        json!({"op": "link", "a": "PHONE9", "b": "AP9"}),
        json!({"op": "link", "a": "FW9", "b": "NET9"}),
        json!({"op": "exec", "device": "SRV9", "command": "service http off"}),
        json!({"op": "link", "a": "PC9", "b": "R9"}),
        json!({"op": "link", "a": "R9", "b": "SW9", "latency_ms": 12.5}),
        json!({"op": "exec", "device": "PC9", "command": "ip 10.9.0.2/24 10.9.0.1"}),
        json!({"op": "exec", "device": "SW1", "session": "apps", "command": ["enable", "configure terminal", "vlan 30", "name Sales", "end"]}),
        json!({"op": "configure", "device": "R9", "text": "interface GigabitEthernet0/0/0\n ip address 10.9.0.1 24\n"}),
        json!({"op": "move", "device": "R9", "x": 5.0, "y": 6.0}),
        json!({"op": "draw", "items": [{"id": 1, "kind": "note", "x": 5, "y": -6, "text": "two\nlines", "color": 0}, {"id": 2, "kind": "area", "x": 0, "y": 0, "w": 300, "h": 200, "text": "", "color": 3}]}),
        json!({"op": "draw", "items": [{"id": 2, "kind": "area", "x": 10, "y": 0, "w": 300, "h": 220, "text": "Head \"office\"", "color": 3}]}),
        json!({"op": "vendor", "device": "R1", "to": "juniper"}),
        json!({"op": "rename", "device": "R9", "name": "EDGE"}),
        json!({"op": "power", "device": "R2", "on": false}),
        json!({"op": "unlink", "a": "EDGE:GigabitEthernet0/0/0"}),
        json!({"op": "remove", "device": "SW9"}),
        json!({"op": "plan", "answers": {"groups": [{"name": "Sales team", "people": 12}], "branches": [{"name": "İzmir", "people": 5}], "guests": true, "lines": 2, "sturdy": true, "vendor": "mixed"}}),
    ];
    let (mut a, mut b) = (Engine::default(), Engine::default());
    for q in clicks {
        let lines = ask(&mut a, json!({"op": "nz", "request": q}));
        assert!(!lines.as_array().unwrap().is_empty(), "{q} has no command");
        ask(&mut a, q.clone());
        for l in lines.as_array().unwrap() {
            let r = ask(&mut b, json!({"op": "cli", "line": l}));
            assert_eq!(r["code"], 0, "{l}: {r}");
        }
        let (mut x, mut y) = (a.dump(), b.dump());
        // An empty size and the order of the keys mean nothing.
        for v in [&mut x, &mut y] {
            for d in v["drawings"].as_array_mut().into_iter().flatten() {
                d.as_object_mut().unwrap().retain(|_, v| !v.is_null());
            }
        }
        assert_eq!(x, y, "{lines}");
    }
}

#[test]
fn the_command_line_works_inside_a_program() {
    let mut e = Engine::template("two-routers").unwrap();
    let mut nz = |l: &str| ask(&mut e, json!({"op": "cli", "line": l}));
    assert_eq!(nz("nz R1")["open"], "R1");
    assert!(nz("nz find 192.168.2.10")["text"].as_str().unwrap().contains("PC2"));
    assert!(nz("nz run R1,R2 \"show ip route\"")["text"].as_str().unwrap().contains("--- R2 ---"));
    assert!(nz("nz run all \"show version\"")["text"].as_str().unwrap().contains("--- SW1 ---"));
    // Cisco's words for a device that speaks another language, and none of the lines when one is wrong.
    assert_eq!(nz("nz vendor R2 huawei")["code"], 0);
    let r = nz("nz set R2 \"interface gi0/2\" \"description to the world\"");
    assert_eq!(r["code"], 0, "{r}");
    assert_eq!(nz("nz set SW1 \"vlan 77\" \"nonsense\"")["code"], 1);
    assert!(!nz("nz config SW1")["text"].as_str().unwrap().contains("vlan 77"));
    assert_eq!(nz("nz compare SW1 SW1")["text"], "no difference");
    assert_eq!(nz("nz image net.svg")["files"][0]["name"], "net.svg");
    assert_eq!(nz("nz capture a.pcap PC1 PC2")["files"][0]["name"], "a.pcap");
    assert_eq!(nz("nz nonsense")["code"], 1);
    assert_eq!(nz("nz update")["code"], 1);
    assert_eq!(nz("nz trace PC1 PC2")["code"], 0);
}
