use netzy::Engine;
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
fn address(e: &Engine, d: &str) -> String {
    e.state()["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["interfaces"][0]["addresses"][0].as_str().unwrap_or("").to_string()
}
fn again(e: &Engine) -> Engine {
    let a = e.dump();
    let (f, notes) = Engine::load(&a).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(a, f.dump());
    f
}

const ALL: [&str; 8] = ["cisco", "huawei", "arista", "comware", "aruba", "juniper", "mikrotik", "nokia"];

/// PC1 - R1 - R2 - PC2 with addresses for R1 and R2 in Cisco's words.
fn two(vendor: &str) -> (Engine, Vec<String>) {
    let mut e = Engine::new("t");
    let mut ports = vec![];
    for (n, k) in [("PC1", "host"), ("R1", "router"), ("R2", "router"), ("PC2", "host")] {
        call(&mut e, json!({"op": "add", "kind": k, "name": n, "vendor": if n == "R1" { vendor } else { "cisco" }}));
    }
    let port = |e: &Engine, d: usize, i: usize| e.state()["devices"][d]["interfaces"][i]["name"].as_str().unwrap().to_string();
    for (d, i) in [(1, 0), (1, 1), (2, 0), (2, 1)] {
        ports.push(port(&e, d, i));
    }
    let l = |e: &mut Engine, a: String, b: String| call(e, json!({"op": "link", "a": a, "b": b}));
    let p = |e: &Engine, d: usize| port(e, d, 0);
    let (h1, h2) = (p(&e, 0), p(&e, 3));
    l(&mut e, format!("PC1:{h1}"), format!("R1:{}", ports[0]));
    l(&mut e, format!("R1:{}", ports[1]), format!("R2:{}", ports[2]));
    l(&mut e, format!("PC2:{h2}"), format!("R2:{}", ports[3]));
    wish(&mut e, "R1", &format!("interface {}\nip address 192.168.1.1 255.255.255.0\nno shutdown\nexit\ninterface {}\nip address 203.0.113.1 255.255.255.0\nno shutdown", ports[0], ports[1]));
    wish(&mut e, "R2", &format!("interface {}\nip address 203.0.113.2 255.255.255.0\nno shutdown\nexit\ninterface {}\nip address 198.51.100.1 255.255.255.0\nno shutdown", ports[2], ports[3]));
    ok(&mut e, "PC2", &["ip 198.51.100.2/24 198.51.100.1"]);
    (e, ports)
}

fn wish(e: &mut Engine, d: &str, text: &str) -> Value {
    let w = call(e, json!({"op": "wish", "device": d, "text": text}));
    assert_eq!(w["refused"], json!([]), "{d}: {w}");
    for c in w["commands"].as_array().unwrap() {
        let r = call(e, json!({"op": "exec", "device": d, "command": c, "session": "wish"}));
        assert_eq!(r["error"], Value::Null, "{d}: {c}: {} of {w}", r["output"]);
    }
    w
}

#[test]
fn addresses_come_from_every_vendor() {
    for v in ALL {
        let (mut e, _) = two(v);
        ok(&mut e, "PC1", &["ip dhcp"]);
        let w = wish(&mut e, "R1", "ip dhcp excluded-address 192.168.1.1 192.168.1.9\nip dhcp pool LAN\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\ndns-server 9.9.9.9");
        if v == "nokia" {
            assert!(w["notes"].to_string().contains("only a relay"), "{w}");
            continue;
        }
        assert_eq!(address(&e, "PC1"), "192.168.1.10/24", "{v}: {}", call(&mut e, json!({"op": "config", "device": "R1"})));
        assert!(ping(&mut e, "PC1", "203.0.113.1") >= 4, "{v}: {}", call(&mut e, json!({"op":"ping","from":"PC1","to":"203.0.113.1","trace":true})));
        let mut f = again(&e);
        assert_eq!(address(&f, "PC1"), "192.168.1.10/24", "{v}");
        // Every other vendor takes the pool over.
        for to in ALL.iter().filter(|t| **t != "nokia" && **t != v) {
            call(&mut f, json!({"op": "vendor", "device": "R1", "to": to}));
            ok(&mut f, "PC1", &["ip dhcp"]);
            assert_eq!(address(&f, "PC1"), "192.168.1.10/24", "{v} to {to}: {}", call(&mut f, json!({"op": "config", "device": "R1"})));
            f = again(&f);
        }
        // And it can be taken away again.
        let name = e.state()["devices"][1]["dhcp"]["pools"][0]["name"].as_str().unwrap().to_string();
        wish(&mut e, "R1", &format!("no ip dhcp pool {name}"));
        assert_eq!(e.state()["devices"][1]["dhcp"]["pools"], json!([]), "{v}");
        say(&mut e, "PC1", "ip dhcp");
        assert_eq!(address(&e, "PC1"), "", "{v}");
    }
}

#[test]
fn a_relay_asks_a_server_far_away() {
    for v in ALL {
        let (mut e, p) = two(v);
        ok(&mut e, "PC1", &["ip dhcp"]);
        wish(&mut e, "R2", "ip dhcp pool FAR\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\nexit\nip route 192.168.1.0 255.255.255.0 203.0.113.1");
        assert_eq!(address(&e, "PC1"), "");
        wish(&mut e, "R1", &format!("interface {}\nip helper-address 203.0.113.2", p[0]));
        say(&mut e, "PC1", "ip dhcp");
        assert_eq!(address(&e, "PC1"), "192.168.1.2/24", "{v}: {}", call(&mut e, json!({"op": "config", "device": "R1"})));
        let mut f = again(&e);
        for to in ALL.iter().filter(|t| **t != v) {
            call(&mut f, json!({"op": "vendor", "device": "R1", "to": to}));
            say(&mut f, "PC1", "ip dhcp");
            assert_eq!(address(&f, "PC1"), "192.168.1.2/24", "{v} to {to}: {}", call(&mut f, json!({"op": "config", "device": "R1"})));
        }
        wish(&mut e, "R1", &format!("interface {}\nno ip helper-address 203.0.113.2", p[0]));
        assert_eq!(e.state()["devices"][1]["interfaces"][0]["relay"], json!([]), "{v}");
    }
}

#[test]
fn one_address_for_many() {
    for v in ALL {
        let (mut e, p) = two(v);
        ok(&mut e, "PC1", &["ip 192.168.1.10/24 192.168.1.1"]);
        wish(&mut e, "R1", "ip route 0.0.0.0 0.0.0.0 203.0.113.2");
        assert_eq!(ping(&mut e, "PC1", "PC2"), 0, "{v}: the other side does not know this network");
        let text = format!("ip access-list standard INSIDE\npermit 192.168.1.0 0.0.0.255\nexit\nip nat inside source list INSIDE interface {} overload\ninterface {}\nip nat inside\nexit\ninterface {}\nip nat outside", p[1], p[0], p[1]);
        let w = wish(&mut e, "R1", &text);
        if v == "nokia" || v == "aruba" {
            assert!(w["notes"].to_string().contains("does not translate"), "{w}");
            continue;
        }
        assert!(ping(&mut e, "PC1", "PC2") >= 3, "{v}: {}", call(&mut e, json!({"op": "config", "device": "R1"})));
        let t = call(&mut e, json!({"op": "state", "device": "R1"}));
        assert_eq!(t["translations"][0]["outside"], "203.0.113.1", "{v}");
        let mut f = again(&e);
        assert!(ping(&mut f, "PC1", "PC2") >= 3, "{v}");
        for to in ALL.iter().filter(|t| !["nokia", "aruba"].contains(*t) && **t != v) {
            call(&mut f, json!({"op": "vendor", "device": "R1", "to": to}));
            assert!(ping(&mut f, "PC1", "PC2") >= 3, "{v} to {to}: {}", call(&mut f, json!({"op": "config", "device": "R1"})));
            f = again(&f);
        }
        let list = t["nat"][0]["list"].as_str().unwrap();
        wish(&mut e, "R1", &format!("no ip nat inside source list {list}"));
        assert_eq!(ping(&mut e, "PC1", "PC2"), 0, "{v}");
    }
}

#[test]
fn devices_talk_and_the_talk_is_recorded() {
    let mut e = Engine::template("ospf").unwrap();
    let r = call(&mut e, json!({"op": "talk", "protocol": "ospf"}));
    let l = r["events"].as_array().unwrap();
    let has = |t: &str| l.iter().filter(|x| x["text"].as_str().unwrap().contains(t)).count();
    assert_eq!(has("are full neighbours"), 4);
    assert_eq!(has("has the whole map"), 4);
    assert!(l.iter().all(|x| x["kind"] != "drop"));
    let c = call(&mut e, json!({"op": "capture", "since": r["since"]}));
    assert_eq!(c["frames"].as_u64().unwrap() as usize, l.iter().filter(|x| x["kind"] == "send").count());
    assert!(c["pcap"].as_str().unwrap().starts_with("1MOyoQIABAA"));
    // One port sees its own half.
    let c = call(&mut e, json!({"op": "capture", "since": r["since"], "device": "R1", "interface": "g0/1"}));
    assert!((10..l.len() as u64).contains(&c["frames"].as_u64().unwrap()));
    // The election ends as the tree says.
    let mut e = Engine::template("loop").unwrap();
    let r = call(&mut e, json!({"op": "talk", "protocol": "stp"}));
    let text = r["events"].to_string();
    assert!(text.contains("is the root of the tree") && text.contains("stays closed"), "{text}");
    assert_eq!(call(&mut e, json!({"op": "talk", "protocol": "dhcp"}))["events"], json!([]));
    assert_eq!(e.call(&json!({"op": "talk", "protocol": "nonsense"}))["ok"], false);
}

#[test]
fn two_ways_out_need_a_route_map() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "plan", "answers": {"groups": [{"name": "A", "people": 5}], "lines": 2}}));
    let who = |e: &mut Engine| {
        for _ in 0..12 {
            if ping(e, "A-1", "INTERNET") > 0 {
                break;
            }
        }
        call(e, json!({"op": "state", "device": "EDGE1"}))["translations"][0]["outside"].as_str().unwrap().to_string()
    };
    assert_eq!(who(&mut e), "198.51.100.2");
    call(&mut e, json!({"op": "unlink", "a": "ISP1:g0/0"}));
    assert_eq!(who(&mut e), "198.51.100.6");
}

/// What the app does: a wish for a range, another one, an end; and the same for the way out.
#[test]
fn wishes_of_the_app() {
    for v in ALL {
        let (mut e, p) = two(v);
        ok(&mut e, "PC1", &["ip dhcp"]);
        let offer = |e: &mut Engine, more: Value| {
            let mut q = json!({"op": "offer", "device": "R1", "interface": p[0]});
            q.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            let t = call(e, q);
            let t: Vec<&str> = t.as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
            if !t.is_empty() {
                wish(e, "R1", &t.join("\n"));
            }
        };
        if v != "nokia" {
            for (from, to) in [("192.168.1.50", "192.168.1.60"), ("192.168.1.100", "192.168.1.254")] {
                offer(&mut e, json!({"from": from, "to": to, "gateway": "192.168.1.1", "dns": "9.9.9.9"}));
                assert_eq!(address(&e, "PC1"), format!("{from}/24"), "{v}: {}", call(&mut e, json!({"op": "config", "device": "R1"})));
                let s = call(&mut e, json!({"op": "state", "device": "R1"}));
                assert_eq!(s["dhcp"]["pools"][0]["free"], json!([[from, to]]), "{v}");
                assert_eq!(s["interfaces"][0]["serves"], true, "{v}");
            }
            offer(&mut e, json!({}));
            assert_eq!(address(&e, "PC1"), "", "{v}");
        }
        if v == "nokia" || v == "aruba" {
            continue;
        }
        ok(&mut e, "PC1", &["ip 192.168.1.10/24 192.168.1.1"]);
        wish(&mut e, "R1", "ip route 0.0.0.0 0.0.0.0 203.0.113.2");
        for outs in [json!([p[1]]), json!([p[1], p[0]]), json!([]), json!([p[1]])] {
            let t = call(&mut e, json!({"op": "share", "device": "R1", "interfaces": outs}));
            let t: Vec<&str> = t.as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
            wish(&mut e, "R1", &t.join("\n"));
            let n = call(&mut e, json!({"op": "state", "device": "R1"}))["nat"].as_array().unwrap().len();
            assert_eq!(n, outs.as_array().unwrap().len(), "{v}");
            assert!(n == 2 || (ping(&mut e, "PC1", "PC2") > 1) == (n == 1), "{v} {outs}: {}", call(&mut e, json!({"op": "config", "device": "R1"})));
        }
    }
}
