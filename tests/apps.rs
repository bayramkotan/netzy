//! Programs talking across the lab, and every frame read back byte by byte.
use netzy::Engine;
use serde_json::{json, Value};

fn ask(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

fn sent(r: &Value) -> Vec<Value> {
    r["events"].as_array().unwrap().iter().filter(|e| e["kind"] == "send").cloned().collect()
}

#[test]
fn every_protocol_is_a_conversation_that_can_be_read() {
    let mut e = Engine::template("two-gateways").unwrap();
    let list = ask(&mut e, json!({"op": "protocols"}));
    for p in list.as_array().unwrap().iter().filter(|p| p["two"] == true) {
        let r = ask(&mut e, json!({"op": "talk", "protocol": p["name"], "device": "PC1", "to": "SRV1"}));
        assert_eq!(r["good"], true, "{}", p["name"]);
        let l = sent(&r);
        assert!(l.iter().any(|x| x["device"] == "R3") && l.iter().any(|x| x["device"] == "SRV1" || p["name"] == "syslog"), "{}: it crosses the network", p["name"]);
        for x in l {
            let d = ask(&mut e, json!({"op": "decode", "seq": x["seq"]}));
            let bytes = d["hex"].as_str().unwrap().len() / 2;
            assert_eq!(x["frame"]["bytes"], bytes, "{x}");
            let layers = d["layers"].as_array().unwrap();
            assert!(layers.len() > 1);
            for l in layers {
                for f in l["fields"].as_array().unwrap() {
                    let end = f["at"].as_u64().unwrap() + f["len"].as_u64().unwrap();
                    assert!(end <= bytes as u64, "{x}: {f}");
                    assert!(netzy::decode::ABOUT.iter().any(|a| f["key"] == a.0), "{f} is not explained");
                }
            }
        }
    }
}

#[test]
fn the_devices_own_protocols_can_be_read_too() {
    let mut e = Engine::default();
    ask(&mut e, json!({"op": "plan", "answers": {"groups": [{"name": "A", "people": 30}], "branches": [{"name": "B", "people": 5}], "guests": true, "vendor": "mixed"}}));
    for p in ["ospf", "stp", "dhcp"] {
        for x in sent(&ask(&mut e, json!({"op": "talk", "protocol": p}))) {
            let d = ask(&mut e, json!({"op": "decode", "seq": x["seq"]}));
            let last = d["layers"].as_array().unwrap().last().unwrap()["name"].as_str().unwrap().to_lowercase();
            assert_eq!(last, p, "{x}: {d}");
        }
    }
}

#[test]
fn a_page_goes_through_translation_and_stops_at_a_rule() {
    let mut e = Engine::default();
    ask(&mut e, json!({"op": "plan", "answers": {"groups": [{"name": "A", "people": 4}], "guests": true}}));
    let goals = ask(&mut e, json!({"op": "goals"}));
    let goals = goals.as_array().unwrap();
    for g in goals {
        let r = ask(&mut e, json!({"op": "talk", "protocol": "http", "device": g["from"], "to": g["to"]}));
        assert_eq!(r["good"], g["reach"], "{g}");
    }
    let r = ask(&mut e, json!({"op": "talk", "protocol": "http"}));
    assert_eq!(r["good"], true);
    let out = goals.iter().find(|g| g["reach"] == true && g["to"].as_str().unwrap().to_lowercase().contains("internet"));
    if let Some(g) = out {
        let r = ask(&mut e, json!({"op": "talk", "protocol": "https", "device": g["from"], "to": g["to"]}));
        assert!(r["events"].as_array().unwrap().iter().any(|x| x["kind"] == "nat"), "{g}");
    }
}

#[test]
fn neighbours_talk_and_every_byte_is_explained() {
    for (p, t) in [("ipv6", "ipv6"), ("wifi", "company"), ("lacp", "bundle"), ("vrrp", "two-gateways"), ("dhcp", "company"), ("rip", "three-languages"), ("eigrp", "three-languages"), ("isis", "three-languages"), ("cdp", "three-languages"), ("lldp", "eight-vendors")] {
        assert_eq!(netzy::near::sample(p), t);
        let mut e = Engine::template(t).unwrap();
        let l = sent(&ask(&mut e, json!({"op": "talk", "protocol": p})));
        assert!(l.iter().filter(|x| x["frame"]["protocol"] == p).count() > 3, "{p}");
        for x in l {
            let d = ask(&mut e, json!({"op": "decode", "seq": x["seq"]}));
            assert_eq!(x["frame"]["bytes"], d["hex"].as_str().unwrap().len() / 2, "{x}");
            for l in d["layers"].as_array().unwrap() {
                for f in l["fields"].as_array().unwrap() {
                    assert!(netzy::decode::ABOUT.iter().any(|a| f["key"] == a.0), "{f}");
                }
            }
        }
    }
    // Everything that can be watched has a pair or speaks by itself in its sample.
    let mut e = Engine::default();
    for p in ask(&mut e, json!({"op": "protocols"})).as_array().unwrap() {
        let mut s = Engine::template(netzy::near::sample(p["name"].as_str().unwrap())).unwrap();
        let who = ask(&mut s, json!({"op": "pair", "protocol": p["name"]}));
        if p["two"] == true {
            let r = ask(&mut s, json!({"op": "talk", "protocol": p["name"], "device": who["pair"][0], "to": who["pair"][1]}));
            assert_eq!(r["good"], true, "{}: {who}", p["name"]);
        }
    }
}

#[test]
fn the_firewall_lets_only_answers_in() {
    let mut e = Engine::template("company").unwrap();
    let ping = |e: &mut Engine, a: &str, b: &str| (0..4).any(|_| ask(e, json!({"op": "ping", "from": a, "to": b, "count": 2}))["received"].as_u64().unwrap() > 0);
    assert!(ping(&mut e, "PHONE1", "8.8.8.8"));
    assert!(ping(&mut e, "FW1", "8.8.8.8"));
    assert!(!ping(&mut e, "INTERNET", "203.0.113.2"));
    // What went out has no answer without the memory of the firewall.
    ask(&mut e, json!({"op": "configure", "device": "FW1", "text": "no ip inspect name GUARD"}));
    assert!(!ping(&mut e, "PC1", "8.8.8.8"));
    let (again, notes) = Engine::load(&e.dump()).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(again.dump(), e.dump());
}

#[test]
fn a_server_can_refuse_and_a_phone_has_no_socket() {
    let mut e = Engine::template("company").unwrap();
    let mut at = |d: &str, l: &str| ask(&mut e, json!({"op": "exec", "device": d, "command": l}));
    assert!(at("PC1", "open SRV1")["output"].as_str().unwrap().contains("200 OK"));
    at("SRV1", "service http off");
    assert!(at("PC1", "open SRV1")["output"].as_str().unwrap().contains("refused"));
    assert!(at("PC1", "service http off")["output"].as_str().unwrap().contains("only a server"));
    let r = ask(&mut e, json!({"op": "talk", "protocol": "http", "device": "PC1", "to": "SRV1"}));
    assert_eq!(r["good"], false);
    ask(&mut e, json!({"op": "add", "kind": "phone", "name": "P2"}));
    assert_eq!(e.call(&json!({"op": "link", "a": "P2", "b": "SW1"}))["ok"], false);
    assert_eq!(ask(&mut e, json!({"op": "link", "a": "P2", "b": "AP1"}))["b"], "AP1:Dot11Radio0/3");
    for k in ["firewall", "internet", "printer", "server", "laptop", "ap"] {
        ask(&mut e, json!({"op": "add", "kind": k, "name": format!("X{k}")}));
    }
    let (again, notes) = Engine::load(&e.dump()).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(again.dump(), e.dump());
}
