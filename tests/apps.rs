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
    let mut e = Engine::template("two-routers").unwrap();
    let list = ask(&mut e, json!({"op": "protocols"}));
    for p in list.as_array().unwrap().iter().filter(|p| p["two"] == true) {
        let r = ask(&mut e, json!({"op": "talk", "protocol": p["name"], "device": "PC1", "to": "PC2"}));
        assert_eq!(r["good"], true, "{}", p["name"]);
        let l = sent(&r);
        assert!(l.iter().any(|x| x["device"] == "R1") && l.iter().any(|x| x["device"] == "PC2" || p["name"] == "syslog"), "{}: it crosses the network", p["name"]);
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
