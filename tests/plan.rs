use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

const VENDORS: [&str; 9] = ["cisco", "huawei", "arista", "aruba", "comware", "juniper", "mikrotik", "nokia", "mixed"];

fn answers(shape: usize, vendor: &str) -> Value {
    let g = |l: &[(&str, u32)]| l.iter().map(|(n, p)| json!({"name": n, "people": p})).collect::<Vec<_>>();
    let mut a = match shape {
        0 => json!({"groups": g(&[("Satış", 6), ("Muhasebe", 4)]), "guests": true}),
        1 => json!({"groups": g(&[("Satış", 30), ("Üretim", 40), ("IT", 5)]), "guests": true, "lines": 2, "branches": g(&[("İzmir", 12)])}),
        2 => json!({"groups": g(&[("Satış", 30), ("設計", 25)]), "guests": true, "lines": 2, "sturdy": true, "branches": g(&[("İzmir", 12), ("Van", 30)])}),
        3 => json!({"groups": g(&[("Ofis", 12)]), "lines": 1, "sturdy": true}),
        _ => json!({"groups": g(&[("Ofis", 12), ("Core", 9)]), "lines": 2, "sturdy": true, "guests": true, "branches": g(&[("A1", 2), ("B1", 3), ("C1", 4), ("D1", 5)])}),
    };
    a["vendor"] = json!(vendor);
    a
}

/// Every design in every language: it is accepted whole, everybody reaches whom they should, and what is promised to survive survives.
#[test]
fn every_design_keeps_its_promises() {
    for v in VENDORS {
        for shape in 0..5 {
            let mut e = Engine::new("x");
            let r = call(&mut e, json!({"op": "plan", "answers": answers(shape, v)}));
            let what = format!("{v} {shape}");
            assert_eq!(r["notes"], json!([]), "{what}");
            let p = &r["plan"];
            let check = |e: &mut Engine, what: &str| {
                for g in call(e, json!({"op": "goals"})).as_array().unwrap() {
                    assert_eq!(g["good"], true, "{what}: {g}");
                }
            };
            check(&mut e, &what);
            assert_eq!(call(&mut e, json!({"op": "check"})), json!([]), "{what}");
            assert_eq!(call(&mut e, json!({"op": "touched"})), false, "{what}");
            for t in p["trials"].as_array().unwrap() {
                let lost = call(&mut e, json!({"op": "whatif", "risk": t}))["lost"].clone();
                assert_eq!(lost.as_array().unwrap().is_empty(), t["holds"] == true, "{what}: {t}: {lost}");
            }
            for s in p["steps"].as_array().unwrap() {
                for d in s["devices"].as_array().unwrap() {
                    call(&mut e, json!({"op": "state", "device": d}));
                }
            }
            // Saved and opened again it is the same network.
            let a = e.dump();
            let (mut f, notes) = Engine::load(&a).unwrap();
            assert!(notes.is_empty(), "{what}: {notes:?}");
            assert_eq!(a, f.dump(), "{what}");
            check(&mut f, &format!("{what}, opened again"));
            assert_eq!(call(&mut f, json!({"op": "touched"})), false, "{what}");
        }
    }
}

/// In the sturdy design no single failure in the middle cuts anybody off.
#[test]
fn nothing_in_the_middle_matters() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "plan", "answers": answers(2, "cisco")}));
    for r in call(&mut e, json!({"op": "risks"})).as_array().unwrap() {
        let lost = call(&mut e, json!({"op": "whatif", "risk": r}))["lost"].clone();
        let own = r["off"].as_str().is_some_and(|d| d.starts_with("SW") || d.contains('-')) || r["cut"].to_string().contains("-SW");
        assert!(own || lost == json!([]), "{r}: {lost}");
    }
}

#[test]
fn answers_are_checked() {
    let mut e = Engine::new("x");
    for (a, why) in [
        (json!({"groups": [{"name": "A", "people": 300}, {"name": "B", "people": 100}]}), "groups: together"),
        (json!({"groups": [{"name": "A", "people": 0}]}), "groups: between"),
        (json!({"branches": [{"name": "A", "people": 90}]}), "branches: between"),
        (json!({"vendor": "ericsson"}), "ericsson"),
    ] {
        let r = e.call(&json!({"op": "plan", "answers": a}));
        assert!(r["error"].as_str().unwrap_or("").contains(why), "{a}: {r}");
    }
    // The largest building, and names no device takes.
    let g: Vec<Value> = ["SW1", "Продажи", "Satış", "SATIS", "core", "", "9", "Çok uzun bir bölüm adı"].iter().map(|n| json!({"name": n, "people": 45})).collect();
    for sturdy in [false, true] {
        let r = call(&mut e, json!({"op": "plan", "answers": {"groups": g, "sturdy": sturdy, "guests": true}}));
        assert_eq!(r["notes"], json!([]));
        assert!(call(&mut e, json!({"op": "goals"})).as_array().unwrap().iter().all(|g| g["good"] == true));
    }
}

/// A renamed device stays part of the plan; a change by hand is noticed; mistakes are found and repaired.
#[test]
fn review_finds_mistakes() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "plan", "answers": answers(0, "cisco")}));
    call(&mut e, json!({"op": "rename", "device": "SATIS-1", "name": "Ayse"}));
    assert!(call(&mut e, json!({"op": "goals"})).to_string().contains("Ayse"));
    let line = |e: &mut Engine, d: &str, l: &[&str]| call(e, json!({"op": "exec", "device": d, "command": l}));
    line(&mut e, "Ayse", &["ip 10.1.10.10/24 10.1.10.254"]);
    line(&mut e, "MUHASEBE-1", &["ip 10.1.10.10/24 10.1.10.1"]);
    line(&mut e, "SW1", &["enable", "conf t", "no vlan 99", "int g0/24", "shutdown"]);
    let t = call(&mut e, json!({"op": "check"}));
    let keys: Vec<&str> = t.as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap()).collect();
    for k in ["twice", "gateway_nobody", "no_vlan", "closed", "unsaved"] {
        assert!(keys.contains(&k), "{k}: {t}");
    }
    assert_eq!(call(&mut e, json!({"op": "touched"})), true);
    for x in t.as_array().unwrap().iter().filter(|x| x["fix"]["text"].is_string()) {
        assert_eq!(call(&mut e, json!({"op": "configure", "device": x["fix"]["device"], "text": x["fix"]["text"]}))["problems"], json!([]));
    }
    let t = call(&mut e, json!({"op": "check"})).to_string();
    assert!(!t.contains("no_vlan") && !t.contains("closed"), "{t}");
}

/// Without a plan the same questions work: one computer of each network with the next.
#[test]
fn what_if_without_a_plan() {
    let mut e = Engine::template("ospf").unwrap();
    let g = call(&mut e, json!({"op": "goals"}));
    assert!(g.as_array().unwrap().iter().all(|g| g["reach"] == true && g["good"] == true), "{g}");
    let risks = call(&mut e, json!({"op": "risks"}));
    let fatal = risks.as_array().unwrap().iter().filter(|r| call(&mut e, json!({"op": "whatif", "risk": r}))["lost"] != json!([])).count();
    assert!(fatal > 0 && fatal < risks.as_array().unwrap().len(), "{fatal} of {risks}");
}

/// Every vendor with every wish: each design is accepted whole, and keeps what it promises.
#[test]
fn every_wish_in_every_language() {
    let all = ["cisco", "huawei", "arista", "aruba", "comware", "juniper", "mikrotik", "nokia", "ruijie", "dell", "zte", "mixed"];
    let mut bad = vec![];
    for v in all {
        for wish in [
            json!({"six": true}),
            json!({"six": true, "sturdy": true}),
            json!({"bundle": true, "guests": true}),
            json!({"bundle": true, "six": true, "lines": 2, "bgp": true, "branches": [{"name": "B", "people": 4}]}),
            json!({"bgp": true}),
            json!({"bgp": true, "sturdy": true, "lines": 2, "guests": true}),
            json!({"gates": true, "sturdy": true, "guests": true}),
            json!({"gates": true, "sturdy": true, "lines": 2, "bgp": true, "six": true, "branches": [{"name": "B", "people": 4}]}),
        ] {
            let mut a = wish.clone();
            a["groups"] = json!([{"name": "Ofis", "people": 12}, {"name": "IT", "people": 14}]);
            a["vendor"] = json!(v);
            let mut e = Engine::new("x");
            let r = e.call(&json!({"op": "plan", "answers": a}));
            if r["ok"] != true {
                if !(v == "nokia" && wish["gates"] == true) {
                    bad.push(format!("{v} {wish}: {}", r["error"]));
                }
                continue;
            }
            let r = r["result"].clone();
            if r["notes"] != json!([]) {
                bad.push(format!("{v} {wish}: {}", r["notes"]));
                continue;
            }
            for g in call(&mut e, json!({"op": "goals"})).as_array().unwrap() {
                if g["good"] != true {
                    bad.push(format!("{v} {wish}: {g}"));
                }
            }
            let c = call(&mut e, json!({"op": "check"}));
            if c != json!([]) {
                bad.push(format!("{v} {wish}: check {c}"));
            }
            for t in r["plan"]["trials"].as_array().unwrap() {
                let lost = call(&mut e, json!({"op": "whatif", "risk": t}))["lost"].clone();
                if lost.as_array().unwrap().is_empty() != (t["holds"] == true) {
                    bad.push(format!("{v} {wish}: {t}: {lost}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}\n{}", bad.len(), bad.join("\n"));
}
