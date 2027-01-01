//! Every lab can be solved at every vendor it is offered for, and is not solved before.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

/// None: solved. Otherwise what went wrong.
fn solve(id: &str, v: &str) -> Option<String> {
    let mut e = Engine::new("x");
    let first = call(&mut e, json!({"op": "exam", "id": id, "vendor": v}));
    if first["finished"] == true || first["tasks"][0]["done"] == true {
        return Some(format!("done before anything was done: {first}"));
    }
    for k in 0..first["tasks"].as_array().unwrap().len() {
        let r = e.call(&json!({"op": "exam-answer", "task": k}));
        if r["ok"] != true {
            return Some(format!("task {k}: {r}"));
        }
        for a in r["result"].as_array().unwrap() {
            for c in a["commands"].as_array().unwrap() {
                let x = call(&mut e, json!({"op": "exec", "device": a["device"], "command": c, "session": format!("{k}")}));
                if !x["error"].is_null() {
                    return Some(format!("task {k} {}: {c}: {}", a["device"], x["output"]));
                }
            }
        }
        let now = call(&mut e, json!({"op": "exam"}));
        if now["tasks"][k]["done"] != true {
            let d = r["result"][0]["device"].clone();
            let c = if d.is_null() { Value::Null } else { call(&mut e, json!({"op": "config", "device": d})) };
            return Some(format!("task {k} is not done: {}\n{}\n{}", now["tasks"][k]["text"], r["result"], c.as_str().unwrap_or("")));
        }
    }
    let end = call(&mut e, json!({"op": "exam"}));
    // It is saved with the lab.
    let lab = call(&mut e, json!({"op": "dump"}));
    call(&mut e, json!({"op": "load", "lab": lab}));
    let again = call(&mut e, json!({"op": "exam"}));
    (end["finished"] != true || again["finished"] != true).then(|| format!("something broke on the way: {end}\n{again}"))
}

#[test]
fn every_lab_can_be_solved() {
    let mut e = Engine::new("x");
    let only = std::env::var("LAB").unwrap_or_default();
    let mut bad = vec![];
    for x in call(&mut e, json!({"op": "exams"})).as_array().unwrap() {
        let id = x["id"].as_str().unwrap();
        for v in x["vendors"].as_array().unwrap() {
            if id.contains(&only) {
                if let Some(w) = solve(id, v.as_str().unwrap()) {
                    bad.push(format!("== {id} {v}: {w}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}\n{}", bad.len(), bad.join("\n"));
}
