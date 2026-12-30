//! From what was found in a real network to a lab of it: devices, the cables they told about, and addresses.
use crate::api::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn safe(name: &str) -> String {
    let short = if name.parse::<std::net::Ipv4Addr>().is_ok() { name } else { name.split('.').next().unwrap_or(name) };
    let mut t: String = short.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).take(30).collect();
    if !t.starts_with(|c: char| c.is_ascii_alphabetic()) {
        t = format!("N-{t}");
    }
    t
}

/// A new lab with what was found. Without cables that devices know of, everything hangs on one switch.
pub fn draft(found: &[Value]) -> Result<Engine, String> {
    let mut e = Engine::new("my-network");
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let ask = |e: &mut Engine, q: Value| -> Result<Value, String> {
        let r = e.call(&q);
        if r["ok"] == true { Ok(r["result"].clone()) } else { Err(r["error"].as_str().unwrap_or("").into()) }
    };
    if found.is_empty() {
        return Err("nothing was found".into());
    }
    let net = |k: &str| matches!(k, "router" | "switch" | "l3switch");
    let mut gate = None;
    let mut order: Vec<&Value> = found.iter().take(180).collect();
    order.sort_by_key(|v| !net(v["kind"].as_str().unwrap_or("")));
    let (mut top, mut low) = (0, 0);
    let rows = found.iter().filter(|v| net(v["kind"].as_str().unwrap_or(""))).count().div_ceil(4).max(1);
    for v in order {
        let ip = v["address"].as_str().unwrap_or("");
        let kind = v["kind"].as_str().unwrap_or("host");
        let base = v["name"].as_str().filter(|n| !n.is_empty()).map(safe).unwrap_or_else(|| {
            let end = ip.rsplit('.').next().unwrap_or("");
            format!("{}-{end}", match kind { "router" => "R", "printer" => "PRINTER", "server" => "SRV", "switch" | "l3switch" => "SW", _ => "PC" })
        });
        let mut name = base.clone();
        let mut n = 2;
        while names.values().any(|x| x.eq_ignore_ascii_case(&name)) {
            name = format!("{base}-{n}");
            n += 1;
        }
        let k = if net(kind) { &mut top } else { &mut low };
        // Switches are wide, computers are not.
        let (x, y) = if net(kind) { (*k % 4 * 430, *k / 4 * 170) } else { (*k % 8 * 215, 200 + rows * 170 + *k / 8 * 150) };
        *k += 1;
        ask(&mut e, json!({"op": "add", "kind": kind, "name": name, "vendor": v["vendor"].as_str().unwrap_or("cisco"), "x": x, "y": y}))?;
        if kind == "router" && gate.is_none() {
            gate = Some((name.clone(), ip.to_string()));
        }
        names.insert(ip.into(), name);
    }
    let mut on = vec![];
    for v in found {
        let Some(me) = names.get(v["address"].as_str().unwrap_or("")).cloned() else { continue };
        for n in v["neighbors"].as_array().into_iter().flatten() {
            let them = safe(n["name"].as_str().unwrap_or(""));
            let Some(them) = names.values().find(|x| x.eq_ignore_ascii_case(&them)).cloned() else { continue };
            let pair = if me < them { (me.clone(), them.clone()) } else { (them.clone(), me.clone()) };
            // Both ends tell of the same cable.
            if me != them && !on.contains(&pair) && ask(&mut e, json!({"op": "link", "a": pair.0, "b": pair.1})).is_ok() {
                on.push(pair);
            }
        }
    }
    let lonely: Vec<String> = names.values().filter(|n| !on.iter().any(|(a, b)| a == *n || b == *n)).cloned().collect();
    let hub = on.iter().flat_map(|(a, b)| [a, b]).find(|n| found.iter().any(|v| names.get(v["address"].as_str().unwrap_or("")) == Some(*n) && matches!(v["kind"].as_str(), Some("switch" | "l3switch")))).cloned();
    if lonely.len() > 1 || hub.is_some() && !lonely.is_empty() {
        let hub = match hub {
            Some(h) => h,
            None => {
                ask(&mut e, json!({"op": "add", "kind": "switch", "name": "LAN", "ports": (lonely.len() + 4).clamp(8, 200), "x": (low.clamp(1, 8) - 1) * 107, "y": rows * 170 + 20}))?;
                "LAN".into()
            }
        };
        for n in lonely.iter().filter(|n| **n != hub) {
            // A full switch keeps the rest without a cable.
            let _ = ask(&mut e, json!({"op": "link", "a": n, "b": hub}));
        }
    }
    for (ip, n) in &names {
        let v = found.iter().find(|v| v["address"] == **ip).unwrap();
        match v["kind"].as_str().unwrap_or("") {
            "switch" | "l3switch" => {}
            "router" => {
                let port = ask(&mut e, json!({"op": "state", "device": n}))?;
                let i = port["interfaces"].as_array().into_iter().flatten().find(|i| !i["peer"].is_null()).or(port["interfaces"].as_array().and_then(|a| a.first())).and_then(|i| i["name"].as_str()).unwrap_or("").to_string();
                if let Ok(w) = ask(&mut e, json!({"op": "wish", "device": n, "text": format!("interface {i}\nip address {ip} 255.255.255.0\nno shutdown")})) {
                    for c in w["commands"].as_array().into_iter().flatten() {
                        let _ = ask(&mut e, json!({"op": "exec", "device": n, "session": "survey", "command": c}));
                    }
                }
            }
            _ => {
                let way = gate.as_ref().filter(|g| g.1 != *ip && g.1.rsplit_once('.').map(|x| x.0) == ip.rsplit_once('.').map(|x| x.0)).map(|g| format!(" {}", g.1)).unwrap_or_default();
                let _ = ask(&mut e, json!({"op": "exec", "device": n, "command": format!("ip {ip}/24{way}")}));
            }
        }
    }
    Ok(e)
}
