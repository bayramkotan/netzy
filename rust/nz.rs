//! The command line's words for what a program asks of the engine, so that a click can show its command.
use crate::model::Lab;
use serde_json::Value;

/// One word as a shell reads it.
fn word(s: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "-_./:,=+@%".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        s.into()
    } else if s.contains(['"', '$', '`', '\\']) && !s.contains('\'') {
        format!("'{s}'")
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

fn number(v: &Value) -> String {
    let n = v.as_f64().unwrap_or(0.0);
    if n.fract() == 0.0 { format!("{n:.0}") } else { n.to_string() }
}

/// The commands that do what the request does. None for questions nobody would type.
pub fn words(q: &Value, lab: &Lab) -> Vec<String> {
    let s = |k: &str| q[k].as_str().map(word).unwrap_or_default();
    let opt = |k: &str, flag: &str| match &q[k] {
        Value::String(x) => format!(" {flag} {}", word(x)),
        Value::Number(_) => format!(" {flag} {}", number(&q[k])),
        _ => String::new(),
    };
    let one = |t: String| vec![t.trim_end().to_string()];
    match q["op"].as_str().unwrap_or("") {
        "exam" if q["try"] == true => vec![],
        "exam" if q["id"].is_string() => one(format!("nz exam {}{} --force", s("id"), opt("vendor", "--vendor"))),
        "example" => one(format!("nz example {}{}", s("id"), opt("vendor", "--vendor"))),
        "calc" => one(format!("nz calc {}{}", s("text"), opt("split", "--split"))),
        "quiz" => one(format!("nz quiz{}{}", opt("vendor", "--vendor"), opt("count", "--count"))),
        "exam-answer" => one(format!("nz answer {}", q["task"].as_u64().unwrap_or(0) + 1)),
        "exam-do" => one(format!("nz answer {} --do", q["task"].as_u64().unwrap_or(0) + 1)),
        "leave-exam" => one("nz exam leave".into()),
        "new" => one(format!("nz new {} --force", s("template")).replace("  ", " ")),
        "six" => one(if q["try"] == true { String::new() } else { "nz six".into() }),
        "vpn" if q["try"] == true => vec![],
        "vpn" => one(format!("nz vpn {} {}{}{}{}{}", s("a"), s("b"), opt("key", "--key"), opt("net", "--net"), if q["plain"] == true { " --plain" } else { "" }, if q["remove"] == true { " --remove" } else { "" })),
        "plan" => {
            let a = &q["answers"];
            let list = |k: &str, flag: &str| -> String {
                a[k].as_array().into_iter().flatten().map(|g| format!(" {flag}{}", word(&format!("{}={}", g["name"].as_str().unwrap_or(""), number(&g["people"]))))).collect()
            };
            let mut t = format!("nz plan{}{}", list("groups", ""), list("branches", "--branch "));
            for (k, flag) in [("guests", " --guests"), ("sturdy", " --sturdy"), ("six", " --six"), ("vpn", " --vpn")] {
                if a[k] == true {
                    t += flag;
                }
            }
            if a["lines"].as_u64() == Some(2) {
                t += " --two-lines";
            }
            if let Some(v) = a["vendor"].as_str() {
                t += &format!(" --vendor {v}");
            }
            one(t + " --force")
        }
        "add" => {
            let at = if q["x"].is_number() { format!(" --at {},{}", number(&q["x"]), number(&q["y"])) } else { String::new() };
            let vendor = if q["kind"] != "router" && q["kind"] != "switch" && q["kind"] != "l3switch" { String::new() } else { opt("vendor", "--vendor") };
            one(format!("nz add {} {}{vendor}{}{at}", s("kind"), s("name"), opt("ports", "--ports")))
        }
        "remove" => one(format!("nz remove {}", s("device"))),
        "rename" => one(format!("nz rename {} {}", s("device"), s("name"))),
        "move" => one(format!("nz move {} {} {}", s("device"), number(&q["x"]), number(&q["y"]))),
        "draw" => {
            let (old, new) = (&lab.drawings, q["items"].as_array().cloned().unwrap_or_default());
            let mut out: Vec<String> = old.iter().filter(|o| !new.iter().any(|n| n["id"] == o["id"])).map(|o| format!("nz erase {}", o["id"])).collect();
            for n in new.iter().filter(|n| !old.contains(n)) {
                let size = if n["kind"] == "area" { format!(" --area {}x{}", number(&n["w"]), number(&n["h"])) } else { String::new() };
                let id = if old.iter().any(|o| o["id"] == n["id"]) { format!(" --id {}", n["id"]) } else { String::new() };
                let color = if n["color"].as_u64().unwrap_or(0) > 0 { format!(" --color {}", n["color"]) } else { String::new() };
                out.push(format!("nz note {} --at {},{}{size}{color}{id}", word(&n["text"].as_str().unwrap_or("").replace('\n', "\\n")), number(&n["x"]), number(&n["y"])));
            }
            out
        }
        "power" => one(format!("nz power {} {}", s("device"), if q["on"] == true { "on" } else { "off" })),
        "link" => one(format!("nz link {} {}{}", s("a"), s("b"), opt("latency_ms", "--latency"))),
        "unlink" => one(format!("nz unlink {}", s("a"))),
        "exec" => {
            let lines: Vec<&str> = match &q["command"] {
                Value::Array(l) => l.iter().filter_map(Value::as_str).collect(),
                x => x.as_str().into_iter().collect(),
            };
            // "enable" comes by itself, and an empty line does nothing.
            let lines: Vec<String> = lines.into_iter().map(str::trim).filter(|l| !l.is_empty() && *l != "enable").map(|l| format!("\"{}\"", l.replace('"', "\\\""))).collect();
            if lines.is_empty() { vec![] } else { one(format!("nz {} {}", s("device"), lines.join(" "))) }
        }
        "configure" => {
            let lines: Vec<String> = q["text"].as_str().unwrap_or("").lines().map(str::trim).filter(|l| !l.is_empty() && *l != "!").map(|l| format!("\"{}\"", l.replace('"', "\\\""))).collect();
            // A whole configuration is a file, not a line.
            match lines.len() {
                0 => vec![],
                1..=60 if q["replace"] != true => one(format!("nz set {} {}", s("device"), lines.join(" "))),
                _ => one(format!("nz load {} {}.cfg{}", s("device"), s("device"), if q["replace"] == true { " --replace" } else { "" })),
            }
        }
        "vendor" => one(format!("nz vendor {} {}", s("device"), s("to"))),
        "ping" if q["trace"] == true => one(format!("nz trace {} {}{}", s("from"), s("to"), if q["six"] == true { " --six" } else { "" })),
        "ping" => one(format!("nz ping {} {}{}{}{}", s("from"), s("to"), opt("count", "--count"), opt("size", "--size"), if q["six"] == true { " --six" } else { "" })),
        "traceroute" => one(format!("nz traceroute {} {}{}{}", s("from"), s("to"), if q["udp"] == true { " --udp" } else { "" }, if q["six"] == true { " --six" } else { "" })),
        "talk" => one(format!("nz talk {} {} {}", s("protocol"), s("device"), s("to"))),
        "config" => one(format!("nz config {}{}", s("device"), opt("to", "--to"))),
        "convert" => one(format!("nz convert FILE{}{}", opt("from", "--vendor"), opt("to", "--to"))),
        "recipe" => {
            let set: String = q["values"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k, v.as_str()?))).filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!(" --set {}", word(&format!("{k}={v}")))).collect();
            one(format!("nz recipe {}{set}{}", s("name"), opt("to", "--to")))
        }
        "check" => one("nz check".into()),
        "risks" => one("nz whatif".into()),
        "whatif" => match &q["risk"] {
            r if r["off"].is_string() => one(format!("nz whatif {}", word(r["off"].as_str().unwrap()))),
            r => one(format!("nz whatif {} {}", word(r["cut"][0].as_str().unwrap_or("")), word(r["cut"][1].as_str().unwrap_or("")))),
        },
        "state" => one(format!("nz show {}", s("device"))),
        "templates" | "recipes" | "vendors" | "protocols" => one(format!("nz {}", q["op"].as_str().unwrap())),
        _ => vec![],
    }
}
