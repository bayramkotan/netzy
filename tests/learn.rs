//! Examples in every language, exams with labs that exist, and questions with exactly one right answer.
use netzy::Engine;
use serde_json::{json, Value};

fn call(q: Value) -> Value {
    let r = Engine::new("x").call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

#[test]
fn examples_are_taken_by_the_devices() {
    let mut bad = vec![];
    for x in call(json!({"op": "examples"})).as_array().unwrap() {
        assert!(!x["about"].as_str().unwrap().is_empty(), "{x}");
        for v in x["vendors"].as_array().unwrap() {
            let r = call(json!({"op": "example", "id": x["id"], "vendor": v}));
            let text = r["config"].as_str().unwrap();
            if std::env::var("SHOW").is_ok_and(|s| x["id"] == s.as_str()) {
                println!("== {v}\n{text}\n{}", r["notes"]);
            }
            let mut e = Engine::new("x");
            e.call(&json!({"op": "add", "kind": x["kind"], "name": "X", "vendor": v}));
            let c = e.call(&json!({"op": "configure", "device": "X", "text": text}));
            if text.trim().is_empty() || c["ok"] != true || !c["result"]["problems"].as_array().unwrap().is_empty() || r["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("left out")) {
                bad.push(format!("== {} {v}: {c}\n{text}\n{}", x["id"], r["notes"]));
            }
        }
    }
    assert!(bad.is_empty(), "{}\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn exams_have_labs_their_vendor_can_do() {
    let all = call(json!({"op": "exams"}));
    let certs = call(json!({"op": "certs"}));
    for c in certs["certs"].as_array().unwrap() {
        let labs = c["labs"].as_array().unwrap();
        assert!(labs.len() >= 7, "{c}");
        for l in labs {
            let x = all.as_array().unwrap().iter().find(|x| x["id"] == *l).unwrap_or_else(|| panic!("{l}"));
            assert!(x["vendors"].as_array().unwrap().contains(&c["vendor"]), "{} {l}", c["id"]);
            assert!(!x["about"].as_str().unwrap().is_empty(), "{l}");
        }
    }
    assert_eq!(netzy::learn::cert("200-301").unwrap()["id"], "ccna");
    assert_eq!(netzy::learn::cert("CCNA").unwrap()["id"], "ccna");
    assert!(netzy::learn::cert("lab").is_err());
}

fn num(s: &str) -> u32 {
    u32::from(s.parse::<std::net::Ipv4Addr>().unwrap_or_else(|_| panic!("{s}")))
}

#[test]
fn questions_have_one_right_answer() {
    let mut seen = std::collections::BTreeSet::new();
    for v in ["cisco", "huawei", "juniper", "nokia", "mikrotik", "aruba", "zte", "dell", "arista", "comware", "ruijie"] {
        for seed in 0..(if v == "cisco" { 60 } else { 4 }) {
            let l = call(json!({"op": "quiz", "seed": seed, "count": 20, "vendor": v, "level": 1 + seed % 2}));
            assert_eq!(l.as_array().unwrap().len(), 20, "{v} {seed}");
            for q in l.as_array().unwrap() {
                let c: Vec<&str> = q["choices"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
                let right = q["right"].as_u64().unwrap() as usize;
                let mut d = c.clone();
                d.sort();
                d.dedup();
                assert_eq!(d.len(), 4, "{q}");
                let a = &q["args"];
                let good = |x: &str| -> bool {
                    let place = || {
                        let (i, n) = a["ip"].as_str().unwrap().split_once('/').unwrap();
                        let m = u32::MAX << (32 - n.parse::<u32>().unwrap());
                        (num(i), m)
                    };
                    match q["key"].as_str().unwrap() {
                        "net" => num(x) == place().0 & place().1,
                        "last" => num(x) == place().0 | !place().1,
                        "same" => num(x) & place().1 == place().0 & place().1,
                        "count" => x.parse::<u64>().unwrap() == 2u64.pow(32 - a["len"].as_u64().unwrap() as u32) - 2,
                        "mask" => num(x).count_ones() as u64 == a["len"].as_u64().unwrap(),
                        "wild" => num(x) == !num(a["mask"].as_str().unwrap()),
                        "size" => {
                            let bits = 32 - x[1..].parse::<u32>().unwrap();
                            let n = a["n"].as_u64().unwrap();
                            2u64.pow(bits) - 2 >= n && 2u64.pow(bits - 1) - 2 < n
                        }
                        "route" => {
                            let fit = |x: &str| {
                                let (i, n) = x.split_once('/').unwrap();
                                let n: u32 = n.parse().unwrap();
                                let m = if n == 0 { 0 } else { u32::MAX << (32 - n) };
                                (num(a["ip"].as_str().unwrap()) & m == num(i)).then_some(n)
                            };
                            fit(x).is_some() && fit(x) == c.iter().filter_map(|y| fit(y)).max()
                        }
                        "six" => x == a["ip"].as_str().unwrap().parse::<std::net::Ipv6Addr>().unwrap().to_string(),
                        "split" => x.parse::<u64>().unwrap() == 1 << (a["len"].as_u64().unwrap() - a["net"].as_str().unwrap().split_once('/').unwrap().1.parse::<u64>().unwrap()),
                        "nth" => {
                            let n = a["len"].as_u64().unwrap();
                            let net = num(a["net"].as_str().unwrap().split_once('/').unwrap().0);
                            num(x.split_once('/').unwrap().0) as u64 == net as u64 + (a["k"].as_u64().unwrap() - 1) * (1 << (32 - n))
                        }
                        "private" => x.parse::<std::net::Ipv4Addr>().unwrap().is_private(),
                        "fit" => {
                            let (i, w) = a["x"].as_str().unwrap().split_once(' ').unwrap();
                            num(x) | num(w) == num(i) | num(w)
                        }
                        "hops" => a["a"].as_u64().unwrap() == a["b"].as_u64().unwrap() + x.parse::<u64>().unwrap(),
                        "bin" => {
                            let v = |s: &str| if s.contains(' ') { u32::from_str_radix(&s.replace(' ', ""), 2).unwrap() } else { s.parse().unwrap() };
                            v(x) == v(a["x"].as_str().map(String::from).unwrap_or_else(|| a["x"].to_string()).as_str())
                        }
                        _ => return x == c[right],
                    }
                };
                let g: Vec<usize> = (0..4).filter(|k| good(c[*k])).collect();
                assert_eq!(g, [right], "{q}");
                seen.insert(q["key"].as_str().unwrap().to_string());
                assert!(netzy::learn::say(q) != q["key"].as_str().unwrap(), "{q}");
                assert!(q["why"] == "" || !netzy::learn::why(q).is_empty(), "{q}");
            }
        }
    }
    assert_eq!(seen.len(), 40, "{seen:?}");
}
