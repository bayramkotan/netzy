//! RIP, EIGRP and IS-IS: neighbours between vendors, routes, wishes, one protocol into another.
use netzy::Engine;
use serde_json::{json, Value};

const ALL: [&str; 11] = ["cisco", "arista", "huawei", "comware", "aruba", "juniper", "nokia", "mikrotik", "ruijie", "dell", "zte"];

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}
fn try_line(e: &mut Engine, d: &str, l: &str) -> Value {
    call(e, json!({"op": "exec", "device": d, "command": l, "session": "t"}))
}
#[allow(dead_code)]
fn run(e: &mut Engine, d: &str, lines: &[&str]) -> String {
    let mut last = String::new();
    for l in lines {
        let r = try_line(e, d, l);
        assert_eq!(r["error"], Value::Null, "{d}: {l}: {r}\n{}", text(e, d));
        last = r["output"].as_str().unwrap_or("").to_string();
    }
    last
}
fn text(e: &mut Engine, d: &str) -> String {
    call(e, json!({"op": "config", "device": d})).as_str().unwrap().into()
}
#[allow(dead_code)]
fn has(t: &str, want: &[&str]) {
    want.iter().for_each(|w| assert!(t.contains(w), "{w} is not in\n{t}"));
}
fn ping(e: &mut Engine, a: &str, b: &str) -> u64 {
    call(e, json!({"op": "ping", "from": a, "to": b}))["received"].as_u64().unwrap()
}
fn add(e: &mut Engine, kind: &str, name: &str, v: &str) {
    call(e, json!({"op": "add", "kind": kind, "name": name, "vendor": v}));
}
/// The nth port of a device, from one.
fn port(e: &mut Engine, d: &str, n: usize) -> String {
    call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["interfaces"][n - 1]["name"].as_str().unwrap().into()
}

/// Sends what comes out of a wish in Cisco's words. `%1` is the first port.
fn wish(e: &mut Engine, d: &str, w: &str) -> Vec<String> {
    let mut own = w.replace('|', "\n");
    for k in (1..=4).rev() {
        let p = port(e, d, k);
        own = own.replace(&format!("%{k}"), &p);
    }
    let before = text(e, d);
    let r = call(e, json!({"op": "wish", "device": d, "text": own}));
    let cmds: Vec<String> = r["commands"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    for c in &cmds {
        let x = try_line(e, d, c);
        assert_eq!(x["error"], Value::Null, "{d}: {own}\n{c}: {x}\nof {cmds:#?}\nbefore\n{before}");
    }
    let again = call(e, json!({"op": "wish", "device": d, "text": own}));
    let as_is = cmds.iter().skip(2).take(cmds.len().saturating_sub(3)).map(|s| s.trim()).eq(own.lines().map(|s| s.trim()));
    assert!(as_is || again["commands"].as_array().unwrap().is_empty(), "{d}: {own}\nsent {cmds:#?}\nstill {again}\nnow\n{}", text(e, d));
    // The text alone builds the same device.
    let t = text(e, d);
    let s = call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap().clone();
    let mut f = Engine::new("y");
    add(&mut f, s["kind"].as_str().unwrap(), d, s["vendor"].as_str().unwrap());
    let bad = call(&mut f, json!({"op": "configure", "device": d, "text": t, "replace": true}));
    assert_eq!(t, text(&mut f, d), "{d}: {own}: {bad}");
    cmds
}
#[allow(dead_code)]
fn wishes(v: &str, kind: &str, all: &[&str]) -> (Engine, Vec<String>) {
    let mut e = Engine::new("x");
    add(&mut e, kind, "D", v);
    let mut sent = vec![];
    for w in all {
        sent.extend(wish(&mut e, "D", w));
    }
    (e, sent)
}


/// All vendors but some; whoever fails is named, the others are tried all the same.
fn each(not: &[&str], f: impl Fn(&str) + std::panic::RefUnwindSafe) {
    let bad: Vec<&str> = ALL.iter().copied().filter(|v| !not.contains(v) && std::env::var("V").is_ok_and(|x| x != *v) == false).filter(|v| std::panic::catch_unwind(|| f(v)).is_err()).collect();
    assert!(bad.is_empty(), "failed: {bad:?}");
}

/// A cable between the nth ports of two devices.
fn cable(e: &mut Engine, a: &str, i: usize, b: &str, j: usize) {
    let (x, y) = (port(e, a, i), port(e, b, j));
    call(e, json!({"op": "link", "a": format!("{a}:{x}"), "b": format!("{b}:{y}")}));
}
fn routes(e: &mut Engine, d: &str) -> Vec<(String, String)> {
    call(e, json!({"op": "state"}))["devices"].as_array().unwrap().iter().find(|x| x["name"] == d).unwrap()["routes"].as_array().unwrap().iter().map(|r| (r["code"].as_str().unwrap().into(), r["network"].as_str().unwrap().into())).collect()
}

/// Cisco, the vendor, Cisco; every one with a network of its own.
fn line_of(v: &str, own: [&str; 3]) -> Engine {
    let mut e = Engine::new("x");
    add(&mut e, "router", "A", "cisco");
    add(&mut e, "router", "D", v);
    add(&mut e, "router", "B", "cisco");
    cable(&mut e, "A", 1, "D", 1);
    cable(&mut e, "D", 2, "B", 1);
    wish(&mut e, "A", "interface %1|ip address 10.0.12.1 255.255.255.0|no shutdown|interface Loopback0|ip address 172.16.1.1 255.255.255.0");
    wish(&mut e, "B", "interface %1|ip address 10.0.23.3 255.255.255.0|no shutdown|interface Loopback0|ip address 172.16.3.1 255.255.255.0");
    wish(&mut e, "D", "interface %1|ip address 10.0.12.2 255.255.255.0|no shutdown|interface %2|ip address 10.0.23.2 255.255.255.0|no shutdown|interface Loopback0|ip address 172.16.2.1 255.255.255.0");
    for (d, w) in ["A", "D", "B"].iter().zip(own) {
        wish(&mut e, d, w);
    }
    e
}

#[test]
fn rip_between_all() {
    let r = "router rip|version 2|no auto-summary|network 10.0.0.0|network 172.16.0.0";
    each(&["nokia", "dell"], |v| {
        let mut e = line_of(v, [r; 3]);
        assert!(ping(&mut e, "A", "172.16.3.1") >= 3, "{v}: {}", text(&mut e, "D"));
        assert!(routes(&mut e, "D").contains(&("R".into(), "172.16.3.0/24".into())), "{v}: {:?}", routes(&mut e, "D"));
        assert!(routes(&mut e, "B").contains(&("R".into(), "172.16.2.0/24".into())), "{v}: {:?}\n{}", routes(&mut e, "B"), text(&mut e, "D"));
        // Silent towards B, then not any more, then without RIP.
        wish(&mut e, "D", "router rip|passive-interface %2");
        assert!(!routes(&mut e, "B").iter().any(|r| r.0 == "R"), "{v}");
        wish(&mut e, "D", "router rip|no passive-interface %2");
        wish(&mut e, "D", "ip route 192.168.7.0 255.255.255.0 10.0.12.1|router rip|redistribute static|default-information originate");
        assert!(routes(&mut e, "B").contains(&("R".into(), "192.168.7.0/24".into())), "{v}: {}", text(&mut e, "D"));
        assert_eq!(routes(&mut e, "B").contains(&("R".into(), "0.0.0.0/0".into())), !matches!(v, "juniper" | "aruba"), "{v}");
        wish(&mut e, "D", "router rip|no redistribute static|no default-information originate");
        wish(&mut e, "D", "no router rip");
        assert!(!text(&mut e, "D").contains("rip"), "{v}: {}", text(&mut e, "D"));
    });
}

#[test]
fn isis_between_all() {
    each(&["aruba", "dell"], |v| {
        let one = |k: usize, i: &str| format!("router isis|net 49.0001.0000.0000.000{k}.00|is-type level-2-only|metric-style wide|{i}interface Loopback0|ip router isis");
        let (a, d, b) = (one(1, "interface %1|ip router isis|"), one(2, "interface %1|ip router isis|interface %2|ip router isis|isis metric 30|"), one(3, "interface %1|ip router isis|"));
        let mut e = line_of(v, [&a, &d, &b]);
        assert!(ping(&mut e, "A", "172.16.3.1") >= 3, "{v}: {}", text(&mut e, "D"));
        assert!(routes(&mut e, "D").contains(&("i".into(), "172.16.3.0/24".into())), "{v}");
        wish(&mut e, "D", "interface %2|no isis metric");
        wish(&mut e, "D", "router isis|passive-interface %2");
        assert!(!routes(&mut e, "B").iter().any(|r| r.0 == "i"), "{v}: {}", text(&mut e, "D"));
        wish(&mut e, "D", "router isis|no passive-interface %2");
        wish(&mut e, "D", "ip route 192.168.7.0 255.255.255.0 10.0.12.1|router isis|redistribute static|no is-type");
        assert!(routes(&mut e, "B").contains(&("i".into(), "192.168.7.0/24".into())), "{v}: {}", text(&mut e, "D"));
        wish(&mut e, "D", "router isis|no redistribute static|is-type level-1");
        assert!(!routes(&mut e, "B").iter().any(|r| r.0 == "i"), "{v}");
        wish(&mut e, "D", "interface %1|no ip router isis");
        wish(&mut e, "D", "no router isis");
        assert!(!text(&mut e, "D").contains("isis"), "{v}: {}", text(&mut e, "D"));
    });
}

/// B speaks OSPF only; the vendor in the middle brings both together, and into BGP.
#[test]
fn one_into_the_other() {
    each(&[], |v| {
        for (w, net) in [("rip", "version 2|no auto-summary|network 10.0.12.0|network 172.16.0.0"), ("isis", "net 49.0001.0000.0000.000#.00")] {
            if matches!((v, w), ("nokia", "rip") | ("aruba", "isis") | ("dell", _)) {
                continue;
            }
            let on = if w == "isis" { "|interface %1|ip router isis" } else { "" };
            let more = if w == "rip" { " metric 3" } else { "" };
            let a = format!("router {w}|{}{on}{}", net.replace('#', "1"), if w == "isis" { "|interface Loopback0|ip router isis" } else { "" });
            let d = format!("router {w}|{}|redistribute ospf 1{more}{on}|router ospf 1|network 10.0.23.0 0.0.0.255 area 0|redistribute {w} subnets", net.replace('#', "2").replace("|network 172.16.0.0", ""));
            let mut e = line_of(v, [&a, &d, "router ospf 1|network 0.0.0.0 255.255.255.255 area 0"]);
            // The network of RIP is the class, so only what is asked for.
            wish(&mut e, "D", if w == "rip" { "router rip|passive-interface %2" } else { "router isis|metric-style wide" });
            assert!(routes(&mut e, "B").contains(&("O".into(), "172.16.1.0/24".into())), "{v} {w}: {:?}\n{}", routes(&mut e, "B"), text(&mut e, "D"));
            assert!(routes(&mut e, "A").iter().any(|r| r.0 == if w == "rip" { "R" } else { "i" } && r.1.starts_with("172.16.3.")), "{v} {w}: {:?}\n{}", routes(&mut e, "A"), text(&mut e, "D"));
            assert!(ping(&mut e, "A", "172.16.3.1") >= 3, "{v} {w}");
            wish(&mut e, "B", "router bgp 65003|neighbor 10.0.23.2 remote-as 65002");
            wish(&mut e, "B", "no router ospf 1");
            wish(&mut e, "D", &format!("router bgp 65002|neighbor 10.0.23.3 remote-as 65003|redistribute {w}"));
            assert!(routes(&mut e, "B").contains(&("B".into(), "172.16.1.0/24".into())), "{v} {w}: {:?}\n{}", routes(&mut e, "B"), text(&mut e, "D"));
            wish(&mut e, "D", &format!("router bgp 65002|no redistribute {w}"));
            wish(&mut e, "D", &format!("router ospf 1|no redistribute {w}"));
        }
    });
}

#[test]
fn eigrp_counts_the_slowest_line() {
    let r = "router eigrp 100|network 10.0.0.0|network 172.16.0.0";
    let mut e = line_of("cisco", [r; 3]);
    assert!(ping(&mut e, "A", "172.16.3.1") >= 3);
    // 10^7/10^6 + 1 + 1 + 500, times 256.
    let t = run(&mut e, "A", &["enable", "show ip route eigrp"]);
    has(&t, &["D       172.16.3.0", "[90/131072] via 10.0.12.2"]);
    wish(&mut e, "D", "interface %2|bandwidth 1000|delay 100");
    has(&run(&mut e, "A", &["show ip eigrp topology"]), &["AS(100)", "P 172.16.3.0/24, 1 successors, FD is 2713856", "(2713856/2713600)"]);
    has(&run(&mut e, "A", &["show ip eigrp neighbors"]), &["10.0.12.2", "Gi0/0"]);
    has(&run(&mut e, "A", &["show ip protocols"]), &["eigrp 100", "172.16.0.0", "variance 1"]);
    // From outside with 170, and only with a metric when it is another protocol.
    wish(&mut e, "B", "interface Loopback7|ip address 192.168.7.1 255.255.255.0|router ospf 1|network 192.168.7.0 0.0.0.255 area 0|router eigrp 100|redistribute ospf 1");
    assert!(!routes(&mut e, "A").iter().any(|r| r.1.starts_with("192.168.7.")));
    wish(&mut e, "B", "router eigrp 100|redistribute ospf 1 metric 100000 10 255 1 1500");
    assert!(run(&mut e, "A", &["show ip route"]).contains("D EX"), "{}", run(&mut e, "A", &["show ip route"]));
    // Another AS is nobody's neighbour, and netzy says so.
    wish(&mut e, "B", "no router eigrp 100");
    wish(&mut e, "B", "router eigrp 7|network 10.0.0.0");
    let c = call(&mut e, json!({"op": "check"})).to_string();
    has(&c, &["igp_problem", "AS 100 here, AS 7 there"]);
    // Nobody else speaks it.
    let r = call(&mut e, json!({"op": "vendor", "device": "A", "to": "huawei"})).to_string();
    has(&r, &["EIGRP was left out: Huawei VRP does not have it"]);
}

#[test]
fn eigrp_uses_a_worse_way_too() {
    let mut e = Engine::new("x");
    for d in ["A", "B", "C"] {
        add(&mut e, "router", d, "cisco");
    }
    cable(&mut e, "A", 1, "B", 1);
    cable(&mut e, "A", 2, "C", 1);
    cable(&mut e, "B", 2, "C", 2);
    let r = "|router eigrp 1|network 0.0.0.0 255.255.255.255";
    wish(&mut e, "A", &format!("interface %1|ip address 10.1.0.1 255.255.255.0|no shutdown|interface %2|ip address 10.2.0.1 255.255.255.0|no shutdown|delay 5{r}"));
    wish(&mut e, "B", &format!("interface %1|ip address 10.1.0.2 255.255.255.0|no shutdown|interface %2|ip address 10.3.0.2 255.255.255.0|no shutdown{r}"));
    wish(&mut e, "C", &format!("interface %1|ip address 10.2.0.3 255.255.255.0|no shutdown|interface %2|ip address 10.3.0.3 255.255.255.0|no shutdown{r}"));
    let n = |e: &mut Engine| routes(e, "A").iter().filter(|r| r.1 == "10.3.0.0/24").count();
    assert_eq!(n(&mut e), 1);
    wish(&mut e, "A", "router eigrp 1|variance 2");
    assert_eq!(n(&mut e), 2);
}

#[test]
fn rip_one_tells_classes_and_counts_to_fifteen() {
    let mut e = line_of("cisco", ["router rip|network 10.0.0.0|network 172.16.0.0"; 3]);
    // Whole classes at the edge of the class: both ends offer 172.16.0.0/16 and nobody finds the parts.
    assert!(routes(&mut e, "D").contains(&("R".into(), "172.16.0.0/16".into())), "{:?}", routes(&mut e, "D"));
    let mut e = line_of("cisco", ["router rip|version 2|no auto-summary|network 10.0.0.0|network 172.16.0.0", "router rip|version 1|no auto-summary|network 10.0.0.0|network 172.16.0.0", "router rip|version 2|network 10.0.0.0"]);
    has(&run(&mut e, "A", &["enable", "show ip rip neighbors"]), &["D speaks RIP version 1, this device hears only version 2"]);
    let mut e = Engine::new("x");
    for k in 0..18 {
        add(&mut e, "router", &format!("R{k}"), "cisco");
    }
    for k in 0..17 {
        cable(&mut e, &format!("R{k}"), 2, &format!("R{}", k + 1), 1);
    }
    for k in 0..18 {
        let l = format!("interface %1|ip address 10.{k}.0.2 255.255.255.0|no shutdown|interface %2|ip address 10.{}.0.1 255.255.255.0|no shutdown|router rip|version 2|no auto-summary|network 10.0.0.0", k + 1);
        wish(&mut e, &format!("R{k}"), &l);
    }
    let r = routes(&mut e, "R0");
    assert!(r.contains(&("R".into(), "10.16.0.0/24".into())), "{r:?}");
    assert!(!r.contains(&("R".into(), "10.17.0.0/24".into())), "{r:?}");
}

/// A and D in one area, B in another: level 1 finds the way out, level 2 knows everything.
#[test]
fn isis_joins_areas() {
    let on = "|interface %1|ip router isis";
    let lo = "|interface Loopback0|ip router isis";
    let mut e = line_of("huawei", [&format!("router isis|net 49.0001.0000.0000.0001.00|is-type level-1{on}{lo}"), &format!("router isis|net 49.0001.0000.0000.0002.00{on}{lo}|interface %2|ip router isis"), &format!("router isis|net 49.0002.0000.0000.0003.00{on}{lo}")]);
    let a = routes(&mut e, "A");
    assert!(a.contains(&("i".into(), "0.0.0.0/0".into())) && !a.contains(&("i".into(), "172.16.3.0/24".into())), "{a:?}");
    assert!(routes(&mut e, "B").contains(&("i".into(), "172.16.1.0/24".into())));
    assert!(ping(&mut e, "A", "172.16.3.1") >= 3);
    has(&run(&mut e, "D", &["display isis peer"]), &["0000.0000.0001", "L1 ", "0000.0000.0003", "L2 ", "Total Peer(s): 2"]);
    has(&run(&mut e, "D", &["display ip routing-table protocol isis"]), &["ISIS-L1 15   10", "ISIS-L2"]);
    // Only level 1 there: two areas cannot meet.
    wish(&mut e, "B", "router isis|is-type level-1");
    has(&run(&mut e, "B", &["enable", "show isis neighbors"]), &["area 49.0002 here, area 49.0001 there, and only level 2 joins areas"]);
    wish(&mut e, "B", "router isis|net 49.0001.0000.0000.0002.00|is-type level-1-2");
    has(&run(&mut e, "B", &["show isis neighbors"]), &["both have the system ID 0000.0000.0002"]);
}

/// Junos keeps quiet until a policy lets something out.
#[test]
fn junos_says_what_is_missing() {
    let r = "router rip|version 2|no auto-summary|network 10.0.0.0|network 172.16.0.0";
    let mut e = line_of("juniper", [r, "router rip|version 2", r]);
    run(&mut e, "D", &["configure", "set protocols rip group g neighbor ge-0/0/0.0", "set protocols rip group g neighbor ge-0/0/1.0", "commit"]);
    assert!(!routes(&mut e, "B").iter().any(|r| r.0 == "R"));
    has(&call(&mut e, json!({"op": "check"})).to_string(), &["Junos tells nothing over RIP until a policy lets it out"]);
    run(&mut e, "D", &["set policy-options policy-statement out term 1 from protocol [ direct rip ]", "set policy-options policy-statement out term 1 then accept", "set protocols rip group g export out", "commit"]);
    assert!(routes(&mut e, "B").contains(&("R".into(), "172.16.1.0/24".into())), "{}", text(&mut e, "D"));
    has(&run(&mut e, "D", &["run show route protocol rip"]), &["*[RIP/100]", "metric 1", "to 10.0.12.1 via ge-0/0/0.0"]);
}

/// Every vendor's text for the same router, and back.
#[test]
fn from_vendor_to_vendor() {
    let own = "interface %1|ip address 10.0.12.2 255.255.255.0|no shutdown|ip router isis|isis metric 25|interface %2|ip address 192.168.5.1 255.255.255.0|no shutdown|ip router isis|interface Loopback0|ip address 172.16.2.1 255.255.255.255|ip router isis|router isis|net 49.0001.0000.0000.0002.00|is-type level-2-only|passive-interface %2|redistribute connected|router rip|version 2|no auto-summary|network 192.168.5.0|redistribute static";
    let end = |t: &str| t.lines().filter(|l| ["net 4", " is-type", " isis", "ip router isis", "passive", "redistribute", "network", "version", "auto-summary"].iter().any(|w| l.contains(w))).map(|l| l.trim().to_string()).collect::<Vec<_>>();
    let mut e = Engine::new("x");
    add(&mut e, "router", "D", "cisco");
    wish(&mut e, "D", own);
    let first = end(&text(&mut e, "D"));
    assert_eq!(first.len(), 13, "{first:#?}");
    for v in ["arista", "huawei", "comware", "juniper", "mikrotik", "ruijie", "zte"] {
        let mut e = Engine::new("x");
        add(&mut e, "router", "D", "cisco");
        wish(&mut e, "D", own);
        call(&mut e, json!({"op": "vendor", "device": "D", "to": v}));
        let t = text(&mut e, "D");
        call(&mut e, json!({"op": "vendor", "device": "D", "to": "cisco"}));
        assert_eq!(first, end(&text(&mut e, "D")), "{v}\n{t}");
    }
}

/// A network goes from RIP over EIGRP to IS-IS, and the answer finds its way back; OSPF in the middle carries it too.
#[test]
fn through_three_protocols() {
    let mut e = Engine::template("three-languages").unwrap();
    ping(&mut e, "PC1", "192.168.2.10");
    assert!(ping(&mut e, "PC1", "192.168.2.10") >= 3, "{}", run(&mut e, "R1", &["enable", "show ip route"]));
    assert!(routes(&mut e, "R4").contains(&("i".into(), "192.168.1.0/24".into())));
    // OSPF instead of EIGRP in the middle.
    wish(&mut e, "R2", "no router eigrp 100|router ospf 1|network 172.16.0.0 0.0.255.255 area 0|redistribute rip subnets|router rip|redistribute ospf 1 metric 2");
    wish(&mut e, "R3", "no router eigrp 100|router ospf 1|network 172.16.0.0 0.0.255.255 area 0|redistribute isis subnets|router isis|redistribute ospf 1");
    ping(&mut e, "PC1", "192.168.2.10");
    assert!(ping(&mut e, "PC1", "192.168.2.10") >= 3, "{}", run(&mut e, "R1", &["enable", "show ip route"]));
}

/// Two lines to the same neighbour: BGP takes one, or both when told so.
#[test]
fn bgp_uses_two_ways_at_once() {
    each(&["mikrotik", "arista"], |v| {
        let mut e = Engine::new("x");
        add(&mut e, "router", "A", "cisco");
        add(&mut e, "router", "D", v);
        cable(&mut e, "A", 1, "D", 1);
        cable(&mut e, "A", 2, "D", 2);
        let ifs = |k: u8| format!("interface %1|ip address 10.1.0.{k} 255.255.255.0|no shutdown|interface %2|ip address 10.2.0.{k} 255.255.255.0|no shutdown");
        wish(&mut e, "A", &format!("{}|interface Loopback0|ip address 172.16.1.1 255.255.255.0|router bgp 1|bgp router-id 1.1.1.1|neighbor 10.1.0.2 remote-as 2|neighbor 10.2.0.2 remote-as 2|network 172.16.1.0 mask 255.255.255.0", ifs(1)));
        wish(&mut e, "D", &format!("{}|router bgp 2|bgp router-id 2.2.2.2|neighbor 10.1.0.1 remote-as 1|neighbor 10.2.0.1 remote-as 1", ifs(2)));
        let n = |e: &mut Engine| routes(e, "D").iter().filter(|r| r.1 == "172.16.1.0/24").count();
        assert_eq!(n(&mut e), 1, "{v}");
        wish(&mut e, "D", "router bgp 2|maximum-paths 2");
        assert_eq!(n(&mut e), 2, "{v}: {}", text(&mut e, "D"));
        wish(&mut e, "D", "router bgp 2|no maximum-paths");
        assert_eq!(n(&mut e), 1, "{v}: {}", text(&mut e, "D"));
        if v == "aruba" {
            return;
        }
        // Inside the own network.
        wish(&mut e, "D", "router bgp 2|maximum-paths ibgp 4");
        wish(&mut e, "D", "router bgp 2|no maximum-paths ibgp");
    });
}
