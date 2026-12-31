//! Tunnels between two routers: every vendor with every other, and what goes wrong.
use netzy::Engine;
use serde_json::{json, Value};

const ALL: [&str; 7] = ["cisco", "huawei", "comware", "mikrotik", "arista", "aruba", "juniper"];
const SAFE: [&str; 4] = ["cisco", "huawei", "comware", "mikrotik"];

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

/// Types what stands there in Cisco's words, in the device's own.
fn wish(e: &mut Engine, d: &str, text: &str) {
    let w = call(e, json!({"op": "wish", "device": d, "text": text}));
    assert_eq!(w["refused"], json!([]), "{d}: {w}");
    for l in w["commands"].as_array().unwrap() {
        let r = call(e, json!({"op": "exec", "device": d, "command": l, "session": "w"}));
        assert!(r["error"].is_null(), "{d}: {l}: {r}\n{w:#}");
    }
}

fn show(e: &mut Engine, d: &str, c: &str) -> String {
    call(e, json!({"op": "exec", "device": d, "command": c, "session": "s"}))["output"].as_str().unwrap().to_string()
}

/// PC1 - A - provider - B - PC2. The provider knows nothing of the networks behind A and B.
fn world(a: &str, b: &str) -> Engine {
    let mut e = Engine::new("t");
    for (n, v) in [("A", a), ("P", "cisco"), ("B", b)] {
        call(&mut e, json!({"op": "add", "kind": "router", "name": n, "vendor": v}));
    }
    for n in ["PC1", "PC2"] {
        call(&mut e, json!({"op": "add", "kind": "host", "name": n}));
    }
    for (x, y) in [("A", "P"), ("P", "B"), ("PC1", "A"), ("B", "PC2")] {
        call(&mut e, json!({"op": "link", "a": x, "b": y}));
    }
    let port = |e: &mut Engine, d: &str, i: usize| call(e, json!({"op": "state", "device": d}))["interfaces"][i]["name"].as_str().unwrap().to_string();
    let (a0, a1, p0, p1) = (port(&mut e, "A", 0), port(&mut e, "A", 1), port(&mut e, "P", 0), port(&mut e, "P", 1));
    let (b0, b1) = (port(&mut e, "B", 0), port(&mut e, "B", 1));
    wish(&mut e, "P", &format!("interface {p0}\nip address 198.51.100.1 255.255.255.0\nno shutdown\ninterface {p1}\nip address 203.0.113.1 255.255.255.0\nno shutdown"));
    wish(&mut e, "A", &format!("interface {a0}\nip address 198.51.100.2 255.255.255.0\nno shutdown\ninterface {a1}\nip address 192.168.1.1 255.255.255.0\nno shutdown\nexit\nip route 0.0.0.0 0.0.0.0 198.51.100.1"));
    wish(&mut e, "B", &format!("interface {b0}\nip address 203.0.113.2 255.255.255.0\nno shutdown\ninterface {b1}\nip address 192.168.2.1 255.255.255.0\nno shutdown\nexit\nip route 0.0.0.0 0.0.0.0 203.0.113.1"));
    for (p, n) in [("PC1", 1), ("PC2", 2)] {
        call(&mut e, json!({"op": "exec", "device": p, "command": format!("ip 192.168.{n}.10/24 192.168.{n}.1")}));
    }
    e
}

fn pings(e: &mut Engine, x: &str, y: &str) -> bool {
    call(e, json!({"op": "ping", "from": x, "to": y, "count": 6}));
    call(e, json!({"op": "ping", "from": x, "to": y, "count": 2}))["received"] == 2
}

fn why(e: &mut Engine) -> String {
    call(e, json!({"op": "tunnels"}))[0]["problem"].as_str().unwrap_or("").to_string()
}

#[test]
fn every_vendor_with_every_other() {
    for (list, plain) in [(&ALL[..], true), (&SAFE[..], false)] {
        for a in list {
            for b in list {
                let mut e = world(a, b);
                assert!(!pings(&mut e, "PC1", "PC2"), "{a} {b}: without a VPN nobody gets there");
                let r = call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "plain": plain, "key": "secret-1"}));
                assert!(pings(&mut e, "PC1", "PC2"), "{a} {b} {plain}: {} {}", call(&mut e, json!({"op": "tunnels"})), serde_json::to_string_pretty(&r).unwrap());
                assert!(pings(&mut e, "PC2", "PC1"));
                assert_eq!(why(&mut e), "", "{a} {b}");
                // What the provider sees: only the two outside, and never what is inside when it is encrypted.
                let seen = call(&mut e, json!({"op": "events", "limit": 100000}));
                let seen: Vec<&Value> = seen["events"].as_array().or(seen.as_array()).unwrap().iter().filter(|x| x["device"] == "P" && x["kind"] == "receive" && x["frame"]["protocol"] != "arp").collect();
                let word = if plain { "gre" } else { "esp" };
                assert!(seen.iter().any(|x| x["frame"]["protocol"] == word), "{a} {b}: {:?}", seen.last());
                // The same after saving, and after a restart of everything.
                let text = e.dump();
                assert_eq!(text["netzy"], 11);
                let mut f = Engine::load(&text).unwrap().0;
                assert!(pings(&mut f, "PC1", "PC2"), "{a} {b}: after loading");
                // And it goes away again without a trace.
                call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "remove": true}));
                assert_eq!(call(&mut e, json!({"op": "tunnels"})), json!([]), "{a} {b}");
                assert!(!pings(&mut e, "PC1", "PC2"));
            }
        }
    }
}

#[test]
fn a_device_that_changes_its_vendor_keeps_its_tunnel() {
    for a in SAFE {
        for b in SAFE {
            let mut e = world(a, "cisco");
            call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "key": "secret-1"}));
            call(&mut e, json!({"op": "vendor", "device": "A", "to": b}));
            assert!(pings(&mut e, "PC1", "PC2"), "{a} to {b}: {}", call(&mut e, json!({"op": "tunnels"})));
        }
    }
}

#[test]
fn what_goes_wrong_is_said() {
    let new = || {
        let mut e = world("cisco", "cisco");
        call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "key": "secret-1"}));
        assert!(pings(&mut e, "PC1", "PC2"));
        e
    };
    for (line, says) in [
        ("no crypto isakmp key secret-1 address 198.51.100.2\ncrypto isakmp key other address 198.51.100.2", "has another key"),
        ("crypto isakmp policy 10\ngroup 5", "agree on the key in another way"),
        ("crypto ipsec transform-set VPN esp-aes esp-sha-hmac", "encrypts packets in another way"),
        ("crypto ipsec transform-set VPN esp-aes 256 esp-sha256-hmac\nmode tunnel", "transport mode"),
        ("crypto ipsec profile VPN\nset pfs group14", "PFS"),
        ("interface Tunnel1\nno tunnel protection ipsec profile VPN", "does not"),
        ("interface Tunnel1\ntunnel destination 198.51.100.77", "no tunnel back"),
        ("interface Tunnel1\ntunnel mode ipsec ipv4", "speaks"),
        ("interface Tunnel1\nshutdown", "no tunnel back"),
        ("interface Tunnel1\nip address 10.9.9.1 255.255.255.0", "different networks"),
    ] {
        let mut e = new();
        wish(&mut e, "B", line);
        let w = why(&mut e);
        assert!(w.contains(says), "{line}: {w}");
        assert!(!pings(&mut e, "PC1", "PC2"), "{line}");
        let all = call(&mut e, json!({"op": "check"}));
        assert!(all.to_string().contains("tunnel_problem"), "{all}");
    }
    // A way to the other end that leads into the tunnel.
    let mut e = new();
    wish(&mut e, "A", "ip route 203.0.113.2 255.255.255.255 Tunnel1");
    assert!(why(&mut e).contains("into the tunnel itself"));
    // Both ends alone with IPsec.
    let mut e = new();
    for d in ["A", "B"] {
        wish(&mut e, d, "interface Tunnel1\ntunnel mode ipsec ipv4");
    }
    assert!(pings(&mut e, "PC1", "PC2"), "{}", why(&mut e));
}

#[test]
fn a_list_at_the_way_in_is_opened_for_the_tunnel_only() {
    for v in SAFE {
        let mut e = world(v, "cisco");
        let port = call(&mut e, json!({"op": "state", "device": "A"}))["interfaces"][0]["name"].as_str().unwrap().to_string();
        wish(&mut e, "A", &format!("ip access-list extended INSIDE\n10 permit tcp any any eq 443\n20 deny ip any any\nexit\ninterface {port}\nip access-group INSIDE in"));
        assert!(!pings(&mut e, "P", "198.51.100.2"));
        call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "key": "secret-1"}));
        assert!(pings(&mut e, "PC1", "PC2"), "{v}: {}", call(&mut e, json!({"op": "state", "device": "A"}))["access_lists"]);
        assert!(!pings(&mut e, "P", "198.51.100.2"));
    }
}

#[test]
fn routers_find_their_ways_through_a_tunnel() {
    let mut e = world("cisco", "cisco");
    call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "key": "secret-1"}));
    for (d, n) in [("A", 1), ("B", 2)] {
        let (o, h) = (3 - n, if n == 1 { 2 } else { 1 });
        wish(&mut e, d, &format!("no ip route 192.168.{o}.0 255.255.255.0 10.255.0.{h}\nrouter ospf 1\nnetwork 10.255.0.0 0.0.0.3 area 0\nnetwork 192.168.{n}.0 0.0.0.255 area 0"));
    }
    assert!(pings(&mut e, "PC1", "PC2"), "{}", show(&mut e, "A", "show ip route"));
    let r: String = ["enable", "show crypto ipsec sa", "show crypto isakmp sa", "show interfaces tunnel1", "show ip ospf neighbor"].map(|c| show(&mut e, "A", c)).concat();
    assert!(r.contains("QM_IDLE") && r.contains("AES-256") && r.contains("FULL") && r.contains("Tunnel protocol/transport GRE/IP"), "{r}");
}

#[test]
fn no_vpn_where_none_can_be() {
    let mut e = world("nokia", "cisco");
    let r = e.call(&json!({"op": "vpn", "a": "A", "b": "B", "key": "x"}));
    assert_eq!(r["ok"], false);
    let mut e = world("juniper", "cisco");
    assert!(e.call(&json!({"op": "vpn", "a": "A", "b": "B", "key": "x"}))["error"].as_str().unwrap().contains("--plain"));
    let mut e = world("cisco", "cisco");
    wish(&mut e, "P", "interface g0/1\nshutdown");
    assert!(e.call(&json!({"op": "vpn", "a": "A", "b": "B", "key": "x"}))["error"].as_str().unwrap().contains("do not reach"));
}

#[test]
fn every_packet_of_a_tunnel_can_be_opened() {
    for plain in [true, false] {
        let mut e = world("cisco", "huawei");
        call(&mut e, json!({"op": "vpn", "a": "A", "b": "B", "key": "secret-1", "plain": plain}));
        assert!(pings(&mut e, "PC1", "PC2"));
        let seen = call(&mut e, json!({"op": "events", "limit": 100000}));
        let mut deep = 0;
        for x in seen["events"].as_array().or(seen.as_array()).unwrap().iter().filter(|x| x["frame"].is_object()) {
            let f = call(&mut e, json!({"op": "decode", "seq": x["seq"]}));
            let names: Vec<&str> = f["layers"].as_array().unwrap().iter().map(|l| l["name"].as_str().unwrap()).collect();
            for l in f["layers"].as_array().unwrap() {
                for f in l["fields"].as_array().unwrap() {
                    assert!(netzy::decode::ABOUT.iter().any(|a| f["key"] == a.0), "{f} is not explained");
                }
            }
            deep += usize::from(names == ["Ethernet", "IPv4", "GRE", "IPv4", "ICMP"] || names == ["Ethernet", "IPv4", "ESP"]);
        }
        assert!(deep > 0);
        // A recording, read back.
        let c = call(&mut e, json!({"op": "capture"}));
        let r = call(&mut e, json!({"op": "record", "base64": c["pcap"]}));
        assert!(r.to_string().contains(if plain { "gre" } else { "esp" }));
        for q in [json!({"op": "risks"}), json!({"op": "traffic"}), json!({"op": "six"}), json!({"op": "state"}), json!({"op": "check"})] {
            call(&mut e, q);
        }
        assert!(pings(&mut e, "PC1", "PC2"));
        let t = call(&mut e, json!({"op": "traceroute", "from": "PC1", "to": "PC2"})).to_string();
        assert!(t.contains("10.255.0.2") && !t.contains("198.51.100.1\""), "{t}");
    }
}
