//! The real network, without leaving this computer: a stand-in for ssh, and a small SNMP device on 127.0.0.1.
#![cfg(not(target_arch = "wasm32"))]
use netzy::Engine;
use serde_json::{json, Value};

fn capture(template: &str, ask: Value) -> Vec<u8> {
    let mut e = Engine::template(template).unwrap();
    let r = e.call(&ask);
    assert_eq!(r["ok"], true, "{r}");
    netzy::chat::pcap(e.lab.events.iter(), None).0
}

#[test]
fn what_was_recorded_is_read_back() {
    for (p, words) in [("http", vec!["GET /", "HTTP/1.1 200"]), ("dns", vec!["query www", "answer www"]), ("https", vec!["Client Hello, for"]), ("dhcp", vec!["DHCP discover", "DHCP offer 192", "DHCP ack"]), ("ftp", vec!["USER", "RETR"]), ("smtp", vec!["MAIL FROM"]), ("sip", vec!["INVITE"]), ("ipv6", vec!["neighbor solicitation"]), ("stp", vec!["BPDU"])] {
        let b = capture("company", json!({"op": "talk", "protocol": p}));
        let f = netzy::record::open(&b).unwrap();
        let rows = netzy::record::list(&f);
        assert!(!rows.is_empty(), "{p}");
        for w in words {
            assert!(rows.iter().any(|r| r["info"].as_str().unwrap().contains(w)), "{p}: {w}\n{rows:#?}");
        }
        for (_, x, _) in &f {
            let d = netzy::record::read(x);
            for l in d["layers"].as_array().unwrap() {
                for k in l["fields"].as_array().unwrap() {
                    let (at, n) = (k["at"].as_u64().unwrap(), k["len"].as_u64().unwrap());
                    assert!((at + n) as usize <= x.len(), "{p} {k}");
                    assert!(netzy::decode::ABOUT.iter().any(|a| k["key"] == a.0), "nobody explains {}", k["key"]);
                }
            }
        }
    }
}

#[test]
fn broken_recordings_do_no_harm() {
    let b = capture("company", json!({"op": "talk", "protocol": "https"}));
    let mut seed = 7u64;
    for n in 0..500 {
        let mut x = b.clone();
        for _ in 0..1 + n % 9 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let i = 24 + (seed >> 33) as usize % (x.len() - 24);
            x[i] = (seed >> 20) as u8;
        }
        x.truncate(x.len() - (seed >> 40) as usize % 400);
        if let Ok(f) = netzy::record::open(&x) {
            netzy::record::list(&f);
            f.iter().for_each(|f| drop(netzy::record::read(&f.1)));
        }
    }
    for t in [&b""[..], b"\x0a\x0d\x0d\x0a", b"hello", &[0xd4, 0xc3, 0xb2, 0xa1]] {
        assert!(netzy::record::open(t).map(|f| f.is_empty()).unwrap_or(true));
    }
}

/// The new format of Wireshark, written by hand: one section, one card with nanoseconds, one packet.
#[test]
fn the_new_format() {
    let block = |k: u32, body: Vec<u8>| {
        let n = (body.len() + 12) as u32;
        [&k.to_le_bytes()[..], &n.to_le_bytes(), &body, &n.to_le_bytes()].concat()
    };
    let old = capture("two-routers", json!({"op": "ping", "from": "PC1", "to": "PC2"}));
    let mut frame = netzy::record::open(&old).unwrap()[0].1.clone();
    let n = frame.len() as u32;
    frame.resize(frame.len().div_ceil(4) * 4, 0);
    let t = 5_000_000_000u64;
    let file = [
        block(0x0a0d0d0a, [&0x1a2b3c4du32.to_le_bytes()[..], &[1, 0, 0, 0], &[255; 8]].concat()),
        block(1, vec![1, 0, 0, 0, 0, 0, 4, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]),
        block(6, [&0u32.to_le_bytes()[..], &((t >> 32) as u32).to_le_bytes(), &(t as u32).to_le_bytes(), &n.to_le_bytes(), &n.to_le_bytes(), &frame].concat()),
    ]
    .concat();
    let f = netzy::record::open(&file).unwrap();
    assert_eq!((f.len(), f[0].0, f[0].2), (1, 5_000_000, n as usize));
}

#[test]
fn only_private_ranges() {
    use netzy::scout::range;
    assert_eq!(range("192.168.1.0/24").unwrap().len(), 254);
    assert_eq!(range("10.0.0.10-12").unwrap().len(), 3);
    for bad in ["8.8.8.0/24", "10.0.0.0/8", "192.168.1.9-3", "x", "172.32.0.1", "192.168.1.0/33"] {
        assert!(range(bad).is_err(), "{bad}");
    }
}

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    assert!(v.len() < 128);
    [&[tag, v.len() as u8], v].concat()
}

/// A switch that answers SNMP and knows one neighbour.
#[test]
fn a_device_tells_about_itself() {
    use std::sync::atomic::Ordering;
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let sys = |n: u8| vec![0x2b, 6, 1, 2, 1, 1, n, 0];
    // 1.0.8802.1.1.2.1
    let lldp = |rest: &[u8]| [&[0x28, 0xc4, 0x62, 1, 1, 2, 1][..], rest].concat();
    let mut table: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (sys(1), tlv(4, b"Cisco IOS Software, C9300")),
        (sys(5), tlv(4, b"core-sw.example.local")),
        (sys(7), tlv(2, &[6])),
        (lldp(&[3, 7, 1, 3, 3]), tlv(4, b"Gi1/0/3")),
        (lldp(&[4, 1, 1, 7, 0, 3, 1]), tlv(4, b"Gi0/1")),
        (lldp(&[4, 1, 1, 9, 0, 3, 1]), tlv(4, b"edge\x1b[31m-sw")),
    ];
    table.sort();
    std::thread::spawn(move || {
        let mut b = [0u8; 1500];
        while let Ok((n, who)) = s.recv_from(&mut b) {
            let q = &b[..n];
            // Two bytes, version (3), community (2 + n), then the question.
            let at = 5 + 2 + q[6] as usize;
            let (kind, id) = (q[at], q[at + 2..at + 8].to_vec());
            let o = at + 8 + 6 + 4; // the numbers for errors, two lists
            let oid = q[o + 2..o + 2 + q[o + 1] as usize].to_vec();
            let hit = if kind == 0xa0 { table.iter().find(|x| x.0 == oid) } else { table.iter().find(|x| x.0 > oid) };
            let (name, value) = hit.cloned().unwrap_or((oid, vec![0x82, 0]));
            let list = tlv(0x30, &tlv(0x30, &[tlv(6, &name), value].concat()));
            let pdu = tlv(0xa2, &[id, vec![2, 1, 0, 2, 1, 0], list].concat());
            let m = tlv(0x30, &[vec![2, 1, 1], tlv(4, b"public"), pdu].concat());
            s.send_to(&m, who).unwrap();
        }
    });
    let (l, area) = netzy::scout::Search::start(Some("127.0.0.1"), "public", port).unwrap();
    while !l.done.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let v = l.state();
    let d = &v["found"][0];
    assert_eq!((area.as_str(), d["name"].as_str(), d["vendor"].as_str(), d["kind"].as_str()), ("127.0.0.1", Some("core-sw.example.local"), Some("cisco"), Some("l3switch")));
    let n = &d["neighbors"][0];
    assert_eq!((n["port"].as_str(), n["their_port"].as_str()), (Some("Gi1/0/3"), Some("Gi0/1")));
    assert!(!n["name"].as_str().unwrap().contains('\x1b'));
}

#[test]
fn a_lab_from_what_was_found() {
    let dev = |a: &str, k: &str, n: Value, v: Value, near: Value| json!({"address": a, "kind": k, "name": n, "vendor": v, "neighbors": near, "doors": []});
    let found = json!([
        dev("192.168.1.1", "router", json!("gw.home"), json!("mikrotik"), json!([{"name": "sw1", "port": "ether2", "their_port": "1"}])),
        dev("192.168.1.2", "l3switch", json!("SW1"), json!("huawei"), json!([{"name": "gw", "port": "1", "their_port": "ether2"}, {"name": "never seen"}])),
        dev("192.168.1.10", "server", json!(null), json!(null), json!([])),
        dev("192.168.1.20", "printer", json!("HP LaserJet"), json!(null), json!([])),
        dev("192.168.1.30", "host", json!(null), json!(null), json!([])),
    ]);
    let mut e = Engine::new("x");
    let r = e.call(&json!({"op": "survey", "found": found}));
    assert_eq!(r["ok"], true, "{r}");
    let (mut lab, bad) = Engine::load(&r["result"]).unwrap();
    assert!(bad.is_empty(), "{bad:?}");
    let s = lab.call(&json!({"op": "state"}));
    let names: Vec<&str> = s["result"]["devices"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap()).collect();
    for n in ["gw", "SW1", "SRV-10", "HP-LaserJet", "PC-30"] {
        assert!(names.contains(&n), "{n} {names:?}");
    }
    assert_eq!(s["result"]["links"].as_array().unwrap().len(), 4);
    for to in ["192.168.1.10", "192.168.1.1"] {
        let p = lab.call(&json!({"op": "ping", "from": "PC-30", "to": to}));
        assert!(p["result"]["received"].as_u64().unwrap_or(0) >= 3, "{to} {p}");
    }
    assert_eq!(e.call(&json!({"op": "survey", "found": []}))["ok"], false);
}

#[test]
fn addresses_for_ssh() {
    use netzy::ssh::target;
    assert_eq!(target("admin@10.0.0.1"), Some(("admin@10.0.0.1".into(), "22".into())));
    assert_eq!(target("admin+ct1000w@sw1.example.com").unwrap().0, "admin+ct1000w@sw1.example.com");
    assert_eq!(target("admin@sw1:2222").unwrap().1, "2222");
    for bad in ["admin", "@x", "a@", "a@-oProxyCommand=x", "-x@y", "a b@c", "a@b;c", "a@b:99999"] {
        assert!(target(bad).is_none(), "{bad}");
    }
}

/// The whole way over a stand-in for the ssh program: it asks for the password as the real one does and then is the device.
#[cfg(target_os = "linux")]
#[test]
fn a_backup_over_ssh() {
    use netzy::console::{Ask, Talk};
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("netzy-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("ssh");
    let direct = r##"#!/bin/sh
p=$("$SSH_ASKPASS" "admin@10.0.0.1's password: ")
echo "Warning: Permanently added '10.0.0.1' to the list of known hosts." >&2
[ "$p" = 'Good "one" $x' ] || { echo "admin@10.0.0.1: Permission denied (password)." >&2; exit 255; }
sleep 1
printf 'R9#'
stdbuf -o0 tr '\r' '\n' | while IFS= read -r l; do
  case "$l" in
    "show running-config") printf '%s\r\nBuilding configuration...\r\n\r\nhostname R9\r\ninterface GigabitEthernet0/0\r\n ip address 10.0.0.1 255.255.255.0\r\nend\r\n\r\nR9#' "$l";;
    *) printf '%s\r\nR9#' "$l";;
  esac
done
"##;
    std::fs::write(&fake, direct).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()));
    let read = |password: &str| -> Result<String, String> {
        let mut w = netzy::ssh::Ssh::open("admin@10.0.0.1", Some(password), false, true, None)?;
        let mut seen = |_: &[u8]| {};
        let mut ask = |_: Ask| None;
        let mut t = Talk::new(&mut w, netzy::model::Vendor::Cisco, &mut seen, &mut ask);
        t.enter()?;
        t.backup()
    };
    // Over a computer in between: it is asked first, and its password never goes to the device.
    std::fs::write(
        &fake,
        r##"#!/bin/sh
case "$*" in *"ProxyCommand=ssh "*"-W 10.0.0.1:22 me@pc.example -o HostKeyAlias=10.0.0.1_behind_pc.example"*);; *) echo "wrong: $*" >&2; exit 255;; esac
p=$("$SSH_ASKPASS" "me@pc.example's password: ")
[ "$p" = 'first' ] || { echo "me@pc.example: Permission denied (password)." >&2; echo "Connection closed by UNKNOWN port 65535" >&2; exit 255; }
p=$("$SSH_ASKPASS" "admin@10.0.0.1's password: ")
[ "$p" = 'second' ] || { echo "admin@10.0.0.1: Permission denied (password)." >&2; exit 255; }
printf 'R9#'
sleep 5
"##,
    )
    .unwrap();
    let over = |one: &str, two: &str| -> Result<(), String> {
        let mut w = netzy::ssh::Ssh::open("admin@10.0.0.1", Some(two), false, true, Some(("me@pc.example", Some(one))))?;
        loop {
            if netzy::console::Wire::take(&mut w)? == b"R9#" {
                return Ok(());
            }
        }
    };
    over("first", "second").unwrap();
    assert_eq!(over("no", "second").unwrap_err(), "pc.example, the computer in between, did not accept this name and password");
    assert_eq!(over("first", "no").unwrap_err(), "the device did not accept this name and password");
    std::fs::write(&fake, direct).unwrap();
    let c = read("Good \"one\" $x").unwrap();
    assert!(c.contains("hostname R9") && c.contains(" ip address 10.0.0.1"), "{c}");
    assert_eq!(read("wrong").unwrap_err(), "the device did not accept this name and password");
    std::fs::remove_dir_all(&dir).unwrap();
}
