//! Users, clock and monitoring: kept word by word, in the configuration and in the file.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}

const CISCO: &str = "hostname R1\nenable secret cisco\nusername ali privilege 15 secret one\nusername ali privilege 15 secret two\nservice password-encryption\nip domain-name kotan.tech\nntp server 1.1.1.1\nsnmp-server community look RO\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\nline con 0\n logging synchronous\nline vty 0 4\n login local\n transport input telnet\n transport input ssh\n exec-timeout 5 0\nip route 0.0.0.0 0.0.0.0 10.0.0.2\n";
const HUAWEI: &str = "sysname H1\naaa\n local-user ali password irreversible-cipher Secret-2027\n local-user ali privilege level 15\n local-user ali service-type ssh\n#\nstelnet server enable\nntp-service unicast-server 1.1.1.1\nsnmp-agent\nuser-interface vty 0 4\n authentication-mode aaa\n protocol inbound ssh\n#\ninterface GigabitEthernet0/0/0\n ip address 10.0.0.2 255.255.255.0\n";

#[test]
fn what_belongs_to_the_device_itself_stays() {
    for (v, text, want, gone) in [
        ("cisco", CISCO, &["enable secret cisco", "username ali privilege 15 secret two", "line vty 0 4", " login local", " transport input ssh", "ip route 0.0.0.0 0.0.0.0 10.0.0.2", "line con 0", "ntp server 1.1.1.1"][..], &["secret one", "telnet"][..]),
        ("arista", "hostname A\nusername ali privilege 15 secret one\nmanagement ssh\n   idle-timeout 5\nntp server 1.1.1.1\n", &["username ali privilege 15 secret one", "management ssh", "ntp server 1.1.1.1"], &[]),
        ("huawei", HUAWEI, &["aaa", " local-user ali privilege level 15", " local-user ali service-type ssh", "stelnet server enable", "user-interface vty 0 4", " protocol inbound ssh"], &[]),
        ("comware", "sysname C\nlocal-user ali class manage\n password simple Secret-2027\n service-type ssh\n#\nssh server enable\nline vty 0 63\n authentication-mode scheme\n#\n", &["local-user ali class manage", " service-type ssh", "ssh server enable", "line vty 0 63", " authentication-mode scheme"], &[]),
        ("ruijie", "hostname R\nenable secret one\nusername ali password two\nline vty 0 4\n login local\n", &["enable secret one", "username ali password two", "line vty 0 4"], &[]),
        ("aruba", "hostname A\nntp server 1.1.1.1\nuser ali group administrators password plaintext Secret\n", &["ntp server 1.1.1.1", "user ali group administrators password plaintext Secret"], &[]),
        ("dell", "hostname D\nusername ali password Secret-2027 role sysadmin\nntp server 1.1.1.1\n", &["username ali password Secret-2027 role sysadmin", "ntp server 1.1.1.1"], &[]),
        ("zte", "hostname Z\nusername ali password Secret\nline vty 0 4\n login\n", &["username ali password Secret", "line vty 0 4"], &[]),
    ] {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": "router", "name": "X", "vendor": v}));
        let r = call(&mut e, json!({"op": "configure", "device": "X", "text": text}));
        assert_eq!(r["problems"], json!([]), "{v}");
        let show = |e: &mut Engine| call(e, json!({"op": "config", "device": "X"})).to_string();
        let t = show(&mut e);
        for w in want {
            assert!(t.contains(&w.replace('"', "\\\"")), "{v}: {w}\n{t}");
        }
        for w in gone {
            assert!(!t.contains(w), "{v}: {w}\n{t}");
        }
        // The same after saving and opening, and after typing its own text again.
        let (mut f, notes) = Engine::load(&e.dump()).unwrap();
        assert!(notes.is_empty(), "{v}: {notes:?}");
        assert_eq!(show(&mut f), t, "{v}");
        // Another vendor writes it differently, and says so.
        let to = if v == "juniper" { "cisco" } else { "juniper" };
        let n = call(&mut f, json!({"op": "vendor", "device": "X", "to": to}))["notes"].to_string();
        assert!(n.contains("users, clock and monitoring"), "{v}: {n}");
    }
}

#[test]
fn it_is_taken_back_too() {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "R1"}));
    call(&mut e, json!({"op": "configure", "device": "R1", "text": CISCO}));
    call(&mut e, json!({"op": "configure", "device": "R1", "text": "no username ali\nno enable secret\nno ntp server 1.1.1.1\nline vty 0 4\n no exec-timeout\n transport input all\n"}));
    let t = call(&mut e, json!({"op": "config", "device": "R1"})).to_string();
    assert!(!t.contains("username") && !t.contains("enable secret") && !t.contains("ntp") && !t.contains("exec-timeout"), "{t}");
    assert!(t.contains("transport input all") && t.contains("login local"), "{t}");
    let bad = call(&mut e, json!({"op": "configure", "device": "R1", "text": "usernam\nlinx vty 0 4\n"}));
    assert_eq!(bad["problems"].as_array().unwrap().len(), 2, "{bad}");
}
