//! Security devices: zones, policies and FortiOS.
use netzy::Engine;
use serde_json::{json, Value};

fn call(e: &mut Engine, q: Value) -> Value {
    let r = e.call(&q);
    assert_eq!(r["ok"], true, "{q}: {r}");
    r["result"].clone()
}
fn run(e: &mut Engine, d: &str, lines: &[&str]) -> String {
    let mut out = String::new();
    for l in lines {
        let r = e.call(&json!({"op": "exec", "device": d, "command": l}));
        assert_eq!(r["ok"], true, "{l}: {r}");
        out += r["result"]["output"].as_str().unwrap_or("");
        out += "\n";
    }
    out
}
fn load(e: &mut Engine, d: &str, text: &str) -> Value {
    call(e, json!({"op": "configure", "device": d, "text": text}))
}
fn show(e: &mut Engine, d: &str) -> String {
    let r = call(e, json!({"op": "config", "device": d}));
    r.as_str().map(String::from).unwrap_or_else(|| r["text"].as_str().or(r["config"].as_str()).unwrap_or_default().to_string())
}
fn pings(e: &mut Engine, d: &str, to: &str) -> bool {
    run(e, d, &[&format!("ping {to}")]);
    let t = run(e, d, &[&format!("ping {to}")]);
    !t.contains("100% ") && !t.contains("100.0%") && (t.contains("ttl=") || t.contains("TTL="))
}

/// A computer inside, a server outside, a firewall between them.
fn net(role: bool) -> Engine {
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": if role { "firewall" } else { "router" }, "name": "FGT", "vendor": "fortinet"}));
    for h in ["PC", "WEB"] {
        call(&mut e, json!({"op": "add", "kind": "host", "name": h}));
    }
    call(&mut e, json!({"op": "link", "a": "PC:eth0", "b": "FGT:port2"}));
    call(&mut e, json!({"op": "link", "a": "WEB:eth0", "b": "FGT:port1"}));
    run(&mut e, "PC", &["ip 192.168.1.10/24 192.168.1.1"]);
    run(&mut e, "WEB", &["ip 203.0.113.10/24 203.0.113.1"]);
    e
}
const PORTS: &[&str] = &["config system interface", "edit port1", "set ip 203.0.113.1 255.255.255.0", "set allowaccess ping", "next", "edit \"port2\"", "set ip 192.168.1.1/24", "set allowaccess ping https", "next", "end"];
const POLICY: &[&str] = &["config firewall policy", "edit 0", "set name out", "set srcintf port2", "set dstintf port1", "set action accept", "set srcaddr all", "set dstaddr all", "set schedule always", "set service PING HTTP", "set nat enable", "next", "end"];

#[test]
fn nothing_passes_without_a_policy() {
    let mut e = net(false);
    let t = run(&mut e, "FGT", PORTS);
    assert!(!t.contains("error"), "{t}");
    assert!(pings(&mut e, "PC", "192.168.1.1"), "the firewall itself answers");
    assert!(!pings(&mut e, "PC", "203.0.113.10"));
    let t = run(&mut e, "FGT", POLICY);
    assert!(t.contains("new entry '1' added") && !t.contains("error"), "{t}");
    assert!(pings(&mut e, "PC", "203.0.113.10"));
    assert!(!pings(&mut e, "WEB", "192.168.1.10"), "nobody comes in from outside");
    let t = run(&mut e, "FGT", &["get system session list"]);
    assert!(t.contains("203.0.113.1") && t.contains("192.168.1.10"), "{t}");
    // Saved, opened, and typed again it says the same.
    let t = show(&mut e, "FGT");
    for w in ["config system interface", "    edit \"port1\"", "        set ip 203.0.113.1 255.255.255.0", "set srcintf \"port2\"", "set service \"PING\" \"HTTP\"", "set nat enable"] {
        assert!(t.contains(w), "{w}\n{t}");
    }
    let (mut f, notes) = Engine::load(&e.dump()).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(show(&mut f, "FGT"), t);
    assert!(pings(&mut f, "PC", "203.0.113.10"));
    let r = load(&mut e, "FGT", &t);
    assert_eq!(r["problems"], json!([]));
    assert_eq!(show(&mut e, "FGT"), t);
}

#[test]
fn ping_of_the_box_needs_allowaccess() {
    let mut e = net(false);
    run(&mut e, "FGT", PORTS);
    run(&mut e, "FGT", &["config system interface", "edit port2", "unset allowaccess", "end"]);
    assert!(!pings(&mut e, "PC", "192.168.1.1"));
    let t = run(&mut e, "FGT", &["execute ping 192.168.1.10"]);
    assert!(t.contains("ttl=") || t.contains("20% packet loss"), "{t}");
}

#[test]
fn zones_order_and_doors() {
    let mut e = net(false);
    run(&mut e, "FGT", PORTS);
    run(&mut e, "FGT", &["config system zone", "edit IN", "set interface port2", "next", "edit OUT", "set interface port1", "next", "end"]);
    // A port of a zone is not named by itself.
    let t = run(&mut e, "FGT", &["config firewall policy", "edit 5", "set srcintf port2"]);
    assert!(t.contains("IN") && t.contains("Return code"), "{t}");
    let t = run(&mut e, "FGT", &["set srcintf IN", "set dstintf OUT", "set srcaddr all", "set dstaddr nobody"]);
    assert!(t.contains("entry not found in datasource"), "{t}");
    let t = run(&mut e, "FGT", &["next"]);
    assert!(t.contains("dstaddr"), "{t}");
    run(&mut e, "FGT", &["end", "config firewall address", "edit WEB", "set subnet 203.0.113.10 255.255.255.255", "end"]);
    run(&mut e, "FGT", &["config firewall policy", "edit 5", "set srcintf IN", "set dstintf OUT", "set srcaddr all", "set dstaddr WEB", "set service ALL", "set schedule always", "set action accept", "next", "edit 6", "set srcintf IN", "set dstintf OUT", "set srcaddr all", "set dstaddr WEB", "set service PING", "set schedule always", "next", "end"]);
    assert!(pings(&mut e, "PC", "203.0.113.10"));
    run(&mut e, "FGT", &["diagnose sys session clear", "config firewall policy", "move 6 before 5", "end"]);
    assert!(!pings(&mut e, "PC", "203.0.113.10"), "the first policy that fits decides");
    let t = run(&mut e, "FGT", &["config firewall address", "delete WEB", "end"]);
    assert!(t.contains("is used by other"), "{t}");
    // From outside to a server inside, by a virtual address.
    run(&mut e, "FGT", &["config firewall vip", "edit SRV", "set extip 203.0.113.1", "set extintf port1", "set mappedip 192.168.1.10", "set portforward enable", "set protocol tcp", "set extport 8080", "set mappedport 80", "next", "end"]);
    run(&mut e, "FGT", &["config firewall policy", "edit 7", "set srcintf OUT", "set dstintf IN", "set srcaddr all", "set dstaddr SRV", "set service HTTP", "set schedule always", "set action accept", "end"]);
    run(&mut e, "PC", &["service web on"]);
    let t = run(&mut e, "WEB", &["ping 203.0.113.1", "browse 203.0.113.1:8080"]);
    assert!(t.contains("200 OK"), "{t}");
}

#[test]
fn a_ready_firewall() {
    let mut e = net(true);
    run(&mut e, "FGT", PORTS);
    assert!(pings(&mut e, "PC", "203.0.113.10"));
    assert!(!pings(&mut e, "WEB", "192.168.1.10"));
    let t = show(&mut e, "FGT");
    assert!(t.contains("edit \"INSIDE\"") && t.contains("set nat enable"), "{t}");
}

#[test]
fn from_every_vendor_and_back() {
    let cisco = "hostname R1\ninterface Loopback0\n ip address 1.1.1.1 255.255.255.255\ninterface GigabitEthernet0/0\n ip address 203.0.113.1 255.255.255.0\n ip nat outside\n no shutdown\ninterface GigabitEthernet0/1\n no shutdown\ninterface GigabitEthernet0/1.10\n encapsulation dot1Q 10\n ip address 192.168.1.1 255.255.255.0\n ip nat inside\nip access-list standard NAT\n permit 192.168.1.0 0.0.0.255\nip nat inside source list NAT interface GigabitEthernet0/0 overload\nip nat inside source static tcp 192.168.1.10 80 203.0.113.1 8080\nip dhcp excluded-address 192.168.1.1 192.168.1.20\nip dhcp pool LAN\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n dns-server 8.8.8.8\nip route 0.0.0.0 0.0.0.0 203.0.113.254\nrouter ospf 1\n router-id 1.1.1.1\n passive-interface GigabitEthernet0/1.10\n network 192.168.1.0 0.0.0.255 area 0\n network 1.1.1.1 0.0.0.0 area 0\nrouter bgp 65001\n neighbor 203.0.113.254 remote-as 65002\n network 192.168.1.0 mask 255.255.255.0\n";
    for v in ["cisco", "huawei", "arista", "comware", "aruba", "juniper", "nokia", "mikrotik", "ruijie", "dell", "zte"] {
        let mut e = Engine::new("x");
        call(&mut e, json!({"op": "add", "kind": "router", "name": "R1", "vendor": "cisco"}));
        load(&mut e, "R1", cisco);
        if v != "cisco" {
            call(&mut e, json!({"op": "vendor", "device": "R1", "to": v}));
        }
        let r = call(&mut e, json!({"op": "vendor", "device": "R1", "to": "fortinet"}));
        let t = show(&mut e, "R1");
        for w in ["set ip 203.0.113.1 255.255.255.0", "set vlanid 10", "set ip 192.168.1.1 255.255.255.0", "set gateway 203.0.113.254", "set router-id 1.1.1.1", "config ip-range", "set start-ip 192.168.1.21", "set remote-as 65002", "set nat enable"] {
            if ["nokia", "aruba", "dell", "juniper"].contains(&v) && w == "set nat enable" || v == "nokia" && (w.contains("ip-range") || w.contains("start-ip")) { continue }
            assert!(t.contains(w), "{v}: {w}\n{t}\n{r}");
        }
        let p = load(&mut e, "R1", &t);
        assert_eq!(p["problems"], json!([]), "{v}");
        assert_eq!(show(&mut e, "R1"), t, "{v}");
        let r = call(&mut e, json!({"op": "vendor", "device": "R1", "to": "cisco"}));
        let t = show(&mut e, "R1");
        for w in ["203.0.113.1 255.255.255.0", "192.168.1.1 255.255.255.0", "ip route 0.0.0.0 0.0.0.0", "router ospf", "router bgp 65001"] {
            assert!(t.contains(w), "back from {v}: {w}\n{t}\n{r}");
        }
    }
}

#[test]
fn simple_words_reach_it() {
    let mut e = net(true);
    let r = call(&mut e, json!({"op": "wish", "device": "FGT", "text": "interface GigabitEthernet0/0\n ip address 203.0.113.1 255.255.255.0\nip route 10.0.0.0 255.0.0.0 203.0.113.9"}));
    let t = r["commands"].to_string();
    assert!(t.contains("set ip 203.0.113.1 255.255.255.0") && t.contains("set gateway 203.0.113.9") && !t.contains("policy"), "{t}");
}

#[test]
fn a_real_backup() {
    let text = "#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin\n#conf_file_ver=1\nconfig system global\n    set admintimeout 30\n    set hostname \"SUBE\"\n    set timezone \"Europe/Istanbul\"\nend\nconfig system interface\n    edit \"wan1\"\n        set vdom \"root\"\n        set ip 203.0.113.2 255.255.255.248\n        set allowaccess ping https\n        set type physical\n        set role wan\n        set snmp-index 1\n    next\n    edit \"internal1\"\n        set vdom \"root\"\n        set ip 10.1.1.1 255.255.255.0\n        set type physical\n        config ipv6\n            set ip6-send-adv enable\n        end\n    next\nend\nconfig system admin\n    edit \"admin\"\n        set accprofile \"super_admin\"\n        set vdom \"root\"\n        set password ENC AAAA\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"LAN to WAN\"\n        set uuid 1111-2222\n        set srcintf \"internal1\"\n        set dstintf \"wan1\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set schedule \"always\"\n        set service \"ALL\"\n        set utm-status enable\n        set ssl-ssh-profile \"certificate-inspection\"\n        set nat enable\n    next\nend\nconfig router static\n    edit 1\n        set gateway 203.0.113.1\n        set device \"wan1\"\n    next\nend\n";
    let mut e = Engine::new("x");
    call(&mut e, json!({"op": "add", "kind": "router", "name": "SUBE", "vendor": "fortinet"}));
    load(&mut e, "SUBE", text);
    let r = call(&mut e, json!({"op": "convert", "text": text, "to": "cisco"}));
    assert_eq!((r["from"].as_str(), &r["problems"]), (Some("fortinet"), &json!([])));
    assert!(r["config"].as_str().unwrap().contains("ip address 10.1.1.1 255.255.255.0\n ip nat inside"), "{r}");
    let t = show(&mut e, "SUBE");
    for w in ["edit \"wan1\"", "edit \"admin\"", "set ssl-ssh-profile", "set ip6-send-adv enable"] {
        assert!(t.contains(w), "{w}\n{t}");
    }
}
