//! A frame, byte by byte: its layers, and what every field says.
use crate::net::Ip;
use serde_json::{json, Value};

/// `key` finds the explanation, `name` is what the standard calls the field.
struct Field {
    key: &'static str,
    name: &'static str,
    value: String,
    at: usize,
    len: usize,
}

struct Layer {
    name: &'static str,
    at: usize,
    len: usize,
    fields: Vec<Field>,
}

/// What stands in a field, in one sentence, for the command line. The app has the same in every language.
pub const ABOUT: &[(&str, &str)] = &[
    ("mac.dst", "The network card this frame is for. ff:ff:ff:ff:ff:ff means everybody."),
    ("mac.src", "The network card that sent it. Every router puts its own here."),
    ("type", "Says what is inside."),
    ("length", "How many bytes belong to this part."),
    ("vlan", "The number of the virtual network. Only cables between switches carry it."),
    ("ask", "Is it a question or an answer?"),
    ("arp.tmac", "Empty in a question: this is what is asked for."),
    ("ip.version", "Which version is spoken."),
    ("ip6.prefix", "The first half of the address. The computer adds the second half itself."),
    ("lacp.system", "A device, as priority and network card, with its group and port."),
    ("lacp.state", "What this side is ready for. Only when both collect and distribute does the cable carry traffic."),
    ("wifi.nonce", "A random number, used once. The key is worked out of both numbers and the password."),
    ("wifi.mic", "Proof that the sender knows the key, without saying it."),
    ("vrrp.priority", "The highest number becomes the gateway."),
    ("vrrp.ip", "The address both share. Computers know only this one."),
    ("far", "How far it is. In RIP the number of routers on the way: 16 means that it cannot be reached."),
    ("system", "The name of a device in this protocol."),
    ("near.name", "The name of the device at the other end of the cable."),
    ("near.port", "The port the cable stands in."),
    ("topic", "What the message is about. Whoever has asked for this subject gets it."),
    ("bgp.as", "The number of this network among all networks of the world."),
    ("bgp.path", "The networks on the way. A path with the own number in it is thrown away, so nothing goes in circles."),
    ("bgp.next", "The address to send to."),
    ("bgp.nets", "A network that can be reached here."),
    ("ip.dscp", "Priority. 0 is ordinary traffic."),
    ("ip.id", "Marks the pieces of a packet that was cut."),
    ("ip.ttl", "Every router takes one away. At 0 the packet is thrown away, so nothing circles forever."),
    ("ip.protocol", "Who gets the contents."),
    ("checksum", "A number worked out of the contents. If it does not fit, something broke on the way."),
    ("ip.src", "The address of the sender."),
    ("ip.dst", "The address of the receiver."),
    ("step", "Which step of the conversation this is."),
    ("id", "A number that joins question and answer."),
    ("data", "The contents."),
    ("port.src", "The door at the sender. Programs that begin take a free one."),
    ("port.dst", "The door at the receiver. Known services have fixed numbers."),
    ("tcp.seq", "The number of the first byte in this piece, so that the receiver can put them in order."),
    ("tcp.ack", "Everything before this byte has arrived."),
    ("tcp.flags", "SYN opens, ACK confirms, PSH hands over data, FIN closes, RST breaks off."),
    ("tcp.window", "How many bytes the other side may send without waiting."),
    ("answer", "This is what was asked for."),
    ("dhcp.type", "Discover, offer, request, ack: the four steps to an address."),
    ("dhcp.yours", "The address the computer gets."),
    ("dhcp.option", "Mask, gateway, DNS server, how long it is valid: everything travels as an option."),
    ("ospf.router", "The name of the router in OSPF, written like an address."),
    ("ospf.area", "The part of the network this is about. 0 is the backbone."),
    ("timers", "How often it speaks, and after how much silence it counts as gone."),
    ("ospf.dr", "The router that speaks for this network, and its deputy."),
    ("stp.root", "A switch, as priority and network card. The smallest number becomes the root."),
    ("stp.cost", "How far it is to the root. Fast cables cost less."),
    ("dns.name", "The name that is asked for."),
    ("line", "Plain text: anybody on the way can read it."),
    ("tls.name", "The name of the site. It is still readable, so that the server knows which certificate to show."),
    ("secret", "Encrypted. Only the two ends can read it."),
    ("ntp.stratum", "How far the server is from an atomic clock. 1 stands beside it."),
    ("ntp.time", "The moment, to a fraction of a second. The way back and forth is worked out of these times."),
    ("snmp.community", "The password of SNMP version 2, readable for anybody. Version 3 encrypts it."),
    ("snmp.oid", "The number of the value. 1.3.6.1.2.1.1.5.0 is the name of the device."),
    ("log.priority", "Who reports, and how urgent it is: 0 is the worst, 7 is only for searching errors."),
];

struct Reader<'a> {
    b: &'a [u8],
    layers: Vec<Layer>,
}

fn n16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn n32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn ip(b: &[u8]) -> String {
    Ip::new(b[0], b[1], b[2], b[3]).to_string()
}
fn mac(b: &[u8]) -> String {
    b[..6].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

impl Reader<'_> {
    fn layer(&mut self, name: &'static str, at: usize, len: usize) {
        self.layers.push(Layer { name, at, len, fields: vec![] });
    }
    fn f(&mut self, key: &'static str, name: &'static str, at: usize, len: usize, value: impl Into<String>) {
        self.layers.last_mut().unwrap().fields.push(Field { key, name, value: value.into(), at, len });
    }
    fn has(&self, end: usize) -> bool {
        end <= self.b.len()
    }

    fn ethernet(&mut self) {
        let b = self.b;
        let tagged = n16(&b[12..]) == 0x8100;
        self.layer("Ethernet", 0, if tagged { 18 } else { 14 });
        self.f("mac.dst", "Destination", 0, 6, mac(b));
        self.f("mac.src", "Source", 6, 6, mac(&b[6..]));
        let mut at = 12;
        if tagged {
            self.f("vlan", "802.1Q Tag", 12, 4, format!("VLAN {}", n16(&b[14..]) & 0xfff));
            at = 16;
        }
        let kind = n16(&b[at..]);
        let body = at + 2;
        if kind < 0x600 {
            self.f("length", "Length", at, 2, kind.to_string());
            return self.stp(body, (body + kind as usize).min(b.len()));
        }
        let what = match kind { 0x806 => "ARP", 0x800 => "IPv4", 0x86dd => "IPv6", 0x8809 => "Slow Protocols", 0x88cc => "LLDP", _ => "802.1X Authentication" };
        self.f("type", "Type", at, 2, format!("0x{kind:04x} ({what})"));
        match kind {
            0x806 => self.arp(body),
            0x800 => self.ip(body),
            0x86dd => self.ipv6(body),
            0x8809 => self.lacp(body),
            0x88cc => self.lldp(body),
            _ => self.wifi(body),
        }
    }

    fn arp(&mut self, a: usize) {
        let b = &self.b[a..];
        self.layer("ARP", a, 28);
        self.f("ask", "Operation", a + 6, 2, if b[7] == 1 { "1 (request)" } else { "2 (reply)" });
        self.f("mac.src", "Sender MAC", a + 8, 6, mac(&b[8..]));
        self.f("ip.src", "Sender IP", a + 14, 4, ip(&b[14..]));
        self.f("arp.tmac", "Target MAC", a + 18, 6, mac(&b[18..]));
        self.f("ip.dst", "Target IP", a + 24, 4, ip(&b[24..]));
    }

    fn stp(&mut self, a: usize, end: usize) {
        let b = self.b;
        let head = if b[a] == 0xaa { 8 } else { 3 };
        self.layer("LLC", a, head);
        self.f("type", "DSAP, SSAP, Control", a, head, b[a..a + head].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "));
        if b[a] == 0xfe {
            return self.isis(a + head, end);
        }
        if head == 8 && b[a + 6] == 0x20 {
            return self.cdp(a + head, end);
        }
        let a = a + head;
        self.layer("STP", a, end - a);
        let id = |b: &[u8]| format!("{} / {}", n16(b), mac(&b[2..]));
        self.f("ip.version", "Protocol Version", a + 2, 1, match b[a + 2] { 0 => "0 (STP)", _ => "2 (Rapid STP)" });
        self.f("stp.root", "Root Identifier", a + 5, 8, id(&b[a + 5..]));
        self.f("stp.cost", "Root Path Cost", a + 13, 4, n32(&b[a + 13..]).to_string());
        self.f("stp.root", "Bridge Identifier", a + 17, 8, id(&b[a + 17..]));
        self.f("timers", "Message Age, Max Age, Hello, Forward Delay", a + 27, 8, format!("{} s, {} s, {} s, {} s", b[a + 27], b[a + 29], b[a + 31], b[a + 33]));
    }

    fn ip(&mut self, a: usize) {
        let b = &self.b[a..];
        let total = n16(&b[2..]) as usize;
        self.layer("IPv4", a, 20);
        self.f("ip.version", "Version, Header Length", a, 1, "4, 20 bytes");
        self.f("ip.dscp", "DSCP, ECN", a + 1, 1, format!("{}, {}", b[1] >> 2, b[1] & 3));
        self.f("length", "Total Length", a + 2, 2, format!("{total} bytes"));
        self.f("ip.id", "Identification, Flags", a + 4, 4, format!("0x{:04x}, 0x{:04x}", n16(&b[4..]), n16(&b[6..])));
        self.f("ip.ttl", "Time to Live", a + 8, 1, b[8].to_string());
        self.f("ip.protocol", "Protocol", a + 9, 1, format!("{} ({})", b[9], match b[9] { 1 => "ICMP", 6 => "TCP", 17 => "UDP", 47 => "GRE", 50 => "ESP", 88 => "EIGRP", 112 => "VRRP", _ => "OSPF" }));
        self.f("checksum", "Header Checksum", a + 10, 2, format!("0x{:04x}", n16(&b[10..])));
        self.f("ip.src", "Source Address", a + 12, 4, ip(&b[12..]));
        self.f("ip.dst", "Destination Address", a + 16, 4, ip(&b[16..]));
        let (at, end) = (a + 20, (a + total).min(self.b.len()));
        match b[9] {
            1 => self.icmp(at, end),
            6 => self.tcp(at, end),
            17 => self.udp(at, end),
            47 if end >= at + 24 => {
                self.layer("GRE", at, 4);
                if self.b[at + 2] == 0x86 {
                    self.f("type", "Flags, Protocol", at, 4, "0x0000, 0x86dd (IPv6)");
                    return self.ipv6(at + 4);
                }
                self.f("type", "Flags, Protocol", at, 4, "0x0000, 0x0800 (IPv4)");
                self.ip(at + 4)
            }
            50 => self.esp(at, end),
            112 => self.vrrp(at, end),
            88 => self.eigrp(at, end),
            _ => self.ospf(at, end),
        }
    }

    fn icmp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("ICMP", a, end - a);
        let kind = match (b[0], b[1]) {
            (8, _) => "echo request",
            (0, _) => "echo reply",
            (11, _) => "time exceeded",
            (3, 3) => "port unreachable",
            (3, 13) => "forbidden by a rule",
            _ => "host unreachable",
        };
        self.f("step", "Type, Code", a, 2, format!("{}, {} ({kind})", b[0], b[1]));
        self.f("checksum", "Checksum", a + 2, 2, format!("0x{:04x}", n16(&b[2..])));
        if matches!(b[0], 0 | 8) {
            self.f("id", "Identifier, Sequence", a + 4, 4, format!("{}, {}", n16(&b[4..]), n16(&b[6..])));
        }
        self.f("data", "Data", a + 8, end - a - 8, format!("{} bytes", end - a - 8));
    }

    fn udp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        let (s, d) = (n16(b), n16(&b[2..]));
        self.layer("UDP", a, 8);
        self.f("port.src", "Source Port", a, 2, s.to_string());
        self.f("port.dst", "Destination Port", a + 2, 2, d.to_string());
        self.f("length", "Length", a + 4, 2, format!("{} bytes", n16(&b[4..])));
        self.f("checksum", "Checksum", a + 6, 2, format!("0x{:04x}", n16(&b[6..])));
        let a = a + 8;
        if a >= end {
            return;
        }
        match (s, d) {
            (67 | 68, _) => self.dhcp(a, end),
            (520, _) => self.rip(a, end),
            (443, _) | (_, 443) => self.quic(a, end),
            (53, _) | (_, 53) => self.dns(a, end),
            (123, _) => self.ntp(a, end),
            (1812, _) | (_, 1812) => self.radius(a, end),
            (500, _) => self.ike(a, end),
            (51820, _) => self.wireguard(a, end),
            (5060, _) => self.lines("SIP", a, end),
            (16384, _) => self.rtp(a, end),
            (161, _) | (_, 161) => self.snmp(a, end),
            (_, 514) => self.syslog(a, end),
            (50069, _) | (_, 50069) => self.tftp(a, end),
            _ => {
                self.layer("Data", a, end - a);
                self.f("data", "Data", a, end - a, format!("{} bytes", end - a));
            }
        }
    }

    fn tcp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        let (s, d) = (n16(b), n16(&b[2..]));
        self.layer("TCP", a, 20);
        self.f("port.src", "Source Port", a, 2, s.to_string());
        self.f("port.dst", "Destination Port", a + 2, 2, d.to_string());
        self.f("tcp.seq", "Sequence Number", a + 4, 4, n32(&b[4..]).to_string());
        self.f("tcp.ack", "Acknowledgment Number", a + 8, 4, n32(&b[8..]).to_string());
        self.f("tcp.flags", "Header Length, Flags", a + 12, 2, format!("20 bytes, {}", crate::apps::flags(b[13])));
        self.f("tcp.window", "Window", a + 14, 2, n16(&b[14..]).to_string());
        self.f("checksum", "Checksum", a + 16, 2, format!("0x{:04x}", n16(&b[16..])));
        let a = a + 20;
        if a >= end {
            return;
        }
        match (s.min(d), self.b[a]) {
            (80, _) => self.lines("HTTP", a, end),
            (25, _) => self.lines("SMTP", a, end),
            (443, _) => self.tls(a, end),
            (21, _) => self.lines("FTP", a, end),
            (143, _) => self.lines("IMAP", a, end),
            (179, _) => self.bgp(a, end),
            (1883, _) => self.mqtt(a, end),
            (389, _) => self.ldap(a, end),
            (22, b'S') => self.lines("SSH", a, end),
            (22, _) => self.ssh(a, end),
            _ => {
                self.layer("Data", a, end - a);
                let t = String::from_utf8_lossy(&self.b[a..end]).into_owned();
                self.f("line", "Data", a, end - a, t);
            }
        }
    }

    fn ipv6(&mut self, a: usize) {
        let six = |b: &[u8]| std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap()).to_string();
        let b = &self.b[a..];
        let len = n16(&b[4..]) as usize;
        self.layer("IPv6", a, 40);
        self.f("ip.version", "Version, Traffic Class, Flow Label", a, 4, "6, 0, 0");
        self.f("length", "Payload Length", a + 4, 2, format!("{len} bytes"));
        self.f("ip.protocol", "Next Header", a + 6, 1, "58 (ICMPv6)");
        self.f("ip.ttl", "Hop Limit", a + 7, 1, b[7].to_string());
        self.f("ip.src", "Source Address", a + 8, 16, six(&b[8..]));
        self.f("ip.dst", "Destination Address", a + 24, 16, six(&b[24..]));
        let at = a + 40;
        let b = &self.b[at..at + len];
        self.layer("ICMPv6", at, len);
        let what = match b[0] { 128 => "echo request", 129 => "echo reply", 133 => "router solicitation", 134 => "router advertisement", 135 => "neighbor solicitation", _ => "neighbor advertisement" };
        self.f("step", "Type, Code", at, 2, format!("{}, 0 ({what})", b[0]));
        self.f("checksum", "Checksum", at + 2, 2, format!("0x{:04x}", n16(&b[2..])));
        match b[0] {
            128 | 129 => {
                self.f("id", "Identifier, Sequence", at + 4, 4, format!("{}, {}", n16(&b[4..]), n16(&b[6..])));
                self.f("data", "Data", at + 8, len - 8, format!("{} bytes", len - 8));
            }
            133 => self.f("mac.src", "Source Link-Layer Address", at + 8, 8, mac(&b[10..])),
            134 => {
                self.f("ip.ttl", "Hop Limit for Everybody", at + 4, 1, b[4].to_string());
                self.f("mac.src", "Source Link-Layer Address", at + 16, 8, mac(&b[18..]));
                self.f("ip6.prefix", "Prefix Information", at + 24, 32, format!("{}/{}", six(&b[40..]), b[26]));
            }
            _ => {
                self.f("arp.tmac", "Target Address", at + 8, 16, six(&b[8..]));
                if len > 24 {
                    self.f("mac.src", if b[0] == 135 { "Source Link-Layer Address" } else { "Target Link-Layer Address" }, at + 24, 8, mac(&b[26..]));
                }
            }
        }
    }

    fn lacp(&mut self, a: usize) {
        let b = &self.b[a..];
        self.layer("LACP", a, 110);
        self.f("ip.version", "Subtype, Version", a, 2, "1 (LACP), 1");
        for (k, name, at) in [("lacp.system", "Actor", 2), ("lacp.system", "Partner", 22)] {
            let x = &b[at + 2..];
            self.f(k, name, a + at, 14, if n16(x) == 0 { "not known yet".to_string() } else { format!("{} / {}, key {}, port {}", n16(x), mac(&x[2..]), n16(&x[8..]), n16(&x[12..])) });
            let bits = ["Activity", "Timeout", "Aggregation", "Synchronization", "Collecting", "Distributing", "Defaulted", "Expired"];
            let on: Vec<&str> = bits.iter().enumerate().filter(|(n, _)| x[14] >> n & 1 == 1).map(|x| *x.1).collect();
            self.f("lacp.state", if at == 2 { "Actor State" } else { "Partner State" }, a + at + 16, 1, if on.is_empty() { "0x00".into() } else { on.join(", ") });
        }
    }

    fn wifi(&mut self, a: usize) {
        let b = &self.b[a..];
        let len = n16(&b[2..]) as usize + 4;
        self.layer("EAPOL", a, len);
        self.f("ip.version", "Version, Type", a, 2, "2, 3 (Key)");
        self.f("length", "Length", a + 2, 2, format!("{} bytes", len - 4));
        self.f("step", "Key Information", a + 5, 2, format!("0x{:04x}", n16(&b[5..])));
        self.f("id", "Replay Counter", a + 9, 8, b[16].to_string());
        let hex = |x: &[u8]| if x.iter().all(|x| *x == 0) { "0".to_string() } else { x[..8].iter().map(|x| format!("{x:02x}")).collect::<String>() + "..." };
        self.f("wifi.nonce", "Key Nonce", a + 17, 32, hex(&b[17..49]));
        self.f("wifi.mic", "Key MIC", a + 81, 16, hex(&b[81..97]));
        let n = n16(&b[97..]) as usize;
        if n > 0 {
            self.f("data", "Key Data", a + 99, n, format!("{n} bytes"));
        }
    }

    fn rip(&mut self, a: usize, end: usize) {
        self.layer("RIP", a, end - a);
        let b = &self.b[a..end];
        self.f("step", "Command", a, 1, if b[0] == 1 { "1 (request)" } else { "2 (response)" });
        self.f("ip.version", "Version", a + 1, 1, b[1].to_string());
        for at in (4..b.len().saturating_sub(19)).step_by(20) {
            if n16(&b[at..]) == 0 {
                self.f("bgp.nets", "Everything", a + at, 16, "the whole table is asked for");
            } else {
                let len = n32(&b[at + 8..]).count_ones();
                self.f("bgp.nets", "Network", a + at + 4, 8, if len > 0 || b[1] > 1 { format!("{}/{len}", ip(&b[at + 4..])) } else { ip(&b[at + 4..]) });
            }
            self.f("far", "Metric", a + at + 16, 4, n32(&b[at + 16..]).to_string());
        }
    }

    fn eigrp(&mut self, a: usize, end: usize) {
        self.layer("EIGRP", a, end - a);
        let b = &self.b[a..end];
        let ack = n32(&b[12..]);
        self.f("step", "Version, Opcode", a, 2, format!("2, {} ({})", b[1], match b[1] { 1 => "Update", 5 if ack > 0 => "Acknowledgment", _ => "Hello" }));
        self.f("checksum", "Checksum", a + 2, 2, format!("0x{:04x}", n16(&b[2..])));
        self.f("id", "Sequence, Acknowledge", a + 8, 8, format!("{}, {ack}", n32(&b[8..])));
        self.f("system", "Autonomous System", a + 18, 2, n16(&b[18..]).to_string());
        let mut at = 20;
        while at + 4 <= b.len() {
            let (kind, len) = (n16(&b[at..]), (n16(&b[at + 2..]) as usize).max(4));
            match kind {
                1 => self.f("timers", "K1 to K5, Hold Time", a + at, len, format!("{}, {} s", b[at + 4..at + 9].iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" "), n16(&b[at + 10..]))),
                0x102 => {
                    let n = b[at + 24];
                    let mut x = [0u8; 4];
                    b[at + 25..at + len].iter().take(4).enumerate().for_each(|(k, v)| x[k] = *v);
                    self.f("bgp.nets", "Network", a + at + 24, len - 24, format!("{}/{n}", ip(&x)));
                    self.f("far", "Delay, Bandwidth, Hops", a + at + 8, 12, format!("{}, {}, {}", n32(&b[at + 8..]), n32(&b[at + 12..]), b[at + 19]));
                }
                _ => self.f("ip.version", "Software Version", a + at, len, format!("{}.{}", b[at + 4], b[at + 5])),
            }
            at += len;
        }
    }

    fn isis(&mut self, a: usize, end: usize) {
        self.layer("IS-IS", a, end - a);
        let b = &self.b[a..end];
        let hex = |x: &[u8]| x.chunks(2).map(|c| c.iter().map(|v| format!("{v:02x}")).collect::<String>()).collect::<Vec<_>>().join(".");
        let kind = b[4] & 31;
        self.f("step", "PDU Type", a + 4, 1, format!("{kind} ({})", match kind { 15 => "Level 1 Hello", 16 => "Level 2 Hello", 18 => "Level 1 Link State", 20 => "Level 2 Link State", 24 => "Level 1 Complete List", _ => "Level 2 Complete List" }));
        match kind {
            15 | 16 => {
                self.f("system", "System ID", a + 9, 6, hex(&b[9..15]));
                self.f("timers", "Holding Time", a + 15, 2, format!("{} s", n16(&b[15..])));
                self.f("vrrp.priority", "Priority", a + 19, 1, b[19].to_string());
            }
            18 | 20 => {
                self.f("timers", "Remaining Lifetime", a + 10, 2, format!("{} s", n16(&b[10..])));
                self.f("system", "LSP ID", a + 12, 8, format!("{}.{:02x}-{:02x}", hex(&b[12..18]), b[18], b[19]));
                self.f("id", "Sequence Number", a + 20, 4, format!("0x{:08x}", n32(&b[20..])));
                self.f("checksum", "Checksum", a + 24, 2, format!("0x{:04x}", n16(&b[24..])));
            }
            _ => self.f("system", "System ID", a + 10, 6, hex(&b[10..16])),
        }
        let mut at = b[1] as usize;
        while at + 2 <= b.len() {
            let len = b[at + 1] as usize;
            let (p, v) = (a + at + 2, &b[at + 2..(at + 2 + len).min(b.len())]);
            match b[at] {
                1 => self.f("ospf.area", "Area Address", p, len, format!("{:02x}.{}", v[1], hex(&v[2..]))),
                6 => v.chunks(6).enumerate().for_each(|(k, m)| self.f("mac.src", "Neighbor", p + k * 6, 6, mac(m))),
                137 => self.f("near.name", "Hostname", p, len, String::from_utf8_lossy(v)),
                132 => self.f("ip.src", "IP Interface Address", p, 4, ip(v)),
                2 => v[1..].chunks_exact(11).enumerate().for_each(|(k, x)| self.f("system", "Neighbor, Metric", p + 1 + k * 11, 11, format!("{}, {}", hex(&x[4..10]), x[0]))),
                128 => v.chunks_exact(12).enumerate().for_each(|(k, x)| self.f("bgp.nets", "Network, Metric", p + k * 12, 12, format!("{}/{}, {}", ip(&x[4..]), n32(&x[8..]).count_ones(), x[0]))),
                9 => v.chunks_exact(16).enumerate().for_each(|(k, x)| self.f("system", "Description, Sequence", p + k * 16, 16, format!("{}, 0x{:08x}", hex(&x[2..8]), n32(&x[10..])))),
                _ => self.f("ip.protocol", "Protocols Supported", p, len, "IPv4"),
            }
            at += 2 + len;
        }
    }

    fn lldp(&mut self, a: usize) {
        let b = &self.b[a..];
        let mut at = 0;
        let mut l = vec![];
        while at + 2 <= b.len() {
            let h = n16(&b[at..]);
            let len = (h & 511) as usize;
            l.push((h >> 9, at + 2, len));
            at += 2 + len;
            if h >> 9 == 0 {
                break;
            }
        }
        self.layer("LLDP", a, at);
        let text = |at: usize, len: usize| String::from_utf8_lossy(&b[at..at + len]).into_owned();
        for (kind, at, len) in l {
            let (key, name, v) = match kind {
                1 => ("mac.src", "Chassis ID", mac(&b[at + 1..])),
                2 => ("near.port", "Port ID", text(at + 1, len - 1)),
                3 => ("timers", "Time to Live", format!("{} s", n16(&b[at..]))),
                5 => ("near.name", "System Name", text(at, len)),
                6 => ("system", "System Description", text(at, len)),
                7 => ("step", "Capabilities", if b[at + 1] & 0x10 > 0 { "Router" } else { "Bridge" }.into()),
                8 => ("ip.src", "Management Address", ip(&b[at + 2..])),
                _ => continue,
            };
            self.f(key, name, a + at, len, v);
        }
    }

    fn cdp(&mut self, a: usize, end: usize) {
        self.layer("CDP", a, end - a);
        let b = &self.b[a..end];
        self.f("ip.version", "Version", a, 1, b[0].to_string());
        self.f("timers", "Time to Live", a + 1, 1, format!("{} s", b[1]));
        self.f("checksum", "Checksum", a + 2, 2, format!("0x{:04x}", n16(&b[2..])));
        let mut at = 4;
        while at + 4 <= b.len() {
            let len = (n16(&b[at + 2..]) as usize).max(4);
            let v = &b[at + 4..(at + len).min(b.len())];
            let text = String::from_utf8_lossy(v).into_owned();
            let (key, name, v) = match n16(&b[at..]) {
                1 => ("near.name", "Device ID", text),
                2 => ("ip.src", "Address", ip(&v[9..])),
                3 => ("near.port", "Port ID", text),
                4 => ("step", "Capabilities", if v[3] == 1 { "Router" } else { "Switch" }.into()),
                _ => ("system", "Software Version", text),
            };
            self.f(key, name, a + at, len, v);
            at += len;
        }
    }

    fn quic(&mut self, a: usize, end: usize) {
        self.layer("QUIC", a, end - a);
        let b = &self.b[a..end];
        let hex = |x: &[u8]| x.iter().map(|v| format!("{v:02x}")).collect::<String>();
        if b[0] & 0x80 > 0 {
            let first = b[0] >> 4 & 3 == 0;
            self.f("step", "Header Form, Type", a, 1, if first { "long, Initial" } else { "long, Handshake" });
            self.f("ip.version", "Version", a + 1, 4, n32(&b[1..]).to_string());
            self.f("id", "Destination Connection ID", a + 6, 8, hex(&b[6..14]));
            self.f("id", "Source Connection ID", a + 15, 8, hex(&b[15..23]));
            let at = 23 + first as usize;
            self.f("length", "Length", a + at, 2, format!("{} bytes", n16(&b[at..]) & 0x3fff));
            self.f("secret", "Packet Number, Payload", a + at + 2, b.len() - at - 2, format!("{} bytes", b.len() - at - 2));
        } else {
            self.f("step", "Header Form", a, 1, "short, 1-RTT");
            self.f("id", "Destination Connection ID", a + 1, 8, hex(&b[1..9]));
            self.f("secret", "Packet Number, Payload", a + 9, b.len() - 9, format!("{} bytes", b.len() - 9));
        }
    }

    fn mqtt(&mut self, a: usize, end: usize) {
        self.layer("MQTT", a, end - a);
        let b = &self.b[a..end];
        let what = match b[0] >> 4 { 1 => "CONNECT", 2 => "CONNACK", 3 => "PUBLISH", 8 => "SUBSCRIBE", 9 => "SUBACK", _ => "DISCONNECT" };
        self.f("step", "Message Type", a, 1, format!("{} ({what})", b[0] >> 4));
        self.f("length", "Remaining Length", a + 1, 1, format!("{} bytes", b[1]));
        let text = |at: usize| { let n = n16(&b[at..]) as usize; (n, String::from_utf8_lossy(&b[at + 2..at + 2 + n]).into_owned()) };
        match b[0] >> 4 {
            1 => {
                self.f("ip.version", "Protocol, Version", a + 2, 7, "MQTT, 3.1.1");
                self.f("timers", "Keep Alive", a + 10, 2, format!("{} s", n16(&b[10..])));
                let (n, t) = text(12);
                self.f("system", "Client ID", a + 12, n + 2, t);
            }
            3 => {
                let (n, t) = text(2);
                self.f("topic", "Topic", a + 2, n + 2, t);
                self.f("line", "Message", a + 4 + n, b.len() - 4 - n, String::from_utf8_lossy(&b[4 + n..]));
            }
            8 => {
                self.f("id", "Packet Identifier", a + 2, 2, n16(&b[2..]).to_string());
                let (n, t) = text(4);
                self.f("topic", "Topic", a + 4, n + 2, t);
            }
            _ => {}
        }
    }

    fn ldap(&mut self, a: usize, end: usize) {
        self.layer("LDAP", a, end - a);
        let b = &self.b[a..end];
        // Type, length, contents, one in the other.
        let part = |at: usize| -> (u8, usize, usize) { if b[at + 1] == 0x81 { (b[at], at + 3, b[at + 2] as usize) } else { (b[at], at + 2, b[at + 1] as usize) } };
        let (_, at, len) = part(0);
        self.f("length", "LDAPMessage", a, at, format!("{len} bytes"));
        self.f("id", "messageID", a + at, 3, b[at + 2].to_string());
        let (op, mut at, len) = part(at + 3);
        self.f("step", "protocolOp", a + at - 2, 2, match op { 0x60 => "bindRequest", 0x61 => "bindResponse", 0x63 => "searchRequest", 0x64 => "searchResEntry", 0x65 => "searchResDone", _ => "unbindRequest" });
        let stop = at + len;
        while at < stop {
            let (tag, s, n) = part(at);
            let t = String::from_utf8_lossy(&b[s..s + n]).into_owned();
            match tag {
                4 if n > 0 => self.f("system", "Name", a + at, s + n - at, t),
                0x80 => self.f("line", "Password", a + at, s + n - at, t),
                10 if op == 0x61 || op == 0x65 => self.f("answer", "resultCode", a + at, 3, if b[s] == 0 { "0 (success)" } else { "error" }),
                0xa3 => {
                    let (_, x, k) = part(s);
                    let (_, y, m) = part(x + k);
                    self.f("dns.name", "Filter", a + at, s + n - at, format!("{}={}", String::from_utf8_lossy(&b[x..x + k]), String::from_utf8_lossy(&b[y..y + m])));
                }
                0x30 if op == 0x64 => self.f("answer", "Attributes", a + at, s + n - at, t.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ")),
                _ => {}
            }
            at = s + n;
        }
    }

    fn vrrp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("VRRP", a, end - a);
        self.f("ip.version", "Version, Type", a, 1, "2, 1 (Advertisement)");
        self.f("id", "Virtual Router ID", a + 1, 1, b[1].to_string());
        self.f("vrrp.priority", "Priority", a + 2, 1, b[2].to_string());
        self.f("timers", "Advertisement Interval", a + 5, 1, format!("{} s", b[5]));
        self.f("checksum", "Checksum", a + 6, 2, format!("0x{:04x}", n16(&b[6..])));
        self.f("vrrp.ip", "Virtual IP Address", a + 8, 4, ip(&b[8..]));
    }

    fn esp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("ESP", a, end - a);
        self.f("id", "Security Parameters Index", a, 4, format!("0x{:08x}", n32(b)));
        self.f("tcp.seq", "Sequence Number", a + 4, 4, n32(&b[4..]).to_string());
        self.f("secret", "Encrypted Data", a + 8, end - a - 8, format!("{} bytes", end - a - 8));
    }

    fn ike(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("IKEv2", a, end - a);
        self.f("id", "Initiator SPI, Responder SPI", a, 16, format!("{:08x}..., {:08x}...", n32(b), n32(&b[8..])));
        self.f("ip.version", "Version", a + 17, 1, "2.0");
        self.f("step", "Exchange Type", a + 18, 1, if b[18] == 34 { "34 (IKE_SA_INIT)" } else { "35 (IKE_AUTH)" });
        self.f("ask", "Flags", a + 19, 1, if b[19] & 0x20 == 0 { "request" } else { "response" });
        self.f("id", "Message ID", a + 20, 4, n32(&b[20..]).to_string());
        self.f("length", "Length", a + 24, 4, format!("{} bytes", n32(&b[24..])));
        if b[18] == 35 {
            return self.f("secret", "Encrypted Payload", a + 28, end - a - 28, format!("{} bytes", end - a - 28));
        }
        self.f("step", "Security Association", a + 28, 40, "AES-GCM-256, HMAC-SHA2-256, Curve25519");
        self.f("data", "Key Exchange", a + 68, 40, "32 bytes");
        self.f("wifi.nonce", "Nonce", a + 108, 36, "32 bytes");
    }

    fn wireguard(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("WireGuard", a, end - a);
        self.f("step", "Type", a, 4, match b[0] { 1 => "1 (Handshake Initiation)", 2 => "2 (Handshake Response)", _ => "4 (Transport Data)" });
        self.f("id", if b[0] == 4 { "Receiver" } else { "Sender" }, a + 4, 4, b[4].to_string());
        let at = if b[0] == 4 { 16 } else { 8 };
        if b[0] == 4 {
            self.f("tcp.seq", "Counter", a + 8, 8, b[8].to_string());
        }
        self.f("secret", "Encrypted", a + at, end - a - at, format!("{} bytes", end - a - at));
    }

    fn rtp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("RTP", a, end - a);
        self.f("ip.version", "Version, Payload Type", a, 2, "2, 0 (PCMU)");
        self.f("tcp.seq", "Sequence Number", a + 2, 2, n16(&b[2..]).to_string());
        self.f("ntp.time", "Timestamp", a + 4, 4, n32(&b[4..]).to_string());
        self.f("data", "Voice", a + 12, end - a - 12, format!("{} bytes", end - a - 12));
    }

    fn radius(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("RADIUS", a, end - a);
        self.f("ask", "Code", a, 1, if b[0] == 1 { "1 (Access-Request)" } else { "2 (Access-Accept)" });
        self.f("id", "Identifier", a + 1, 1, b[1].to_string());
        self.f("length", "Length", a + 2, 2, format!("{} bytes", n16(&b[2..])));
        self.f("checksum", "Authenticator", a + 4, 16, "16 bytes");
        let mut at = 20;
        while at + 2 <= b.len() {
            let (k, n) = (b[at], b[at + 1] as usize);
            let v = &b[at + 2..at + n];
            match k {
                1 => self.f("line", "User-Name", a + at, n, String::from_utf8_lossy(v).into_owned()),
                2 => self.f("secret", "User-Password", a + at, n, "16 bytes"),
                4 => self.f("ip.src", "NAS-IP-Address", a + at, n, ip(v)),
                6 => self.f("data", "Service-Type", a + at, n, "1 (Login)"),
                _ => self.f("line", "Reply-Message", a + at, n, String::from_utf8_lossy(v).into_owned()),
            }
            at += n;
        }
    }

    fn bgp(&mut self, a: usize, end: usize) {
        let b = &self.b[a..end];
        self.layer("BGP", a, end - a);
        self.f("length", "Marker, Length", a, 18, format!("{} bytes", n16(&b[16..])));
        self.f("step", "Type", a + 18, 1, ["", "1 (OPEN)", "2 (UPDATE)", "3 (NOTIFICATION)", "4 (KEEPALIVE)"][b[18] as usize % 5]);
        if b[18] == 1 {
            self.f("bgp.as", "My Autonomous System", a + 20, 2, n16(&b[20..]).to_string());
            self.f("timers", "Hold Time", a + 22, 2, format!("{} s", n16(&b[22..])));
            self.f("ospf.router", "BGP Identifier", a + 24, 4, ip(&b[24..]));
        } else if b[18] == 2 {
            if b.len() < 23 {
                return;
            }
            let gone = 21 + n16(&b[19..]) as usize;
            if b.len() < gone + 2 {
                return;
            }
            let stop = (gone + 2 + n16(&b[gone..]) as usize).min(b.len());
            let mut at = gone + 2;
            // Flags, type, length (one byte or two), value.
            while at + 3 < stop {
                let wide = b[at] & 0x10 != 0;
                let head = if wide { 4 } else { 3 };
                if at + head > stop {
                    break;
                }
                let len = if wide { n16(&b[at + 2..]) as usize } else { b[at + 2] as usize };
                let Some(v) = b.get(at + head..at + head + len).filter(|_| at + head + len <= stop) else { break };
                if b[at + 1] == 2 {
                    let way: Vec<String> = if v.len() < 2 { vec![] } else { v[2..].chunks_exact(2).take(v[1] as usize).map(|x| n16(x).to_string()).collect() };
                    self.f("bgp.path", "AS_PATH", a + at, head + len, if way.is_empty() { "-".into() } else { way.join(" ") });
                } else if b[at + 1] == 3 && len == 4 {
                    self.f("bgp.next", "NEXT_HOP", a + at, head + len, ip(v));
                }
                at += head + len;
            }
            at = stop;
            while at < b.len() {
                let k = (b[at] as usize).div_ceil(8);
                let Some(v) = b.get(at + 1..at + 1 + k).filter(|v| v.len() <= 4) else { break };
                let mut x = [0; 4];
                x[..k].copy_from_slice(v);
                self.f("bgp.nets", "Network Layer Reachability", a + at, 1 + k, format!("{}/{}", ip(&x), b[at]));
                at += 1 + k;
            }
        }
    }

    fn lines(&mut self, name: &'static str, a: usize, end: usize) {
        self.layer(name, a, end - a);
        let mut at = a;
        for l in self.b[a..end].split_inclusive(|c| *c == b'\n') {
            let t = String::from_utf8_lossy(l).trim_end().to_string();
            if !t.is_empty() {
                self.f("line", if at == a { "First Line" } else { "Line" }, at, l.len(), t);
            }
            at += l.len();
        }
    }

    fn tls(&mut self, a: usize, end: usize) {
        let mut at = a;
        while at + 5 <= end {
            let len = n16(&self.b[at + 3..]) as usize;
            let to = (at + 5 + len).min(end);
            self.layer("TLS", at, to - at);
            let (kind, hand) = (self.b[at], self.b.get(at + 5).copied().unwrap_or(0));
            let what = match (kind, hand) {
                (22, 1) => "22 (Handshake: Client Hello)",
                (22, _) => "22 (Handshake: Server Hello)",
                (20, _) => "20 (Change Cipher Spec)",
                _ => "23 (Application Data)",
            };
            self.f("step", "Content Type", at, 1, what);
            self.f("length", "Length", at + 3, 2, format!("{len} bytes"));
            if kind == 22 {
                self.f("data", "Random", at + 11, 32, format!("{}...", self.b[at + 11..at + 19].iter().map(|x| format!("{x:02x}")).collect::<String>()));
                if hand == 1 {
                    // The name is the first extension.
                    let x = at + 5 + 4 + 2 + 32 + 1 + 32 + 6 + 2 + 2;
                    let n = n16(&self.b[x + 7..]) as usize;
                    self.f("tls.name", "Server Name", x, 9 + n, String::from_utf8_lossy(&self.b[x + 9..x + 9 + n]).into_owned());
                }
            } else if kind == 23 {
                self.f("secret", "Encrypted Data", at + 5, to - at - 5, format!("{len} bytes"));
            }
            at = to;
        }
    }

    fn ssh(&mut self, a: usize, end: usize) {
        self.layer("SSH", a, end - a);
        let b = &self.b[a..end];
        let len = n32(b) as usize;
        if len + 4 != b.len() {
            return self.f("secret", "Encrypted Packet", a, end - a, format!("{} bytes", end - a));
        }
        self.f("length", "Packet Length", a, 4, format!("{len} bytes"));
        self.f("step", "Message Type", a + 5, 1, format!("{} ({})", b[5], match b[5] { 20 => "Key Exchange Init", 21 => "New Keys", 30 => "Diffie-Hellman Init", _ => "Diffie-Hellman Reply" }));
        if b[5] == 20 {
            let mut at = 22;
            for name in ["Key Exchange", "Host Key", "Encryption", "Encryption", "Integrity"] {
                let n = n32(&b[at..]) as usize;
                self.f("step", name, a + at, 4 + n, String::from_utf8_lossy(&b[at + 4..at + 4 + n]).into_owned());
                at += 4 + n;
            }
        }
    }

    fn dns(&mut self, a: usize, end: usize) {
        self.layer("DNS", a, end - a);
        let b = &self.b[a..end];
        self.f("id", "Transaction ID", a, 2, format!("0x{:04x}", n16(b)));
        self.f("ask", "Flags", a + 2, 2, format!("0x{:04x} ({})", n16(&b[2..]), if b[2] & 0x80 == 0 { "query" } else { "response, no error" }));
        let mut at = 12;
        let mut name = vec![];
        while b[at] != 0 {
            let n = b[at] as usize;
            name.push(String::from_utf8_lossy(&b[at + 1..at + 1 + n]).into_owned());
            at += n + 1;
        }
        self.f("dns.name", "Question", a + 12, at + 5 - 12, format!("{}, type A", name.join(".")));
        at += 5;
        if at + 16 <= b.len() {
            self.f("answer", "Answer", a + at, 16, format!("{}, {} s", ip(&b[at + 12..]), n32(&b[at + 6..])));
        }
    }

    fn dhcp(&mut self, a: usize, end: usize) {
        self.layer("DHCP", a, end - a);
        let b = &self.b[a..end];
        self.f("id", "Transaction ID", a + 4, 4, format!("0x{:08x}", n32(&b[4..])));
        self.f("answer", "Your IP Address", a + 16, 4, ip(&b[16..]));
        self.f("ip.src", "Relay Agent IP Address", a + 24, 4, ip(&b[24..]));
        self.f("mac.src", "Client MAC Address", a + 28, 6, mac(&b[28..]));
        let mut at = 240;
        while at + 2 < b.len() && b[at] != 255 && b[at] != 0 {
            let (k, n) = (b[at], b[at + 1] as usize);
            let v = &b[at + 2..at + 2 + n];
            let (name, t) = match k {
                53 => ("Option 53: Message Type", ["", "Discover", "Offer", "Request", "", "Ack"][v[0] as usize % 6].to_string()),
                54 => ("Option 54: Server", ip(v)),
                50 => ("Option 50: Requested Address", ip(v)),
                51 => ("Option 51: Lease Time", format!("{} s", n32(v))),
                1 => ("Option 1: Subnet Mask", ip(v)),
                3 => ("Option 3: Router", ip(v)),
                6 => ("Option 6: DNS Server", v.chunks(4).map(ip).collect::<Vec<_>>().join(", ")),
                _ => ("Option 55: Parameter Request", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")),
            };
            self.f("dhcp.option", name, a + at, n + 2, t);
            at += n + 2;
        }
    }

    fn ospf(&mut self, a: usize, end: usize) {
        self.layer("OSPF", a, end - a);
        let b = &self.b[a..end];
        self.f("step", "Version, Type", a, 2, format!("2, {} ({})", b[1], ["", "Hello", "Database Description", "Link State Request", "Link State Update", "Link State Acknowledgment"][b[1] as usize % 6]));
        self.f("length", "Packet Length", a + 2, 2, format!("{} bytes", n16(&b[2..])));
        self.f("ospf.router", "Router ID", a + 4, 4, ip(&b[4..]));
        self.f("ospf.area", "Area ID", a + 8, 4, n32(&b[8..]).to_string());
        self.f("checksum", "Checksum", a + 12, 2, format!("0x{:04x}", n16(&b[12..])));
        if b[1] == 1 {
            self.f("timers", "Hello Interval, Dead Interval", a + 28, 8, format!("{} s, {} s", n16(&b[28..]), n32(&b[32..])));
            self.f("ospf.dr", "Designated Router, Backup", a + 36, 8, format!("{}, {}", ip(&b[36..]), ip(&b[40..])));
            for at in (44..b.len()).step_by(4) {
                self.f("ospf.router", "Active Neighbor", a + at, 4, ip(&b[at..]));
            }
        } else if b.len() > 24 {
            self.f("data", "Body", a + 24, b.len() - 24, format!("{} bytes", b.len() - 24));
        }
    }

    fn ntp(&mut self, a: usize, end: usize) {
        self.layer("NTP", a, end - a);
        let b = &self.b[a..end];
        self.f("ask", "Version, Mode", a, 1, format!("4, {} ({})", b[0] & 7, if b[0] & 7 == 3 { "client" } else { "server" }));
        self.f("ntp.stratum", "Stratum", a + 1, 1, b[1].to_string());
        for (name, at) in [("Reference Time", 16), ("Origin Time", 24), ("Receive Time", 32), ("Transmit Time", 40)] {
            if n32(&b[at..]) > 0 {
                let s = n32(&b[at..]) as u64 - 3_976_214_400;
                let ms = n32(&b[at + 4..]) as u64 * 1000 >> 32;
                self.f("ntp.time", name, a + at, 8, format!("2026-01-{:02} {:02}:{:02}:{:02}.{ms:03}", s / 86400 + 1, s / 3600 % 24, s / 60 % 60, s % 60));
            }
        }
    }

    fn snmp(&mut self, a: usize, end: usize) {
        self.layer("SNMP", a, end - a);
        let b = self.b;
        // Sequence, version, community, then the request with id, two numbers and the list.
        let head = |at: usize| if b[at + 1] == 0x81 { (at + 3, b[at + 2] as usize) } else { (at + 2, b[at + 1] as usize) };
        let mut at = head(a).0;
        self.f("ip.version", "Version", at, 3, "1 (v2c)");
        at += 3;
        let (x, n) = head(at);
        self.f("snmp.community", "Community", at, x + n - at, String::from_utf8_lossy(&b[x..x + n]).into_owned());
        at = x + n;
        let ask = b[at] == 0xa0;
        self.f("ask", "PDU Type", at, 1, if ask { "get-request" } else { "get-response" });
        at = head(at).0;
        self.f("id", "Request ID", at, 3, b[at + 2].to_string());
        at = head(head(at + 9).0).0;
        let (x, n) = head(at);
        self.f("snmp.oid", "Object", at, x + n - at, "1.3.6.1.2.1.1.5.0");
        at = x + n;
        let (x, n) = head(at);
        self.f("data", "Value", at, x + n - at, if n == 0 { "(null)".into() } else { String::from_utf8_lossy(&b[x..x + n]).into_owned() });
    }

    fn syslog(&mut self, a: usize, end: usize) {
        self.layer("Syslog", a, end - a);
        let t = String::from_utf8_lossy(&self.b[a..end]).into_owned();
        let n = t.find('>').map(|n| n + 1).unwrap_or(0);
        self.f("log.priority", "Priority", a, n, format!("{} (local7, notice)", &t[..n]));
        self.f("line", "Message", a + n, end - a - n, &t[n..]);
    }

    fn tftp(&mut self, a: usize, end: usize) {
        self.layer("TFTP", a, end - a);
        let op = self.b[a + 1];
        self.f("step", "Opcode", a, 2, match op { 1 => "1 (read request)", 3 => "3 (data)", _ => "4 (acknowledgment)" });
        if op == 1 {
            let t = String::from_utf8_lossy(&self.b[a + 2..end]).trim_end_matches('\0').replace('\0', ", ");
            return self.f("line", "File, Mode", a + 2, end - a - 2, t);
        }
        self.f("id", "Block", a + 2, 2, n16(&self.b[a + 2..]).to_string());
        if op == 3 {
            self.f("line", "Data", a + 4, end - a - 4, format!("{} bytes", end - a - 4));
        }
    }
}

/// `hex`: the whole frame. `layers`: name, at, len and fields (key, name, value, at, len).
pub fn read(b: &[u8]) -> Value {
    let mut r = Reader { b, layers: vec![] };
    if r.has(60) {
        r.ethernet();
    }
    let layers: Vec<Value> = r
        .layers
        .iter()
        .map(|l| json!({"name": l.name, "at": l.at, "len": l.len, "fields": l.fields.iter().map(|f| json!({"key": f.key, "name": f.name, "value": f.value, "at": f.at, "len": f.len})).collect::<Vec<_>>()}))
        .collect();
    json!({"hex": b.iter().map(|x| format!("{x:02x}")).collect::<String>(), "layers": layers})
}
