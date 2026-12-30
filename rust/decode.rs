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
        self.f("type", "Type", at, 2, format!("0x{kind:04x} ({})", if kind == 0x806 { "ARP" } else { "IPv4" }));
        if kind == 0x806 { self.arp(body) } else { self.ip(body) }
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
        self.f("ip.protocol", "Protocol", a + 9, 1, format!("{} ({})", b[9], match b[9] { 1 => "ICMP", 6 => "TCP", 17 => "UDP", _ => "OSPF" }));
        self.f("checksum", "Header Checksum", a + 10, 2, format!("0x{:04x}", n16(&b[10..])));
        self.f("ip.src", "Source Address", a + 12, 4, ip(&b[12..]));
        self.f("ip.dst", "Destination Address", a + 16, 4, ip(&b[16..]));
        let (at, end) = (a + 20, (a + total).min(self.b.len()));
        match b[9] {
            1 => self.icmp(at, end),
            6 => self.tcp(at, end),
            17 => self.udp(at, end),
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
            (53, _) | (_, 53) => self.dns(a, end),
            (123, _) => self.ntp(a, end),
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
            (22, b'S') => self.lines("SSH", a, end),
            (22, _) => self.ssh(a, end),
            _ => {
                self.layer("Data", a, end - a);
                let t = String::from_utf8_lossy(&self.b[a..end]).into_owned();
                self.f("line", "Data", a, end - a, t);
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
