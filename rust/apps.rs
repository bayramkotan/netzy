//! What programs say to each other across the network: names, web pages, mail, time, management.
//! Every message is a real packet with real contents. It takes the ways of the lab, with its lists and its translation.
use crate::model::*;
use crate::net::*;

/// A message of a program, over TCP or UDP.
#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub proto: &'static str,
    pub sport: u16,
    pub dport: u16,
    /// The port of the one who began. Translation goes by it.
    pub client: u16,
    /// From the one who began to the server.
    pub up: bool,
    /// Sequence, acknowledgment, flags. None over UDP.
    pub tcp: Option<(u32, u32, u8)>,
    /// Another IP protocol than TCP and UDP, by its number.
    pub raw: u8,
    pub text: String,
    pub data: Vec<u8>,
}

impl App {
    pub fn size(&self) -> u16 {
        (20 + if self.raw > 0 { 0 } else if self.tcp.is_some() { 20 } else { 8 } + self.data.len()) as u16
    }
}

pub struct Protocol {
    pub name: &'static str,
    pub title: &'static str,
    /// core, app or manage
    pub group: &'static str,
    pub layer: u8,
    pub over: &'static str,
    pub port: &'static str,
    pub rfc: &'static str,
}

const fn p(name: &'static str, title: &'static str, group: &'static str, layer: u8, over: &'static str, port: &'static str, rfc: &'static str) -> Protocol {
    Protocol { name, title, group, layer, over, port, rfc }
}

/// Everything that can be watched, message by message.
pub const PROTOCOLS: &[Protocol] = &[
    p("arp", "Address Resolution Protocol", "core", 2, "Ethernet", "", "RFC 826"),
    p("stp", "Spanning Tree Protocol", "core", 2, "Ethernet", "", "IEEE 802.1D, 802.1w"),
    p("icmp", "Internet Control Message Protocol", "core", 3, "IP", "", "RFC 792"),
    p("udp", "User Datagram Protocol", "core", 4, "IP", "", "RFC 768"),
    p("tcp", "Transmission Control Protocol", "core", 4, "IP", "", "RFC 9293"),
    p("ipv6", "Internet Protocol Version 6", "core", 3, "Ethernet", "", "RFC 8200, RFC 4861"),
    p("lacp", "Link Aggregation Control Protocol", "core", 2, "Ethernet", "", "IEEE 802.1AX"),
    p("vrrp", "Virtual Router Redundancy Protocol", "core", 3, "IP", "", "RFC 3768, RFC 9568"),
    p("bgp", "Border Gateway Protocol", "core", 7, "TCP", "179", "RFC 4271"),
    p("ospf", "Open Shortest Path First", "core", 3, "IP", "", "RFC 2328"),
    p("rip", "Routing Information Protocol", "core", 7, "UDP", "520", "RFC 2453"),
    p("eigrp", "Enhanced Interior Gateway Routing Protocol", "core", 3, "IP", "", "RFC 7868"),
    p("isis", "Intermediate System to Intermediate System", "core", 2, "Ethernet", "", "ISO 10589, RFC 1195"),
    p("lldp", "Link Layer Discovery Protocol", "core", 2, "Ethernet", "", "IEEE 802.1AB"),
    p("cdp", "Cisco Discovery Protocol", "core", 2, "Ethernet", "", "Cisco"),
    p("dhcp", "Dynamic Host Configuration Protocol", "core", 7, "UDP", "67, 68", "RFC 2131"),
    p("dns", "Domain Name System", "app", 7, "UDP", "53", "RFC 1034, RFC 1035"),
    p("http", "Hypertext Transfer Protocol", "app", 7, "TCP", "80", "RFC 9110, RFC 9112"),
    p("https", "HTTP over TLS", "app", 7, "TCP, TLS 1.3", "443", "RFC 9110, RFC 8446"),
    p("quic", "QUIC, the transport of HTTP/3", "app", 4, "UDP", "443", "RFC 9000, RFC 9114"),
    p("mqtt", "MQTT, messages of the Internet of Things", "app", 7, "TCP", "1883", "OASIS MQTT 3.1.1"),
    p("smtp", "Simple Mail Transfer Protocol", "app", 7, "TCP", "25", "RFC 5321"),
    p("imap", "Internet Message Access Protocol", "app", 7, "TCP", "143", "RFC 9051"),
    p("ftp", "File Transfer Protocol", "app", 7, "TCP", "21", "RFC 959"),
    p("sip", "Session Initiation Protocol", "app", 7, "UDP", "5060", "RFC 3261, RFC 3550"),
    p("wifi", "Wi-Fi Protected Access 2", "secure", 2, "IEEE 802.11", "", "IEEE 802.11i"),
    p("radius", "Remote Authentication Dial-In User Service", "secure", 7, "UDP", "1812", "RFC 2865"),
    p("ldap", "Lightweight Directory Access Protocol", "secure", 7, "TCP", "389", "RFC 4511"),
    p("ipsec", "Internet Protocol Security", "secure", 3, "IP", "500", "RFC 7296, RFC 4303"),
    p("wireguard", "WireGuard", "secure", 3, "UDP", "51820", "wireguard.com/protocol"),
    p("ssh", "Secure Shell", "manage", 7, "TCP", "22", "RFC 4253"),
    p("ntp", "Network Time Protocol", "manage", 7, "UDP", "123", "RFC 5905"),
    p("snmp", "Simple Network Management Protocol", "manage", 7, "UDP", "161", "RFC 3416"),
    p("syslog", "System Logging Protocol", "manage", 7, "UDP", "514", "RFC 5424, RFC 5426"),
    p("tftp", "Trivial File Transfer Protocol", "manage", 7, "UDP", "69", "RFC 1350"),
];

/// Between two devices, from one who asks to one who plays the server.
pub fn is_app(p: &str) -> bool {
    ["tcp", "dns", "http", "https", "smtp", "ssh", "ntp", "snmp", "syslog", "tftp", "bgp", "imap", "ftp", "sip", "radius", "ipsec", "wireguard", "quic", "mqtt", "ldap"].contains(&p)
}

pub const SYN: u8 = 2;
pub const ACK: u8 = 16;
pub const PSH: u8 = 24;
pub const FIN: u8 = 17;
pub const PAGE: &str = "<!doctype html><title>netzy</title><h1>It works</h1>\n";
const NAME: &str = "www.netzy.test";

pub fn flags(f: u8) -> String {
    let l: Vec<&str> = [(2, "SYN"), (1, "FIN"), (4, "RST"), (8, "PSH"), (16, "ACK")].iter().filter(|x| f & x.0 != 0).map(|x| x.1).collect();
    l.join(", ")
}

/// A conversation: who, where, and how much was said.
struct Conn {
    a: usize,
    b: usize,
    src: Ip,
    dst: Ip,
    /// The one who began, as the server sees it: translation may have changed the address.
    seen: Option<Ip>,
    /// The server, where a door leads to another address and port than the one that was asked.
    at: Option<(Ip, u16)>,
    sport: u16,
    dport: u16,
    service: &'static str,
    start: [u32; 2],
    next: [u32; 2],
}

pub(crate) fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed as u64 | 0x9e37_79b9_0000_0001;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn dns_name(n: &str) -> Vec<u8> {
    let mut b: Vec<u8> = n.split('.').flat_map(|p| [&[p.len() as u8][..], p.as_bytes()].concat()).collect();
    b.push(0);
    b
}

/// Type, length, value, as SNMP writes everything.
fn ber(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut b = vec![tag];
    if v.len() > 127 {
        b.push(0x81);
    }
    b.push(v.len() as u8);
    b.extend(v);
    b
}

fn sized(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

fn tls(kind: u8, b: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3][..], &sized(b)].concat()
}

fn handshake(kind: u8, b: &[u8]) -> Vec<u8> {
    [&[kind][..], &(b.len() as u32).to_be_bytes()[1..], b].concat()
}

fn extension(kind: u16, b: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &sized(b)].concat()
}

fn client_hello() -> Vec<u8> {
    let name = [&[0][..], &sized(NAME.as_bytes())].concat();
    let share = [&0x1du16.to_be_bytes()[..], &sized(&noise(5, 32))].concat();
    let ext = [
        extension(0, &sized(&name)),
        extension(43, &[2, 3, 4]),
        extension(10, &[0, 2, 0, 0x1d]),
        extension(13, &[0, 4, 4, 3, 8, 4]),
        extension(51, &sized(&share)),
    ]
    .concat();
    let b = [&[3, 3][..], &noise(1, 32), &[32], &noise(2, 32), &[0, 4, 0x13, 1, 0x13, 2, 1, 0], &sized(&ext)].concat();
    let mut r = tls(22, &handshake(1, &b));
    r[2] = 1;
    r
}

fn server_hello() -> Vec<u8> {
    let share = [&0x1du16.to_be_bytes()[..], &sized(&noise(6, 32))].concat();
    let ext = [extension(43, &[3, 4]), extension(51, &share)].concat();
    tls(22, &handshake(2, &[&[3, 3][..], &noise(3, 32), &[32], &noise(2, 32), &[0x13, 1, 0], &sized(&ext)].concat()))
}

fn ssh_packet(b: &[u8]) -> Vec<u8> {
    let pad = 16 - (b.len() + 5) % 8;
    [&((b.len() + 1 + pad) as u32).to_be_bytes()[..], &[pad as u8], b, &noise(8, pad)].concat()
}

fn kexinit(seed: u32) -> Vec<u8> {
    let mut b = vec![20];
    b.extend(noise(seed, 16));
    for l in ["curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
        b.extend((l.len() as u32).to_be_bytes());
        b.extend(l.as_bytes());
    }
    b.extend([0; 5]);
    ssh_packet(&b)
}

impl Lab {
    /// A heading in the record: what comes next.
    fn phase(&mut self, d: usize, what: &str) {
        self.advance(20_000);
        self.log(d, None, "phase", what.into(), None);
    }

    fn message(&mut self, c: &mut Conn, up: bool, proto: &'static str, text: String, data: Vec<u8>, tcp: Option<(u32, u32, u8)>) -> bool {
        let raw = if proto == "esp" { 50 } else { 0 };
        // Outside another number may stand on the door.
        let asked = self.sim.door.filter(|_| !c.service.is_empty()).unwrap_or(c.dport);
        let (here, answers) = c.at.unwrap_or((c.dst, c.dport));
        let (sport, dport) = if up { (c.sport, asked) } else { (answers, c.sport) };
        let app = App { proto, sport, dport, client: c.sport, up, tcp, raw, text, data };
        let (from, src, to, dst) = if up { (c.a, c.src, c.b, c.dst) } else { (c.b, here, c.a, c.seen.unwrap_or(c.src)) };
        let ttl = if self.devices[from].kind == Kind::Host { 64 } else { 255 };
        let size = app.size();
        // Routers lose a packet while they ask for an address; whoever hears nothing says it again.
        for n in 0..6 {
            if n > 0 {
                self.advance(1_000_000);
                self.log(from, None, "again", "Hears nothing and sends it again".into(), None);
            }
            self.sim.heard = None;
            self.send_ip(from, Packet { src, dst, ttl, size, l4: L4::App(Box::new(app.clone())) });
            self.settle();
            if let Some((d, who, at, port)) = self.sim.heard.take().filter(|h| h.0 == to) {
                if up && d == c.b {
                    c.seen = Some(who);
                    c.at = Some((at, port));
                    let first = tcp.is_none_or(|t| t.2 == SYN);
                    if first && (!self.offers(c.b, c.service) || port != c.dport) {
                        self.refuse(c, &app, who);
                        return false;
                    }
                }
                return true;
            }
        }
        false
    }

    /// Nobody listens on that port: TCP says so with a reset, UDP with ICMP.
    fn refuse(&mut self, c: &Conn, app: &App, who: Ip) {
        let text = format!("refused: no {} here", c.service);
        let (here, port) = c.at.unwrap_or((c.dst, c.dport));
        let ttl = 64;
        let l4 = match app.tcp {
            Some((seq, _, _)) => L4::App(Box::new(App { sport: port, dport: c.sport, up: false, tcp: Some((0, seq.wrapping_add(1), 20)), text: "[RST, ACK] Seq=0 Ack=1".into(), data: vec![], ..app.clone() })),
            None => L4::Unreachable { code: 3, id: c.sport, seq: 0, to: c.dst, probe: true },
        };
        self.log(c.b, None, "drop", text, None);
        self.send_ip(c.b, Packet { src: here, dst: who, ttl, size: if app.tcp.is_some() { 40 } else { 56 }, l4 });
        self.settle();
    }

    fn piece(&mut self, c: &mut Conn, up: bool, flag: u8, proto: &'static str, text: &str, data: Vec<u8>) -> bool {
        let (me, you) = (!up as usize, up as usize);
        let seq = c.next[me];
        let ack = if flag == SYN { 0 } else { c.next[you] };
        let n = data.len() as u32;
        let text = if text.is_empty() {
            let rel = |x: u32, k: usize| x.wrapping_sub(c.start[k]);
            format!("[{}] Seq={}{}", flags(flag), rel(seq, me), if flag & ACK != 0 { format!(" Ack={}", rel(ack, you)) } else { String::new() })
        } else {
            text.into()
        };
        let good = self.message(c, up, proto, text, data, Some((seq, ack, flag)));
        c.next[me] = seq.wrapping_add(n + (flag & 3 != 0) as u32);
        good
    }

    fn open(&mut self, c: &mut Conn) -> bool {
        self.phase(c.a, "Opening a connection (TCP)");
        self.piece(c, true, SYN, "tcp", "", vec![]) && self.piece(c, false, SYN | ACK, "tcp", "", vec![]) && self.piece(c, true, ACK, "tcp", "", vec![])
    }

    fn close(&mut self, c: &mut Conn) -> bool {
        self.phase(c.a, "Closing the connection");
        self.piece(c, true, FIN, "tcp", "", vec![]) && self.piece(c, false, FIN, "tcp", "", vec![]) && self.piece(c, true, ACK, "tcp", "", vec![])
    }

    fn lookup_name(&mut self, a: usize, b: usize, src: Ip, dst: Ip) -> bool {
        // A server without DNS is reached by its address.
        // So is one behind a door: its name is known elsewhere.
        if !self.offers(b, "dns") || self.owns(b, dst).is_none() {
            return true;
        }
        self.phase(a, "Finding the address of the name (DNS)");
        let mut c = conn(a, b, src, dst, 53124, 53);
        let ask = [&[0x3f, 0x9c, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &dns_name(NAME), &[0, 1, 0, 1]].concat();
        let mut tell = ask.clone();
        tell[2] = 0x85;
        tell[3] = 0x80;
        tell[7] = 1;
        tell.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 14, 16, 0, 4]);
        tell.extend(dst.octets());
        self.message(&mut c, true, "dns", format!("query A {NAME}"), ask, None) && self.message(&mut c, false, "dns", format!("answer {NAME} is {dst}"), tell, None)
    }

    /// The whole conversation. False when it broke off.
    pub fn converse(&mut self, proto: &str, a: usize, b: usize, dst: Ip) -> Result<bool, String> {
        if a == b {
            return Err("a device does not need the network to talk to itself".into());
        }
        let src = self.source_for(a, dst).ok_or(format!("{} has no way to {dst}", self.devices[a].name))?;
        self.hold();
        let good = self.converse_(proto, a, b, src, dst);
        self.release();
        Ok(good)
    }

    fn converse_(&mut self, proto: &str, a: usize, b: usize, src: Ip, dst: Ip) -> bool {
        let t = |s: &str| s.as_bytes().to_vec();
        match proto {
            "dns" => self.lookup_name(a, b, src, dst),
            "tcp" => {
                let mut c = conn(a, b, src, dst, 49210, 7);
                let c = &mut c;
                if !self.open(c) {
                    return false;
                }
                self.phase(a, "Sending data and confirming it");
                self.piece(c, true, PSH, "tcp", "[PSH, ACK] Seq=1 Ack=1 Len=5", t("hello")) && self.piece(c, false, ACK, "tcp", "", vec![]) && self.piece(c, false, PSH, "tcp", "[PSH, ACK] Seq=1 Ack=6 Len=5", t("hello")) && self.piece(c, true, ACK, "tcp", "", vec![]) && self.close(c)
            }
            "http" => {
                let mut c = conn(a, b, src, dst, 49220, 80);
                let c = &mut c;
                if !self.lookup_name(a, b, src, dst) || !self.open(c) {
                    return false;
                }
                self.phase(a, "Asking for the page and getting it (HTTP)");
                let page = PAGE;
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nServer: netzy\r\n\r\n{page}", page.len());
                self.piece(c, true, PSH, "http", "GET / HTTP/1.1", t(&format!("GET / HTTP/1.1\r\nHost: {NAME}\r\nUser-Agent: netzy\r\nAccept: text/html\r\n\r\n")))
                    && self.piece(c, false, PSH, "http", "HTTP/1.1 200 OK (text/html)", t(&answer))
                    && self.piece(c, true, ACK, "tcp", "", vec![])
                    && self.close(c)
            }
            "https" => {
                let mut c = conn(a, b, src, dst, 49230, 443);
                let c = &mut c;
                if !self.lookup_name(a, b, src, dst) || !self.open(c) {
                    return false;
                }
                self.phase(a, "Agreeing on a secret and checking the server (TLS)");
                let hello = [server_hello(), tls(20, &[1]), tls(23, &noise(11, 900))].concat();
                if !(self.piece(c, true, PSH, "tls", &format!("Client Hello, for {NAME}"), client_hello())
                    && self.piece(c, false, PSH, "tls", "Server Hello, certificate (encrypted)", hello)
                    && self.piece(c, true, PSH, "tls", "Finished (encrypted)", [tls(20, &[1]), tls(23, &noise(12, 53))].concat()))
                {
                    return false;
                }
                self.phase(a, "The same page, unreadable for everybody else");
                self.piece(c, true, PSH, "tls", "Application Data", tls(23, &noise(13, 120))) && self.piece(c, false, PSH, "tls", "Application Data", tls(23, &noise(14, 310))) && self.piece(c, true, ACK, "tcp", "", vec![]) && self.close(c)
            }
            "smtp" => {
                let mut c = conn(a, b, src, dst, 49240, 25);
                let c = &mut c;
                if !self.open(c) {
                    return false;
                }
                self.phase(a, "Saying who writes to whom");
                let talk: [(bool, &str); 11] = [
                    (false, "220 mail.netzy.test ready"), (true, "EHLO pc.netzy.test"), (false, "250 mail.netzy.test"), (true, "MAIL FROM:<ada@netzy.test>"), (false, "250 OK"),
                    (true, "RCPT TO:<alan@netzy.test>"), (false, "250 OK"), (true, "DATA"), (false, "354 end with a dot on a line of its own"),
                    (true, "Subject: Hello\r\n\r\nThe network works.\r\n."), (false, "250 OK, it is on its way"),
                ];
                for (n, (up, line)) in talk.into_iter().enumerate() {
                    if n == 7 {
                        self.phase(a, "Handing over the letter");
                    }
                    if !self.piece(c, up, PSH, "smtp", line.lines().next().unwrap_or(""), t(&format!("{line}\r\n"))) {
                        return false;
                    }
                }
                self.piece(c, true, PSH, "smtp", "QUIT", t("QUIT\r\n")) && self.piece(c, false, PSH, "smtp", "221 Bye", t("221 Bye\r\n")) && self.close(c)
            }
            "ssh" => {
                let mut c = conn(a, b, src, dst, 49250, 22);
                let c = &mut c;
                if !self.open(c) {
                    return false;
                }
                self.phase(a, "Saying which SSH they speak");
                if !(self.piece(c, true, PSH, "ssh", "SSH-2.0-netzy", t("SSH-2.0-netzy\r\n")) && self.piece(c, false, PSH, "ssh", "SSH-2.0-netzy", t("SSH-2.0-netzy\r\n"))) {
                    return false;
                }
                self.phase(a, "Agreeing on ciphers and a secret");
                let blob = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
                let reply = [&[31][..], &blob(&[blob(b"ssh-ed25519"), blob(&noise(22, 32))].concat()), &blob(&noise(23, 32)), &blob(&[blob(b"ssh-ed25519"), blob(&noise(24, 64))].concat())].concat();
                if !(self.piece(c, true, PSH, "ssh", "Key Exchange Init", kexinit(20))
                    && self.piece(c, false, PSH, "ssh", "Key Exchange Init", kexinit(21))
                    && self.piece(c, true, PSH, "ssh", "Diffie-Hellman Init", ssh_packet(&[&[30][..], &blob(&noise(25, 32))].concat()))
                    && self.piece(c, false, PSH, "ssh", "Diffie-Hellman Reply, host key", ssh_packet(&reply))
                    && self.piece(c, true, PSH, "ssh", "New Keys", ssh_packet(&[21]))
                    && self.piece(c, false, PSH, "ssh", "New Keys", ssh_packet(&[21])))
                {
                    return false;
                }
                self.phase(a, "From here on everything is secret, the password too");
                self.piece(c, true, PSH, "ssh", "Encrypted packet", noise(26, 68)) && self.piece(c, false, PSH, "ssh", "Encrypted packet", noise(27, 52)) && self.piece(c, true, ACK, "tcp", "", vec![]) && self.close(c)
            }
            "ntp" => {
                self.phase(a, "Asking for the time (NTP)");
                let mut c = conn(a, b, src, dst, 123, 123);
                // Seconds since 1900; the lab began on the first of January 2026.
                let stamp = |us: u64| [((3_976_214_400u64 + us / 1_000_000) as u32).to_be_bytes(), (((us % 1_000_000) << 32) / 1_000_000).to_be_bytes()[4..].try_into().unwrap()].concat();
                let t1 = stamp(self.now);
                let ask = [&[0x23, 0, 6, 0xec][..], &[0; 36], &t1].concat();
                if !self.message(&mut c, true, "ntp", "client asks for the time".into(), ask, None) {
                    return false;
                }
                let t2 = stamp(self.now);
                let mut tell = [&[0x24, 2, 6, 0xec, 0, 0, 1, 0, 0, 0, 0, 0x80][..], &[192, 0, 2, 1], &t2, &t1, &t2, &t2].concat();
                tell.truncate(48);
                self.message(&mut c, false, "ntp", "server tells the time, stratum 2".into(), tell, None)
            }
            "snmp" => {
                self.phase(a, "Asking a device how it is (SNMP)");
                let mut c = conn(a, b, src, dst, 50161, 161);
                let oid = ber(6, &[0x2b, 6, 1, 2, 1, 1, 5, 0]);
                let build = |tag: u8, value: Vec<u8>| {
                    let pdu = ber(tag, &[ber(2, &[42]), ber(2, &[0]), ber(2, &[0]), ber(0x30, &ber(0x30, &[oid.clone(), value].concat()))].concat());
                    ber(0x30, &[ber(2, &[1]), ber(4, b"public"), pdu].concat())
                };
                let name = self.devices[b].hostname.clone();
                let ask = build(0xa0, vec![5, 0]);
                let tell = build(0xa2, ber(4, name.as_bytes()));
                self.message(&mut c, true, "snmp", "get-request 1.3.6.1.2.1.1.5.0".into(), ask, None) && self.message(&mut c, false, "snmp", format!("get-response 1.3.6.1.2.1.1.5.0 = {name}"), tell, None)
            }
            "syslog" => {
                self.phase(a, "Reporting what happened (syslog)");
                let mut c = conn(a, b, src, dst, 50514, 514);
                let line = format!("<189>1 2026-01-01T00:00:00Z {} netzy - - - a cable was plugged in", self.devices[a].hostname);
                self.message(&mut c, true, "syslog", "notice: a cable was plugged in".into(), t(&line), None)
            }
            "imap" | "ftp" => {
                let mail = proto == "imap";
                let mut c = conn(a, b, src, dst, if mail { 49260 } else { 49270 }, if mail { 143 } else { 21 });
                let c = &mut c;
                if !self.open(c) {
                    return false;
                }
                let talk: &[(&str, bool, &str)] = if mail {
                    &[
                        ("", false, "* OK IMAP4rev2 ready"), ("Signing in", true, "a1 LOGIN ada secret"), ("", false, "a1 OK LOGIN completed"),
                        ("Reading the inbox", true, "a2 SELECT INBOX"), ("", false, "* 3 EXISTS\r\na2 OK [READ-WRITE] SELECT completed"),
                        ("", true, "a3 FETCH 3 BODY[HEADER.FIELDS (SUBJECT)]"), ("", false, "* 3 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {16}\r\nSubject: Hello\r\n)\r\na3 OK FETCH completed"),
                        ("", true, "a4 LOGOUT"), ("", false, "* BYE\r\na4 OK LOGOUT completed"),
                    ]
                } else {
                    &[("", false, "220 Files of netzy"), ("Signing in", true, "USER ada"), ("", false, "331 Password please"), ("", true, "PASS secret"), ("", false, "230 Signed in"), ("Fetching the file", true, "PASV")]
                };
                let word = if mail { "imap" } else { "ftp" };
                let say = |l: &mut Lab, c: &mut Conn, up: bool, line: &str| l.piece(c, up, PSH, word, line.lines().next().unwrap_or(""), t(&format!("{line}\r\n")));
                for (part, up, line) in talk {
                    if !part.is_empty() {
                        self.phase(a, part);
                    }
                    if !say(self, c, *up, line) {
                        return false;
                    }
                }
                if !mail {
                    let o = dst.octets();
                    // Port 195 * 256 + 80 = 50000 for the file itself.
                    if !say(self, c, false, &format!("227 Entering Passive Mode ({},{},{},{},195,80)", o[0], o[1], o[2], o[3])) || !say(self, c, true, "RETR plan.txt") || !say(self, c, false, "150 Here it comes") {
                        return false;
                    }
                    let mut data = conn(a, b, src, dst, 49271, 50000);
                    if !(self.open(&mut data) && self.piece(&mut data, false, PSH, "ftp", "the file, 34 bytes", t("Order cables. Call the electrician.\n")[..34].to_vec()) && self.close(&mut data) && say(self, c, false, "226 Done") && say(self, c, true, "QUIT") && say(self, c, false, "221 Goodbye")) {
                        return false;
                    }
                }
                self.close(c)
            }
            "sip" => {
                let mut c = conn(a, b, src, dst, 5060, 5060);
                let head = |first: &str, seq: &str| {
                    format!("{first}\r\nVia: SIP/2.0/UDP {src}:5060;branch=z9hG4bK1\r\nFrom: <sip:ada@{src}>;tag=1\r\nTo: <sip:alan@{dst}>\r\nCall-ID: 1@{src}\r\nCSeq: {seq}\r\n")
                };
                let sdp = |ip: Ip| format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 16384 RTP/AVP 0\r\n");
                let end = |h: String, body: String| format!("{h}{}Content-Length: {}\r\n\r\n{body}", if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" }, body.len()).into_bytes();
                self.phase(a, "Ringing and picking up");
                let invite = format!("INVITE sip:alan@{dst} SIP/2.0");
                if !(self.message(&mut c, true, "sip", invite.clone(), end(head(&invite, "1 INVITE"), sdp(src)), None)
                    && self.message(&mut c, false, "sip", "SIP/2.0 180 Ringing".into(), end(head("SIP/2.0 180 Ringing", "1 INVITE"), String::new()), None)
                    && self.message(&mut c, false, "sip", "SIP/2.0 200 OK".into(), end(head("SIP/2.0 200 OK", "1 INVITE"), sdp(dst)), None)
                    && self.message(&mut c, true, "sip", format!("ACK sip:alan@{dst} SIP/2.0"), end(head(&format!("ACK sip:alan@{dst} SIP/2.0"), "1 ACK"), String::new()), None))
                {
                    return false;
                }
                self.phase(a, "Talking: voice in small packets, fifty a second");
                let mut v = conn(a, b, src, dst, 16384, 16384);
                for n in 0..3u8 {
                    for up in [true, false] {
                        let rtp = [&[0x80, 0, 0, n + 1, 0, 0, n, 160u8.wrapping_mul(n), 0, 0, 0, 1 + !up as u8][..], &noise(60 + n as u32, 160)].concat();
                        if !self.message(&mut v, up, "rtp", format!("voice, 20 ms, number {}", n + 1), rtp, None) {
                            return false;
                        }
                    }
                    self.advance(20_000);
                }
                self.phase(a, "Hanging up");
                let bye = format!("BYE sip:alan@{dst} SIP/2.0");
                self.message(&mut c, true, "sip", bye.clone(), end(head(&bye, "2 BYE"), String::new()), None) && self.message(&mut c, false, "sip", "SIP/2.0 200 OK".into(), end(head("SIP/2.0 200 OK", "2 BYE"), String::new()), None)
            }
            "bgp" => {
                let mut c = conn(a, b, src, dst, 49280, 179);
                let c = &mut c;
                if !self.open(c) {
                    return false;
                }
                let wrap = |kind: u8, b: &[u8]| [&[0xff; 16][..], &(19 + b.len() as u16).to_be_bytes(), &[kind], b].concat();
                // Everybody its own number, from those that are free for private use.
                let asn = |l: &Lab, d: usize| l.devices[d].bgp.as_ref().map(|b| u16::try_from(b.asn).unwrap_or(23456)).unwrap_or(64512 + l.devices[d].id);
                let who = |l: &Lab, d: usize| l.devices[d].ifaces.iter().filter(|f| f.kind == PortKind::Loopback).chain(&l.devices[d].ifaces).find_map(|f| f.ips.first()).map(|n| n.ip).unwrap_or(dst);
                self.phase(a, "Introducing themselves");
                for (up, d) in [(true, a), (false, b)] {
                    let n = asn(self, d);
                    let open = [&[4][..], &n.to_be_bytes(), &[0, 180], &who(self, d).octets(), &[0]].concat();
                    if !self.piece(c, up, PSH, "bgp", &format!("OPEN: I am AS {n}"), wrap(1, &open)) {
                        return false;
                    }
                }
                if !(self.piece(c, true, PSH, "bgp", "KEEPALIVE", wrap(4, &[])) && self.piece(c, false, PSH, "bgp", "KEEPALIVE", wrap(4, &[]))) {
                    return false;
                }
                self.phase(a, "Telling which networks they reach");
                for (up, d, me, you) in [(true, a, src, dst), (false, b, dst, src)] {
                    let (from, to) = (asn(self, d), asn(self, if up { b } else { a }));
                    let inside = from == to && self.devices[d].bgp.is_some();
                    // One message for every way: all networks in it have been through the same others.
                    let mut ways: Vec<(Vec<u16>, Vec<Net>)> = vec![];
                    if let Some(l) = self.bgp().paths.get(&d) {
                        // Not back to who said it, and what was heard inside is not told again inside.
                        for p in l.iter().filter(|p| p.best && p.from.is_none_or(|f| f.0 != you && !(inside && !p.external))) {
                            let way: Vec<u16> = p.path.iter().map(|&n| u16::try_from(n).unwrap_or(23456)).collect();
                            if way.contains(&to) {
                                continue;
                            }
                            match ways.iter_mut().find(|w| w.0 == way) {
                                Some(w) if w.1.len() < 6 => w.1.push(p.net),
                                Some(_) => {}
                                None => ways.push((way, vec![p.net])),
                            }
                        }
                    } else {
                        ways.push((vec![], self.devices[d].ifaces.iter().filter_map(|f| f.ips.first()).filter(|n| !n.contains(you)).map(|n| Net::new(n.network(), n.len)).take(6).collect()));
                    }
                    ways.truncate(4);
                    if ways.is_empty() {
                        ways.push((vec![], vec![]));
                    }
                    for (way, nets) in ways {
                        let way: Vec<u16> = if inside { way } else { [vec![from], way].concat() };
                        let mut path = vec![0x40, 2, if way.is_empty() { 0 } else { 2 + 2 * way.len() as u8 }];
                        if !way.is_empty() {
                            path.extend([2, way.len() as u8]);
                            path.extend(way.iter().flat_map(|n| n.to_be_bytes()));
                        }
                        let mut attrs = [&[0x40, 1, 1, 0][..], &path, &[0x40, 3, 4], &me.octets()].concat();
                        if inside {
                            attrs.extend([0x40, 5, 4, 0, 0, 0, 100]);
                        }
                        let reach: Vec<u8> = nets.iter().flat_map(|n| [&[n.len][..], &n.ip.octets()[..(n.len as usize).div_ceil(8)]].concat()).collect();
                        let list = nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
                        // Without networks it only says: that was all.
                        let (text, body) = if nets.is_empty() {
                            ("UPDATE: nothing more to reach".to_string(), vec![0, 0, 0, 0])
                        } else {
                            (format!("UPDATE: I reach {list}"), [&[0, 0][..], &(attrs.len() as u16).to_be_bytes(), &attrs, &reach].concat())
                        };
                        if !self.piece(c, up, PSH, "bgp", &text, wrap(2, &body)) {
                            return false;
                        }
                    }
                }
                self.piece(c, true, ACK, "tcp", "", vec![])
            }
            "quic" => {
                self.phase(a, "Agreeing on a secret and asking in the same breath (QUIC)");
                let mut c = conn(a, b, src, dst, 50443, 443);
                let (me, you) = (noise(101, 8), noise(102, 8));
                // kind: 0 Initial, 2 Handshake; the rest is encrypted.
                let long = |kind: u8, to: &[u8], from: &[u8], n: u32, size: usize| {
                    let body = noise(103 + n, size);
                    [&[0xc0 | kind << 4 | 1, 0, 0, 0, 1, 8][..], to, &[8], from, if kind == 0 { &[0][..] } else { &[] }, &(0x4000 | (size as u16 + 2)).to_be_bytes(), &(n as u16).to_be_bytes(), &body].concat()
                };
                let short = |to: &[u8], n: u32, size: usize| [&[0x41][..], to, &(n as u16).to_be_bytes(), &noise(120 + n, size)].concat();
                if !(self.message(&mut c, true, "quic", "Initial: ciphers, key and the name of the site".into(), long(0, &you, &me, 0, 1170), None)
                    && self.message(&mut c, false, "quic", "Initial: agreed".into(), long(0, &me, &you, 1, 1170), None)
                    && self.message(&mut c, false, "quic", "Handshake: certificate (encrypted)".into(), long(2, &me, &you, 2, 900), None)
                    && self.message(&mut c, true, "quic", "Handshake: finished (encrypted)".into(), long(2, &you, &me, 3, 60), None))
                {
                    return false;
                }
                self.phase(a, "From here on everything travels encrypted");
                self.message(&mut c, true, "quic", "GET / (encrypted)".into(), short(&you, 4, 90), None) && self.message(&mut c, false, "quic", "200 OK and the page (encrypted)".into(), short(&me, 5, 300), None) && self.message(&mut c, true, "quic", "received (encrypted)".into(), short(&you, 6, 24), None)
            }
            "mqtt" => {
                let mut c = conn(a, b, src, dst, 49883, 1883);
                let c = &mut c;
                let msg = |kind: u8, b: &[u8]| [&[kind, b.len() as u8][..], b].concat();
                let (topic, who) = (sized(b"home/temperature"), sized(b"netzy"));
                if !self.open(c) {
                    return false;
                }
                self.phase(a, "Saying hello to the broker and what is of interest");
                if !(self.piece(c, true, PSH, "mqtt", "CONNECT as netzy", msg(0x10, &[&[0, 4][..], b"MQTT", &[4, 2, 0, 60], &who].concat()))
                    && self.piece(c, false, PSH, "mqtt", "CONNACK: welcome", msg(0x20, &[0, 0]))
                    && self.piece(c, true, PSH, "mqtt", "SUBSCRIBE home/temperature", msg(0x82, &[&[0, 1][..], &topic, &[0]].concat()))
                    && self.piece(c, false, PSH, "mqtt", "SUBACK: noted", msg(0x90, &[0, 1, 0])))
                {
                    return false;
                }
                self.phase(a, "The broker tells everybody who asked for it");
                for t in ["21.5", "21.7"] {
                    if !self.piece(c, false, PSH, "mqtt", &format!("PUBLISH home/temperature: {t}"), msg(0x30, &[&topic[..], t.as_bytes()].concat())) {
                        return false;
                    }
                }
                self.piece(c, true, PSH, "mqtt", "DISCONNECT", vec![0xe0, 0]) && self.close(c)
            }
            "ldap" => {
                let mut c = conn(a, b, src, dst, 49389, 389);
                let c = &mut c;
                let wrap = |id: u8, op: Vec<u8>| ber(0x30, &[ber(2, &[id]), op].concat());
                let text = |s: &str| ber(4, s.as_bytes());
                let (base, name) = ("ou=people,dc=netzy,dc=test", "uid=ada,ou=people,dc=netzy,dc=test");
                let done = |tag: u8| ber(tag, &[ber(10, &[0]), text(""), text("")].concat());
                if !self.open(c) {
                    return false;
                }
                self.phase(a, "Signing in to the directory");
                if !(self.piece(c, true, PSH, "ldap", "bindRequest cn=reader", wrap(1, ber(0x60, &[ber(2, &[3]), text("cn=reader,dc=netzy,dc=test"), ber(0x80, b"secret")].concat()))) && self.piece(c, false, PSH, "ldap", "bindResponse: success", wrap(1, done(0x61)))) {
                    return false;
                }
                self.phase(a, "Looking somebody up");
                let ask = ber(0x63, &[text(base), ber(10, &[2]), ber(10, &[0]), ber(2, &[0]), ber(2, &[0]), ber(1, &[0]), ber(0xa3, &[text("uid"), text("ada")].concat()), ber(0x30, &[])].concat());
                let found = ber(0x64, &[text(name), ber(0x30, &ber(0x30, &[text("cn"), ber(0x31, &text("Ada Lovelace"))].concat()))].concat());
                self.piece(c, true, PSH, "ldap", "searchRequest (uid=ada)", wrap(2, ask)) && self.piece(c, false, PSH, "ldap", "searchResEntry: Ada Lovelace", wrap(2, found)) && self.piece(c, false, PSH, "ldap", "searchResDone: success", wrap(2, done(0x65))) && self.piece(c, true, PSH, "ldap", "unbindRequest", wrap(3, vec![0x42, 0])) && self.close(c)
            }
            "radius" => {
                self.phase(a, "Asking whether this person may come in");
                let mut c = conn(a, b, src, dst, 50812, 1812);
                let build = |code: u8, attrs: Vec<u8>| [&[code, 7][..], &(20 + attrs.len() as u16).to_be_bytes(), &noise(70 + code as u32, 16), &attrs].concat();
                let ask = [&[1, 5][..], b"ada", &[2, 18], &noise(75, 16), &[4, 6], &src.octets()].concat();
                let tell = [&[6, 6, 0, 0, 0, 1, 18, 9][..], b"Welcome"].concat();
                self.message(&mut c, true, "radius", "Access-Request: may ada come in?".into(), build(1, ask), None) && self.message(&mut c, false, "radius", "Access-Accept: yes".into(), build(2, tell), None)
            }
            "ipsec" => {
                self.phase(a, "Agreeing on a secret and proving who they are");
                let mut c = conn(a, b, src, dst, 500, 500);
                let ike = |next: u8, exch: u8, flag: u8, id: u32, answered: bool, body: &[u8]| {
                    [&noise(80, 8)[..], &if answered { noise(81, 8) } else { vec![0; 8] }, &[next, 0x20, exch, flag], &id.to_be_bytes(), &(28 + body.len() as u32).to_be_bytes(), body].concat()
                };
                let load = |next: u8, b: &[u8]| [&[next, 0][..], &(4 + b.len() as u16).to_be_bytes(), b].concat();
                let sa = [&[0, 0, 0, 36, 1, 1, 0, 3, 3, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 1, 0, 3, 0, 0, 8, 2, 0, 0, 5, 0, 0, 0, 8, 4, 0, 0, 31][..]].concat();
                let init = |seed: u32| [load(34, &sa), load(40, &[&[0, 31, 0, 0][..], &noise(seed, 32)].concat()), load(0, &noise(seed + 1, 32))].concat();
                let auth = |next: u8, seed: u32| load(next, &noise(seed, 180));
                if !(self.message(&mut c, true, "ike", "IKE_SA_INIT request: ciphers and key".into(), ike(33, 34, 8, 0, false, &init(82)), None)
                    && self.message(&mut c, false, "ike", "IKE_SA_INIT response: agreed".into(), ike(33, 34, 0x20, 0, true, &init(84)), None)
                    && self.message(&mut c, true, "ike", "IKE_AUTH request (encrypted)".into(), ike(46, 35, 8, 1, true, &auth(35, 86)), None)
                    && self.message(&mut c, false, "ike", "IKE_AUTH response (encrypted)".into(), ike(46, 35, 0x20, 1, true, &auth(36, 87)), None))
                {
                    return false;
                }
                self.phase(a, "From here on everything travels encrypted");
                for n in 1..=2u32 {
                    for up in [true, false] {
                        let esp = [&(if up { 0xc0de_0001u32 } else { 0xc0de_0002 }).to_be_bytes()[..], &n.to_be_bytes(), &noise(88 + n, 116)].concat();
                        if !self.message(&mut c, up, "esp", format!("encrypted packet, number {n}"), esp, None) {
                            return false;
                        }
                    }
                }
                true
            }
            "wireguard" => {
                self.phase(a, "Agreeing on a secret and proving who they are");
                let mut c = conn(a, b, src, dst, 51820, 51820);
                if !(self.message(&mut c, true, "wireguard", "handshake initiation".into(), [&[1, 0, 0, 0, 1, 0, 0, 0][..], &noise(90, 140)].concat(), None) && self.message(&mut c, false, "wireguard", "handshake response".into(), [&[2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0][..], &noise(91, 80)].concat(), None)) {
                    return false;
                }
                self.phase(a, "From here on everything travels encrypted");
                for n in 0..2u8 {
                    for up in [true, false] {
                        let m = [&[4, 0, 0, 0, if up { 2 } else { 1 }, 0, 0, 0, n, 0, 0, 0, 0, 0, 0, 0][..], &noise(92 + n as u32, 112)].concat();
                        if !self.message(&mut c, up, "wireguard", format!("encrypted packet, number {}", n + 1), m, None) {
                            return false;
                        }
                    }
                }
                true
            }
            _ => {
                self.phase(a, "Asking for a file (TFTP)");
                let mut c = conn(a, b, src, dst, 50069, 69);
                let ask = [&[0, 1][..], b"startup.cfg\0octet\0"].concat();
                if !self.message(&mut c, true, "tftp", "read request startup.cfg".into(), ask, None) {
                    return false;
                }
                // The server goes on from a port of its own.
                c.dport = 50070;
                self.phase(a, "Getting it piece by piece");
                let text = format!("hostname {}\n", self.devices[a].hostname).repeat(40);
                let text = &text.as_bytes()[..text.len().min(700)];
                for (n, part) in text.chunks(512).enumerate() {
                    let n = n as u8 + 1;
                    if !(self.message(&mut c, false, "tftp", format!("data block {n}, {} bytes", part.len()), [&[0, 3, 0, n][..], part].concat(), None) && self.message(&mut c, true, "tftp", format!("acknowledge block {n}"), vec![0, 4, 0, n], None)) {
                        return false;
                    }
                }
                true
            }
        }
    }
}


fn conn(a: usize, b: usize, src: Ip, dst: Ip, sport: u16, dport: u16) -> Conn {
    let start = [0x5a31_0000 + sport as u32 * 77, 0x83c4_0000 + sport as u32 * 131];
    let service = match dport {
        21 => "ftp", 22 => "ssh", 25 => "smtp", 53 => "dns", 69 => "tftp", 80 => "http", 123 => "ntp", 143 => "imap", 161 => "snmp", 443 => "https", 514 => "syslog", 1812 => "radius", 5060 => "sip", _ => "",
    };
    Conn { a, b, src, dst, seen: None, at: None, sport, dport, service, start, next: start }
}
