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
    pub text: String,
    pub data: Vec<u8>,
}

impl App {
    pub fn size(&self) -> u16 {
        (20 + if self.tcp.is_some() { 20 } else { 8 } + self.data.len()) as u16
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
    p("ospf", "Open Shortest Path First", "core", 3, "IP", "", "RFC 2328"),
    p("dhcp", "Dynamic Host Configuration Protocol", "core", 7, "UDP", "67, 68", "RFC 2131"),
    p("dns", "Domain Name System", "app", 7, "UDP", "53", "RFC 1034, RFC 1035"),
    p("http", "Hypertext Transfer Protocol", "app", 7, "TCP", "80", "RFC 9110, RFC 9112"),
    p("https", "HTTP over TLS", "app", 7, "TCP, TLS 1.3", "443", "RFC 9110, RFC 8446"),
    p("smtp", "Simple Mail Transfer Protocol", "app", 7, "TCP", "25", "RFC 5321"),
    p("ssh", "Secure Shell", "manage", 7, "TCP", "22", "RFC 4253"),
    p("ntp", "Network Time Protocol", "manage", 7, "UDP", "123", "RFC 5905"),
    p("snmp", "Simple Network Management Protocol", "manage", 7, "UDP", "161", "RFC 3416"),
    p("syslog", "System Logging Protocol", "manage", 7, "UDP", "514", "RFC 5424, RFC 5426"),
    p("tftp", "Trivial File Transfer Protocol", "manage", 7, "UDP", "69", "RFC 1350"),
];

/// Between two devices, from one who asks to one who plays the server.
pub fn is_app(p: &str) -> bool {
    ["tcp", "dns", "http", "https", "smtp", "ssh", "ntp", "snmp", "syslog", "tftp"].contains(&p)
}

pub const SYN: u8 = 2;
pub const ACK: u8 = 16;
pub const PSH: u8 = 24;
pub const FIN: u8 = 17;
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
    sport: u16,
    dport: u16,
    start: [u32; 2],
    next: [u32; 2],
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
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
        let (sport, dport) = if up { (c.sport, c.dport) } else { (c.dport, c.sport) };
        let app = App { proto, sport, dport, client: c.sport, up, tcp, text, data };
        let (from, src, to, dst) = if up { (c.a, c.src, c.b, c.dst) } else { (c.b, c.dst, c.a, c.seen.unwrap_or(c.src)) };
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
            if let Some((d, who)) = self.sim.heard.take().filter(|h| h.0 == to) {
                if up && d == c.b {
                    c.seen = Some(who);
                }
                return true;
            }
        }
        false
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
                let page = "<!doctype html><title>netzy</title><h1>It works</h1>\n";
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
    Conn { a, b, src, dst, seen: None, sport, dport, start, next: start }
}
