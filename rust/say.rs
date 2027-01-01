//! What routers and neighbours say by themselves: RIP, EIGRP, IS-IS, LLDP and CDP, as frames with real bytes.
use crate::chat::{checksum, Said};
use crate::igp::P;
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;

/// More messages than that nobody watches.
const ENOUGH: usize = 400;

fn six(m: Mac) -> Vec<u8> {
    m.0.to_be_bytes()[2..].to_vec()
}
fn list(l: &[(Net, u32)]) -> String {
    let mut s = l.iter().take(4).map(|x| x.0.to_string()).collect::<Vec<_>>().join(", ");
    if l.len() > 4 {
        s += &format!(" +{}", l.len() - 4);
    }
    s
}
fn reach(n: Net) -> Vec<u8> {
    [&[n.len][..], &n.ip.octets()[..(n.len as usize).div_ceil(8)]].concat()
}
fn tlv(kind: u8, b: &[u8]) -> Vec<u8> {
    [&[kind, b.len() as u8][..], b].concat()
}

/// The checksum of IS-IS (ISO 8473); `at`: where it stands.
fn fletcher(b: &mut [u8], at: usize) {
    let (mut x, mut y) = (0i64, 0i64);
    for v in b.iter() {
        x = (x + *v as i64) % 255;
        y = (y + x) % 255;
    }
    let p = ((b.len() - at - 1) as i64 * x - y).rem_euclid(255);
    let q = (-x - p).rem_euclid(255);
    (b[at], b[at + 1]) = (if p == 0 { 255 } else { p as u8 }, if q == 0 { 255 } else { q as u8 });
}

fn rip(answer: bool, version: u8, l: &[(Net, u32)]) -> Vec<u8> {
    let mut b = vec![1 + answer as u8, version, 0, 0];
    for (n, m) in l {
        b.extend(if answer { [0, 2, 0, 0] } else { [0; 4] });
        b.extend(n.ip.octets());
        b.extend(if version > 1 && answer { n.mask().octets() } else { [0; 4] });
        b.extend([0; 4]);
        b.extend(m.to_be_bytes());
    }
    b
}

fn eigrp(kind: u8, asn: u16, seq: u32, ack: u32, body: &[u8]) -> Vec<u8> {
    let mut b = [&[2, kind, 0, 0, 0, 0, 0, 0][..], &seq.to_be_bytes(), &ack.to_be_bytes(), &[0, 0], &asn.to_be_bytes(), body].concat();
    let sum = checksum(&b);
    b[2..4].copy_from_slice(&sum.to_be_bytes());
    b
}

impl Lab {
    fn utter(&mut self, d: usize, i: usize, to: Mac, proto: &'static str, text: String, body: Vec<u8>) {
        let src = self.devices[d].ifaces[i].ips.first().map(|n| n.ip).unwrap_or(Ip::UNSPECIFIED);
        let dst = match proto {
            "rip" if to == Mac::BROADCAST => Ip::BROADCAST,
            "rip" => Ip::new(224, 0, 0, 9),
            "eigrp" => Ip::new(224, 0, 0, 10),
            _ => Ip::UNSPECIFIED,
        };
        let said = Payload::Say(Box::new(Said { proto, src, dst, text, body }));
        if matches!(proto, "lldp" | "cdp") {
            let mac = self.devices[d].ifaces[i].mac;
            self.emit(d, i, Frame { src: mac, dst: to, vlan: None, hops: 0, payload: said });
        } else {
            self.l2_out(d, i, to, said);
        }
        self.settle();
        self.advance(10_000);
    }

    fn chapter(&mut self, d: usize, what: &str) {
        self.advance(20_000);
        self.log(d, None, "phase", what.into(), None);
    }

    /// Who speaks a protocol on which ports: (device, port).
    fn speakers(&self, p: P, only: Option<usize>) -> Vec<(usize, usize)> {
        let st = self.igp();
        let mut l: Vec<(usize, usize)> = st.near.iter().filter(|x| x.0 .0 == p).flat_map(|((_, d), l)| l.iter().map(|n| (*d, n.iface))).collect();
        if let Some(o) = only {
            // This one, and everybody it hears.
            let near: Vec<usize> = st.near.get(&(p, o)).into_iter().flatten().map(|n| n.dev).collect();
            l.retain(|x| x.0 == o || near.contains(&x.0));
        }
        l.sort();
        l.dedup();
        l
    }

    pub fn talk_igp(&mut self, p: P, only: Option<usize>, brief: bool) {
        if p == P::Isis {
            return self.talk_isis(only, brief);
        }
        let who = self.speakers(p, only);
        let Some(&(first, _)) = who.first() else { return };
        let st = self.igp();
        self.hold();
        let eig = p == P::Eigrp;
        let tag = |l: &Lab, d: usize| l.devices[d].igp[&p].tag.clone();
        let asn = |l: &Lab, d: usize| tag(l, d).parse::<u16>().unwrap_or(1);
        let version = |l: &Lab, d: usize| l.devices[d].igp[&p].version.max(1);
        let group = |l: &Lab, d: usize| if eig { Mac(0x0100_5e00_000a) } else if version(l, d) < 2 { Mac::BROADCAST } else { Mac(0x0100_5e00_0009) };
        self.chapter(first, if eig { "Saying hello to the neighbours" } else { "Asking the neighbours" });
        for &(d, i) in &who {
            let to = group(self, d);
            if eig {
                let n = asn(self, d);
                let hello = [0, 1, 0, 12, 1, 0, 1, 0, 0, 0, 0, 15, 0, 4, 0, 8, 15, 0, 2, 0];
                self.utter(d, i, to, "eigrp", format!("EIGRP hello, AS {n}"), eigrp(5, n, 0, 0, &hello));
            } else if !brief && !self.devices[d].igp_quiet(p, i) {
                let b = rip(false, version(self, d), &[(Net::new(Ip::UNSPECIFIED, 0), 16)]);
                self.utter(d, i, to, "rip", "RIP request: what do you reach?".into(), b);
            }
        }
        // What everybody knows: how far, and through which port it was heard.
        let mut know: BTreeMap<usize, BTreeMap<Net, (u32, usize)>> = BTreeMap::new();
        for d in who.iter().map(|x| x.0) {
            let m = know.entry(d).or_default();
            if m.is_empty() {
                m.extend(self.known_to(d, if eig { crate::igp::Src::Eigrp } else { crate::igp::Src::Rip }, None, &self.ospf()).into_iter().map(|n| (n, (1, usize::MAX))));
                m.extend(self.igp_told(d, p, Some(&st.routes), &self.ospf()).into_iter().map(|x| (x.0, (1, usize::MAX))));
            }
        }
        if brief {
            if eig {
                return self.release();
            }
            for (d, m) in know.iter_mut() {
                m.extend(st.routes.get(&(p, *d)).into_iter().flatten().filter_map(|r| Some((r.net, (r.metric + 1, r.hop?.0)))));
            }
        }
        if !(brief && eig) {
            self.chapter(first, if brief { "Every 30 seconds: telling what everybody reaches" } else { "Telling the neighbours what everybody reaches" });
        }
        let mut news: BTreeMap<usize, Vec<Net>> = know.iter().map(|(d, m)| (*d, m.keys().copied().collect())).collect();
        let (mut sent, mut seq) = (0, 1);
        while !news.values().all(Vec::is_empty) && sent < ENOUGH {
            let mut next: BTreeMap<usize, Vec<Net>> = BTreeMap::new();
            for &(d, i) in &who {
                // Nobody tells a way back to where it came from.
                let l: Vec<(Net, u32)> = news.get(&d).into_iter().flatten().filter_map(|n| know[&d].get(n).filter(|x| x.1 != i).map(|x| (*n, x.0))).filter(|x| eig || x.1 < 16).collect();
                if l.is_empty() || self.devices[d].igp_quiet(p, i) || self.devices[d].igp[&p].mute {
                    continue;
                }
                let to = group(self, d);
                for part in l.chunks(25) {
                    sent += 1;
                    if eig {
                        let n = asn(self, d);
                        let (bw, delay) = self.devices[d].speed_of(i);
                        let body: Vec<u8> = part.iter().flat_map(|(n, far)| {
                            let x = [&[0; 4][..], &(delay * 256 * far).to_be_bytes(), &(10_000_000 / bw.max(1) * 256).to_be_bytes(), &[0, 5, 0xdc, *far as u8 - 1, 255, 1, 0, 0], &reach(*n)].concat();
                            [&[1, 2][..], &(x.len() as u16 + 4).to_be_bytes(), &x].concat()
                        }).collect();
                        self.utter(d, i, to, "eigrp", format!("EIGRP update: I reach {}", list(part)), eigrp(1, n, seq, 0, &body));
                    } else {
                        let b = rip(true, version(self, d), part);
                        self.utter(d, i, to, "rip", format!("RIP response: I reach {}", list(part)), b);
                    }
                }
                for x in st.near.get(&(p, d)).into_iter().flatten().filter(|x| x.iface == i) {
                    if eig {
                        let mac = self.devices[d].ifaces[i].mac;
                        let n = asn(self, x.dev);
                        self.utter(x.dev, x.there, mac, "eigrp", "EIGRP acknowledgement".into(), eigrp(5, n, 0, seq, &[]));
                    }
                    let Some(m) = know.get_mut(&x.dev) else { continue };
                    for (net, far) in &l {
                        if m.get(net).is_none_or(|o| o.0 > far + 1) {
                            m.insert(*net, (far + 1, x.there));
                            next.entry(x.dev).or_default().push(*net);
                        }
                    }
                }
                seq += 1;
            }
            if brief {
                break;
            }
            news = next;
        }
        self.release();
    }

    fn talk_isis(&mut self, only: Option<usize>, brief: bool) {
        let p = P::Isis;
        let who = self.speakers(p, only);
        let Some(&(first, _)) = who.first() else { return };
        let st = self.igp();
        self.hold();
        let id = |l: &Lab, d: usize| -> Vec<u8> {
            let s: String = l.devices[d].igp[&p].split_net().map(|x| x.1).unwrap_or_default().chars().filter(|c| *c != '.').collect();
            (0..6).map(|k| u8::from_str_radix(s.get(k * 2..k * 2 + 2).unwrap_or("0"), 16).unwrap_or(0)).collect()
        };
        let area = |l: &Lab, d: usize| -> Vec<u8> {
            let s: String = l.devices[d].igp[&p].split_net().map(|x| x.0).unwrap_or_default().chars().filter(|c| *c != '.').collect();
            let b: Vec<u8> = (0..s.len() / 2).map(|k| u8::from_str_radix(&s[k * 2..k * 2 + 2], 16).unwrap_or(0)).collect();
            [&[b.len() as u8][..], &b].concat()
        };
        let group = |l: u8| Mac(if l == 1 { 0x0180_c200_0014 } else { 0x0180_c200_0015 });
        let levels = |d: usize, i: usize| -> Vec<u8> {
            let mut l: Vec<u8> = st.near.get(&(p, d)).into_iter().flatten().filter(|n| n.iface == i).flat_map(|n| n.levels.clone()).collect();
            l.sort();
            l.dedup();
            l
        };
        self.chapter(first, "Saying hello to the neighbours");
        for &(d, i) in &who {
            for l in levels(d, i) {
                let ip = self.devices[d].ifaces[i].ips[0].ip;
                let heard: Vec<u8> = st.near[&(p, d)].iter().filter(|n| n.iface == i).flat_map(|n| six(self.devices[n.dev].ifaces[n.there].mac)).collect();
                let tail = [tlv(1, &area(self, d)), tlv(129, &[0xcc]), tlv(132, &ip.octets()), tlv(6, &heard)].concat();
                let me = id(self, d);
                let b = [&[0x83, 27, 1, 0, if l == 1 { 15 } else { 16 }, 1, 0, 0, l][..], &me, &[0, 30], &(27 + tail.len() as u16).to_be_bytes(), &[64], &me, &[1], &tail].concat();
                let name = self.devices[d].name.clone();
                let a = self.devices[d].igp[&p].split_net().map(|x| x.0).unwrap_or_default();
                self.utter(d, i, group(l), "isis", format!("IS-IS hello: I am {name}, level {l}, area {a}"), b);
            }
        }
        if brief {
            return self.release();
        }
        self.chapter(first, "Everybody describes itself, and the others pass it on");
        let mut sent = 0;
        let routers: Vec<usize> = { let mut r: Vec<usize> = who.iter().map(|x| x.0).collect(); r.dedup(); r };
        let mut made: BTreeMap<u8, Vec<(Vec<u8>, u16)>> = BTreeMap::new();
        for l in [1u8, 2] {
            for &o in routers.iter().filter(|&&d| who.iter().any(|x| x.0 == d && levels(d, x.1).contains(&l))) {
                let me = id(self, o);
                let own: Vec<(Net, u32)> = self.known_to(o, crate::igp::Src::Isis, None, &self.ospf()).into_iter().chain(self.igp_told(o, p, Some(&st.routes), &self.ospf()).into_iter().map(|x| x.0)).map(|n| (n, 10)).take(20).collect();
                let near: Vec<u8> = st.near.get(&(p, o)).into_iter().flatten().filter(|n| n.levels.contains(&l)).flat_map(|n| [&[self.devices[o].isis_cost(n.iface).min(63) as u8, 0x80, 0x80, 0x80][..], &id(self, n.dev), &[0]].concat()).collect();
                let nets: Vec<u8> = own.iter().flat_map(|(n, _)| [&[10, 0x80, 0x80, 0x80][..], &n.ip.octets(), &n.mask().octets()].concat()).collect();
                let name = self.devices[o].hostname.clone();
                let tail = [tlv(1, &area(self, o)), tlv(129, &[0xcc]), tlv(137, name.as_bytes()), tlv(2, &[&[0][..], &near].concat()), tlv(128, &nets)].concat();
                let mut b = [&[0x83, 27, 1, 0, if l == 1 { 18 } else { 20 }, 1, 0, 0][..], &(27 + tail.len() as u16).to_be_bytes(), &1199u16.to_be_bytes(), &me, &[0, 0, 0, 0, 0, 5, 0, 0, if l == 1 { 1 } else { 3 }], &tail].concat();
                fletcher(&mut b[12..], 12);
                made.entry(l).or_default().push(([&me[..], &[0, 0]].concat(), u16::from_be_bytes([b[24], b[25]])));
                // From one to the next, until everybody has it.
                let mut have = vec![o];
                let mut todo = vec![(o, usize::MAX)];
                while let Some((d, came)) = todo.pop() {
                    for &(_, i) in who.iter().filter(|x| x.0 == d && x.1 != came) {
                        let fresh: Vec<(usize, usize)> = st.near.get(&(p, d)).into_iter().flatten().filter(|n| n.iface == i && n.levels.contains(&l) && !have.contains(&n.dev)).map(|n| (n.dev, n.there)).collect();
                        if fresh.is_empty() || sent > ENOUGH {
                            continue;
                        }
                        sent += 1;
                        let text = format!("IS-IS description of {}, level {l}: reaches {}", self.devices[o].name, list(&own));
                        self.utter(d, i, group(l), "isis", text, b.clone());
                        have.extend(fresh.iter().map(|x| x.0));
                        todo.splice(0..0, fresh);
                    }
                }
            }
        }
        self.chapter(first, "Comparing what both have");
        let mut done: Vec<(usize, usize)> = vec![];
        for &(d, i) in &who {
            if done.contains(&(d, i)) {
                continue;
            }
            // On every cable one of them sends the list.
            done.extend(st.near.get(&(p, d)).into_iter().flatten().filter(|n| n.iface == i).map(|n| (n.dev, n.there)));
            for l in levels(d, i) {
                let all = made.get(&l).cloned().unwrap_or_default();
                let entries: Vec<u8> = all.iter().take(15).flat_map(|(n, sum)| [&1150u16.to_be_bytes()[..], n, &[0, 0, 0, 5], &sum.to_be_bytes()].concat()).collect();
                let tail = tlv(9, &entries);
                let b = [&[0x83, 33, 1, 0, if l == 1 { 24 } else { 25 }, 1, 0, 0][..], &(33 + tail.len() as u16).to_be_bytes(), &id(self, d), &[0], &[0; 8], &[255; 8], &tail].concat();
                self.utter(d, i, group(l), "isis", format!("IS-IS list, level {l}: I have {} descriptions", all.len()), b);
            }
        }
        self.release();
    }

    /// Who stands at the other end of a cable: LLDP, or CDP from Cisco.
    pub fn talk_near(&mut self, cdp: bool, only: Option<usize>) {
        let mut l: Vec<(usize, usize)> = vec![];
        for d in (0..self.devices.len()).filter(|&d| only.is_none_or(|o| o == d)) {
            let near = if cdp { self.cisco_near(d) } else { self.neighbours(d) };
            for (i, p, q) in near {
                // Both directions of this cable, if the other one listens.
                l.push((p, q));
                let back = if cdp { self.cisco_near(p) } else { self.neighbours(p) };
                if back.iter().any(|x| (x.0, x.1, x.2) == (q, d, i)) {
                    l.push((d, i));
                }
            }
        }
        l.sort();
        l.dedup();
        let Some(&(first, _)) = l.first() else { return };
        self.hold();
        self.chapter(first, "Telling the other end of the cable who stands here");
        for (d, i) in l.into_iter().take(ENOUGH) {
            let dev = &self.devices[d];
            let f = &dev.ifaces[i];
            let (name, port) = (dev.hostname.clone(), f.name.clone());
            let what = format!("{} {}", dev.vendor.language(), if dev.kind == Kind::Router { "router" } else { "switch" });
            let ip = dev.ifaces.iter().flat_map(|f| &f.ips).map(|n| n.ip).next();
            let caps: u8 = if dev.kind == Kind::Router { 0x10 } else { 0x04 };
            if cdp {
                let part = |kind: u16, b: &[u8]| [&kind.to_be_bytes()[..], &(b.len() as u16 + 4).to_be_bytes(), b].concat();
                let mut b = [&[2, 180, 0, 0][..], &part(1, name.as_bytes())].concat();
                if let Some(ip) = ip {
                    b.extend(part(2, &[&[0, 0, 0, 1, 1, 1, 0xcc, 0, 4][..], &ip.octets()].concat()));
                }
                b.extend(part(3, port.as_bytes()));
                b.extend(part(4, &[0, 0, 0, if dev.kind == Kind::Router { 1 } else { 8 }]));
                b.extend(part(5, what.as_bytes()));
                let sum = checksum(&b);
                b[2..4].copy_from_slice(&sum.to_be_bytes());
                self.utter(d, i, Mac(0x0100_0ccc_cccc), "cdp", format!("CDP: I am {name}, this is my port {port}"), b);
            } else {
                let part = |kind: u16, b: &[u8]| [&(kind << 9 | b.len() as u16).to_be_bytes()[..], b].concat();
                let mut b = [part(1, &[&[4][..], &six(dev.base_mac())].concat()), part(2, &[&[5][..], port.as_bytes()].concat()), part(3, &[0, 120]), part(5, name.as_bytes()), part(6, what.as_bytes()), part(7, &[0, caps, 0, caps])].concat();
                if let Some(ip) = ip {
                    b.extend(part(8, &[&[5, 1][..], &ip.octets(), &[2, 0, 0, 0, i as u8 + 1, 0]].concat()));
                }
                b.extend([0, 0]);
                self.utter(d, i, Mac(0x0180_c200_000e), "lldp", format!("LLDP: I am {name}, this is my port {port}"), b);
            }
        }
        self.release();
    }
}
