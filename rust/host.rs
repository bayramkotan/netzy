//! The command line of a simulated computer.
use crate::ios::Reply;
use crate::model::*;
use crate::net::*;
use crate::sim::*;

pub static HOST_CMDS: &[(&str, &str)] = &[
    ("ip ADDRESS/LENGTH [GATEWAY]", "set the address, for example: ip 192.168.1.10/24 192.168.1.1"),
    ("ip dhcp", "ask a server for the address; again: a new one"),
    ("no ip", "remove the address and the gateway"),
    ("ip6 ADDRESS/LENGTH [GATEWAY]", "set an IPv6 address by hand"),
    ("ip6 auto", "make an IPv6 address from what the router says (from the start; no ip6: off)"),
    ("ping6 ADDRESS [-n COUNT]", "send echo requests over IPv6; tracert6 shows the way"),
    ("ipconfig", "show the address, gateway and MAC address"),
    ("ping ADDRESS [-n COUNT]", "send echo requests"),
    ("tracert ADDRESS", "show the routers on the way"),
    ("arp", "neighbours this host knows (arp -d forgets them)"),
    ("shutdown", "switch the network card off (no shutdown: on)"),
    ("open NAME", "fetch the page of a web server, by address or name"),
    ("service [NAME on|off]", "what a server offers"),
    ("exit", "leave this computer"),
];

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn bad(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}

pub fn help() -> String {
    HOST_CMDS.iter().map(|(a, b)| format!("  {a:<30}{b}")).collect::<Vec<_>>().join("\n")
}

pub fn host_config(d: &Device) -> Vec<String> {
    let f = &d.ifaces[0];
    let mut t = vec![];
    if f.client {
        t.push("ip dhcp".into());
    } else if let Some(n) = f.ips.first() {
        t.push(match d.gateway {
            Some(g) => format!("ip {n} {g}"),
            None => format!("ip {n}"),
        });
    }
    match (f.six.nets.first(), f.six.auto) {
        (Some(n), _) => t.push(match d.gateway6 {
            Some(g) => format!("ip6 {n} {g}"),
            None => format!("ip6 {n}"),
        }),
        (None, false) => t.push("no ip6".into()),
        _ => {}
    }
    if f.shutdown {
        t.push("shutdown".into());
    }
    t.extend(d.off.iter().map(|s| format!("service {s} off")));
    t
}

impl Lab {
    pub fn host_exec(&mut self, d: usize, line: &str) -> Reply {
        let w: Vec<String> = line.split_whitespace().map(str::to_lowercase).collect();
        let w: Vec<&str> = w.iter().map(String::as_str).collect();
        match w.as_slice() {
            [] => ok(""),
            [x, ..] if x.starts_with(['!', '#']) => ok(""),
            ["exit" | "logout" | "quit"] => Reply { closed: true, ..Default::default() },
            ["help" | "?"] => ok(help()),
            ["ipconfig" | "ifconfig"] | ["ipconfig", "/all"] | ["show", "ip"] | ["ip"] => {
                let dev = &self.devices[d];
                let f = &dev.ifaces[0];
                let n = f.ips.first();
                let or = |x: Option<String>| x.unwrap_or("not set".into());
                ok(format!(
                    "Interface   : {} ({})\nDHCP        : {}\nMAC address : {}\nAddress     : {}\nSubnet mask : {}\nGateway     : {}",
                    f.name,
                    self.status(d, 0),
                    if f.client { "on" } else { "off" },
                    f.mac,
                    or(n.map(|n| n.to_string())),
                    or(n.map(|n| n.mask().to_string())),
                    or(dev.gateway.map(|g| g.to_string()))
                ) + &self.addrs6(d, 0).iter().map(|n| format!("\nIPv6        : {n}")).collect::<String>()
                    + &self.table6(d).iter().find(|r| r.net.len == 0).and_then(|r| r.via).map(|g| format!("\nIPv6 gateway: {g}")).unwrap_or_default())
            }
            ["ip", "dhcp"] | ["ipconfig", "/renew"] | ["dhcp"] => {
                self.devices[d].ifaces[0].client = true;
                self.devices[d].ifaces[0].ips.clear();
                if !self.up(d, 0) {
                    return ok("The card is on, but there is no connection yet. The address comes with it.");
                }
                match self.ask_address(d) {
                    Ok(n) => ok(format!("Address {n}, gateway {}", self.devices[d].gateway.map(|g| g.to_string()).unwrap_or("not set".into()))),
                    // It goes on asking.
                    Err(e) => ok(format!("No address yet: {e}")),
                }
            }
            ["no", "ip"] | ["ipconfig", "/release"] => {
                let dev = &mut self.devices[d];
                dev.ifaces[0].client = false;
                dev.ifaces[0].ips.clear();
                dev.gateway = None;
                dev.arp.clear();
                ok("")
            }
            ["ip6" | "ipv6", "auto"] => {
                self.devices[d].no_six();
                self.devices[d].near6.clear();
                ok("")
            }
            ["no", "ip6" | "ipv6"] => {
                self.devices[d].no_six();
                self.devices[d].ifaces[0].six.auto = false;
                self.devices[d].near6.clear();
                ok("")
            }
            ["ip6" | "ipv6", addr, rest @ ..] => {
                use crate::six::*;
                let Some(net) = Net6::parse(addr) else { return bad("invalid", "usage: ip6 ADDRESS/LENGTH [GATEWAY], for example: ip6 2001:db8:1::10/64 2001:db8:1::1") };
                if !usable6(net.ip) || is_local(net.ip) || net.len == 0 {
                    return bad("rejected", format!("{net} cannot be the address of a computer"));
                }
                let gw = match rest {
                    [] => None,
                    [g] => match g.parse::<Ip6>() {
                        Ok(g) if (net.contains(g) || is_local(g)) && g != net.ip => Some(g),
                        Ok(g) => return bad("rejected", format!("the gateway {g} is not another device in {}", net.network())),
                        Err(_) => return bad("invalid", format!("{g} is not an IPv6 address")),
                    },
                    _ => return bad("invalid", "usage: ip6 ADDRESS/LENGTH [GATEWAY]"),
                };
                let dev = &mut self.devices[d];
                dev.no_six();
                dev.ifaces[0].six = Six { nets: vec![net], ..Default::default() };
                dev.gateway6 = gw;
                dev.near6.clear();
                ok("")
            }
            ["ping6" | "tracert6" | "traceroute6" | "ping" | "tracert" | "traceroute", to, rest @ ..] if w[0].ends_with('6') || to.parse::<crate::six::Ip6>().is_ok() => {
                let dst = to.parse().ok().or_else(|| self.find(to).ok().and_then(|e| self.first6(e)));
                let Some(dst) = dst else { return bad("invalid", format!("{to} has no IPv6 address")) };
                if w[0].starts_with("tr") {
                    return self.trace_six(d, dst);
                }
                let count = match rest {
                    [] => 4,
                    ["-n" | "-c", n] => n.parse::<u16>().ok().filter(|n| (1..=1000).contains(n)).unwrap_or(4),
                    _ => return bad("invalid", "usage: ping6 ADDRESS [-n COUNT]"),
                };
                let probes = self.ping6(d, dst, None, count, None, 80);
                let mut t = format!("Pinging {dst}:");
                for p in &probes {
                    let from = p.from.map(|f| f.to_string()).unwrap_or_default();
                    t += &match p.answer {
                        Answer::Reply => format!("\nReply from {from}: time={} ms", ms(p.us)),
                        Answer::Unreachable(_) => format!("\nReply from {from}: destination host unreachable"),
                        Answer::Exceeded => format!("\nReply from {from}: TTL expired in transit"),
                        Answer::NoRoute => "\nDestination host unreachable: no IPv6 address or no router for that network".to_string(),
                        Answer::Timeout => "\nRequest timed out".to_string(),
                    };
                }
                let good = probes.iter().filter(|p| p.answer == Answer::Reply).count();
                ok(t + &format!("\nSent {count}, received {good}, lost {} ({}%)", count as usize - good, (count as usize - good) * 100 / count as usize))
            }
            ["ip", addr, rest @ ..] => {
                // Also accepted: ip 10.0.0.2 255.255.255.0 10.0.0.1
                let (net, rest) = match (Net::parse(addr), addr.parse::<Ip>(), rest) {
                    (Some(n), _, r) => (n, r),
                    (None, Ok(ip), [m, r @ ..]) => match m.parse::<Ip>().ok().and_then(len_of) {
                        Some(l) => (Net::new(ip, l), r),
                        None => return bad("invalid", format!("{m} is not a subnet mask")),
                    },
                    _ => return bad("invalid", "usage: ip ADDRESS/LENGTH [GATEWAY], for example: ip 192.168.1.10/24 192.168.1.1"),
                };
                if !net.is_host() || net.len == 0 {
                    return bad("rejected", format!("{net} cannot be the address of a computer"));
                }
                let gw = match rest {
                    [] => None,
                    [g] | ["gateway" | "gw", g] => match g.parse::<Ip>() {
                        Ok(g) if net.contains(g) && g != net.ip => Some(g),
                        Ok(g) => return bad("rejected", format!("the gateway {g} is not another device in {}/{}", net.network(), net.len)),
                        Err(_) => return bad("invalid", format!("{g} is not an IP address")),
                    },
                    _ => return bad("invalid", "usage: ip ADDRESS/LENGTH [GATEWAY]"),
                };
                let dev = &mut self.devices[d];
                dev.ifaces[0].client = false;
                dev.ifaces[0].ips = vec![net];
                dev.gateway = gw;
                dev.arp.clear();
                ok("")
            }
            ["service" | "services"] if self.devices[d].role == "server" => ok(crate::gear::SERVICES.iter().map(|s| format!("{s:<10}{}", if self.offers(d, s) { "on" } else { "off" })).collect::<Vec<_>>().join("\n")),
            ["service", name, way @ ("on" | "off")] if self.devices[d].role == "server" => {
                let Some(s) = crate::gear::SERVICES.iter().find(|s| *s == name) else { return bad("invalid", format!("the services are {}", crate::gear::SERVICES.join(", "))) };
                if *way == "on" { self.devices[d].off.remove(s); } else { self.devices[d].off.insert(s); }
                ok("")
            }
            ["service" | "services", ..] => bad("rejected", "only a server offers services"),
            ["open" | "curl" | "browse", to] => match self.browse(d, to) {
                Ok(t) => ok(t),
                Err(e) => bad("rejected", e),
            },
            ["shutdown"] => {
                self.devices[d].ifaces[0].shutdown = true;
                ok("")
            }
            ["no", "shutdown"] => {
                self.devices[d].ifaces[0].shutdown = false;
                ok("")
            }
            ["arp", "-d"] => {
                self.devices[d].arp.clear();
                ok("")
            }
            ["arp"] | ["arp", "-a"] => {
                let rows: Vec<String> = self.devices[d].arp.iter().map(|(ip, l)| format!("{:<18}{}", ip.to_string(), l.mac)).collect();
                ok(if rows.is_empty() { "no entries".into() } else { rows.join("\n") })
            }
            ["ping", to, rest @ ..] => {
                let Some(dst) = self.named(to) else { return bad("invalid", format!("{to} is neither an IP address nor a device here")) };
                let count = match rest {
                    [] => 4,
                    ["-n" | "-c", n] => match n.parse::<u16>() {
                        Ok(n) if (1..=1000).contains(&n) => n,
                        _ => return bad("invalid", "the count is between 1 and 1000"),
                    },
                    _ => return bad("invalid", "usage: ping ADDRESS [-n COUNT]"),
                };
                let probes = self.ping(d, ProbeSpec { size: 84, ..ProbeSpec::to(dst) }, count);
                let mut t = format!("Pinging {dst}:");
                for p in &probes {
                    let from = p.from.map(|f| f.to_string()).unwrap_or_default();
                    t += &match p.answer {
                        Answer::Reply => format!("\nReply from {from}: time={} ms ttl={}", ms(p.us), p.ttl),
                        Answer::Unreachable(_) => format!("\nReply from {from}: destination host unreachable"),
                        Answer::Exceeded => format!("\nReply from {from}: TTL expired in transit"),
                        Answer::NoRoute => "\nDestination host unreachable: no address or no gateway for that network".to_string(),
                        Answer::Timeout => "\nRequest timed out".to_string(),
                    };
                }
                let good = probes.iter().filter(|p| p.answer == Answer::Reply).count();
                t += &format!("\nSent {count}, received {good}, lost {} ({}%)", count as usize - good, (count as usize - good) * 100 / count as usize);
                if self.sim.storm {
                    t += "\nThe switches form a loop and spanning tree is off. Switch it on in the switches.";
                }
                ok(t)
            }
            ["tracert" | "traceroute" | "trace", to] => {
                let Some(dst) = self.named(to) else { return bad("invalid", format!("{to} is neither an IP address nor a device here")) };
                let hops = self.traceroute(d, ProbeSpec { size: 84, ..ProbeSpec::to(dst) }, 3, 30);
                let mut t = format!("Route to {dst}, at most 30 hops:");
                for (n, h) in hops.iter().enumerate() {
                    let times: Vec<String> = h.iter().map(|p| p.from.map(|_| format!("{} ms", ms(p.us))).unwrap_or("*".into())).collect();
                    let who = h.iter().find_map(|p| p.from).map(|f| f.to_string()).unwrap_or("no answer".into());
                    let why = if h.iter().any(|p| p.answer == Answer::Unreachable(1)) { " reports: unreachable" } else { "" };
                    t += &format!("\n{:>3}  {:<30}{who}{why}", n + 1, times.join("  "));
                }
                ok(t)
            }
            _ => bad("invalid", format!("unknown command: {} (help lists the commands)", line.trim())),
        }
    }
}

pub fn ms(us: u64) -> String {
    let s = format!("{:.2}", us as f64 / 1000.0);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}
