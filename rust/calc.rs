//! What an address says: its network, the first and last of it, how many fit, and what smaller networks it makes.
use crate::net::{len_of, mask_of, Ip};
use crate::six::Ip6;
use serde_json::{json, Value};

/// More than these are counted and not listed.
const SHOWN: u128 = 256;

fn kind4(ip: Ip) -> &'static str {
    let o = ip.octets();
    match o {
        [127, ..] => "loopback",
        [10, ..] | [192, 168, ..] => "private",
        [172, b, ..] if (16..32).contains(&b) => "private",
        [169, 254, ..] => "link-local",
        [100, b, ..] if (64..128).contains(&b) => "provider NAT",
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => "documentation",
        [a, ..] if (224..240).contains(&a) => "multicast",
        [0, ..] | [240..=255, ..] => "reserved",
        _ => "public",
    }
}

fn kind6(ip: Ip6) -> &'static str {
    let s = ip.segments();
    match s[0] {
        _ if ip.is_loopback() => "loopback",
        _ if ip.is_unspecified() => "reserved",
        0x2001 if s[1] == 0xdb8 => "documentation",
        x if x & 0xff00 == 0xff00 => "multicast",
        x if x & 0xffc0 == 0xfe80 => "link-local",
        x if x & 0xfe00 == 0xfc00 => "private",
        x if x & 0xe000 == 0x2000 => "public",
        _ => "reserved",
    }
}

/// Large numbers in groups of three.
fn many(n: u128) -> String {
    let s = n.to_string();
    s.chars().enumerate().flat_map(|(i, c)| (i > 0 && (s.len() - i) % 3 == 0).then_some(' ').into_iter().chain([c])).collect()
}

/// `192.168.1.10/24`, `192.168.1.10 255.255.255.0`, `2001:db8::1/64`; without a length /24 and /64.
/// `split`: the length of the smaller networks.
pub fn calc(text: &str, split: Option<u8>) -> Result<Value, String> {
    let t = text.trim().replace('/', " ");
    let mut w = t.split_whitespace();
    let (Some(a), l, None) = (w.next(), w.next(), w.next()) else { return Err("write an address, for example 192.168.1.10/24 or 2001:db8::1/64".into()) };
    let bad = |x: &str| format!("{x} is neither a length nor a mask");
    if let Ok(ip) = a.parse::<Ip>() {
        let len = match l {
            None => 24,
            Some(x) => x.parse::<u8>().ok().filter(|n| *n <= 32).or_else(|| x.parse::<Ip>().ok().and_then(|m| len_of(m).or_else(|| len_of(Ip::from(!u32::from(m)))))).ok_or_else(|| bad(x))?,
        };
        let m = u32::from(mask_of(len));
        let (net, last) = (u32::from(ip) & m, u32::from(ip) | !m);
        let all = 1u128 << (32 - len);
        let (from, to, n) = if len >= 31 { (net, last, all) } else { (net + 1, last - 1, all - 2) };
        let o = ip.octets();
        let parts = smaller(len, split, 32)?;
        return Ok(json!({
            "version": 4, "address": ip.to_string(), "length": len, "kind": kind4(ip), "network": format!("{}/{len}", Ip::from(net)), "mask": Ip::from(m).to_string(), "wildcard": Ip::from(!m).to_string(),
            "first": Ip::from(from).to_string(), "last": Ip::from(to).to_string(), "broadcast": if len >= 31 { Value::Null } else { json!(Ip::from(last).to_string()) }, "hosts": many(n),
            "bits": o.iter().map(|b| format!("{b:08b}")).collect::<Vec<_>>().join("."), "reverse": format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]),
            "parts": parts.map(|s| json!({"length": s, "count": many(1 << (s - len)), "list": (0..(1u128 << (s - len)).min(SHOWN)).map(|k| format!("{}/{s}", Ip::from(net + ((k as u64) << (32 - s)) as u32))).collect::<Vec<_>>()})),
        }));
    }
    let Ok(ip) = a.parse::<Ip6>() else { return Err(format!("{a} is not an address")) };
    let len = match l {
        None => 64,
        Some(x) => x.parse::<u8>().ok().filter(|n| *n <= 128).ok_or_else(|| format!("{x} is not a length"))?,
    };
    let m = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    let (net, last) = (u128::from(ip) & m, u128::from(ip) | !m);
    let full = ip.segments().iter().map(|s| format!("{s:04x}")).collect::<Vec<_>>().join(":");
    let parts = smaller(len, split, 128)?;
    Ok(json!({
        "version": 6, "address": ip.to_string(), "full": full, "length": len, "kind": kind6(ip), "network": format!("{}/{len}", Ip6::from(net)), "first": Ip6::from(net).to_string(), "last": Ip6::from(last).to_string(),
        "hosts": if len == 0 { "2^128".into() } else if len < 90 { format!("2^{}", 128 - len) } else { many(1 << (128 - len)) },
        "reverse": format!("{}.ip6.arpa", full.replace(':', "").chars().rev().map(String::from).collect::<Vec<_>>().join(".")),
        "parts": parts.map(|s| {
            let n = s - len;
            json!({"length": s, "count": if n > 38 { format!("2^{n}") } else { many(1 << n) }, "list": (0..if n > 8 { SHOWN } else { 1 << n }).map(|k| format!("{}/{s}", Ip6::from(net + if s == 128 { k } else { k << (128 - s) }))).collect::<Vec<_>>()})
        }),
    }))
}

fn smaller(len: u8, split: Option<u8>, most: u8) -> Result<Option<u8>, String> {
    match split {
        Some(s) if s <= len || s > most => Err(format!("a /{len} is split into something from /{} to /{most}", (len + 1).min(most))),
        s => Ok(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_say_what_they_are() {
        let x = calc("192.168.5.77/27", Some(29)).unwrap();
        assert_eq!((x["network"].as_str(), x["first"].as_str(), x["last"].as_str(), x["broadcast"].as_str()), (Some("192.168.5.64/27"), Some("192.168.5.65"), Some("192.168.5.94"), Some("192.168.5.95")));
        assert_eq!((x["mask"].as_str(), x["wildcard"].as_str(), x["hosts"].as_str(), x["kind"].as_str()), (Some("255.255.255.224"), Some("0.0.0.31"), Some("30"), Some("private")));
        assert_eq!(x["parts"]["list"], json!(["192.168.5.64/29", "192.168.5.72/29", "192.168.5.80/29", "192.168.5.88/29"]));
        assert_eq!(calc("10.1.2.3 255.255.0.0", None).unwrap()["network"], "10.1.0.0/16");
        assert_eq!(calc("10.1.2.3 0.0.0.255", None).unwrap()["length"], 24);
        for (t, n, k) in [("0.0.0.0/0", "4 294 967 294", "reserved"), ("10.0.0.0/31", "2", "private"), ("8.8.8.8/32", "1", "public")] {
            let x = calc(t, None).unwrap();
            assert_eq!((x["hosts"].as_str(), x["kind"].as_str()), (Some(n), Some(k)), "{t}");
        }
        assert_eq!(calc("0.0.0.0/0", Some(32)).unwrap()["parts"]["list"].as_array().unwrap().len(), 256);
        assert_eq!(calc("255.0.0.0/8", Some(16)).unwrap()["parts"]["list"][255], "255.255.0.0/16");
        let x = calc("2001:db8:1::abcd/48", Some(64)).unwrap();
        assert_eq!((x["first"].as_str(), x["last"].as_str(), x["hosts"].as_str()), (Some("2001:db8:1::"), Some("2001:db8:1:ffff:ffff:ffff:ffff:ffff"), Some("2^80")));
        assert_eq!((x["parts"]["count"].as_str(), x["parts"]["list"][1].as_str()), (Some("65 536"), Some("2001:db8:1:1::/64")));
        assert_eq!(x["full"], "2001:0db8:0001:0000:0000:0000:0000:abcd");
        for t in ["::/0", "::1/128", "fe80::1", "ff02::5/16"] {
            calc(t, None).unwrap();
        }
        calc("::/0", Some(128)).unwrap();
        for t in ["", "1.2.3", "1.2.3.4/33", "::1/129", "1.2.3.4 255.0.255.0", "a b c"] {
            assert!(calc(t, None).is_err(), "{t}");
        }
        assert!(calc("10.0.0.0/24", Some(24)).is_err());
    }
}
