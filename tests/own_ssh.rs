//! The SSH of our own, against a device and a computer in between that exist only in the memory of this test.
#![cfg(feature = "own-ssh")]
use netzy::console::{Ask, Talk, Wire};
use netzy::own_ssh::{Own, Stop, Stream};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::PrivateKey;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use std::path::PathBuf;
use std::sync::Arc;

/// Answers like a Cisco router; or, as the computer in between, passes connections on.
#[derive(Clone)]
struct Fake {
    pc: bool,
    asks: bool,
    line: String,
    key: u8,
}

fn serve(f: Fake) -> tokio::io::DuplexStream {
    let (a, b) = tokio::io::duplex(65536);
    let mut c = server::Config::default();
    c.keys = vec![PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&[f.key; 32])), "").unwrap()];
    c.auth_rejection_time = std::time::Duration::ZERO;
    c.methods = MethodSet::from(&[if f.asks { MethodKind::KeyboardInteractive } else { MethodKind::Password }][..]);
    tokio::spawn(async move {
        if let Ok(s) = server::run_stream(Arc::new(c), b, f).await {
            let _ = s.await;
        }
    });
    a
}

impl server::Handler for Fake {
    type Error = russh::Error;
    async fn auth_password(&mut self, user: &str, p: &str) -> Result<Auth, russh::Error> {
        Ok(if (user, p) == if self.pc { ("me", "first") } else { ("admin", "second") } { Auth::Accept } else { Auth::reject() })
    }
    async fn auth_keyboard_interactive<'a>(&'a mut self, _: &str, _: &str, r: Option<server::Response<'a>>) -> Result<Auth, russh::Error> {
        Ok(match r {
            None => Auth::Partial { name: "".into(), instructions: "".into(), prompts: vec![("Password: ".into(), false)].into() },
            Some(mut r) => if r.next().is_some_and(|x| &x[..] == b"second") { Auth::Accept } else { Auth::reject() },
        })
    }
    async fn channel_open_session(&mut self, _: Channel<Msg>, reply: ChannelOpenHandle, _: &mut Session) -> Result<(), russh::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn channel_open_direct_tcpip(&mut self, c: Channel<Msg>, host: &str, port: u32, _: &str, _: u32, reply: ChannelOpenHandle, _: &mut Session) -> Result<(), russh::Error> {
        assert_eq!((self.pc, port), (true, 22));
        if host != "10.0.0.1" {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        reply.accept().await;
        let mut to = serve(Fake { pc: false, key: 9, ..self.clone() });
        tokio::spawn(async move { tokio::io::copy_bidirectional(&mut c.into_stream(), &mut to).await });
        Ok(())
    }
    async fn shell_request(&mut self, c: ChannelId, s: &mut Session) -> Result<(), russh::Error> {
        s.data(c, b"\r\nR9#".to_vec())
    }
    async fn data(&mut self, c: ChannelId, b: &[u8], s: &mut Session) -> Result<(), russh::Error> {
        // What goes through the computer in between is not for it.
        for x in b.iter().filter(|_| !self.pc) {
            if *x != b'\r' && *x != b'\n' {
                self.line.push(*x as char);
                continue;
            }
            let l = std::mem::take(&mut self.line);
            let more = if l == "show running-config" { "Building configuration...\r\n\r\nhostname R9\r\ninterface GigabitEthernet0/0\r\n ip address 10.0.0.1 255.255.255.0\r\nend\r\n\r\n" } else { "" };
            s.data(c, format!("{l}\r\n{more}R9#").into_bytes())?;
        }
        Ok(())
    }
}

fn place(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("netzy-keys-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn read(stops: &[(&str, &str)], f: Fake, known: &PathBuf) -> Result<String, String> {
    let stops = stops.iter().map(|(a, p)| Stop::read(a, p).unwrap()).collect();
    let mut w = Own::start(stops, false, known.clone(), async move { Ok(Box::new(serve(f)) as Box<dyn Stream>) });
    let mut first = vec![];
    while first.is_empty() {
        first = w.take()?;
    }
    let mut seen = |_: &[u8]| {};
    let mut ask = |_: Ask| None;
    let mut t = Talk::new(&mut w, netzy::Vendor::Cisco, &mut seen, &mut ask);
    t.enter()?;
    t.backup()
}

const DEVICE: Fake = Fake { pc: false, asks: false, line: String::new(), key: 1 };
const PC: Fake = Fake { pc: true, asks: false, line: String::new(), key: 2 };

#[test]
fn straight_to_the_device() {
    let k = place("a");
    for asks in [false, true] {
        let c = read(&[("admin@10.0.0.1", "second")], Fake { asks, ..DEVICE }, &k).unwrap();
        assert!(c.contains("hostname R9") && c.contains(" ip address 10.0.0.1"), "{c}");
        assert_eq!(read(&[("admin@10.0.0.1", "no")], Fake { asks, ..DEVICE }, &k).unwrap_err(), "the device did not accept this name and password");
    }
    assert!(read(&[("admin@10.0.0.1", "")], DEVICE, &k).unwrap_err().contains("wants a password"));
    // Another key under the same name is not accepted, until somebody agrees to it.
    let new = Fake { key: 5, ..DEVICE };
    assert!(read(&[("admin@10.0.0.1", "second")], new.clone(), &k).unwrap_err().contains("another key than last time"));
    netzy::own_ssh::forget(&k, "10.0.0.1", 22).unwrap();
    read(&[("admin@10.0.0.1", "second")], new, &k).unwrap();
    std::fs::remove_file(k).unwrap();
}

#[test]
fn over_a_computer_in_between() {
    let k = place("b");
    let c = read(&[("me@pc", "first"), ("admin@10.0.0.1", "second")], PC, &k).unwrap();
    assert!(c.contains("hostname R9"), "{c}");
    let t = std::fs::read_to_string(&k).unwrap();
    assert!(t.contains("pc ") && t.contains("10.0.0.1_behind_pc "), "{t}");
    assert_eq!(read(&[("me@pc", "x"), ("admin@10.0.0.1", "second")], PC, &k).unwrap_err(), "pc, the computer in between, did not accept this name and password");
    assert_eq!(read(&[("me@pc", "first"), ("admin@10.0.0.1", "x")], PC, &k).unwrap_err(), "the device did not accept this name and password");
    assert_eq!(read(&[("me@pc", "first"), ("admin@10.0.0.7", "second")], PC, &k).unwrap_err(), "pc cannot reach the device either");
    std::fs::remove_file(k).unwrap();
}
