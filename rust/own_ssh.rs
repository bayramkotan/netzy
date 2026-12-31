//! SSH of our own, for phones: they bring no ssh program along. Reaches a device directly, or over a computer in between.
use crate::console::Wire;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse as Kbd};
use russh::keys::known_hosts::{check_known_hosts_path, learn_known_hosts_path};
use russh::keys::{Algorithm, PublicKeyOrCertificate};
use russh::{cipher, kex, mac, ChannelMsg, ChannelOpenFailure, MethodKind, Preferred};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

/// Somebody who is asked for name and password on the way: the computer in between, then the device.
pub struct Stop {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub password: String,
}

impl Stop {
    pub fn read(to: &str, password: &str) -> Result<Stop, String> {
        let (who, port) = crate::ssh::target(to).ok_or(format!("{to} is not written like admin@10.0.0.1"))?;
        let (user, host) = who.split_once('@').unwrap();
        Ok(Stop { user: user.into(), host: host.into(), port: port.parse().unwrap_or(22), password: password.into() })
    }
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

struct Guard {
    name: String,
    port: u16,
    known: PathBuf,
    /// The key is another one than last time.
    changed: Arc<Mutex<bool>>,
}
impl client::Handler for Guard {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        let key = key.public_key();
        // Any other key under this name is a change, whatever its kind: otherwise a second kind would slip through.
        let all = russh::keys::known_hosts::known_host_keys_path(&self.name, self.port, &self.known).unwrap_or_default();
        if all.is_empty() {
            return Ok(learn_known_hosts_path(&self.name, self.port, &key, &self.known).is_ok());
        }
        let same = check_known_hosts_path(&self.name, self.port, &key, &self.known).unwrap_or(false);
        *self.changed.lock().unwrap() = !same;
        Ok(same)
    }
}

/// Takes the remembered key of a device away; the next connection remembers the new one.
pub fn forget(known: &Path, name: &str, port: u16) -> Result<(), String> {
    let head = if port == 22 { format!("{name} ") } else { format!("[{name}]:{port} ") };
    let text = std::fs::read_to_string(known).unwrap_or_default();
    let left: String = text.lines().filter(|l| !l.is_empty() && !l.starts_with(&head)).map(|l| format!("{l}\n")).collect();
    std::fs::write(known, left).map_err(|e| e.to_string())
}

fn offers(old: bool) -> Preferred {
    let p = Preferred::DEFAULT;
    let mut kexes: Vec<kex::Name> = p.kex.to_vec();
    let at = kexes.iter().position(|k| *k == kex::DH_GEX_SHA256).unwrap_or(0);
    kexes.splice(at..at, [kex::ECDH_SHA2_NISTP256, kex::ECDH_SHA2_NISTP384, kex::ECDH_SHA2_NISTP521]);
    let mut keys: Vec<Algorithm> = p.key.iter().filter(|k| old || **k != Algorithm::Rsa { hash: None }).cloned().collect();
    let (mut ciphers, mut macs) = (p.cipher.to_vec(), p.mac.to_vec());
    if old {
        let at = kexes.iter().position(|k| *k == kex::DH_G14_SHA256).map(|i| i + 1).unwrap_or(kexes.len());
        kexes.splice(at..at, [kex::DH_G14_SHA1, kex::DH_GEX_SHA1]);
        ciphers.extend([cipher::AES_256_CBC, cipher::AES_128_CBC]);
        macs.push(mac::HMAC_SHA1);
    }
    keys.dedup();
    Preferred { kex: kexes.into(), key: keys.into(), cipher: ciphers.into(), mac: macs.into(), ..p }
}

fn say(e: russh::Error, stop: &Stop, between: bool, changed: &Mutex<bool>) -> String {
    if *changed.lock().unwrap() {
        return format!("{} shows another key than last time. Either it was replaced, or somebody sits in between", stop.host);
    }
    match e {
        russh::Error::NoCommonAlgo { kind, .. } => format!("{}: no common {kind:?}. An old device; try --old", stop.host),
        russh::Error::ConnectionTimeout | russh::Error::KeepaliveTimeout | russh::Error::InactivityTimeout => "no answer from that address".into(),
        russh::Error::ChannelOpenFailure(ChannelOpenFailure::AdministrativelyProhibited) => format!("{} passes no connections on (AllowTcpForwarding)", stop.host),
        russh::Error::ChannelOpenFailure(_) if between => format!("{} cannot reach the device either", stop.host),
        russh::Error::HUP | russh::Error::Disconnect => "the connection ended".into(),
        e => format!("the connection ended: {e}"),
    }
}

async fn enter(s: &mut client::Handle<Guard>, stop: &Stop) -> Result<bool, russh::Error> {
    // Which ways there are is asked first, so that a password is given only once.
    let ways = match s.authenticate_none(&stop.user).await? {
        AuthResult::Success => return Ok(true),
        AuthResult::Failure { remaining_methods, .. } => remaining_methods,
    };
    if stop.password.is_empty() {
        return Ok(false);
    }
    if ways.contains(&MethodKind::Password) {
        return Ok(s.authenticate_password(&stop.user, &stop.password).await?.success());
    }
    if !ways.contains(&MethodKind::KeyboardInteractive) {
        return Ok(false);
    }
    let mut r = s.authenticate_keyboard_interactive_start(&stop.user, None::<String>).await?;
    let mut given = false;
    for _ in 0..4 {
        match r {
            Kbd::Success => return Ok(true),
            Kbd::Failure { .. } => return Ok(false),
            Kbd::InfoRequest { prompts, .. } => {
                if given && !prompts.is_empty() {
                    return Ok(false); // a second question: not one this program can answer
                }
                given |= !prompts.is_empty();
                r = s.authenticate_keyboard_interactive_respond(prompts.iter().map(|p| if p.echo { String::new() } else { stop.password.clone() }).collect()).await?;
            }
        }
    }
    Ok(false)
}

type Hear = std::sync::mpsc::Sender<Result<Vec<u8>, String>>;

/// From stop to stop until the last one, and then its terminal.
pub async fn run(first: Box<dyn Stream>, stops: Vec<Stop>, old: bool, known: PathBuf, mut say_to: UnboundedReceiver<Vec<u8>>, hear: Hear) -> Result<(), String> {
    let mut stream = first;
    let mut open = vec![]; // every connection carries the next one
    let last = stops.len() - 1;
    for (n, stop) in stops.iter().enumerate() {
        let between = n < last;
        let changed = Arc::new(Mutex::new(false));
        let why = |e| say(e, stop, between, &changed);
        let via = n.checked_sub(1).map(|i| stops[i].host.as_str());
        let mut config = client::Config::default();
        config.preferred = offers(old && !between);
        config.keepalive_interval = Some(Duration::from_secs(20));
        config.nodelay = true;
        let guard = Guard { name: crate::ssh::alias(&stop.host, via), port: stop.port, known: known.clone(), changed: changed.clone() };
        let wait = Duration::from_secs(20);
        let mut s = tokio::time::timeout(wait, client::connect_stream(Arc::new(config), stream, guard)).await.map_err(|_| "no answer from that address")?.map_err(why)?;
        if !tokio::time::timeout(wait, enter(&mut s, stop)).await.map_err(|_| "no answer from that address")?.map_err(why)? {
            return Err(if stop.password.is_empty() {
                format!("{} wants a password; keys are not used here", stop.host)
            } else if between {
                format!("{}, the computer in between, did not accept this name and password", stop.host)
            } else {
                "the device did not accept this name and password".into()
            });
        }
        if between {
            let next = &stops[n + 1];
            let c = tokio::time::timeout(wait, s.channel_open_direct_tcpip(&next.host, next.port as u32, "127.0.0.1", 0)).await.map_err(|_| format!("{} cannot reach the device either", stop.host))?.map_err(why)?;
            stream = Box::new(c.into_stream());
            open.push(s);
            continue;
        }
        let mut c = s.channel_open_session().await.map_err(why)?;
        c.request_pty(false, "vt100", 0, 0, 0, 0, &[]).await.map_err(why)?;
        c.request_shell(false).await.map_err(why)?;
        loop {
            tokio::select! {
                m = c.wait() => match m {
                    Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => if hear.send(Ok(data.to_vec())).is_err() { break },
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Err("the connection ended".into()),
                    _ => {}
                },
                b = say_to.recv() => match b {
                    Some(b) => c.data_bytes(b).await.map_err(why)?,
                    None => break,
                },
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), s.disconnect(russh::Disconnect::ByApplication, "", "en")).await;
        return Ok(());
    }
    Ok(())
}

pub struct Own {
    say: UnboundedSender<Vec<u8>>,
    hear: Receiver<Result<Vec<u8>, String>>,
}

impl Own {
    /// `first`: how the first stop is reached. Everything happens in a thread; what goes wrong comes with the next [Wire::take].
    pub fn start<F>(stops: Vec<Stop>, old: bool, known: PathBuf, first: F) -> Own
    where
        F: std::future::Future<Output = Result<Box<dyn Stream>, String>> + Send + 'static,
    {
        let (say, said) = unbounded_channel();
        let (tell, hear) = channel();
        std::thread::spawn(move || {
            let r = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string()).and_then(|rt| {
                let tell = tell.clone();
                rt.block_on(async move { run(first.await?, stops, old, known, said, tell).await })
            });
            if let Err(e) = r {
                let _ = tell.send(Err(e));
            }
        });
        Own { say, hear }
    }

    pub fn open(stops: Vec<Stop>, old: bool, known: PathBuf) -> Own {
        let (host, port) = (stops[0].host.clone(), stops[0].port);
        Own::start(stops, old, known, async move {
            let c = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect((host.as_str(), port))).await;
            let c = c.map_err(|_| "no answer from that address")?.map_err(|e| match e.kind() {
                std::io::ErrorKind::ConnectionRefused => "nothing listens for SSH there".to_string(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable => "no answer from that address".into(),
                _ => format!("{host}: {e}"),
            })?;
            let _ = c.set_nodelay(true);
            Ok(Box::new(c) as Box<dyn Stream>)
        })
    }
}

impl Wire for Own {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        self.say.send(b.to_vec()).map_err(|_| "the connection is closed".into())
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        match self.hear.recv_timeout(Duration::from_millis(20)) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => Ok(vec![]),
            Err(RecvTimeoutError::Disconnected) => Err("the connection ended".into()),
        }
    }
}
