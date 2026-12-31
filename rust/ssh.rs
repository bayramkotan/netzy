//! A device over the network instead of the console cable, through the ssh program every system brings along.
use crate::console::Wire;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub struct Ssh {
    child: Child,
    /// False: what ssh itself says.
    hear: Receiver<(bool, Vec<u8>)>,
    /// What came before anybody asked for it.
    early: Vec<u8>,
    greeted: bool,
    /// The last words, for the reason when it ends.
    last: Vec<u8>,
    helper: Option<PathBuf>,
    /// The computer in between, and the name the device's key is remembered by.
    via: Option<String>,
    alias: String,
}

/// `admin@10.0.0.1` or `admin@10.0.0.1:2222`: the target and the port.
pub fn target(s: &str) -> Option<(String, String)> {
    let (user, rest) = s.split_once('@')?;
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p),
        _ => (rest, "22"),
    };
    let fine = |t: &str, more: &str| !t.is_empty() && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || more.contains(c));
    (fine(user, "._+-") && fine(host, ".:-") && port.parse::<u16>().is_ok_and(|p| p > 0)).then(|| (format!("{user}@{host}"), port.into()))
}

/// A computer that is reached first, and from there the device: `user@computer` and its password (none: a key).
pub type Via<'a> = Option<(&'a str, Option<&'a str>)>;

/// The name a key is remembered by: behind another computer 192.168.1.1 is somebody else than here.
pub fn alias(host: &str, via: Option<&str>) -> String {
    via.map(|v| format!("{host}_behind_{v}")).unwrap_or(host.into())
}

/// ssh asks a program for the password. This one only repeats what ssh itself was started with, so that the
/// password never stands in a file or in the list of running programs. With two passwords the computer in between
/// is asked first: the first answer is for it, and an empty folder beside the program remembers that it was given.
fn helper() -> Result<PathBuf, String> {
    let name = format!("netzy-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let (ext, text) = if cfg!(windows) { ("cmd", "@echo off\r\nif not defined NETZY_FIRST goto last\r\nmkdir \"%~f0.1\" 2>nul || goto last\r\npowershell -NoProfile -Command \"[Console]::Out.WriteLine($env:NETZY_FIRST)\"\r\nexit /b 0\r\n:last\r\npowershell -NoProfile -Command \"[Console]::Out.WriteLine($env:NETZY_SECRET)\"\r\n") } else { ("sh", "#!/bin/sh\nif [ -n \"$NETZY_FIRST\" ] && mkdir \"$0.1\" 2>/dev/null; then printf '%s\\n' \"$NETZY_FIRST\"; else printf '%s\\n' \"$NETZY_SECRET\"; fi\n") };
    let path = std::env::temp_dir().join(format!("{name}.{ext}"));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o700);
    o.open(&path).and_then(|mut f| f.write_all(text.as_bytes())).map_err(|e| e.to_string())?;
    Ok(path)
}

impl Ssh {
    /// Without a password ssh asks for it itself, in the terminal, or uses a key. `old`: also the ciphers of old devices.
    /// `alone`: nobody sits at a terminal and could be asked.
    pub fn open(to: &str, password: Option<&str>, old: bool, alone: bool, via: Via) -> Result<Ssh, String> {
        let (who, port) = target(to).ok_or(format!("{to} is not written like admin@10.0.0.1"))?;
        let mut c = Command::new("ssh");
        c.args(["-tt", "-e", "none", "-p", &port, "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1", "-o", "ServerAliveInterval=20"]);
        if old {
            c.args(["-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1", "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "Ciphers=+aes256-cbc,aes128-cbc", "-o", "MACs=+hmac-sha1"]);
        }
        c.env("TERM", "vt100");
        let password = password.filter(|p| !p.is_empty());
        let host = who.split_once('@').map(|x| x.1).unwrap_or("").to_string();
        let mut name = host.clone();
        let mut first = None;
        if let Some((pc, secret)) = via {
            let (pc, pc_port) = target(pc).ok_or(format!("{pc} is not written like admin@10.0.0.1"))?;
            let pc_host = pc.split_once('@').map(|x| x.1).unwrap_or("");
            name = alias(&host, Some(pc_host));
            first = secret.filter(|p| !p.is_empty()).map(String::from);
            // Whoever has no password is not asked for one: the answers would get mixed up.
            let how = if first.is_some() { "-o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive" } else if alone || password.is_some() { "-o BatchMode=yes" } else { "" };
            // Every part has passed `target`: letters, digits and a few signs no shell cares about.
            let aim = match (host.contains(':'), cfg!(windows)) {
                (false, _) => format!("{host}:{port}"),
                (_, true) => format!("[{host}]:{port}"),
                _ => format!("'[{host}]:{port}'"),
            };
            c.arg("-o").arg(format!("ProxyCommand=ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o NumberOfPasswordPrompts=1 -o ServerAliveInterval=20 {how} -p {pc_port} -W {aim} {pc}"));
            c.arg("-o").arg(format!("HostKeyAlias={name}"));
        }
        if password.is_none() && (alone || first.is_some()) {
            c.args(["-o", "BatchMode=yes"]);
        }
        let mut made = None;
        if password.is_some() || first.is_some() {
            let h = helper()?;
            match (&first, password) {
                (Some(f), Some(p)) => c.env("NETZY_FIRST", f).env("NETZY_SECRET", p),
                (one, p) => c.env("NETZY_SECRET", one.as_deref().or(p).unwrap_or("")),
            };
            c.env("SSH_ASKPASS", &h).env("SSH_ASKPASS_REQUIRE", "force");
            if std::env::var_os("DISPLAY").is_none() {
                c.env("DISPLAY", ":0");
            }
            made = Some(h);
        }
        #[cfg(windows)]
        if password.is_some() || alone {
            std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
        }
        c.arg("--").arg(&who).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = c.spawn();
        let mut child = child.map_err(|e| {
            if let Some(h) = &made {
                let _ = std::fs::remove_file(h);
            }
            if e.kind() == std::io::ErrorKind::NotFound { "the ssh program is missing on this computer (OpenSSH client)".to_string() } else { format!("ssh: {e}") }
        })?;
        let (say, hear) = channel();
        let streams: [(bool, Box<dyn Read + Send>); 2] = [(true, Box::new(child.stdout.take().unwrap())), (false, Box::new(child.stderr.take().unwrap()))];
        for (device, mut s) in streams {
            let say = say.clone();
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || say.send((device, b[..n].to_vec())).is_err() {
                        break;
                    }
                }
            });
        }
        Ok(Ssh { child, hear, early: vec![], greeted: false, last: vec![], helper: made, via: via.map(|v| v.0.split_once('@').map(|x| x.1).unwrap_or("").split(':').next().unwrap_or("").into()), alias: name })
    }

    fn done(&mut self) {
        if let Some(h) = self.helper.take() {
            let _ = std::fs::remove_file(&h);
            let mut used = h.into_os_string();
            used.push(".1");
            let _ = std::fs::remove_dir(used);
        }
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.done();
    }
}

impl Wire for Ssh {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        // Until the device has said its first word nobody is there to listen.
        let start = Instant::now();
        while !self.greeted && start.elapsed() < Duration::from_secs(20) {
            let b = self.take()?;
            self.early.extend(b);
        }
        let i = self.child.stdin.as_mut().ok_or("the connection is closed")?;
        i.write_all(b).and_then(|_| i.flush()).map_err(|_| "the connection is closed".to_string())
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        if self.greeted && !self.early.is_empty() {
            return Ok(std::mem::take(&mut self.early));
        }
        match self.hear.recv_timeout(Duration::from_millis(20)) {
            Ok((device, b)) => {
                self.last.extend(&b);
                let n = self.last.len();
                self.last.drain(..n.saturating_sub(600));
                if !device {
                    return Ok(vec![]);
                }
                if !self.greeted {
                    self.greeted = true;
                    self.done(); // the password is in
                }
                Ok(b)
            }
            Err(RecvTimeoutError::Timeout) => Ok(vec![]),
            Err(RecvTimeoutError::Disconnected) => {
                self.done();
                let t = String::from_utf8_lossy(&self.last).into_owned();
                let line = t.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
                if let Some(pc) = &self.via {
                    // What the computer in between has said stands before the last line, which only says that it is over.
                    if t.lines().any(|l| l.contains("Permission denied") && l.contains(&format!("@{pc}"))) {
                        return Err(format!("{pc}, the computer in between, did not accept this name and password"));
                    }
                    if t.contains("administratively prohibited") {
                        return Err(format!("{pc} passes no connections on (AllowTcpForwarding)"));
                    }
                    if t.contains("open failed") || t.contains("stdio forwarding failed") {
                        return Err(format!("{pc} cannot reach the device either"));
                    }
                }
                Err(match line.as_str() {
                    l if l.contains("Permission denied") => "the device did not accept this name and password".into(),
                    l if l.contains("Host key verification failed") => format!("this device shows another key than last time. Either it was replaced, or somebody sits in between. If you know why, remove the old key with: ssh-keygen -R {}", self.alias),
                    l if l.contains("no matching") => format!("{l}. An old device; try --old"),
                    l if l.contains("Connection refused") => "nothing listens for SSH there".into(),
                    l if l.contains("timed out") => "no answer from that address".into(),
                    "" => "the connection ended".into(),
                    l => format!("the connection ended: {l}"),
                })
            }
        }
    }
}
