//! One serial port in the hands of a program with windows: the port lives in a thread, the program asks from time to time.
use crate::console::{self, Ask, Talk, Wire};
use crate::model::Vendor;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
pub struct Serial(crate::tty::Tty);
#[cfg(windows)]
pub struct Serial(Box<dyn serialport::SerialPort>);

impl Serial {
    pub fn open(name: &str, baud: u32) -> Result<Serial, String> {
        #[cfg(unix)]
        let p = crate::tty::Tty::open(name, baud);
        #[cfg(windows)]
        let p = serialport::new(name, baud).timeout(Duration::from_millis(20)).open();
        p.map(Serial).map_err(|e| {
            let t = e.to_string();
            let low = t.to_lowercase();
            if low.contains("permission") && cfg!(target_os = "linux") {
                let group = if std::path::Path::new("/etc/arch-release").exists() { "uucp" } else { "dialout" };
                format!("{name}: no permission. Once: sudo usermod -aG {group} $USER, then log out and in again")
            } else if low.contains("access is denied") || low.contains("busy") {
                format!("{name}: another program uses this port")
            } else {
                format!("{name}: {t}")
            }
        })
    }
}

impl Wire for Serial {
    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        // In small pieces: the memory for typed characters is small in old devices, and there is no flow control.
        for part in bytes.chunks(16) {
            #[cfg(unix)]
            let r = self.0.write(part);
            #[cfg(windows)]
            let r = std::io::Write::write_all(&mut self.0, part);
            r.map_err(|e| format!("the cable is gone: {e}"))?;
            std::thread::sleep(Duration::from_millis(8));
        }
        Ok(())
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        let mut b = [0u8; 4096];
        #[cfg(unix)]
        let r = self.0.read(&mut b);
        #[cfg(windows)]
        let r = std::io::Read::read(&mut self.0, &mut b);
        match r {
            Ok(n) => Ok(b[..n].to_vec()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => Ok(vec![]),
            Err(e) => Err(format!("the cable is gone: {e}")),
        }
    }
}

/// The serial ports of this computer, USB ones first, with what the adapter says about itself.
pub fn list() -> Result<Vec<Value>, String> {
    #[cfg(unix)]
    let mut all = crate::tty::list();
    #[cfg(windows)]
    let mut all: Vec<(String, bool, String)> = serialport::available_ports()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|p| match p.port_type {
            serialport::SerialPortType::UsbPort(u) => (p.port_name, true, u.product.unwrap_or_default()),
            serialport::SerialPortType::BluetoothPort => (p.port_name, false, "Bluetooth".into()),
            _ => (p.port_name, false, String::new()),
        })
        .collect();
    all.sort_by_key(|p| !p.1);
    Ok(all.into_iter().map(|(port, usb, about)| json!({"port": port, "usb": usb, "about": about})).collect())
}

#[derive(Default)]
struct Shared {
    raw: Vec<u8>,
    rev: u64,
    busy: bool,
    result: Option<Value>,
    lost: Option<String>,
}

enum Say {
    Type(Vec<u8>),
    Job(Value),
}

struct Desk {
    say: Sender<Say>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
}

struct Watched {
    wire: Box<dyn Wire>,
    stop: Arc<AtomicBool>,
}
impl Wire for Watched {
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        self.wire.send(b)
    }
    fn take(&mut self) -> Result<Vec<u8>, String> {
        if self.stop.load(Ordering::Relaxed) { Err("stopped".into()) } else { self.wire.take() }
    }
}

static SEARCH: Mutex<Option<Arc<crate::scout::Search>>> = Mutex::new(None);
static DESK: Mutex<Option<Desk>> = Mutex::new(None);

fn add(s: &Mutex<Shared>, b: &[u8]) {
    let mut s = s.lock().unwrap();
    s.raw.extend_from_slice(b);
    s.rev += 1;
    let n = s.raw.len();
    if n > 200_000 {
        s.raw.drain(..n - 100_000);
    }
}

fn work(mut w: Watched, say: Receiver<Say>, shared: Arc<Mutex<Shared>>) {
    loop {
        match w.take() {
            Ok(b) if !b.is_empty() => add(&shared, &b),
            Ok(_) => {}
            Err(e) => {
                shared.lock().unwrap().lost = Some(e);
                return;
            }
        }
        match say.try_recv() {
            Ok(Say::Type(b)) => {
                if let Err(e) = w.send(&b) {
                    shared.lock().unwrap().lost = Some(e);
                    return;
                }
            }
            Ok(Say::Job(q)) => {
                let s = shared.clone();
                let r = job(&mut w, &q, &mut |b| add(&s, b));
                let mut s = shared.lock().unwrap();
                s.busy = false;
                s.rev += 1;
                s.result = Some(match r {
                    Ok(v) => json!({"ok": true, "result": v}),
                    Err(e) => json!({"ok": false, "error": e}),
                });
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
            Err(_) => std::thread::sleep(Duration::from_millis(4)),
        }
    }
}

fn job(w: &mut dyn Wire, q: &Value, seen: &mut dyn FnMut(&[u8])) -> Result<Value, String> {
    let to = Vendor::read(q["vendor"].as_str().unwrap_or(""))?;
    // Every word is given once: a wrong password must not be tried until the account is locked.
    let mut left = [q["user"].as_str(), q["password"].as_str(), q["enable"].as_str().or(q["password"].as_str())].map(|x| x.map(String::from));
    let mut ask = |a: Ask| left[a as usize].take().filter(|x| !x.is_empty() || a != Ask::User);
    let mut t = Talk::new(w, to, seen, &mut ask);
    t.enter()?;
    match q["do"].as_str() {
        Some("backup") => {
            let c = t.backup()?;
            Ok(json!({"do": "backup", "prompt": t.prompt(), "ports": console::ports(to, &c), "config": c}))
        }
        Some("load") => {
            let before = t.backup()?;
            let r = t.load(q["text"].as_str().unwrap_or(""))?;
            let after = t.backup()?;
            let (gone, new) = console::compare(&before, &after);
            let refused: Vec<Value> = r.refused.iter().map(|(c, e)| json!({"command": c, "answer": e})).collect();
            Ok(json!({"do": "load", "sent": r.sent, "refused": refused, "dropped": r.dropped, "back_in": r.back_in, "before": before, "after": after, "gone": gone, "new": new}))
        }
        Some("keep") => t.keep().map(|_| json!({"do": "keep"})),
        _ => Err("unknown job".into()),
    }
}

/// `via` is a computer in between, with `via_password`. `known` is where a phone keeps the keys of the devices:
/// it has no ssh program, and the SSH of our own is taken.
fn over_ssh(port: &str, q: &Value) -> Result<Box<dyn Wire>, String> {
    let via = q["via"].as_str().filter(|v| !v.is_empty());
    #[cfg(feature = "own-ssh")]
    if let Some(known) = q["known"].as_str() {
        use crate::own_ssh::{Own, Stop};
        let mut stops = vec![];
        if let Some(v) = via {
            stops.push(Stop::read(v, q["via_password"].as_str().unwrap_or(""))?);
        }
        stops.push(Stop::read(port, q["password"].as_str().unwrap_or(""))?);
        // Only the one whose new key somebody has agreed to.
        if let Some(who) = q["renew"].as_str() {
            for (n, s) in stops.iter().enumerate().filter(|x| x.1.host == who) {
                crate::own_ssh::forget(known.as_ref(), &crate::ssh::alias(&s.host, n.checked_sub(1).map(|i| stops[i].host.as_str())), s.port)?;
            }
        }
        return Ok(Box::new(Own::open(stops, q["old"] == true, known.into())));
    }
    Ok(Box::new(crate::ssh::Ssh::open(port, q["password"].as_str(), q["old"] == true, true, via.map(|v| (v, q["via_password"].as_str())))?))
}

/// `{"op": "ports" | "open" | "type" | "job" | "poll" | "stop" | "close"}`
pub fn ask(q: &str) -> String {
    let q: Value = serde_json::from_str(q).unwrap_or_default();
    let r = answer(&q);
    match r {
        Ok(v) => json!({"ok": true, "result": v}),
        Err(e) => json!({"ok": false, "error": e}),
    }
    .to_string()
}

fn answer(q: &Value) -> Result<Value, String> {
    let mut desk = DESK.lock().unwrap_or_else(|e| e.into_inner());
    let op = q["op"].as_str().unwrap_or("");
    match op {
        "ports" => return list().map(Value::from),
        "discover" => {
            let mut s = SEARCH.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = s.take() {
                old.stop.store(true, Ordering::Relaxed);
            }
            let word = q["community"].as_str().filter(|w| !w.is_empty()).unwrap_or("public");
            let (new, area) = crate::scout::Search::start(q["area"].as_str().filter(|a| !a.is_empty()), word, 161)?;
            *s = Some(new);
            return Ok(json!({"area": area}));
        }
        "found" => return SEARCH.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.state()).ok_or("nobody is looking".into()),
        "enough" => {
            if let Some(s) = SEARCH.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                s.stop.store(true, Ordering::Relaxed);
            }
            return Ok(json!(null));
        }
        "open" => {
            if let Some(d) = desk.take() {
                d.stop.store(true, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(80)); // the port is free again
            }
            let port = q["port"].as_str().unwrap_or("");
            let wire: Box<dyn Wire> = if port.contains('@') {
                over_ssh(port, q)?
            } else {
                Box::new(Serial::open(port, q["baud"].as_u64().unwrap_or(9600) as u32)?)
            };
            let (say, hear) = channel();
            let (shared, stop) = (Arc::<Mutex<Shared>>::default(), Arc::<AtomicBool>::default());
            let (s, w) = (shared.clone(), Watched { wire, stop: stop.clone() });
            std::thread::spawn(move || work(w, hear, s));
            *desk = Some(Desk { say, shared, stop });
            return Ok(json!(null));
        }
        "close" => {
            if let Some(d) = desk.take() {
                d.stop.store(true, Ordering::Relaxed);
            }
            return Ok(json!(null));
        }
        _ => {}
    }
    let d = desk.as_ref().ok_or("no port is open")?;
    match op {
        "type" => {
            d.say.send(Say::Type(q["text"].as_str().unwrap_or("").as_bytes().to_vec())).map_err(|_| "the cable is gone")?;
            Ok(json!(null))
        }
        "job" => {
            let mut s = d.shared.lock().unwrap();
            if s.busy {
                return Err("the last job is still running".into());
            }
            (s.busy, s.result) = (true, None);
            drop(s);
            d.say.send(Say::Job(q.clone())).map_err(|_| "the cable is gone")?;
            Ok(json!(null))
        }
        "poll" => {
            let mut s = d.shared.lock().unwrap();
            let text = (q["rev"].as_u64() != Some(s.rev)).then(|| console::plain(&s.raw));
            Ok(json!({"rev": s.rev, "text": text, "busy": s.busy, "result": s.result.take(), "lost": s.lost}))
        }
        _ => Err("unknown request".into()),
    }
}
