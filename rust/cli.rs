//! The command line `netzy` / `nz`.
use crate::api::{commands, Engine, TEMPLATES};
use crate::console::{self, name_of, Ask, Talk, Wire};
use crate::edit::{self, Assist, Key, Line};
use crate::host::ms;
use crate::{convert, recipe};
use crate::model::*;
use crate::update::{self, How};
use serde_json::{json, Value};

/// What the command line needs from the computer it runs on.
pub trait Host {
    fn read(&mut self, path: &str) -> Result<String, String>;
    fn write(&mut self, path: &str, text: &str) -> Result<(), String>;
    /// A file that is not text.
    fn bytes(&mut self, _path: &str, _b: &[u8]) -> Result<(), String> {
        Err("this netzy writes only text files".into())
    }
    fn exists(&mut self, path: &str) -> bool;
    /// Waits. False where nobody can.
    fn wait(&mut self, _ms: u64) -> bool {
        false
    }
    fn print(&mut self, text: &str);
    fn error(&mut self, text: &str);
    fn line(&mut self) -> Option<String>;
    fn tty(&mut self) -> bool;
    fn color(&mut self) -> bool;
    fn columns(&mut self) -> usize;
    fn raw(&mut self, on: bool);
    fn key(&mut self) -> Option<Key>;
    /// `os`, `arch`, `home`, `data` (Windows: LOCALAPPDATA) and the folders of the `path`.
    fn info(&mut self) -> Value {
        Value::Null
    }
    /// Runs a program: its exit code and what it wrote.
    fn exec(&mut self, _cmd: &[&str], _how: How) -> Result<(i32, String), String> {
        Err("this program cannot start others".into())
    }
    /// The serial ports of this computer.
    fn serial(&mut self) -> Result<Vec<Value>, String> {
        Err(NO_PORT.into())
    }
    fn wire(&mut self, _port: &str, _baud: u32) -> Result<Box<dyn Wire>, String> {
        Err(NO_PORT.into())
    }
    /// Keyboard and screen go to the device until Ctrl+].
    fn terminal(&mut self, _wire: Box<dyn Wire>) -> Result<(), String> {
        Err(NO_PORT.into())
    }
    /// A device over the network.
    fn ssh(&mut self, _to: &str, _password: Option<&str>, _old: bool, _via: Option<(&str, Option<&str>)>) -> Result<Box<dyn Wire>, String> {
        Err(NO_NET.into())
    }
    fn read_bytes(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.read(path).map(String::into_bytes)
    }
    /// Looks through the real network this computer is in.
    fn discover(&mut self, _area: Option<&str>, _word: &str, _port: u16, _seen: &mut dyn FnMut(&Value)) -> Result<(String, Vec<Value>), String> {
        Err(NO_NET.into())
    }
    /// A line that is not shown while it is typed.
    fn secret(&mut self) -> Option<String> {
        self.line()
    }
    /// The full path with all links followed.
    fn real(&mut self, path: &str) -> String {
        path.into()
    }
    fn rename(&mut self, _from: &str, _to: &str) -> Result<(), String> {
        Err("not possible here".into())
    }
    fn copy(&mut self, _from: &str, _to: &str) -> Result<(), String> {
        Err("not possible here".into())
    }
}

pub use crate::edit::Key as TerminalKey;

const NO_PORT: &str = "this netzy cannot open serial ports; the one from pip or cargo can";
const NO_NET: &str = "the real network is reached from a program on a computer: pip install netzy or cargo install netzy";
const FILE: &str = "lab.netzy.json";

/// name, arguments, explanation
pub(crate) const COMMANDS: &[(&str, &str, &str)] = &[
    ("new", "[TEMPLATE]", "start a lab in this folder, empty or from a template"),
    ("certs", "", "the exams of the vendors with their codes, and how many labs there are for each"),
    ("exams", "[EXAM]", "labs to practise, by level or for one exam: nz exams ccna"),
    ("exam", "[NAME [--vendor V] | leave]", "starts such a lab, in the words of any vendor; without a name: which tasks are done"),
    ("answer", "N [--do]", "what to type for task N; --do types it"),
    ("calc", "ADDRESS[/LENGTH] [--split N]", "what an address of IPv4 or IPv6 says: network, mask, first and last, how many; --split 26 makes smaller networks"),
    ("quiz", "[EXAM] [--vendor V] [--count N]", "questions about addresses, routes and commands, made anew each time"),
    ("examples", "", "what is typed most often, as small examples"),
    ("example", "NAME [--vendor V]", "such an example in the words of a vendor"),
    ("plan", "[DEPT=PEOPLE...] [--branch NAME=PEOPLE] [--guests] [--two-lines] [--sturdy] [--bundle] [--gates] [--bgp] [--vpn] [--six] [--vendor V]", "a whole network from a few answers, with the reasons; V can be mixed"),
    ("check", "", "look for mistakes in this lab, and test whether everybody reaches whom they should"),
    ("whatif", "[DEVICE | DEVICE DEVICE]", "what stops working when this device fails or this cable breaks; without a name: every one of them"),
    ("templates", "", "ready-made labs"),
    ("show", "[DEVICE]", "devices, addresses and cables; or everything about one device"),
    ("add", "KIND NAME... [--vendor V]", "add devices: router, switch, l3switch, host, server, laptop, phone, printer, firewall, fortigate, ap or internet; cisco, huawei, juniper, nokia ..."),
    ("vendor", "DEVICE VENDOR", "exchange a device for one of another vendor, with its configuration"),
    ("convert", "FILE [--to V]", "translate a configuration to another vendor (- reads standard input)"),
    ("remove", "NAME...", "remove devices"),
    ("rename", "OLD NEW", "rename a device"),
    ("link", "A[:PORT] B[:PORT] [--latency MS]", "connect a cable; without a port, the first free one"),
    ("unlink", "A:PORT", "pull a cable"),
    ("power", "NAME on|off", "switch a device on or off"),
    ("move", "NAME X Y", "put a device to another place on the bench of Netzy Lab"),
    ("note", "TEXT --at X,Y [--area WxH] [--color N] [--id N]", "write a note on the bench, or lay a coloured area; --id changes one"),
    ("erase", "ID...", "take notes and areas away; nz show lists them"),
    ("undo", "", "take the last change of this lab back"),
    ("redo", "", "and do it again"),
    ("find", "TEXT", "where a name, an address, a card (MAC) or a VLAN is"),
    ("console", "DEVICE", "sit down at a device: Tab, ? and history work"),
    ("run", "DEVICE[,DEVICE...]|all COMMAND...", "run commands on a device or on many; short: nz R1 \"show ip route\""),
    ("set", "DEVICE LINE...", "configure a device, in its own words or in Cisco's: all of the lines or none"),
    ("six", "[--check]", "IPv6 beside the IPv4 of this lab: addresses, routes and OSPFv3 for every device; --check only shows the commands"),
    ("vpn", "[A B] [--key WORD] [--net NET/30] [--plain] [--check] [--remove]", "a VPN between two routers, over the network that connects them: GRE encrypted with IPsec, keys, addresses and routes at both ends; --plain without encryption; alone: the tunnels there are"),
    ("ping", "FROM TO [--count N] [--size N] [--six]", "TO is an address or a device; --six takes its IPv6 address"),
    ("traceroute", "FROM TO [--udp] [--six]", "the routers on the way; a computer asks with ICMP, with --udp like a router"),
    ("trace", "FROM TO [--six] [--cold] [--all] [--packets | --packet N]", "follow one packet through every device; --cold: before anybody has learned an address"),
    ("live", "[--speed crawl|slow|normal|fast] [--step] [--count N]", "the network at work: one conversation after another, with what happens and why; --step waits for Enter"),
    ("protocols", "", "everything that can be watched, with layer, port and standard"),
    ("talk", "PROTOCOL [DEVICE [TO]] [--all] [--packets | --packet N]", "a whole conversation, message by message: ospf, stp, dhcp, or dns, http, ssh ... from one device to another; --packet N opens one packet byte by byte"),
    ("capture", "FILE FROM TO | FILE PROTOCOL [DEVICE [TO]]", "record a ping or a talk for Wireshark (.pcap)"),
    ("read", "FILE.pcap [--packet N]", "open a recording of Wireshark or tcpdump: who said what to whom, and every packet byte by byte"),
    ("discover", "[RANGE] [--community WORD] [--draw]", "look what is in the real network this computer is in, for example 192.168.1.0/24; changes nothing; --draw makes a lab of it"),
    ("config", "DEVICE [--to V]", "print the configuration, also in the language of another vendor"),
    ("compare", "X [Y]", "what differs between two devices or files; with one device: what is not saved yet"),
    ("image", "FILE.svg", "draw the network into a picture"),
    ("vendors", "", "whose devices there are"),
    ("load", "DEVICE FILE [--replace]", "type a configuration file into a device (- reads standard input)"),
    ("export", "[FOLDER]", "write the configuration of every device to a file"),
    ("commands", "KIND [WORD...] [--vendor V]", "device commands this version knows, or those with these words; what the words mean when only one is left"),
    ("recipes", "", "templates with values to fill in, for one device"),
    ("recipe", "NAME [--set K=VALUE] [--to V]", "write the configuration of a template; NAME can also be a file of yours with {{values}}"),
    ("ports", "", "the console cables on this computer (USB, USB-C, RS-232)"),
    ("terminal", "PORT [--baud N] | USER@ADDRESS [--via USER@COMPUTER] [--old]", "sit down at a real device, over its console cable or over SSH, also from a computer that reaches it (--via); Ctrl+] leaves"),
    ("backup", "PORT|USER@ADDRESS [--via USER@COMPUTER] --vendor V [FILE]", "read the configuration of a real device into a file; --old speaks with old devices too"),
    ("push", "PORT|USER@ADDRESS WHAT [--via USER@COMPUTER] --vendor V [--save]", "WHAT is a file or a template: load a configuration into a real device: backup first, show what changes, ask, load, compare"),
    ("gui", "[FILE]", "open this lab in Netzy Lab, the graphical program; installs or updates it first when needed"),
    ("update", "[--check] [--json]", "bring every netzy on this computer and Netzy Lab to the newest version; --check only looks"),
    ("shell", "", "stay in the lab and leave out the nz"),
    ("rpc", "", "one JSON request per line in, one answer per line out, for programs"),
    ("version", "", "print the version"),
    ("help", "[COMMAND]", "this text"),
];

struct Args {
    split: Option<u8>,
    words: Vec<String>,
    json: bool,
    replace: bool,
    all: bool,
    cold: bool,
    force: bool,
    check: bool,
    help: bool,
    file: Option<String>,
    ports: Option<u64>,
    vendor: Option<String>,
    to: Option<String>,
    kind: Option<String>,
    count: Option<u64>,
    size: Option<u64>,
    latency: Option<f64>,
    baud: u32,
    save: bool,
    yes: bool,
    set: Vec<(String, String)>,
    branch: Vec<String>,
    guests: bool,
    two_lines: bool,
    sturdy: bool,
    bundle: bool,
    gates: bool,
    bgp: bool,
    vpn: bool,
    at: Option<(f64, f64)>,
    area: Option<(f64, f64)>,
    color: Option<u64>,
    id: Option<u64>,
    speed: Option<String>,
    step: bool,
    udp: bool,
    six: bool,
    via: Option<String>,
    key: Option<String>,
    net: Option<String>,
    plain: bool,
    remove: bool,
    packets: bool,
    packet: Option<u64>,
    old: bool,
    draw: bool,
    community: Option<String>,
    /// Types an answer instead of showing it.
    does: bool,
    snmp: u16,
}

fn parse(list: &[String]) -> Result<Args, String> {
    let mut a = Args { words: vec![], does: false, split: None, key: None, net: None, plain: false, remove: false, json: false, replace: false, all: false, cold: false, force: false, check: false, help: false, file: None, ports: None, vendor: None, to: None, kind: None, count: None, size: None, latency: None, baud: 9600, save: false, yes: false, set: vec![], branch: vec![], guests: false, two_lines: false, sturdy: false, bundle: false, gates: false, bgp: false, vpn: false, at: None, area: None, color: None, id: None, speed: None, step: false, udp: false, six: false, via: None, packets: false, packet: None, old: false, draw: false, community: None, snmp: 161 };
    let mut i = 0;
    let mut plain = false;
    while i < list.len() {
        let w = &list[i];
        i += 1;
        if plain || !w.starts_with('-') || w == "-" || w.parse::<f64>().is_ok() {
            a.words.push(w.clone());
            continue;
        }
        let (k, inline) = match w.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (w.as_str(), None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            i += 1;
            list.get(i - 1).cloned().ok_or(format!("{k} needs a value"))
        };
        fn num<T: std::str::FromStr>(k: &str, v: String) -> Result<T, String> {
            v.parse().map_err(|_| format!("{k}: {v} is not a number"))
        }
        match k {
            "--" => plain = true,
            "--json" => a.json = true,
            "--replace" => a.replace = true,
            "--all" => a.all = true,
            "--cold" => a.cold = true,
            "--force" => a.force = true,
            "--check" => a.check = true,
            "--plain" => a.plain = true,
            "--remove" => a.remove = true,
            "--key" => a.key = Some(value()?),
            "--net" => a.net = Some(value()?),
            "-y" | "--yes" => a.yes = true,
            "--save" => a.save = true,
            "--baud" => a.baud = num(k, value()?)?,
            "--guests" => a.guests = true,
            "--two-lines" => a.two_lines = true,
            "--sturdy" => a.sturdy = true,
            "--bundle" => a.bundle = true,
            "--gates" => (a.sturdy, a.gates) = (true, true),
            "--bgp" => a.bgp = true,
            "--vpn" => a.vpn = true,
            "--step" => a.step = true,
            "--udp" => a.udp = true,
            "--six" | "-6" => a.six = true,
            "--packets" => a.packets = true,
            "--packet" => a.packet = Some(num(k, value()?)?),
            "--old" => a.old = true,
            "--draw" => a.draw = true,
            "--do" => a.does = true,
            "--community" => a.community = Some(value()?),
            "--snmp-port" => a.snmp = num(k, value()?)?,
            "--speed" => a.speed = Some(value()?),
            "--color" => a.color = Some(num(k, value()?)?),
            "--id" => a.id = Some(num(k, value()?)?),
            "--at" => a.at = Some(two(k, &value()?, ',')?),
            "--area" => a.area = Some(two(k, &value()?, 'x')?),
            "--branch" => a.branch.push(value()?),
            "--set" => {
                let v = value()?;
                let (n, x) = v.split_once('=').ok_or(format!("--set {v}: written like --set hostname=SW1"))?;
                a.set.push((n.trim().into(), x.into()));
            }
            "-h" | "--help" => a.help = true,
            "-V" | "--version" => a.words.insert(0, "version".into()),
            "-f" | "--file" => a.file = Some(value()?),
            "--vendor" => a.vendor = Some(value()?),
            "--to" => a.to = Some(value()?),
            "--via" => a.via = Some(value()?),
            "--kind" => a.kind = Some(value()?),
            "--ports" => a.ports = Some(num(k, value()?)?),
            "--split" => a.split = Some(num(k, value()?)?),
            "-n" | "--count" => a.count = Some(num(k, value()?)?),
            "--size" => a.size = Some(num(k, value()?)?),
            "--latency" => a.latency = Some(num(k, value()?)?),
            _ => return Err(format!("unknown option {k}")),
        }
    }
    Ok(a)
}

/// Two numbers as in 120,80 or 300x200.
fn two(k: &str, v: &str, by: char) -> Result<(f64, f64), String> {
    v.split_once(by).and_then(|(x, y)| Some((x.trim().parse().ok()?, y.trim().parse().ok()?))).ok_or(format!("{k}: {v} is not written like 120{by}80"))
}

/// The command line inside a program: what it prints is kept, and files are handed over instead of written.
struct Inside {
    text: String,
    files: Vec<Value>,
}

impl Host for Inside {
    fn read(&mut self, _: &str) -> Result<String, String> {
        Err("files are not in reach from here; type this in a terminal window of your computer".into())
    }
    fn write(&mut self, path: &str, text: &str) -> Result<(), String> {
        self.bytes(path, text.as_bytes())
    }
    fn bytes(&mut self, path: &str, b: &[u8]) -> Result<(), String> {
        self.files.push(json!({"name": path, "base64": crate::chat::base64(b)}));
        Ok(())
    }
    fn exists(&mut self, _: &str) -> bool {
        false
    }
    fn print(&mut self, text: &str) {
        self.text += text;
    }
    fn error(&mut self, text: &str) {
        self.text += &format!("{text}\n");
    }
    fn line(&mut self) -> Option<String> {
        None
    }
    fn tty(&mut self) -> bool {
        false
    }
    fn color(&mut self) -> bool {
        false
    }
    fn columns(&mut self) -> usize {
        100
    }
    fn raw(&mut self, _: bool) {}
    fn key(&mut self) -> Option<Key> {
        None
    }
}

/// The line as far as Tab can finish it.
pub fn finish(e: &Engine, line: &str) -> Option<String> {
    Shell_(e.lab.devices.iter().map(|d| d.name.clone()).collect()).complete(line)
}

/// One line on the lab a program holds: `text`, `code`, `files` (name, base64) and `open`, a device to sit down at.
pub fn inside(e: &mut Engine, line: &str) -> Value {
    let line = line.trim();
    let line = line.strip_prefix("nz ").or(line.strip_prefix("netzy ")).unwrap_or(if line == "nz" { "" } else { line }).trim();
    let words = split(line);
    let outside = ["gui", "update", "shell", "rpc", "terminal", "push", "backup", "ports", "read", "discover", "undo", "redo", "live"];
    let first = words.first().cloned().unwrap_or_default();
    if outside.contains(&first.as_str()) {
        return json!({"text": format!("nz {first} belongs into a terminal window of your computer"), "code": 1, "files": [], "open": null});
    }
    let sit = match words.as_slice() {
        [c, d] if c == "console" => e.lab.find(d).ok(),
        [d] if !COMMANDS.iter().any(|c| c.0 == d) => e.lab.find(d).ok(),
        _ => None,
    };
    if let Some(d) = sit {
        return json!({"text": "", "code": 0, "files": [], "open": e.lab.devices[d].name});
    }
    let mut h = Inside { text: String::new(), files: vec![] };
    let mut app = App { h: &mut h, file: FILE.into(), e: Some(std::mem::take(e)), saved: String::new(), color: false, inside: true };
    let r = app.one(line, &words);
    *e = app.e.take().unwrap_or_default();
    let code = r.unwrap_or_else(|x| {
        h.error(&x);
        1
    });
    json!({"text": h.text.trim_end(), "code": code, "files": h.files, "open": null})
}

/// A line that the next one covers.
fn eprint_over(t: &str) {
    eprint!("\r{t:<20}\r{t}");
}

struct App<'h> {
    h: &'h mut dyn Host,
    file: String,
    e: Option<Engine>,
    /// The lab as it is in the file.
    saved: String,
    color: bool,
    /// In a program, which keeps the lab itself.
    inside: bool,
}

pub fn run(list: &[String], h: &mut dyn Host) -> i32 {
    let a = match parse(list) {
        Ok(a) => a,
        Err(e) => {
            h.error(&format!("nz: {e}"));
            return 2;
        }
    };
    let color = h.color();
    let mut app = App { h, file: a.file.clone().unwrap_or(FILE.into()), e: None, saved: String::new(), color, inside: false };
    let r = app.command(&a, false).and_then(|c| app.save().map(|_| c));
    match r {
        Ok(c) => c,
        Err(e) => {
            if a.json {
                app.h.print(&format!("{}\n", json!({"ok": false, "error": e})));
            } else {
                app.h.error(&format!("nz: {e}"));
            }
            1
        }
    }
}

type Out = Result<i32, String>;


impl App<'_> {
    fn say(&mut self, t: &str) {
        self.h.print(t);
        self.h.print("\n");
    }

    fn paint(&self, code: &str, t: &str) -> String {
        if self.color { format!("\x1b[{code}m{t}\x1b[0m") } else { t.into() }
    }

    fn lab(&mut self) -> Result<&mut Engine, String> {
        if self.e.is_none() {
            if !self.h.exists(&self.file) {
                return Err(format!("there is no {} here; \"nz new\" starts a lab, \"nz new two-routers\" a ready-made one", self.file));
            }
            let text = self.h.read(&self.file)?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.file))?;
            let (e, notes) = Engine::load(&v).map_err(|e| format!("{}: {e}", self.file))?;
            for n in notes {
                self.h.error(&format!("nz: {} line {}: {}: {}", n["device"].as_str().unwrap_or(""), n["line"], n["text"].as_str().unwrap_or(""), n["message"].as_str().unwrap_or("")));
            }
            self.saved = layout(&e.dump());
            self.e = Some(e);
        }
        Ok(self.e.as_mut().unwrap())
    }

    fn save(&mut self) -> Result<(), String> {
        let Some(e) = self.e.as_ref().filter(|_| !self.inside) else { return Ok(()) };
        let t = layout(&e.dump());
        if t != self.saved {
            if self.h.exists(&self.file) {
                let old = self.h.read(&self.file)?;
                if old != t {
                    let (mut undo, _) = self.past();
                    undo.push(old);
                    self.keep_past(undo, vec![])?;
                }
            }
            self.h.write(&self.file, &t)?;
            self.saved = t;
        }
        Ok(())
    }

    /// Earlier states of the lab file, and the ones taken back.
    fn past(&mut self) -> (Vec<String>, Vec<String>) {
        let file = format!("{}.undo", self.file);
        let v: Value = if self.h.exists(&file) { self.h.read(&file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default() } else { json!(null) };
        let list = |k: &str| v[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        (list("undo"), list("redo"))
    }

    fn keep_past(&mut self, mut undo: Vec<String>, redo: Vec<String>) -> Result<(), String> {
        let n = undo.len();
        undo.drain(..n.saturating_sub(30));
        self.h.write(&format!("{}.undo", self.file), &json!({"undo": undo, "redo": redo}).to_string())
    }

    /// One line of the shell: a command, or a device with what to say to it.
    fn one(&mut self, line: &str, words: &[String]) -> Out {
        // Device commands may contain anything that looks like an option.
        let device = self.lab()?.lab.find(words.first().map(String::as_str).unwrap_or("")).ok().filter(|_| words.len() > 1);
        match device {
            Some(d) if !COMMANDS.iter().any(|c| c.0 == words[0]) => {
                let rest = line.trim_start().trim_start_matches("nz ").trim_start()[words[0].len()..].trim();
                if rest.starts_with(['"', '\'']) {
                    let l: Vec<&str> = words[1..].iter().map(String::as_str).collect();
                    return self.run(d, &l, false);
                }
                self.run(d, &[rest], false)
            }
            _ => parse(words).and_then(|a| self.command(&a, true)),
        }
    }

    fn call(&mut self, q: Value) -> Result<Value, String> {
        let mut r = self.lab()?.call(&q);
        if r["ok"] == true { Ok(r["result"].take()) } else { Err(r["error"].as_str().unwrap_or("").into()) }
    }

    fn notes(&mut self, notes: &[String]) {
        for n in notes {
            self.h.error(&format!("note: {n}"));
        }
    }

    /// The text for a device: a template, a file with values, or a configuration of any vendor.
    fn wanted(&mut self, what: &str, a: &Args, to: Vendor, ports: &[String]) -> Result<(String, Vec<String>), String> {
        let values = Value::Object(a.set.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
        if recipe::all().any(|r| r.name == what) {
            let f = recipe::fill(what, &values, to, ports, None)?;
            return Ok((f.config.join("\n"), f.notes));
        }
        if what != "-" && !self.h.exists(what) {
            return Err(format!("{what} is neither a template nor a file; \"nz recipes\" lists the templates"));
        }
        let (_, text, open) = recipe::own(&self.h.read(what)?, &values);
        if !open.is_empty() {
            return Err(format!("values are missing: {}", open.iter().map(|o| format!("--set {o}=...")).collect::<Vec<_>>().join(" ")));
        }
        if a.to.is_none() && a.vendor.is_none() || console::whose(&text) == Some(to) {
            return Ok((text, vec![]));
        }
        let c = convert::convert_text(&text, None, to, None, ports)?;
        let mut notes = c.notes;
        notes.extend(c.problems.iter().map(|p| format!("line {} was not understood and left out: {}", p.0, p.1.trim())));
        Ok((c.config.join("\n"), notes))
    }

    /// Enters a real device and does something there.
    fn sit<T>(&mut self, wire: &mut dyn Wire, to: Vendor, act: impl FnOnce(&mut Talk) -> Result<T, String>) -> Result<T, String> {
        let h = &mut *self.h;
        let mut ask = |x: Ask| {
            h.error(match x {
                Ask::User => "user name:",
                Ask::Password => "password (it is not shown):",
                Ask::Enable => "password for the privileged mode (it is not shown):",
            });
            if x == Ask::User { h.line() } else { h.secret() }
        };
        let mut seen = |_: &[u8]| {};
        let mut t = Talk::new(wire, to, &mut seen, &mut ask);
        t.enter()?;
        act(&mut t)
    }

    /// A name for a backup that is not taken yet.
    fn free(&mut self, host: &str) -> String {
        (1..).map(|n| format!("{host}-backup-{n}.txt")).find(|f| !self.h.exists(f)).unwrap()
    }

    fn yes(&mut self, ask: &str) -> bool {
        self.h.print(&format!("{ask} [y/N] "));
        self.h.line().is_some_and(|l| matches!(l.trim().to_lowercase().as_str(), "y" | "yes" | "e" | "evet"))
    }

    /// The console cable, or SSH when it is written like admin@10.0.0.1.
    fn reach(&mut self, port: &str, a: &Args) -> Result<Box<dyn Wire>, String> {
        let Some((user, rest)) = port.split_once('@') else { return self.h.wire(port, a.baud) };
        // The computer in between is entered first.
        let mut first = None;
        if let Some(v) = &a.via {
            self.h.print(&format!("Password for {v} (empty: your SSH key): "));
            first = self.h.secret();
            self.say("");
        }
        self.h.print(&format!("Password for {port} (empty: your SSH key): "));
        let p = self.h.secret();
        self.say("");
        // RouterOS: no colours, a wide screen.
        let mikrotik = a.vendor.as_deref().is_some_and(|v| matches!(Vendor::read(v), Ok(Vendor::Mikrotik)));
        let to = if mikrotik && !user.contains('+') { format!("{user}+ct1000w@{rest}") } else { port.to_string() };
        self.h.ssh(&to, p.as_deref().filter(|p| !p.is_empty()), a.old, a.via.as_deref().map(|v| (v, first.as_deref())))
    }

    fn push(&mut self, port: &str, what: &str, a: &Args) -> Out {
        let to = Vendor::read(a.vendor.as_deref().ok_or("whose device is it? --vendor cisco, huawei, juniper ...")?)?;
        // A mistake in the values shows before the cable is touched.
        self.wanted(what, a, to, &[])?;
        let mut wire = self.reach(port, a)?;
        let (before, host) = self.sit(&mut *wire, to, |t| Ok((t.backup()?, name_of(t.prompt()))))?;
        let file = self.free(&host);
        self.h.write(&file, &(before.clone() + "\n"))?;
        let ports = console::ports(to, &before);
        let (text, notes) = self.wanted(what, a, to, &ports)?;
        let (_, new) = console::compare(&before, &text);
        let talk = !a.json;
        if talk {
            self.say(&format!("{host}: the configuration of now is kept in {file}"));
            self.notes(&notes);
            if let Some(w) = console::whose(&before).filter(|w| *w != to) {
                self.h.error(&format!("careful: this looks like a device with {}, not {}", w.language(), to.language()));
            }
            if new.is_empty() {
                self.say("everything in it is on the device already");
            } else {
                self.say(&format!("{} lines are not on the device yet:", new.len()));
                for l in &new {
                    let l = self.paint("32", &format!("  + {l}"));
                    self.say(&l);
                }
            }
        }
        if !a.yes && (!self.h.tty() || !self.yes(&format!("Load this into {host}?"))) {
            if a.json {
                return Err("nothing was loaded; --yes says that it may be".into());
            }
            self.say("nothing was loaded");
            return Ok(1);
        }
        let (r, after) = self.sit(&mut *wire, to, |t| Ok((t.load(&text)?, t.backup()?)))?;
        let (gone, came) = console::compare(&before, &after);
        if talk {
            for (c, e) in &r.refused {
                self.h.error(&format!("refused: {c}\n         {e}"));
            }
            if r.dropped {
                self.h.error("because of this the device took nothing");
            }
            for (sign, color, list) in [("-", "31", &gone), ("+", "32", &came)] {
                for l in list {
                    let l = self.paint(color, &format!("  {sign} {l}"));
                    self.say(&l);
                }
            }
            self.say(&format!("{} commands sent, {} refused, {} lines came, {} went", r.sent, r.refused.len(), came.len(), gone.len()));
        }
        let mut kept = false;
        if !r.dropped && to != Vendor::Mikrotik {
            if let Some(m) = r.back_in {
                self.h.error(&format!("the device takes this back by itself in {m} minutes unless it is kept"));
            }
            if a.save || talk && self.h.tty() && !a.yes && self.yes("Keep it over a restart?") {
                self.sit(&mut *wire, to, |t| t.keep())?;
                kept = true;
                if talk {
                    self.say("kept");
                }
            } else if talk && r.back_in.is_none() {
                self.say("not kept: after a restart the device is as it was before");
            }
        }
        if a.json {
            let refused: Vec<Value> = r.refused.iter().map(|(c, e)| json!({"command": c, "answer": e})).collect();
            self.json(&json!({"backup": file, "sent": r.sent, "refused": refused, "dropped": r.dropped, "new": came, "gone": gone, "kept": kept}));
        }
        Ok(!r.refused.is_empty() as i32)
    }

    fn command(&mut self, a: &Args, shell: bool) -> Out {
        let Some(first) = a.words.first() else {
            self.help(None);
            return Ok(0);
        };
        let w: Vec<&str> = a.words[1..].iter().map(String::as_str).collect();
        let mut names = COMMANDS.iter().map(|c| c.0);
        let name = names.find(|n| n == first);
        if a.help {
            self.help(name);
            return Ok(0);
        }
        let Some(name) = name else {
            // nz R1 "show ip route"
            if shell || self.h.exists(&self.file) {
                if let Ok(d) = self.lab()?.lab.find(first) {
                    return if w.is_empty() { self.console(d) } else if shell { self.run(d, &[w.join(" ").as_str()], a.json) } else { self.run(d, &w, a.json) };
                }
            }
            return Err(format!("{first} is neither a command nor a device of this lab; \"nz help\" lists the commands"));
        };
        let usage = || format!("usage: nz {name} {}", COMMANDS.iter().find(|c| c.0 == name).unwrap().1);
        let mut result = json!(null);
        match (name, w.as_slice()) {
            ("help", w) => self.help(w.first().copied()),
            ("version", _) => self.say(&format!("netzy {}", env!("CARGO_PKG_VERSION"))),
            ("vendors", _) => {
                result = Engine::default().call(&json!({"op": "vendors"}))["result"].clone();
                if !a.json {
                    let rows: Vec<Vec<String>> = result
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|v| vec![v["name"].as_str().unwrap_or("").into(), v["language"].as_str().unwrap_or("").into()])
                        .collect();
                    self.table(&["NAME", "LANGUAGE"], &rows);
                }
            }
            ("recipes", _) => {
                result = recipe::list();
                if !a.json {
                    for r in recipe::all() {
                        let n = self.paint("1", &format!("{:<16}", r.name));
                        self.say(&format!("{n}{}", r.about));
                        for f in r.fields {
                            self.say(&format!("    {:<12}{}{}", f.0, f.1, if f.2 { if f.1.is_empty() { "(may stay empty)" } else { "  (may stay empty)" } } else { "" }));
                        }
                    }
                    self.say("\nnz recipe access-switch --set hostname=SW7 --to juniper");
                }
            }
            ("recipe", [name]) => {
                let to = Vendor::read(a.to.as_deref().or(a.vendor.as_deref()).unwrap_or("cisco"))?;
                let (text, notes) = self.wanted(name, a, to, &[])?;
                result = json!({"config": text, "notes": notes});
                if !a.json {
                    self.say(&text);
                    self.notes(&notes);
                }
            }
            ("ports", _) => {
                let list = self.h.serial()?;
                if !a.json {
                    if list.is_empty() {
                        self.say("no serial port here. Plug the console cable in; a USB cable shows up after a second");
                    }
                    let rows: Vec<Vec<String>> = list.iter().map(|p| vec![p["port"].as_str().unwrap_or("").into(), if p["usb"] == true { "USB".into() } else { String::new() }, p["about"].as_str().unwrap_or("").into()]).collect();
                    if !rows.is_empty() {
                        self.table(&["PORT", "", "CABLE"], &rows);
                    }
                }
                result = json!(list);
            }
            ("terminal", [port]) => {
                if !self.h.tty() {
                    return Err("this needs a keyboard and a screen".into());
                }
                if port.contains('@') {
                    self.say("Ctrl+] leaves.");
                } else {
                    self.say(&format!("{port} at {} baud. Press Enter to wake the device, Ctrl+] to leave.", a.baud));
                }
                let w = self.reach(port, a)?;
                self.h.terminal(w)?;
                self.say("");
            }
            ("backup", [port, rest @ ..]) if rest.len() < 2 => {
                let to = Vendor::read(a.vendor.as_deref().ok_or("whose device is it? --vendor cisco, huawei, juniper ...")?)?;
                let mut wire = self.reach(port, a)?;
                let (config, host) = self.sit(&mut *wire, to, |t| Ok((t.backup()?, name_of(t.prompt()))))?;
                let file = rest.first().map(|f| f.to_string()).unwrap_or_else(|| self.free(&host));
                self.h.write(&file, &(config.clone() + "\n"))?;
                result = json!({"file": file, "config": config, "ports": console::ports(to, &config)});
                if !a.json {
                    self.say(&format!("{host}: {} lines are in {file}", config.lines().count()));
                }
            }
            ("push", [port, what]) => return self.push(port, what, a),
            ("templates", _) => {
                result = json!(TEMPLATES.iter().map(|t| json!({"name": t.0, "about": t.1})).collect::<Vec<_>>());
                if !a.json {
                    for t in TEMPLATES {
                        let n = self.paint("1", &format!("{:<20}", t.0));
                        self.say(&format!("{n}{}", t.1));
                    }
                }
            }
            ("new", w) if w.len() < 2 => {
                if self.h.exists(&self.file) && !a.force {
                    return Err(format!("{} already exists; --force replaces it, -f NAME uses another file", self.file));
                }
                let e = match w.first() {
                    Some(t) => Engine::template(t)?,
                    None => Engine::new("lab"),
                };
                self.e = Some(e);
                self.saved.clear();
                self.save()?;
                if !a.json {
                    self.say(&format!("{} is ready. {}", self.file.clone(), if w.is_empty() { "Next: nz add router R1" } else { "Next: nz show" }));
                }
            }
            ("plan", w) => {
                if self.h.exists(&self.file) && !a.force {
                    return Err(format!("{} already exists; --force replaces it, -f NAME uses another file", self.file));
                }
                let list = |l: Vec<&str>| -> Result<Vec<Value>, String> {
                    l.iter()
                        .map(|x| {
                            let (n, p) = x.split_once('=').ok_or(format!("{x}: written like Sales=20"))?;
                            let p: u32 = p.trim().parse().map_err(|_| format!("{x}: {p} is not a number of people"))?;
                            Ok(json!({"name": n.trim(), "people": p}))
                        })
                        .collect()
                };
                let answers = json!({"groups": list(w.to_vec())?, "branches": list(a.branch.iter().map(String::as_str).collect())?, "guests": a.guests,
                    "lines": if a.two_lines { 2 } else { 1 }, "sturdy": a.sturdy, "bundle": a.bundle, "gates": a.gates, "bgp": a.bgp, "six": a.six, "vpn": a.vpn, "keys": a.key.iter().collect::<Vec<_>>(), "vendor": a.vendor.as_deref().unwrap_or("cisco")});
                let mut e = Engine::default();
                let mut r = e.call(&json!({"op": "plan", "answers": answers}));
                if r["ok"] != true {
                    return Err(r["error"].as_str().unwrap_or("").into());
                }
                result = r["result"]["plan"].take();
                self.e = Some(e);
                self.saved.clear();
                self.save()?;
                if !a.json {
                    self.planned(&result);
                }
            }
            ("certs", []) => {
                result = json!({"checked": crate::learn::CHECKED, "certs": crate::learn::certs()});
                if !a.json {
                    let mut maker = "";
                    for x in crate::learn::certs() {
                        let m = x["maker"].as_str().unwrap_or("");
                        if m != maker {
                            self.say(&self.paint("1", m));
                            maker = m;
                        }
                        let codes: Vec<&str> = x["codes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                        self.say(&format!("  {:<11}{:<34}{:>3} labs  {}{}", x["id"].as_str().unwrap_or(""), x["name"].as_str().unwrap_or(""), x["labs"].as_array().map(Vec::len).unwrap_or(0), codes.join(", "), x["changes"].as_str().map(|d| format!("  (changes on {d})")).unwrap_or_default()));
                    }
                    self.say(&format!("Codes as of {}; ask the maker of an exam before you book it. nz exams NAME shows the labs for one of them.", crate::learn::CHECKED));
                }
            }
            ("exams", [name]) => {
                let c = crate::learn::cert(name)?;
                let all = crate::exam::list();
                let labs: Vec<Value> = c["labs"].as_array().into_iter().flatten().filter_map(|id| all.as_array()?.iter().find(|x| x["id"] == *id).cloned()).collect();
                if !a.json {
                    self.say(&self.paint("1", c["name"].as_str().unwrap_or("")));
                    for x in &labs {
                        self.say(&format!("  {:<18}{:>2} tasks  {}", x["id"].as_str().unwrap_or(""), x["tasks"], x["about"].as_str().unwrap_or("")));
                    }
                    self.say(&format!("Also asked there, and not in netzy yet: {}", c["later"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")));
                    self.say(&format!("Start one: nz exam NAME --vendor {}", c["vendor"].as_str().unwrap_or("")));
                }
                result = json!(labs);
            }
            ("calc", w) if !w.is_empty() => {
                result = crate::calc::calc(&w.join(" "), a.split)?;
                if !a.json {
                    for (k, name) in [("address", "address"), ("full", "in full"), ("kind", "kind"), ("network", "network"), ("mask", "mask"), ("wildcard", "wildcard"), ("first", "first"), ("last", "last"), ("broadcast", "broadcast"), ("hosts", "addresses"), ("bits", "bits"), ("reverse", "reverse name")] {
                        if let Some(t) = result[k].as_str() {
                            self.say(&format!("{name:<14}{t}"));
                        }
                    }
                    if let Some(l) = result["parts"]["list"].as_array() {
                        let n = result["parts"]["count"].as_str().unwrap_or("");
                        self.say(&format!("{n} networks /{}:", result["parts"]["length"]));
                        for x in l.iter().filter_map(Value::as_str) {
                            self.say(&format!("  {x}"));
                        }
                        if n != l.len().to_string() {
                            self.say("  ...");
                        }
                    }
                }
            }
            ("examples", []) => {
                result = crate::learn::list();
                if !a.json {
                    for x in result.as_array().into_iter().flatten() {
                        self.say(&format!("  {:<15}{}", x["id"].as_str().unwrap_or(""), x["about"].as_str().unwrap_or("")));
                    }
                    self.say("See one: nz example NAME, for another vendor nz example NAME --vendor huawei");
                }
            }
            ("example", [id]) => {
                result = crate::learn::example(id, Vendor::read(a.vendor.as_deref().unwrap_or("cisco"))?)?;
                if !a.json {
                    self.say(result["config"].as_str().unwrap_or(""));
                    for n in result["notes"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                        self.say(&self.paint("2", &format!("note: {n}")));
                    }
                }
            }
            ("quiz", w) if w.len() < 2 => {
                let c = w.first().map(|n| crate::learn::cert(n)).transpose()?;
                let name = a.vendor.clone().or(c.and_then(|c| c["vendor"].as_str().map(String::from)));
                let v = Vendor::read(name.as_deref().unwrap_or("cisco"))?;
                let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|t| t.as_nanos() as u64).unwrap_or(1);
                let l = crate::learn::quiz(seed, a.count.unwrap_or(10).clamp(1, 100) as usize, c.and_then(|c| c["level"].as_u64()).unwrap_or(1), v);
                if !a.json {
                    let (mut good, mut asked) = (0, 0);
                    for (k, x) in l.as_array().into_iter().flatten().enumerate() {
                        self.say("");
                        self.say(&self.paint("1", &format!("{}. {}", k + 1, crate::learn::say(x))));
                        for (i, t) in x["choices"].as_array().into_iter().flatten().filter_map(Value::as_str).enumerate() {
                            self.say(&format!("  {}) {}", i + 1, t.replace('\n', "\n     ")));
                        }
                        self.say("1, 2, 3 or 4; Enter alone ends:");
                        let Some(t) = self.h.line().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) else { break };
                        let right = x["right"].as_u64().unwrap_or(0) + 1;
                        asked += 1;
                        let why = crate::learn::why(x);
                        let more = if why.is_empty() { String::new() } else { format!(": {why}") };
                        if t.parse() == Ok(right) {
                            good += 1;
                            self.say(&self.paint("32", &format!("right{more}")));
                        } else {
                            self.say(&self.paint("31", &format!("it is {right}{more}")));
                        }
                    }
                    self.say(&format!("{good} of {asked} right"));
                }
                result = l;
            }
            ("exams", []) => {
                // The list needs no lab in this folder.
                result = Engine::default().call(&json!({"op": "exams"}))["result"].take();
                if !a.json {
                    for (k, level) in crate::exam::LEVELS.iter().enumerate() {
                        self.say(&self.paint("1", level));
                        for x in result.as_array().into_iter().flatten().filter(|x| x["level"] == k + 1) {
                            self.say(&format!("  {:<18}{:>2} tasks  {}", x["id"].as_str().unwrap_or(""), x["tasks"], x["about"].as_str().unwrap_or("")));
                        }
                    }
                    self.say("Start one: nz exam NAME, for another vendor nz exam NAME --vendor huawei. For one exam: nz exams ccna; all of them: nz certs");
                }
            }
            ("exam", ["leave"]) => {
                self.call(json!({"op": "leave-exam"}))?;
                self.save()?;
            }
            ("exam", [id]) => {
                if self.h.exists(&self.file) && !a.force {
                    return Err(format!("{} already exists; --force replaces it, -f NAME uses another file", self.file));
                }
                let mut e = Engine::default();
                let mut q = json!({"op": "exam", "id": id});
                if let Some(v) = &a.vendor {
                    q["vendor"] = json!(v);
                }
                let mut r = e.call(&q);
                if r["ok"] != true {
                    return Err(r["error"].as_str().unwrap_or("").into());
                }
                result = r["result"].take();
                self.e = Some(e);
                self.saved.clear();
                self.save()?;
                if !a.json {
                    self.tasks(&result);
                }
            }
            ("exam", []) => {
                result = self.call(json!({"op": "exam"}))?;
                if result.is_null() {
                    return Err("this is no lab to practise; nz exams lists them".into());
                }
                if !a.json {
                    self.tasks(&result);
                }
            }
            ("answer", [n]) => {
                let k: usize = n.parse().ok().filter(|n| *n > 0).ok_or(format!("{n} is not the number of a task"))?;
                result = self.call(json!({"op": if a.does { "exam-do" } else { "exam-answer" }, "task": k - 1}))?;
                if a.does {
                    self.save()?;
                }
                if !a.json {
                    for d in result.as_array().into_iter().flatten() {
                        self.say(&self.paint("1", d["device"].as_str().unwrap_or("")));
                        for c in d["commands"].as_array().into_iter().flatten() {
                            self.say(&format!("  {}", c.as_str().unwrap_or("")));
                        }
                    }
                    if result.as_array().is_some_and(|l| l.is_empty()) {
                        self.say("nothing of its own: the tasks before it do it");
                    }
                }
            }
            ("check", []) => {
                let found = self.call(json!({"op": "check"}))?;
                let goals = self.call(json!({"op": "goals"}))?;
                let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
                let bad = list(&found).iter().any(|x| x["level"] == "bad") || list(&goals).iter().any(|g| g["good"] == false);
                if !a.json {
                    for x in list(&found) {
                        let mark = match x["level"].as_str() {
                            Some("bad") => self.paint("31", "wrong  "),
                            Some("warn") => self.paint("33", "look at"),
                            _ => self.paint("36", "hint   "),
                        };
                        self.say(&format!("{mark}  {}: {}", x["device"].as_str().unwrap_or(""), said(x["key"].as_str().unwrap_or(""), &x["args"])));
                    }
                    for g in list(&goals) {
                        let good = g["good"] == true;
                        let what = if g["reach"] == true { "reaches" } else { "is kept away from" };
                        let mark = if good { self.paint("32", "ok     ") } else { self.paint("31", "broken ") };
                        self.say(&format!("{mark}  {} {what} {}", g["from"].as_str().unwrap_or(""), g["to"].as_str().unwrap_or("")));
                    }
                    if list(&found).is_empty() && list(&goals).is_empty() {
                        self.say("nothing to complain about");
                    }
                }
                result = json!({"found": found, "goals": goals});
                if bad {
                    if a.json {
                        self.say(&json!({"ok": true, "result": result}).to_string());
                    }
                    return Ok(1);
                }
            }
            ("whatif", w) if w.len() < 3 => {
                let risks = match w {
                    [d] => vec![json!({"off": d})],
                    [x, y] => vec![json!({"cut": [x, y]})],
                    _ => self.call(json!({"op": "risks"}))?.as_array().cloned().unwrap_or_default(),
                };
                let mut rows = vec![];
                for r in risks {
                    let r1 = self.call(json!({"op": "whatif", "risk": r}))?;
                    let (lost, alone) = (&r1["lost"], r1["alone"].as_array().cloned().unwrap_or_default());
                    let what = match r["off"].as_str() {
                        Some(d) => format!("{d} fails"),
                        None => format!("cable {} - {}", r["cut"][0].as_str().unwrap_or(""), r["cut"][1].as_str().unwrap_or("")),
                    };
                    let mut names: Vec<String> = lost.as_array().into_iter().flatten().map(|g| format!("{} {} {}", g["from"].as_str().unwrap_or(""), if g["reach"] == true { "-x->" } else { "gets to" }, g["to"].as_str().unwrap_or(""))).collect();
                    if names.is_empty() && !alone.is_empty() {
                        names.push(format!("{} cut off", alone.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")));
                    }
                    if !a.json {
                        let mark = if names.is_empty() { self.paint("32", "keeps working") } else { self.paint("31", "stops        ") };
                        self.say(&format!("{mark}  {what}{}{}", if names.is_empty() { "" } else { ": " }, names.join(", ")));
                    }
                    rows.push(json!({"risk": r, "lost": lost, "alone": alone}));
                }
                result = json!(rows);
            }
            ("show", []) => {
                result = self.call(json!({"op": "state"}))?;
                if !a.json {
                    self.overview(&result);
                }
            }
            ("show", [d]) => {
                result = self.call(json!({"op": "state", "device": d}))?;
                if !a.json {
                    self.detail(&result);
                }
            }
            ("add", [kind, names @ ..]) if !names.is_empty() => {
                for (i, n) in names.iter().enumerate() {
                    self.call(json!({"op": "add", "kind": kind, "name": n, "ports": a.ports, "vendor": a.vendor, "x": a.at.map(|p| p.0 + i as f64 * 160.0), "y": a.at.map(|p| p.1)}))?;
                }
            }
            ("vendor", [d, to]) => {
                result = self.call(json!({"op": "vendor", "device": d, "to": to}))?;
                if !a.json {
                    for n in result["notes"].as_array().cloned().unwrap_or_default() {
                        let t = self.paint("33", &format!("note: {}", n.as_str().unwrap_or("")));
                        self.say(&t);
                    }
                }
            }
            ("convert", [path]) => {
                let source = self.h.read(path)?;
                let r = Engine::default().call(&json!({"op": "convert", "text": source, "to": a.to, "from": a.vendor, "kind": a.kind}));
                if r["ok"] != true {
                    return Err(r["error"].as_str().unwrap_or("").into());
                }
                result = r["result"].clone();
                let bad = result["problems"].as_array().cloned().unwrap_or_default();
                if a.json {
                    self.json(&result);
                } else {
                    // The configuration alone goes to standard output, so it can go straight into a file.
                    self.say(result["config"].as_str().unwrap_or(""));
                    self.h.error(&format!("{} to {}, {}", result["from"].as_str().unwrap_or(""), result["to"].as_str().unwrap_or(""), result["kind"].as_str().unwrap_or("")));
                    for n in result["notes"].as_array().cloned().unwrap_or_default() {
                        self.h.error(&format!("note: {}", n.as_str().unwrap_or("")));
                    }
                    for p in &bad {
                        self.h.error(&format!("not translated, line {}: {}", p["line"], p["text"].as_str().unwrap_or("")));
                    }
                }
                return Ok(!bad.is_empty() as i32);
            }
            ("remove", names) if !names.is_empty() => {
                for n in names {
                    self.lab()?.lab.find(n)?;
                }
                for n in names {
                    self.call(json!({"op": "remove", "device": n}))?;
                }
            }
            ("rename", [old, new]) => {
                self.call(json!({"op": "rename", "device": old, "name": new}))?;
            }
            ("link", [x, y]) => {
                let mut q = json!({"op": "link", "a": x, "b": y});
                if let Some(l) = a.latency {
                    q["latency_ms"] = json!(l);
                }
                result = self.call(q)?;
                if !a.json {
                    let state = if result["up"] == true { "up" } else { "down: a port is shut down" };
                    self.say(&format!("{} to {}, {state}", short(&result["a"]), short(&result["b"])));
                }
            }
            ("unlink", [x]) if x.contains(':') => {
                self.call(json!({"op": "unlink", "a": x}))?;
            }
            ("power", [d, s @ ("on" | "off")]) => {
                self.call(json!({"op": "power", "device": d, "on": *s == "on"}))?;
            }
            ("console", [d]) => {
                let d = self.lab()?.lab.find(d)?;
                return self.console(d);
            }
            ("run", [d, lines @ ..]) if !lines.is_empty() => {
                let l = &self.lab()?.lab;
                let many: Vec<usize> = match *d {
                    "all" if l.find(d).is_err() => (0..l.devices.len()).filter(|&i| l.devices[i].kind != Kind::Host && l.devices[i].on).collect(),
                    _ => d.split(',').map(|n| l.find(n.trim())).collect::<Result<_, _>>()?,
                };
                let mut code = 0;
                for d in &many {
                    if many.len() > 1 && !a.json {
                        let t = format!("--- {} ---", self.lab()?.lab.devices[*d].name);
                        let t = self.paint("1", &t);
                        self.say(&t);
                    }
                    code |= self.run(*d, lines, a.json)?;
                }
                return Ok(code);
            }
            ("set", [d, lines @ ..]) if !lines.is_empty() => return self.set(d, lines, a.json),
            ("vpn", []) => {
                result = self.call(json!({"op": "tunnels"}))?;
                if !a.json {
                    let l = result.as_array().cloned().unwrap_or_default();
                    if l.is_empty() {
                        self.say("there is no tunnel here; nz vpn R1 R2 builds one");
                    }
                    for x in &l {
                        let w = |v: &Value| v.as_str().unwrap_or("").to_string();
                        let other = if x["b"].is_null() { w(&x["to"]) } else { w(&x["b"]["device"]) };
                        let good = x["works"] == true && x["problem"].is_null();
                        let t = format!("{} - {other}  {}", w(&x["a"]["device"]), if good { "works" } else if x["works"] == true { "works, but" } else { "does not work" });
                        let t = self.paint(if good { "32" } else { "33" }, &t);
                        self.say(&t);
                        let kind = match (x["gre"] == true, x["guarded"] == true) { (true, true) => "GRE, encrypted with IPsec", (true, false) => "GRE, not encrypted", _ => "IPsec" };
                        self.say(&format!("  {kind}; {} {}{}", w(&x["a"]["interface"]), w(&x["a"]["address"]), if x["b"].is_null() { String::new() } else { format!(" - {} {}", w(&x["b"]["interface"]), w(&x["b"]["address"])) }));
                        if let Some(k) = x["key"].as_str() {
                            self.say(&format!("  key: {k}; packets: {}", w(&x["packets"])));
                        }
                        if let Some(p) = x["problem"].as_str() {
                            self.say(&format!("  {p}"));
                        }
                    }
                }
            }
            ("vpn", [x, y]) => {
                result = self.call(json!({"op": "vpn", "a": x, "b": y, "key": a.key, "net": a.net, "plain": a.plain, "try": a.check, "remove": a.remove}))?;
                if !a.json {
                    for x in result["devices"].as_array().cloned().unwrap_or_default() {
                        let t = self.paint("1", x["device"].as_str().unwrap_or(""));
                        self.say(&t);
                        for c in x["commands"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            self.say(&format!("  {c}"));
                        }
                        for n in x["notes"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            let t = self.paint("33", &format!("  {n}"));
                            self.say(&t);
                        }
                    }
                    for n in result["notes"].as_array().cloned().unwrap_or_default() {
                        let about = n["about"].as_str().unwrap_or("");
                        let t = match n["key"].as_str().unwrap_or("") {
                            "twice" => format!("{about} is at both ends: nobody could say which one is meant, so no route leads there; give one of them other addresses"),
                            "list" => format!("the access list {about} may stop the tunnel: let ESP and UDP 500 through, or GRE without encryption"),
                            _ => "no networks were found behind the two: the tunnel stands, routes are up to you".to_string(),
                        };
                        let t = self.paint("33", &t);
                        self.say(&t);
                    }
                }
            }
            ("six", []) => {
                result = self.call(json!({"op": "six", "try": a.check}))?;
                if !a.json {
                    let l = result["devices"].as_array().cloned().unwrap_or_default();
                    for x in &l {
                        let t = self.paint("1", x["device"].as_str().unwrap_or(""));
                        self.say(&t);
                        for c in x["commands"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            self.say(&format!("  {c}"));
                        }
                    }
                    if l.is_empty() {
                        self.say("every network here has IPv6 already");
                    }
                    for n in result["notes"].as_array().cloned().unwrap_or_default() {
                        let t = match n["key"].as_str().unwrap_or("") {
                            "closed" => format!("{} stays without IPv6: rules and NAT look at IPv4 only, IPv6 would pass them by", n["device"].as_str().unwrap_or("")),
                            "bgp" => "BGP is not carried over: its routes were written by hand".to_string(),
                            _ => format!("{} has no OSPFv3 here: the routes were written by hand", n["device"].as_str().unwrap_or("")),
                        };
                        let t = self.paint("33", &t);
                        self.say(&t);
                    }
                }
            }
            ("move", [d, x, y]) => {
                let n = |t: &str| t.parse::<f64>().map_err(|_| format!("{t} is not a number"));
                self.call(json!({"op": "move", "device": d, "x": n(x)?, "y": n(y)?}))?;
            }
            ("note", [text]) => {
                let mut items = self.lab()?.lab.drawings.clone();
                let text = text.replace("\\n", "\n");
                let old = a.id.and_then(|id| items.iter().position(|x| x["id"] == id));
                if a.id.is_some() && old.is_none() {
                    return Err(format!("there is no note {}", a.id.unwrap()));
                }
                let mut x = old.map(|i| items[i].clone()).unwrap_or(json!({"id": items.iter().filter_map(|x| x["id"].as_u64()).max().unwrap_or(0) + 1, "kind": "note", "x": 0, "y": 0, "color": 0}));
                x["text"] = json!(text);
                if let Some((px, py)) = a.at {
                    x["x"] = json!(px.round() as i64);
                    x["y"] = json!(py.round() as i64);
                }
                if let Some((w, h)) = a.area {
                    x["kind"] = json!("area");
                    x["w"] = json!(w.round() as i64);
                    x["h"] = json!(h.round() as i64);
                }
                if let Some(c) = a.color {
                    x["color"] = json!(c);
                }
                result = x.clone();
                match old {
                    Some(i) => items[i] = x,
                    None => items.push(x),
                }
                self.call(json!({"op": "draw", "items": items}))?;
            }
            ("erase", ids) if !ids.is_empty() => {
                let mut items = self.lab()?.lab.drawings.clone();
                for id in ids {
                    let i = items.iter().position(|x| x["id"].to_string() == **id).ok_or(format!("there is no note {id}"))?;
                    items.remove(i);
                }
                self.call(json!({"op": "draw", "items": items}))?;
            }
            ("undo" | "redo", []) => {
                self.lab()?;
                let now = self.saved.clone();
                let (mut undo, mut redo) = self.past();
                let (from, to) = if name == "undo" { (&mut undo, &mut redo) } else { (&mut redo, &mut undo) };
                let back = from.pop().ok_or(format!("there is nothing to {name}"))?;
                to.push(now);
                self.h.write(&self.file, &back)?;
                self.keep_past(undo, redo)?;
                self.e = None;
                if !a.json {
                    let n = self.lab()?.lab.devices.len();
                    self.say(&format!("{} is as it was, with {n} devices", self.file));
                }
            }
            ("find", [t]) => {
                let t = t.to_lowercase();
                let s = self.call(json!({"op": "state"}))?;
                let mut rows = vec![];
                let has = |v: &Value| v.as_str().is_some_and(|x| x.to_lowercase().contains(&t));
                for d in s["devices"].as_array().into_iter().flatten() {
                    let me = d["name"].as_str().unwrap_or("").to_string();
                    let mut hit = |place: &str, what: &str| rows.push(vec![me.clone(), place.to_string(), what.to_string()]);
                    if has(&d["name"]) {
                        hit("", d["kind"].as_str().unwrap_or(""));
                    }
                    for f in d["interfaces"].as_array().into_iter().flatten() {
                        let port = f["short"].as_str().unwrap_or("");
                        for x in f["addresses"].as_array().into_iter().flatten().chain([&f["mac"], &f["description"]]).filter(|x| has(x)) {
                            hit(port, x.as_str().unwrap_or(""));
                        }
                    }
                    for v in d["vlans"].as_array().into_iter().flatten().filter(|v| has(&v["name"]) || v["id"].to_string() == t || format!("vlan {}", v["id"]) == t) {
                        hit("", &format!("VLAN {} {}", v["id"], v["name"].as_str().unwrap_or("")));
                    }
                }
                if !a.json {
                    if rows.is_empty() {
                        self.say("nowhere");
                        return Ok(1);
                    }
                    self.table(&["DEVICE", "PORT", "FOUND"], &rows);
                }
                result = json!(rows.iter().map(|r| json!({"device": r[0], "port": r[1], "found": r[2]})).collect::<Vec<_>>());
            }
            ("compare", [x, rest @ ..]) if rest.len() < 2 => {
                let (old, new) = match rest.first() {
                    Some(y) => (self.config_of(x)?, self.config_of(y)?),
                    None => {
                        let d = self.lab()?.lab.find(x)?;
                        let kept = self.lab()?.lab.devices[d].startup.clone().unwrap_or_default().join("\n");
                        (kept, self.config_of(x)?)
                    }
                };
                let (gone, came) = console::compare(&old, &new);
                result = json!({"gone": gone, "new": came});
                if !a.json {
                    for (sign, color, list) in [("-", "31", &gone), ("+", "32", &came)] {
                        for l in list {
                            let l = self.paint(color, &format!("{sign} {l}"));
                            self.say(&l);
                        }
                    }
                    if gone.is_empty() && came.is_empty() {
                        self.say("no difference");
                    }
                }
            }
            ("image", [file]) => {
                if !file.to_lowercase().ends_with(".svg") {
                    return Err("the picture is an SVG: nz image network.svg".into());
                }
                let s = self.call(json!({"op": "state"}))?;
                self.h.write(file, &picture(&s))?;
                if !a.json {
                    self.say(&format!("the network is drawn in {file}"));
                }
            }
            ("live", []) => return self.live(a),
            ("ping", [x, y]) => {
                let mut q = json!({"op": "ping", "from": x, "to": y, "count": a.count.unwrap_or(5), "six": a.six});
                if let Some(s) = a.size {
                    q["size"] = json!(s);
                }
                result = self.call(q)?;
                let good = result["received"].as_u64().unwrap_or(0);
                if a.json {
                    self.json(&result);
                } else {
                    self.ping(x, &result);
                }
                return Ok((good == 0) as i32);
            }
            ("traceroute", [x, y]) => {
                result = self.call(json!({"op": "traceroute", "from": x, "to": y, "udp": a.udp, "six": a.six}))?;
                let end = result["reached"] == true;
                if a.json {
                    self.json(&result);
                } else {
                    self.hops(x, &result);
                }
                return Ok(!end as i32);
            }
            ("trace", [x, y]) => {
                if !a.cold {
                    // Every router on the way loses a packet while it asks for a MAC address.
                    for _ in 0..30 {
                        if self.call(json!({"op": "ping", "from": x, "to": y, "count": 1, "six": a.six}))?["probes"][0]["result"] != "timeout" {
                            break;
                        }
                    }
                }
                result = self.call(json!({"op": "ping", "from": x, "to": y, "count": 1, "trace": true, "six": a.six}))?;
                if (a.packets || a.packet.is_some()) && !a.json {
                    return self.packets(&result, a.packet);
                }
                let good = result["received"] == 1;
                if a.json {
                    self.json(&result);
                } else {
                    self.steps(x, &result, a.all);
                }
                return Ok(!good as i32);
            }
            ("protocols", []) => {
                result = self.call(json!({"op": "protocols"})).or_else(|_| Ok::<Value, String>(Engine::default().call(&json!({"op": "protocols"}))["result"].clone()))?;
                if !a.json {
                    let t = |v: &Value| v.as_str().unwrap_or("").to_string();
                    let rows: Vec<Vec<String>> = result.as_array().into_iter().flatten().map(|p| vec![t(&p["name"]), p["layer"].to_string(), t(&p["over"]), t(&p["port"]), t(&p["title"]), t(&p["rfc"])]).collect();
                    self.table(&["NAME", "LAYER", "OVER", "PORT", "PROTOCOL", "STANDARD"], &rows);
                    self.say("\nnz talk http PC1 PC2 --packets");
                }
            }
            ("talk", [p, rest @ ..]) if rest.len() < 3 => {
                result = self.call(json!({"op": "talk", "protocol": p, "device": rest.first(), "to": rest.get(1)}))?;
                if (a.packets || a.packet.is_some()) && !a.json {
                    return self.packets(&result, a.packet);
                }
                if a.json {
                    self.json(&result);
                } else if result["events"].as_array().is_none_or(|e| e.is_empty()) {
                    self.say(match *p {
                        "ospf" => "No device speaks OSPF here.",
                        "stp" => "No switch speaks spanning tree here.",
                        "vrrp" => "No two routers have an address in the same network here; nz new two-gateways has.",
                        "lacp" => "No two switches have a cable between them here; nz new bundle has.",
                        "wifi" => "Nobody uses the Wi-Fi of an access point here; nz new company has one.",
                        "rip" | "eigrp" | "isis" => "No two routers are neighbours in this protocol here; nz new three-languages has all three.",
                        "lldp" | "cdp" => "No two devices tell each other who they are here.",
                        "ipv6" => "No computer has a gateway here.",
                        "dhcp" => "No computer asks for its address here (ip dhcp).",
                        _ => "Nothing was sent.",
                    });
                    return Ok(1);
                } else {
                    self.events(&result, a.all || matches!(*p, "stp" | "lacp" | "wifi" | "lldp" | "cdp"));
                }
            }
            ("capture", [file, what @ ..]) if (1..=3).contains(&what.len()) => {
                let talks = ["ospf", "stp", "dhcp", "ipv6", "vrrp", "lacp", "wifi", "rip", "eigrp", "isis", "lldp", "cdp"].contains(&what[0]) || crate::apps::is_app(what[0]);
                let r = if talks { self.call(json!({"op": "talk", "protocol": what[0], "device": what.get(1), "to": what.get(2)}))? } else {
                    let [x, y] = what else { return Err("say from where to where: nz capture ping.pcap PC1 PC2".into()) };
                    self.call(json!({"op": "ping", "from": x, "to": y, "count": a.count.unwrap_or(5), "trace": true}))?
                };
                let since = r["since"].as_u64().unwrap_or(0);
                let (b, n) = crate::chat::pcap(self.lab()?.lab.events.iter().filter(|e| e.seq > since), None);
                if n == 0 {
                    return Err("nothing was sent, there is nothing to record".into());
                }
                self.h.bytes(file, &b)?;
                self.say(&format!("{n} frames are in {file}; Wireshark opens it"));
            }
            ("read", [file]) => {
                let b = self.h.read_bytes(file)?;
                let t = |v: &Value| v.as_str().unwrap_or("").to_string();
                let r = crate::record::ask(&json!({"base64": crate::chat::base64(&b)}))?;
                if let Some(n) = a.packet {
                    let d = crate::record::ask(&json!({"packet": n}))?;
                    if a.json {
                        self.json(&d);
                    } else {
                        self.say(&format!("{n}: {}", t(&r["rows"][n as usize - 1]["info"])));
                        self.layers(&d);
                    }
                    return Ok(0);
                }
                if !a.json {
                    let rows: Vec<Vec<String>> = r["rows"].as_array().into_iter().flatten().take(a.count.unwrap_or(u64::MAX) as usize).map(|p| vec![p["no"].to_string(), format!("{:.1}", p["ms"].as_f64().unwrap_or(0.0)), t(&p["from"]), t(&p["to"]), t(&p["protocol"]).to_uppercase(), p["bytes"].to_string(), t(&p["info"])]).collect();
                    self.table(&["NO", "MS", "FROM", "TO", "PROTOCOL", "BYTES", "INFO"], &rows);
                    if r["cut"] == true {
                        self.h.error("only the first 20000 packets are shown");
                    }
                }
                result = r;
            }
            ("discover", w) if w.len() < 2 => {
                if a.draw && self.h.exists(&self.file) && !a.force {
                    return Err(format!("{} already exists; --force replaces it, -f NAME uses another file", self.file));
                }
                let word = a.community.clone().unwrap_or("public".into());
                let show = !a.json && self.h.tty();
                let mut said = 0;
                let mut line = String::new();
                let (area, found) = {
                    // The way through is shown at the end only where a line cannot be written over.
                    let mut seen = |v: &Value| {
                        let n = v["asked"].as_u64().unwrap_or(0);
                        if show && n != said {
                            said = n;
                            line = format!("{n} of {}", v["total"]);
                            eprint_over(&line);
                        }
                    };
                    self.h.discover(w.first().copied(), &word, a.snmp, &mut seen)?
                };
                if show {
                    eprint_over("");
                }
                let t = |v: &Value| v.as_str().unwrap_or("").to_string();
                if !a.json {
                    let rows: Vec<Vec<String>> = found.iter().map(|v| {
                        let doors: Vec<String> = v["doors"].as_array().into_iter().flatten().map(|d| t(&d["name"])).collect();
                        vec![t(&v["address"]), if v["me"] == true { "this computer".into() } else { t(&v["name"]) }, t(&v["kind"]), t(&v["vendor"]), t(&v["mac"]), doors.join(", ")]
                    }).collect();
                    self.say(&format!("{area}: {} found", found.len()));
                    if !rows.is_empty() {
                        self.table(&["ADDRESS", "NAME", "LOOKS LIKE", "VENDOR", "MAC", "OPEN"], &rows);
                    }
                    for v in &found {
                        for n in v["neighbors"].as_array().into_iter().flatten() {
                            self.say(&format!("{} {} is wired to {} {}", t(&v["name"]), t(&n["port"]), t(&n["name"]), t(&n["their_port"])));
                        }
                    }
                }
                if a.draw {
                    self.e = Some(crate::survey::draft(&found)?);
                    self.saved.clear();
                    self.save()?;
                    if !a.json {
                        self.say(&format!("{} holds a lab of it. What no device told is guessed: look the cables over. Next: nz gui", self.file.clone()));
                    }
                }
                result = json!({"area": area, "found": found});
            }
            ("config", [d]) => {
                result = self.call(json!({"op": "config", "device": d, "compact": true, "to": a.to}))?;
                if let Some(c) = result["config"].as_str().map(String::from).filter(|_| !a.json) {
                    self.say(&c);
                    for n in result["notes"].as_array().cloned().unwrap_or_default() {
                        self.h.error(&format!("note: {}", n.as_str().unwrap_or("")));
                    }
                } else if !a.json {
                    self.say(result.as_str().unwrap_or(""));
                }
            }
            ("load", [d, path]) => {
                self.lab()?.lab.find(d)?;
                let text = self.h.read(path)?;
                result = self.call(json!({"op": "configure", "device": d, "text": text, "replace": a.replace}))?;
                let bad = result["problems"].as_array().cloned().unwrap_or_default();
                if a.json {
                    self.json(&result);
                } else {
                    for p in &bad {
                        let at = self.paint("33", &format!("line {:<4}", p["line"].to_string()));
                        self.say(&format!("{at} {}\n          {}", p["text"].as_str().unwrap_or(""), p["message"].as_str().unwrap_or("")));
                    }
                    let n = bad.len();
                    self.say(&if n == 0 { "loaded".to_string() } else { format!("loaded, except {n} line{}", if n == 1 { "" } else { "s" }) });
                }
                return Ok(!bad.is_empty() as i32);
            }
            ("export", w) if w.len() < 2 => {
                let dir = w.first().copied().unwrap_or("configs").trim_end_matches('/').to_string();
                let names: Vec<String> = self.lab()?.lab.devices.iter().map(|d| d.name.clone()).collect();
                let mut files = vec![];
                for n in names {
                    let t = self.call(json!({"op": "config", "device": n, "compact": true}))?;
                    let path = format!("{dir}/{n}.cfg");
                    self.h.write(&path, &format!("{}\n", t.as_str().unwrap_or("")))?;
                    if !a.json {
                        self.say(&path);
                    }
                    files.push(path);
                }
                result = json!(files);
            }
            ("commands", [k, rest @ ..]) => {
                let kind = Kind::parse(k).ok_or("the kind is router, switch, l3switch or host")?;
                let vendor = Vendor::parse(a.vendor.as_deref().unwrap_or("cisco")).ok_or_else(|| format!("the vendor is one of {}", Vendor::names()))?;
                let mut list = commands(kind, vendor);
                list.retain(|c| rest.iter().all(|w| c["command"].as_str().unwrap_or("").to_lowercase().split_whitespace().any(|x| x.starts_with(&w.to_lowercase()))));
                if let ([c], false) = (&list[..], a.json || rest.is_empty()) {
                    for w in crate::learn::words(vendor, c["command"].as_str().unwrap_or("")).as_array().into_iter().flatten() {
                        self.say(format!("  {:<24}{}", w["word"].as_str().unwrap_or(""), w["help"].as_str().unwrap_or("")).trim_end());
                    }
                }
                if !a.json {
                    let mut mode = String::new();
                    for c in &list {
                        let m = c["mode"].as_str().unwrap_or("");
                        if m != mode {
                            let t = self.paint("1", &format!("{}{m}", if mode.is_empty() { "" } else { "\n" }));
                            self.say(&t);
                            mode = m.into();
                        }
                        self.say(format!("  {:<56}{}", c["command"].as_str().unwrap_or(""), c["about"].as_str().unwrap_or("")).trim_end());
                    }
                }
                result = json!(list);
            }
            ("update", []) => return update::update(self.h, a.check, a.json),
            ("gui", w) if w.len() < 2 => {
                self.save()?;
                let file = match w.first() {
                    Some(f) if self.h.exists(f) => Some(f.to_string()),
                    Some(f) => return Err(format!("there is no {f}")),
                    None => Some(self.file.clone()).filter(|f| self.h.exists(f)),
                };
                return update::gui(self.h, file.as_deref());
            }
            ("shell", []) if !shell => return self.shell(),
            ("rpc", []) if !shell => return self.rpc(),
            _ => return Err(usage()),
        }
        if a.json && name != "version" && name != "help" {
            self.json(&result);
        }
        Ok(0)
    }

    fn json(&mut self, v: &Value) {
        let t = serde_json::to_string_pretty(v).unwrap_or_default();
        self.say(&t);
    }

    fn help(&mut self, one: Option<&str>) {
        if let Some(c) = one.and_then(|n| COMMANDS.iter().find(|c| c.0 == n)) {
            self.say(&format!("nz {} {}\n  {}", c.0, c.1, c.2));
            return;
        }
        let head = self.paint("1", "netzy");
        self.say(&format!("{head} {}: build a network, type device commands, follow every packet\n", env!("CARGO_PKG_VERSION")));
        for (n, args, about) in COMMANDS {
            let left = format!("nz {n} {args}");
            let left = format!("  {:<41} ", left.trim_end());
            self.say(&format!("{}{about}", self.paint("36", &left)));
        }
        self.say(&format!("\nThe lab is the file {FILE} in this folder; -f NAME uses another one.\n--json prints results for programs. netzy and nz are the same command."));
    }

    // ---- output for people ----

    /// Why the network looks the way it does.
    fn tasks(&mut self, x: &Value) {
        self.say(&self.paint("1", &format!("{}: {}", x["id"].as_str().unwrap_or(""), x["about"].as_str().unwrap_or(""))));
        for (k, t) in x["tasks"].as_array().into_iter().flatten().enumerate() {
            let mark = if t["done"] == true { self.paint("32", "done") } else { self.paint("33", "open") };
            self.say(&format!("  {:>2}  {mark}  {}", k + 1, t["text"].as_str().unwrap_or("")));
        }
        self.say(&if x["finished"] == true { "All of it works. Well done!".to_string() } else { format!("{} of {} done. nz exam looks again, nz answer N shows how.", x["good"], x["tasks"].as_array().map(Vec::len).unwrap_or(0)) });
    }

    fn planned(&mut self, p: &Value) {
        let c = &p["count"];
        let title = self.paint("1", &format!("{} devices, {} cables, {} networks for {} people", c["devices"], c["cables"], c["networks"], c["people"]));
        self.say(&title);
        for s in p["steps"].as_array().into_iter().flatten() {
            self.say(&format!("\n- {}", said(s["key"].as_str().unwrap_or(""), &s["args"])));
            let l: Vec<&str> = s["devices"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if !l.is_empty() {
                let t = self.paint("2", &format!("  {}", l.join(", ")));
                self.say(&t);
            }
        }
        self.say("");
        let rows: Vec<Vec<String>> = p["networks"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| vec![if n["guest"] == true { format!("{} guests", n["name"].as_str().unwrap_or("")).trim().into() } else { n["name"].as_str().unwrap_or("").into() }, n["network"].as_str().unwrap_or("").into(), n["vlan"].to_string(), n["device"].as_str().unwrap_or("").into()])
            .collect();
        self.table(&["FOR", "NETWORK", "VLAN", "GATEWAY"], &rows);
        self.say("\nNext: nz check, nz whatif, nz gui");
    }

    fn table(&mut self, head: &[&str], rows: &[Vec<String>]) {
        let mut wide: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
        for r in rows {
            for (i, c) in r.iter().enumerate() {
                wide[i] = wide[i].max(c.chars().count());
            }
        }
        let line = |cells: Vec<&str>| -> String {
            cells.iter().zip(&wide).map(|(c, w)| format!("{c}{}", " ".repeat(w - c.chars().count() + 2))).collect::<String>().trim_end().to_string()
        };
        let h = self.paint("2", &line(head.to_vec()));
        self.say(&h);
        for r in rows {
            let l = line(r.iter().map(String::as_str).collect());
            self.say(&l);
        }
    }

    fn overview(&mut self, v: &Value) {
        let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
        let devices = list("devices");
        if devices.is_empty() {
            return self.say("The lab is empty. nz add router R1");
        }
        let rows: Vec<Vec<String>> = devices
            .iter()
            .map(|d| {
                let addr: Vec<String> = d["interfaces"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|i| i["addresses"].as_array().cloned().unwrap_or_default().into_iter().map(move |a| format!("{} {}{}", i["short"].as_str().unwrap_or(""), a.as_str().unwrap_or(""), if i["up"] == true { "" } else { " (down)" })))
                    .collect();
                let kind = [d["kind"].as_str().unwrap_or(""), d["vendor"].as_str().unwrap_or("")].join(" ").trim().to_string();
                vec![d["name"].as_str().unwrap_or("").into(), if d["power"] == true { kind } else { format!("{kind}, off") }, addr.join(", ")]
            })
            .collect();
        self.table(&["DEVICE", "KIND", "ADDRESSES"], &rows);
        let rows: Vec<Vec<String>> = list("links")
            .iter()
            .map(|l| vec![short(&l["a"]), short(&l["b"]), if l["up"] == true { "up".into() } else { "down".into() }, format!("{} ms", num(&l["latency_ms"]))])
            .collect();
        if !rows.is_empty() {
            self.say("");
            self.table(&["CABLE FROM", "TO", "STATE", "DELAY"], &rows);
        }
        let rows: Vec<Vec<String>> = list("drawings").iter().map(|x| vec![x["id"].to_string(), x["kind"].as_str().unwrap_or("").into(), x["text"].as_str().unwrap_or("").lines().next().unwrap_or("").into()]).collect();
        if !rows.is_empty() {
            self.say("");
            self.table(&["ID", "KIND", "TEXT"], &rows);
        }
    }

    fn detail(&mut self, d: &Value) {
        let s = |v: &Value| v.as_str().unwrap_or("").to_string();
        let t = self.paint("1", &s(&d["name"]));
        self.say(&format!("{t}  {}{}\n", s(&d["kind"]), if d["power"] == true { "" } else { ", off" }));
        let list = |k: &str| d[k].as_array().cloned().unwrap_or_default();
        let rows: Vec<Vec<String>> = list("interfaces")
            .iter()
            .filter(|i| !i["peer"].is_null() || i["addresses"].as_array().is_some_and(|a| !a.is_empty()))
            .map(|i| {
                let addr: Vec<String> = i["addresses"].as_array().into_iter().flatten().map(&s).collect();
                let sw = &i["switchport"];
                let vlan = if sw.is_null() {
                    i["dot1q"]["vlan"].as_u64().map(|v| v.to_string()).unwrap_or_default()
                } else if sw["trunk"] == true {
                    format!("trunk {}", s(&sw["allowed"]))
                } else {
                    sw["vlan"].to_string()
                };
                vec![s(&i["short"]), s(&i["status"]), addr.join(" "), vlan, short(&i["peer"])]
            })
            .collect();
        self.table(&["PORT", "STATE", "ADDRESS", "VLAN", "CABLE TO"], &rows);
        let rows: Vec<Vec<String>> = list("routes").iter().filter(|r| r["code"] != "L").map(|r| {
            let how = if r["code"] == "C" { "connected".into() } else { r["via"].as_str().map(|v| format!("via {v}")).unwrap_or_default() };
            vec![s(&r["network"]), how, Device::short(&s(&r["interface"]))]
        }).collect();
        if !rows.is_empty() {
            self.say("");
            self.table(&["ROUTE", "", "PORT"], &rows);
        }
    }

    fn storm(&mut self, r: &Value) {
        if r["storm"] == true {
            let t = self.paint("31", "broadcast storm: the switches form a loop, and spanning tree is off. Switch it on in the switches or pull one cable of the loop.");
            self.say(&t);
        }
    }

    fn ping(&mut self, from: &str, r: &Value) {
        self.say(&format!("{from} to {}", r["to"].as_str().unwrap_or("")));
        for (n, p) in r["probes"].as_array().into_iter().flatten().enumerate() {
            let t = match p["result"].as_str().unwrap_or("") {
                "reply" => self.paint("32", &format!("reply in {} ms", num(&p["ms"]))),
                "timeout" => self.paint("31", "no answer"),
                "no-route" => self.paint("31", &format!("{from} has no route there")),
                "unreachable" => self.paint("31", &format!("{} says: unreachable", p["from"].as_str().unwrap_or(""))),
                _ => self.paint("31", &format!("{} says: TTL ran out", p["from"].as_str().unwrap_or(""))),
            };
            self.say(&format!("  {:<3} {t}", n + 1));
        }
        self.say(&format!("{} of {} answered", r["received"], r["sent"]));
        let late = |i: usize| r["probes"][i]["result"].as_str();
        if late(0) == Some("timeout") && r["received"].as_u64() > Some(0) {
            let t = self.paint("2", "The first packets are lost while routers ask for MAC addresses (ARP), as on real devices.");
            self.say(&t);
        }
        self.storm(r);
    }

    fn hops(&mut self, from: &str, r: &Value) {
        self.say(&format!("{from} to {}", r["to"].as_str().unwrap_or("")));
        for (n, h) in r["hops"].as_array().into_iter().flatten().enumerate() {
            let h = h.as_array().cloned().unwrap_or_default();
            let who = h.iter().find_map(|p| p["from"].as_str()).unwrap_or("no answer").to_string();
            let times: Vec<String> = h.iter().map(|p| if p["from"].is_null() { "*".into() } else { format!("{} ms", num(&p["ms"])) }).collect();
            self.say(&format!("  {:<3} {who:<16} {}", n + 1, times.join("  ")));
        }
        if r["reached"] != true {
            self.say("not reached");
        }
        self.storm(r);
    }

    fn steps(&mut self, from: &str, r: &Value, all: bool) {
        self.say(&format!("{from} to {}\n", r["to"].as_str().unwrap_or("")));
        self.events(r, all);
        let p = &r["probes"][0];
        let end = match p["result"].as_str().unwrap_or("") {
            "reply" => self.paint("32", &format!("answered in {} ms", num(&p["ms"]))),
            "unreachable" => self.paint("31", &format!("{} says: unreachable", p["from"].as_str().unwrap_or(""))),
            "no-route" => self.paint("31", "no route"),
            _ => self.paint("31", "no answer"),
        };
        self.say(&format!("\n{end}"));
        self.storm(r);
    }

    fn events(&mut self, r: &Value, all: bool) {
        let events = r["events"].as_array().cloned().unwrap_or_default();
        let start = events.first().map(|e| e["time_us"].as_u64().unwrap_or(0)).unwrap_or(0);
        let kinds: Vec<(String, bool)> = self.lab().map(|e| e.lab.devices.iter().map(|d| (d.name.clone(), d.kind.switches())).collect()).unwrap_or_default();
        let mut shown = 0;
        for e in &events {
            let (k, dev) = (e["kind"].as_str().unwrap_or(""), e["device"].as_str().unwrap_or(""));
            let switch = kinds.iter().any(|(n, s)| n == dev && *s);
            // A switch already says what it does with a frame, and every sent frame arrives.
            if !all && (k == "receive" || k == "deliver" && switch || switch && k == "send") {
                continue;
            }
            shown += 1;
            if shown > 400 && !all {
                self.say("  ... (--all shows everything)");
                break;
            }
            let port = Device::short(e["interface"].as_str().unwrap_or(""));
            let text = e["text"].as_str().unwrap_or("");
            let vlan = e["frame"]["vlan"].as_u64().filter(|_| k == "send").map(|v| format!("  [VLAN {v}]")).unwrap_or_default();
            let word = e["frame"]["protocol"].as_str().unwrap_or("").to_uppercase();
            let proto = if k == "send" && !text.starts_with(&word) { format!("{word} ") } else { String::new() };
            let color = match k {
                "drop" | "storm" | "conflict" => "31",
                "route" | "nat" => "35",
                "ospf" | "stp" | "dhcp" | "vrrp" | "wifi" | "guard" | "address" => "33",
                "learn" | "arp" => "2",
                "deliver" => "32",
                "phase" => "1",
                "again" => "33",
                _ => "36",
            };
            let at = ms(e["time_us"].as_u64().unwrap_or(0) - start);
            let k = self.paint(color, &format!("{k:<8}"));
            self.say(&format!("{at:>8} ms  {dev:<10} {port:<11} {k} {proto}{text}{vlan}"));
        }
    }

    /// The frames as a table, or one of them byte by byte.
    fn packets(&mut self, r: &Value, one: Option<u64>) -> Out {
        let sent: Vec<Value> = r["events"].as_array().into_iter().flatten().filter(|e| e["kind"] == "send").cloned().collect();
        let start = sent.first().and_then(|e| e["time_us"].as_u64()).unwrap_or(0);
        let t = |v: &Value| v.as_str().unwrap_or("").to_string();
        let Some(n) = one else {
            let rows: Vec<Vec<String>> = sent
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    let f = &e["frame"];
                    vec![(i + 1).to_string(), ms(e["time_us"].as_u64().unwrap_or(0) - start), t(&e["device"]), t(&f["from"]), t(&f["to"]), t(&f["protocol"]).to_uppercase(), f["bytes"].to_string(), t(&f["info"])]
                })
                .collect();
            self.table(&["NO", "MS", "SENT BY", "FROM", "TO", "PROTOCOL", "BYTES", "INFO"], &rows);
            return Ok(0);
        };
        let e = (n as usize).checked_sub(1).and_then(|i| sent.get(i)).ok_or(format!("there are {} packets", sent.len()))?;
        let d = self.call(json!({"op": "decode", "seq": e["seq"]}))?;
        self.say(&format!("{n}: {} sends {}", t(&e["device"]), t(&e["frame"]["info"])));
        self.layers(&d);
        Ok(0)
    }

    fn layers(&mut self, d: &Value) {
        let t = |v: &Value| v.as_str().unwrap_or("").to_string();
        for l in d["layers"].as_array().into_iter().flatten() {
            let head = self.paint("1", &format!("\n{} ({} bytes)", t(&l["name"]), l["len"]));
            self.say(&head);
            for f in l["fields"].as_array().into_iter().flatten() {
                self.say(&format!("  {:<28}{}", t(&f["name"]), t(&f["value"])));
                let why = crate::decode::ABOUT.iter().find(|x| f["key"] == x.0).map(|x| x.1).unwrap_or("");
                let why = self.paint("2", &format!("  {:<28}{why}", ""));
                self.say(&why);
            }
        }
        let hex = t(&d["hex"]);
        let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0)).collect();
        self.say("");
        for (i, row) in bytes.chunks(16).enumerate() {
            let left: String = row.iter().map(|x| format!("{x:02x} ")).collect();
            let right: String = row.iter().map(|x| if (32..127).contains(x) { *x as char } else { '.' }).collect();
            self.say(&format!("{:04x}  {left:<48}  {right}", i * 16));
        }
    }

    // ---- device sessions ----

    fn run(&mut self, d: usize, lines: &[&str], as_json: bool) -> Out {
        let e = self.lab()?;
        if e.lab.devices[d].kind != Kind::Host && e.lab.devices[d].vendor.family() == Vendor::Cisco {
            e.exec(d, "run", "enable");
        }
        let mut all = vec![];
        let mut bad = false;
        for l in lines.iter().flat_map(|l| l.split('\n')) {
            let e = self.lab()?;
            let p = e.prompt(d, "run");
            let r = e.exec(d, "run", l);
            bad |= !r["error"].is_null();
            if as_json {
                let mut r = r;
                r["command"] = json!(l);
                all.push(r);
                continue;
            }
            self.say(&format!("{p}{l}"));
            let out = r["output"].as_str().unwrap_or("").to_string();
            if !out.is_empty() {
                self.say(&out);
            }
            if r["closed"] == true {
                break;
            }
        }
        if as_json {
            self.json(&json!(all));
        }
        Ok(bad as i32)
    }

    /// The configuration of a device, or a file.
    fn config_of(&mut self, what: &str) -> Result<String, String> {
        if self.lab()?.lab.find(what).is_ok() {
            return Ok(self.call(json!({"op": "config", "device": what, "compact": true}))?.as_str().unwrap_or("").into());
        }
        self.h.read(what)
    }

    /// All of the lines or none: in the words of the device, or in Cisco's for any device.
    fn set(&mut self, d: &str, lines: &[&str], as_json: bool) -> Out {
        let i = self.lab()?.lab.find(d)?;
        let text = lines.join("\n");
        let before = self.lab()?.dump();
        let r = self.call(json!({"op": "configure", "device": d, "text": text}))?;
        let mut bad: Vec<String> = r["problems"].as_array().into_iter().flatten().map(|p| format!("{}: {}", p["text"].as_str().unwrap_or("").trim(), p["message"].as_str().unwrap_or("").trim())).collect();
        let mut typed: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        if !bad.is_empty() {
            self.e = Some(Engine::load(&before)?.0);
            // Not its own words; perhaps Cisco's.
            if self.lab()?.lab.devices[i].kind != Kind::Host {
                if let Ok(w) = self.call(json!({"op": "wish", "device": d, "text": text})) {
                    let own: Vec<String> = w["commands"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(String::from)).collect();
                    if w["refused"].as_array().is_some_and(|r| r.is_empty()) && !own.is_empty() {
                        let fine = own.iter().all(|c| self.lab().is_ok_and(|e| e.exec(i, "set", c)["error"].is_null()));
                        if fine {
                            bad.clear();
                            typed = own;
                        } else {
                            self.e = Some(Engine::load(&before)?.0);
                        }
                    }
                }
            }
        }
        if as_json {
            self.json(&json!({"typed": if bad.is_empty() { typed } else { vec![] }, "problems": bad}));
        } else if bad.is_empty() {
            for l in &typed {
                self.say(&format!("  {l}"));
            }
        } else {
            for b in &bad {
                let b = self.paint("31", b);
                self.say(&b);
            }
            self.say("nothing was changed");
        }
        Ok(!bad.is_empty() as i32)
    }

    /// The network at work, slowly enough to read along.
    fn live(&mut self, a: &Args) -> Out {
        let pace = match a.speed.as_deref().unwrap_or("slow") {
            "crawl" => 3000,
            "slow" => 1200,
            "normal" => 500,
            "fast" => 100,
            s => return Err(format!("the speed is crawl, slow, normal or fast, not {s}")),
        };
        let s = self.call(json!({"op": "state"}))?;
        let devices = s["devices"].as_array().cloned().unwrap_or_default();
        let mut talks = self.lab()?.lab.traffic();
        for (p, k) in [("ospf", "ospf"), ("stp", "tree")] {
            if devices.iter().any(|d| if k == "ospf" { !d[k].is_null() } else { d[k]["on"] == true }) {
                talks.insert(0, (p.into(), String::new(), String::new()));
            }
        }
        if devices.iter().any(|d| d["kind"] == "host" && d["interfaces"][0]["dhcp"] == true) {
            talks.insert(0, ("dhcp".into(), String::new(), String::new()));
        }
        if talks.is_empty() {
            return Err("nobody here has anything to say yet; computers need a cable and an address".into());
        }
        // Without an end only where somebody is watching.
        let end = a.count.unwrap_or(if self.h.tty() { u64::MAX } else { talks.len() as u64 });
        for n in 0..end {
            let (p, x, y) = talks[n as usize % talks.len()].clone();
            let mut r = if y.is_empty() { self.call(json!({"op": "talk", "protocol": p, "brief": true}))? } else if p != "icmp" { self.call(json!({"op": "talk", "protocol": p, "device": x, "to": y}))? } else { self.call(json!({"op": "ping", "from": x, "to": y, "count": 1, "trace": true}))? };
            // The first packet often gets lost while addresses are asked for; what follows belongs to the same story.
            for _ in 0..4 {
                if y.is_empty() || p != "icmp" || r["received"] == 1 {
                    break;
                }
                let next = self.call(json!({"op": "ping", "from": x, "to": y, "count": 1, "trace": true}))?;
                r["received"] = next["received"].clone();
                let more = next["events"].as_array().cloned().unwrap_or_default();
                if let Some(l) = r["events"].as_array_mut() {
                    l.extend(more);
                }
            }
            let title = if y.is_empty() { p.to_uppercase() } else { format!("{}: {x} to {y}", if p == "icmp" { "PING".into() } else { p.to_uppercase() }) };
            let title = self.paint("1", &format!("\n{title}"));
            self.say(&title);
            let mut told = String::new();
            for e in r["events"].as_array().cloned().unwrap_or_default() {
                let k = e["kind"].as_str().unwrap_or("");
                if k == "receive" {
                    continue;
                }
                let p = e["frame"]["protocol"].as_str().unwrap_or("").to_string();
                if k == "send" && p != told {
                    let t = self.paint("2", &format!("  {}", why(&p)));
                    self.say(&t);
                    told = p;
                }
                self.events(&json!({"events": [e]}), true);
                if a.step && self.h.tty() {
                    if self.h.line().is_none() {
                        return Ok(0);
                    }
                } else {
                    self.h.wait(pace);
                }
            }
            if !y.is_empty() {
                let good = r["received"] == 1 || r["good"] == true;
                let t = if good { self.paint("32", "  answered") } else { self.paint("31", "  no answer") };
                self.say(&t);
            }
        }
        Ok(0)
    }

    fn console(&mut self, d: usize) -> Out {
        let e = self.lab()?;
        let dev = &e.lab.devices[d];
        if !dev.on {
            return Err(format!("{} is switched off; nz power {} on", dev.name, dev.name));
        }
        let (host, banner) = (dev.kind == Kind::Host, dev.banner.clone());
        if self.h.tty() {
            self.say(&self.paint("2", if host { "help lists the commands, exit leaves" } else { "Tab completes, ? helps, exit or quit from the first prompt leaves" }));
        }
        if !banner.is_empty() {
            self.say(&format!("\n{banner}\n"));
        }
        let mut past: Vec<String> = vec![];
        loop {
            let p = self.lab()?.prompt(d, "console");
            let e = self.e.as_mut().unwrap();
            let got = edit::read(self.h, &p, &past, &mut Device_(e, d));
            let (line, finish) = match got {
                Line::Text(l) => (l, false),
                Line::Finish(l) => (l, true),
                Line::Cancel => continue,
                // Ctrl D ends a text that is being pasted, and otherwise the session.
                Line::End if self.h.tty() && self.lab()?.pasting(d, "console") => ("^D".into(), false),
                Line::End => return Ok(0),
            };
            // `?` in a line that was piped in
            if let Some(q) = line.strip_suffix('?').filter(|_| !host && !self.h.tty()) {
                let t = self.lab()?.help(d, "console", q);
                self.say(&t);
                continue;
            }
            if !line.trim().is_empty() && past.last() != Some(&line) {
                past.push(line.clone());
            }
            let mut r = self.lab()?.exec(d, "console", &line);
            if let Some(cmd) = self.lab()?.leave(d, "console").filter(|_| finish) {
                self.print_reply(&r);
                r = self.lab()?.exec(d, "console", cmd);
            }
            self.print_reply(&r);
            self.save()?;
            if r["closed"] == true {
                return Ok(0);
            }
        }
    }

    fn print_reply(&mut self, r: &Value) {
        let out = r["output"].as_str().unwrap_or("").to_string();
        if !out.is_empty() {
            self.say(&out);
        }
        for l in r["log"].as_array().cloned().unwrap_or_default() {
            let t = self.paint("2", &format!("*{}", l.as_str().unwrap_or("")));
            self.say(&t);
        }
    }

    fn shell(&mut self) -> Out {
        self.lab()?;
        if self.h.tty() {
            let t = self.paint("2", "Commands without nz, for example: show, ping PC1 PC2, R1. exit leaves");
            self.say(&t);
        }
        let mut past: Vec<String> = vec![];
        let mut code = 0;
        loop {
            let names: Vec<String> = self.lab()?.lab.devices.iter().map(|d| d.name.clone()).collect();
            let line = match edit::read(self.h, "netzy> ", &past, &mut Shell_(names)) {
                Line::Text(l) | Line::Finish(l) => l,
                Line::Cancel => continue,
                Line::End => return Ok(code),
            };
            let words = split(&line);
            if words.is_empty() {
                continue;
            }
            if past.last() != Some(&line) {
                past.push(line.clone());
            }
            if matches!(words[0].as_str(), "exit" | "quit") {
                return Ok(code);
            }
            let words: Vec<String> = if words[0] == "nz" { words[1..].to_vec() } else { words };
            let r = self.one(&line, &words);
            code = match r.and_then(|c| self.save().map(|_| c)) {
                Ok(c) => c,
                Err(e) => {
                    let t = self.paint("31", &e);
                    self.say(&t);
                    1
                }
            };
        }
    }

    fn rpc(&mut self) -> Out {
        if self.h.exists(&self.file) {
            self.lab()?;
        }
        while let Some(l) = self.h.line() {
            if l.trim().is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(&l).unwrap_or(json!(null));
            // "save" writes the file; nothing else does, so a program decides when.
            if v["op"] == "save" {
                let t = layout(&self.e.get_or_insert_with(Engine::default).dump());
                let file = v["file"].as_str().map(String::from).unwrap_or(self.file.clone());
                let r = self.h.write(&file, &t);
                self.say(&match r {
                    Ok(()) => json!({"ok": true, "result": file}).to_string(),
                    Err(e) => json!({"ok": false, "error": e}).to_string(),
                });
                continue;
            }
            let mut r = self.e.get_or_insert_with(Engine::default).call_text(&l);
            if let Some(id) = v.get("id") {
                let mut x: Value = serde_json::from_str(&r).unwrap_or(json!(null));
                x["id"] = id.clone();
                r = x.to_string();
            }
            self.say(&r);
        }
        self.e = None;
        Ok(0)
    }
}

struct Device_<'a>(&'a mut Engine, usize);
impl Assist for Device_<'_> {
    fn help(&mut self, line: &str) -> Option<String> {
        Some(self.0.help(self.1, "console", line))
    }
    fn complete(&mut self, line: &str) -> Option<String> {
        self.0.complete(self.1, "console", line)
    }
}

struct Shell_(Vec<String>);
impl Assist for Shell_ {
    fn help(&mut self, _: &str) -> Option<String> {
        Some(COMMANDS.iter().filter(|c| !matches!(c.0, "shell" | "rpc")).map(|c| format!("  {:<41} {}", format!("{} {}", c.0, c.1), c.2)).collect::<Vec<_>>().join("\n"))
    }
    fn complete(&mut self, line: &str) -> Option<String> {
        let last = line.rsplit(' ').next()?;
        if last.is_empty() {
            return None;
        }
        let first = !line.trim_start().contains(' ');
        let names = self.0.iter().map(String::as_str);
        let hits: Vec<&str> = names.chain(COMMANDS.iter().map(|c| c.0).filter(|_| first)).filter(|n| n.to_lowercase().starts_with(&last.to_lowercase())).collect();
        let head = &line[..line.len() - last.len()];
        if let [one] = hits.as_slice() {
            return Some(format!("{head}{one} "));
        }
        // Several fit: as far as they agree.
        let first = hits.first()?;
        let same = (0..=first.len()).rev().find(|&n| hits.iter().all(|h| h.get(..n) == first.get(..n)))?;
        (same > last.len()).then(|| format!("{head}{}", &first[..same]))
    }
}

/// What a protocol is there for.
fn why(p: &str) -> &'static str {
    match p {
        "arp" => "ARP: the address is known, the network card is not. The device asks everybody whose it is.",
        "icmp" => "ICMP: are you there? The answer comes back the same way or another one.",
        "ospf" => "OSPF: every ten seconds routers say that they are alive. If one stays silent, the others look for another way.",
        "stp" => "STP: switches agree on one root and close spare cables, so that no packet runs in circles.",
        "dhcp" => "DHCP: a computer without an address asks for one; the server offers, the computer accepts, the server confirms.",
        "ipv6" => "IPv6: every device makes its own address, and asks neighbours and routers instead of shouting to everybody.",
        "vrrp" => "VRRP: two routers share one address. If one fails, the other is the gateway a few seconds later.",
        "lacp" => "LACP: several cables between two switches become one, faster and with a spare.",
        "wifi" => "WPA2: phone and access point prove to each other that they know the password.",
        "rip" => "RIP: every 30 seconds routers tell their neighbours what they reach and how many routers lie on the way.",
        "eigrp" => "EIGRP: routers tell only what has changed, and every message is confirmed.",
        "isis" => "IS-IS: every router describes itself, all pass it on, and each works out its own map.",
        "lldp" => "LLDP: a device tells the other end of the cable its name and its port.",
        "cdp" => "CDP: the same as LLDP, invented by Cisco.",
        "tcp" => "TCP: a connection that numbers every byte and sends again what got lost.",
        "dns" => "DNS: finds the address that belongs to a name.",
        "udp" => "UDP: a small packet that finds out which routers are on the way.",
        x if crate::apps::PROTOCOLS.iter().any(|p| p.name == x) => crate::apps::PROTOCOLS.iter().find(|p| p.name == x).unwrap().title,
        _ => "UDP: a small packet that finds out which routers are on the way.",
    }
}

/// The network as an SVG picture.
fn picture(s: &Value) -> String {
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
    let devices = s["devices"].as_array().cloned().unwrap_or_default();
    let spot = |i: usize, d: &Value| d["x"].as_f64().zip(d["y"].as_f64()).unwrap_or(((i % 4) as f64 * 240.0, (i / 4) as f64 * 160.0));
    // Boxes need room between them, whatever the places were made for.
    let all: Vec<(f64, f64)> = devices.iter().enumerate().map(|(i, d)| spot(i, d)).collect();
    let near = all.iter().enumerate().flat_map(|(i, a)| all[i + 1..].iter().map(move |b| ((a.0 - b.0).abs() / 230.0).max((a.1 - b.1).abs() / 110.0))).fold(f64::MAX, f64::min);
    let wide = if near > 0.0 { (1.0 / near).clamp(1.0, 4.0) } else { 1.0 };
    let spot = |i: usize, d: &Value| (spot(i, d).0 * wide, spot(i, d).1 * wide);
    let at: std::collections::BTreeMap<String, (f64, f64)> = devices.iter().enumerate().map(|(i, d)| (d["name"].as_str().unwrap_or("").to_string(), spot(i, d))).collect();
    let end = |e: &Value| e.as_str().and_then(|e| at.get(e.split(':').next()?)).copied().unwrap_or_default();
    let mut body = String::new();
    let (mut x0, mut y0, mut x1, mut y1) = (0f64, 0f64, 200f64, 100f64);
    if let Some(p) = at.values().next() {
        (x0, y0, x1, y1) = (p.0, p.1, p.0, p.1);
    }
    let mut room = |x: f64, y: f64| {
        (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x), y1.max(y));
    };
    let colors = ["#5b8fb9", "#5fa777", "#c79a3e", "#b0685e", "#8573b5", "#4f9a9a"];
    for n in s["drawings"].as_array().into_iter().flatten() {
        let f = |k: &str| n[k].as_f64().unwrap_or(0.0) * wide;
        let color = colors[n["color"].as_u64().unwrap_or(0) as usize % 6];
        room(f("x"), f("y"));
        room(f("x") + f("w"), f("y") + f("h"));
        if n["kind"] == "area" {
            body += &format!("<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{color}\" fill-opacity=\".15\" stroke=\"{color}\"/>\n", f("x"), f("y"), f("w"), f("h"));
        }
        for (i, l) in n["text"].as_str().unwrap_or("").lines().enumerate() {
            body += &format!("<text x=\"{}\" y=\"{}\" fill=\"#33443f\">{}</text>\n", f("x") + 10.0, f("y") + 20.0 + i as f64 * 17.0, esc(l));
        }
    }
    for l in s["links"].as_array().into_iter().flatten() {
        let ((ax, ay), (bx, by)) = (end(&l["a"]), end(&l["b"]));
        let look = if l["up"] == true { "stroke=\"#2f7bb5\"" } else { "stroke=\"#b5402f\" stroke-dasharray=\"6 5\"" };
        body += &format!("<line x1=\"{ax}\" y1=\"{ay}\" x2=\"{bx}\" y2=\"{by}\" stroke-width=\"2.5\" {look}/>\n");
        for (e, (x, y), (tx, ty)) in [(&l["a"], (ax, ay), (bx, by)), (&l["b"], (bx, by), (ax, ay))] {
            let port = e.as_str().and_then(|e| e.split_once(':')).map(|p| Device::short(p.1)).unwrap_or_default();
            let far = ((tx - x).hypot(ty - y)).max(1.0);
            let k = (75.0 / far).min(0.4);
            body += &format!("<text x=\"{:.0}\" y=\"{:.0}\" font-size=\"10\" fill=\"#5c6f6a\" text-anchor=\"middle\">{}</text>\n", x + (tx - x) * k, y + (ty - y) * k - 5.0, esc(&port));
        }
    }
    for (i, d) in devices.iter().enumerate() {
        let (x, y) = spot(i, d);
        room(x - 70.0, y - 30.0);
        room(x + 70.0, y + 50.0);
        let fill = match (d["power"] == true, d["kind"].as_str()) {
            (false, _) => "#8b9693",
            (_, Some("host")) => "#3d6f94",
            (_, Some("router")) => "#24504c",
            _ => "#2b3a3a",
        };
        let what = [d["vendor"].as_str(), d["kind"].as_str()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        body += &format!("<rect x=\"{}\" y=\"{}\" width=\"110\" height=\"40\" rx=\"6\" fill=\"{fill}\"/>\n<text x=\"{x}\" y=\"{}\" fill=\"#fff\" font-weight=\"600\" text-anchor=\"middle\">{}</text>\n<text x=\"{x}\" y=\"{}\" fill=\"#d5e1de\" font-size=\"10\" text-anchor=\"middle\">{}</text>\n", x - 55.0, y - 20.0, y - 1.0, esc(d["name"].as_str().unwrap_or("")), y + 13.0, esc(&what));
        let ip = d["interfaces"].as_array().into_iter().flatten().find_map(|f| f["addresses"][0].as_str()).filter(|_| d["kind"] == "host").unwrap_or("");
        body += &format!("<text x=\"{x}\" y=\"{}\" fill=\"#33443f\" font-size=\"11\" text-anchor=\"middle\">{ip}</text>\n", y + 35.0);
    }
    let (w, h) = (x1 - x0 + 60.0, y1 - y0 + 60.0);
    format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{} {} {w} {h}\" width=\"{w}\" height=\"{h}\" font-family=\"sans-serif\" font-size=\"13\">\n<rect x=\"{}\" y=\"{}\" width=\"{w}\" height=\"{h}\" fill=\"#f3f7f5\"/>\n{body}</svg>\n", x0 - 30.0, y0 - 30.0, x0 - 30.0, y0 - 30.0)
}

/// Words of a shell line; quotes keep spaces.
fn split(line: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let (mut quote, mut open) = (None, false);
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                if !open {
                    out.push(String::new());
                    open = true;
                }
            }
            (None, c) if c.is_whitespace() => open = false,
            (_, c) => {
                if !open {
                    out.push(String::new());
                    open = true;
                }
                out.last_mut().unwrap().push(c);
            }
        }
    }
    out
}

fn num(v: &Value) -> String {
    ms((v.as_f64().unwrap_or(0.0) * 1000.0).round() as u64)
}

fn short(v: &Value) -> String {
    match v.as_str().and_then(|s| s.split_once(':')) {
        Some((d, p)) => format!("{d}:{}", Device::short(p)),
        None => String::new(),
    }
}

/// The lab file: one line per cable and per configuration line, so that Git shows what changed.
fn layout(v: &Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(v).unwrap_or_default())
}

/// Sentences behind the keys of `plan` and `check`. The app has them in many languages.
fn said(key: &str, args: &Value) -> String {
    let t = match key {
        "small" => "One switch is enough for {people} people. The router does the rest: it joins the departments and leads to the internet.",
        "core" => "{switches} switch(es) with {ports} ports for {people} people, and one strong switch in the middle that joins them. A fifth of the ports stays free.",
        "double" => "Everything in the middle exists twice, and every switch has a cable to both. If one breaks, the traffic goes the other way by itself.",
        "groups" => "Every department has a network of its own (VLAN). They do not disturb each other, and rules can be set for each.",
        "addresses" => "Addresses can be read: in {example} the second number is the building, the third the department or floor. The gateway is always .1, here {gateway}.",
        "guests" => "Guests get out to the internet and nowhere else. A rule at their gateway stops everything on its way to the company.",
        "branches" => "Every branch has a router and a switch, and a line to the head office.",
        "branches_two" => "Every branch has a router and a switch, and two lines to the head office, each to another router.",
        "ospf" => "{count} devices tell each other the ways (OSPF). Nobody writes routes by hand, and when a cable breaks they find another way.",
        "areas" => "With {count} branches each one gets an OSPF area. A fault in one branch does not bother the others.",
        "line" => "One line to the internet. If it breaks, there is no internet until it is repaired; a second line would help.",
        "lines" => "Two lines to the internet, best from two providers. When the first one fails, the second takes over.",
        "lines_edges" => "Two lines to the internet at two routers. One line or one router may fail.",
        "six" => "Every device inside the company has an IPv6 address as well, and the routers find the way with OSPFv3. Towards the internet and for guests it stays off, because the rules there look at IPv4 only.",
        "mixed" => "Several vendors work together here, because all of them speak the same standards.",
        "world" => "The provider and the internet are played by a few devices, so that everything can be tested.",
        "dhcp" => "Computers get their address by themselves (DHCP), here {first} to {last}. Nobody types addresses; the first nine stay free for printers and servers.",
        "nat" => "Private addresses do not exist on the internet. The router lets everybody out with its one public address and brings the answers back (NAT).",
        "nat_none" => "This router does not translate addresses (NAT), so the provider knows the private networks here. In a real network a firewall or another router has to do that.",
        "host_dhcp" => "asks for an address, and nobody gives one",
        "nat_sides" => "translates addresses, but its interfaces do not say what is inside and what is outside",
        "twice" => "{address} is also used by {other}",
        "loose" => "has no cable",
        "host_address" => "has no address",
        "host_gateway" => "has no gateway, so it only reaches its own network",
        "gateway_outside" => "the gateway {gateway} is not in its network {network}",
        "gateway_nobody" => "nobody has the address of its gateway {gateway}",
        "closed" => "{port} to {other} is shut down",
        "no_vlan" => "{port} is in VLAN {vlan}, which does not exist here",
        "half_trunk" => "{port} to {other} is a trunk at one end only",
        "vlan_differs" => "{port} is in VLAN {vlan}, the other end at {other} in VLAN {there}",
        "trunk_misses" => "the trunk {port} to {other} does not carry VLAN {vlans} at both ends",
        "not_routing" => "has several gateways and does not route (ip routing is missing)",
        "ospf_problem" | "gate_problem" | "bundle_problem" => "{port}: {why}",
        "ospf6_problem" => "IPv6, {port}: {why}",
        "igp_problem" => "{protocol}, {port}: {why}",
        "ospf6_id" => "OSPFv3 has no router id and does nothing: it needs one, or an IPv4 address",
        "six_off" => "it has IPv6 addresses, but does not pass IPv6 on: computers behind it get no IPv6 address",
        "six_silent" => "{port} does not say its IPv6 network: computers there get no address",
        "six_length" => "{port}: computers make themselves an address only in a network with /64, not /{length}",
        "six_open" => "{port} has rules for IPv4 only: IPv6 packets pass them by",
        "gateway_alone" => "its gateway {gateway} is one router alone; {shared} is the address both share",
        "bgp_problem" => "BGP {peer}: {why}",
        "empty_rules" => "{port} uses the access list {list}, which is empty: everything passes",
        "unsaved" => "the configuration is not saved; it is gone when the power goes",
        k => k,
    };
    let mut t = t.to_string();
    for (k, v) in args.as_object().into_iter().flatten() {
        t = t.replace(&format!("{{{k}}}"), &v.as_str().map(String::from).unwrap_or_else(|| v.to_string()));
    }
    t
}
