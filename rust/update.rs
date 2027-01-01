//! `netzy update` and `netzy gui`: finds every copy of netzy on this computer, updates each one the way it was
//! installed, and keeps Netzy Lab, the graphical program, at the same version.
use crate::cli::Host;
use serde_json::{json, Value};

const REPO: &str = "bayramkotan/netzy";
const LAB: &str = "kotan-tech/netzy-lab";
pub const MINE: &str = env!("CARGO_PKG_VERSION");

/// How a program is started: `Show` leaves the terminal to it, `Catch` returns what it writes, `Detach` lets it run on.
#[derive(Clone, Copy, PartialEq)]
pub enum How {
    Show,
    Catch,
    Detach,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Pip,
    Pipx,
    Uv,
    Cargo,
    Npm,
    /// One file from the release page.
    File,
    /// It came with Netzy Lab and is renewed with it.
    Lab,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Pip => "pip",
            Kind::Pipx => "pipx",
            Kind::Uv => "uv",
            Kind::Cargo => "cargo",
            Kind::Npm => "npm",
            Kind::File => "release file",
            Kind::Lab => "with Netzy Lab",
        }
    }
}

struct Copy {
    /// The commands on the PATH, the first one decides.
    at: Vec<String>,
    kind: Kind,
    python: String,
    version: String,
    latest: Result<String, String>,
}

struct Place {
    windows: bool,
    os: String,
    arch: String,
    home: String,
    data: String,
    path: Vec<String>,
    /// Where Netzy Lab is, or would be put.
    lab: String,
    /// The package manager of the system put it there: only that may replace it.
    packaged: bool,
}

/// Where the .deb, .rpm and Arch packages put Netzy Lab.
const PACKAGED: &str = "/usr/lib/netzy-lab";

fn numbers(v: &str) -> Vec<u64> {
    v.trim().trim_start_matches('v').split('.').map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)).collect()
}

pub fn newer(a: &str, b: &str) -> bool {
    numbers(a) > numbers(b)
}

fn place(h: &mut dyn Host) -> Place {
    let i = h.info();
    let t = |k: &str| i[k].as_str().unwrap_or("").to_string();
    let mut p = Place {
        windows: t("os") == "windows",
        os: t("os"),
        arch: t("arch"),
        home: t("home"),
        data: t("data"),
        path: i["path"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(String::from)).collect(),
        lab: String::new(),
        packaged: false,
    };
    p.lab = if p.windows { p.join(&[&p.data, "Programs", "netzy-lab"]) } else { p.join(&[&p.home, ".local", "opt", "netzy-lab"]) };
    if p.os == "linux" && !h.exists(&p.lab_program()) && h.exists(&format!("{PACKAGED}/netzy_lab")) {
        p.lab = PACKAGED.into();
        p.packaged = true;
    }
    p
}

impl Place {
    fn join(&self, parts: &[&str]) -> String {
        parts.join(if self.windows { "\\" } else { "/" })
    }
    /// `~/.local/bin/nz`, for reading.
    fn short(&self, p: &str) -> String {
        match p.strip_prefix(&self.home) {
            Some(r) if !self.home.is_empty() && !self.windows => format!("~{r}"),
            _ => p.into(),
        }
    }
    fn lab(&self) -> String {
        self.lab.clone()
    }
    fn lab_program(&self) -> String {
        self.join(&[&self.lab(), if self.windows { "netzy_lab.exe" } else { "netzy_lab" }])
    }
    fn lab_asset(&self, v: &str) -> Option<String> {
        match (self.os.as_str(), self.arch.as_str()) {
            ("linux", "x86_64") => Some(format!("netzy-lab_v{v}_linux-x86_64.tar.gz")),
            ("windows", "x86_64") => Some(format!("netzy-lab_v{v}_windows-x86_64.zip")),
            _ => None,
        }
    }
    fn temp(&self) -> String {
        if self.windows { self.join(&[&self.data, "Temp", "netzy-update"]) } else { self.join(&[&self.home, ".cache", "netzy-update"]) }
    }
}

fn catch(h: &mut dyn Host, cmd: &[&str]) -> Result<String, String> {
    match h.exec(cmd, How::Catch) {
        Ok((0, t)) => Ok(t),
        Ok((_, t)) => Err(t.trim().to_string()),
        Err(e) => Err(e),
    }
}

/// Starts a tool of the package managers. On Windows npm is a script and needs the shell.
fn tool(p: &Place, name: &str) -> Vec<String> {
    if p.windows && name == "npm" { vec!["cmd".into(), "/C".into(), "npm".into()] } else { vec![name.into()] }
}

fn fetch(h: &mut dyn Host, url: &str) -> Result<Value, String> {
    let t = catch(h, &["curl", "-fsSL", "--max-time", "20", "-A", "netzy-update (github.com/bayramkotan/netzy)", url])
        .map_err(|e| if e.is_empty() { format!("{url} does not answer") } else { e.lines().last().unwrap_or("").to_string() })?;
    serde_json::from_str(&t).map_err(|_| format!("{url}: the answer is not understood"))
}

fn latest(h: &mut dyn Host, k: Kind) -> Result<String, String> {
    let (url, at): (String, &[&str]) = match k {
        Kind::Pip | Kind::Pipx | Kind::Uv => ("https://pypi.org/pypi/netzy/json".into(), &["info", "version"]),
        Kind::Cargo => ("https://crates.io/api/v1/crates/netzy".into(), &["crate", "max_version"]),
        Kind::Npm => ("https://registry.npmjs.org/netzy-js/latest".into(), &["version"]),
        Kind::File | Kind::Lab => (format!("https://api.github.com/repos/{REPO}/releases/latest"), &["tag_name"]),
    };
    let v = fetch(h, &url)?;
    let v = at.iter().fold(&v, |v, k| &v[*k]);
    v.as_str().map(|v| v.trim_start_matches('v').to_string()).ok_or("the version is missing in the answer".into())
}

/// Every netzy on the PATH and in the usual places, each installation once.
fn copies(h: &mut dyn Host, p: &Place) -> Vec<Copy> {
    let mut dirs = p.path.clone();
    for more in [[".local", "bin"], [".cargo", "bin"]] {
        dirs.push(p.join(&[&p.home, more[0], more[1]]));
    }
    let names: &[&str] = if p.windows { &["netzy.exe", "netzy.cmd", "nz.exe", "nz.cmd"] } else { &["netzy", "nz"] };
    let mut out: Vec<(String, Copy)> = vec![];
    let mut seen: Vec<String> = vec![];
    for d in dirs {
        let d = d.trim_end_matches(['/', '\\']).to_string();
        for n in names {
            let file = p.join(&[&d, n]);
            if d.is_empty() || seen.contains(&file) || !h.exists(&file) {
                continue;
            }
            seen.push(file.clone());
            let real = h.real(&file);
            let r = real.replace('\\', "/").to_lowercase();
            let near = p.join(&[&d, "node_modules", "netzy-js"]);
            let pipx = [p.join(&[&p.home, "pipx", "venvs", "netzy"]), p.join(&[&p.data, "pipx", "pipx", "venvs", "netzy"])];
            let mut python = String::new();
            // On Windows a small nz.cmd leads to the program inside Netzy Lab.
            let lab = p.lab().replace('\\', "/").to_lowercase() + "/";
            let leads = p.windows && n.ends_with(".cmd") && h.read(&file).is_ok_and(|t| t.contains("\\netzy-lab\\nz.exe"));
            let kind = if leads || r.starts_with(&lab) || r.starts_with("/usr/lib/netzy-lab/") {
                Kind::Lab
            } else if r.contains("/node_modules/netzy-js/") || p.windows && h.exists(&near) {
                Kind::Npm
            } else if r.contains("/pipx/") && r.contains("/venvs/netzy/") || p.windows && d.to_lowercase().ends_with(".local\\bin") && pipx.iter().any(|x| h.exists(x)) {
                Kind::Pipx
            } else if r.contains("/uv/tools/netzy/") {
                Kind::Uv
            } else if r.contains("/.cargo/bin/") {
                Kind::Cargo
            } else {
                python = if p.windows {
                    let up = d.rsplit_once('\\').map(|x| x.0.to_string()).unwrap_or_default();
                    [p.join(&[&d, "python.exe"]), p.join(&[&up, "python.exe"])].into_iter().find(|x| h.exists(x)).unwrap_or_default()
                } else {
                    let first = h.read(&real).ok().and_then(|t| t.lines().next().map(String::from)).unwrap_or_default();
                    // Long paths: #!/bin/sh and '''exec' /path/python in the second line.
                    let long = h.read(&real).ok().and_then(|t| t.lines().nth(1).and_then(|l| l.strip_prefix("'''exec' ")).map(|l| l.split(" \"$0\"").next().unwrap_or("").trim_matches('"').to_string()));
                    first.strip_prefix("#!").filter(|x| x.contains("python")).map(|x| x.trim().trim_matches('"').to_string()).or(long).unwrap_or_default()
                };
                let py = python.replace('\\', "/");
                match () {
                    _ if py.contains("/pipx/") => Kind::Pipx,
                    _ if py.contains("/uv/tools/") => Kind::Uv,
                    _ if !py.is_empty() => Kind::Pip,
                    // `pip install --user` on Windows keeps its programs far from python.exe.
                    _ if p.windows && r.contains("/python") && r.contains("/scripts/") => {
                        python = "py".into();
                        Kind::Pip
                    }
                    _ => Kind::File,
                }
            };
            // nz and netzy of one installation stand in the same folder or point there.
            let key = format!("{:?} {python} {}", kind, if kind == Kind::File { real.clone() } else { String::new() });
            if let Some((_, c)) = out.iter_mut().find(|(k, _)| *k == key) {
                c.at.push(file);
                continue;
            }
            let version = version_of(h, p, &file);
            out.push((key, Copy { at: vec![file], kind, python, version, latest: Err(String::new()) }));
        }
    }
    out.into_iter().map(|x| x.1).collect()
}

fn version_of(h: &mut dyn Host, p: &Place, file: &str) -> String {
    let t = if p.windows && file.ends_with(".cmd") { catch(h, &["cmd", "/C", file, "--version"]) } else { catch(h, &[file, "--version"]) };
    t.ok().and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("netzy ").map(|v| v.trim().to_string()))).unwrap_or("?".into())
}

fn update_copy(h: &mut dyn Host, p: &Place, c: &Copy, to: &str) -> Result<(), String> {
    let show = |h: &mut dyn Host, cmd: &[&str]| -> Result<(), String> {
        h.print(&format!("  $ {}\n", cmd.join(" ")));
        match h.exec(cmd, How::Show) {
            Ok((0, _)) => Ok(()),
            Ok((n, _)) => Err(format!("{} ended with {n}", cmd[0])),
            Err(e) => Err(e),
        }
    };
    match c.kind {
        Kind::Pip => {
            let want = format!("netzy=={to}");
            let base = [c.python.as_str(), "-m", "pip", "install", "--upgrade", "--no-cache-dir", want.as_str()];
            h.print(&format!("  $ {}\n", base.join(" ")));
            match catch(h, &base) {
                Ok(_) => Ok(()),
                // The system's own Python: whoever put netzy there has agreed to this before.
                Err(e) if e.contains("externally-managed-environment") => {
                    let mut cmd = base.to_vec();
                    cmd.insert(4, "--break-system-packages");
                    if c.at[0].starts_with(&p.home) {
                        cmd.insert(4, "--user");
                    }
                    show(h, &cmd)
                }
                Err(e) if e.contains("No module named pip") => {
                    show(h, &["uv", "pip", "install", "--python", &c.python, &want]).map_err(|_| "this Python has no pip and no uv was found".into())
                }
                Err(e) => Err(e.lines().rev().find(|l| l.contains("ERROR")).or(e.lines().last()).unwrap_or("pip failed").to_string()),
            }
        }
        Kind::Pipx => show(h, &["pipx", "upgrade", "netzy"]),
        Kind::Uv => show(h, &["uv", "tool", "upgrade", "netzy"]),
        Kind::Cargo => {
            aside(h, p, c, true);
            let r = show(h, &["cargo", "install", "netzy", "--version", to, "--locked", "--force"]);
            aside(h, p, c, false);
            r
        }
        Kind::Npm => {
            let mut cmd = tool(p, "npm");
            cmd.extend(["install".into(), "-g".into(), format!("netzy-js@{to}")]);
            show(h, &cmd.iter().map(String::as_str).collect::<Vec<_>>())
        }
        Kind::Lab => Err("it is renewed with Netzy Lab".into()),
        Kind::File => {
            let arch = match (p.os.as_str(), p.arch.as_str()) {
                ("linux", "x86_64") => "linux-x86_64",
                ("windows", "x86_64") => "windows-x86_64",
                ("macos", "aarch64") => "macos-arm64",
                ("macos", "x86_64") => "macos-x86_64",
                _ => return Err("there is no release file for this computer; pip install netzy builds one".into()),
            };
            let name = format!("netzy_v{to}_{arch}.{}", if p.windows { "zip" } else { "tar.gz" });
            let dir = p.temp();
            h.write(&p.join(&[&dir, "about.txt"]), "Files of netzy update. May be deleted.\n")?;
            let file = p.join(&[&dir, &name]);
            show(h, &["curl", "-fSL", "--progress-bar", "-o", &file, &format!("https://github.com/{REPO}/releases/download/v{to}/{name}")])?;
            catch(h, &["tar", "-xf", &file, "-C", &dir])?;
            let new = p.join(&[&dir, if p.windows { "nz.exe" } else { "nz" }]);
            aside(h, p, c, true);
            for at in &c.at {
                let at = h.real(at);
                h.copy(&new, &at)?;
            }
            Ok(())
        }
    }
}

/// Windows does not let a running program be overwritten, but it may be renamed.
fn aside(h: &mut dyn Host, p: &Place, c: &Copy, before: bool) {
    if !p.windows {
        return;
    }
    for at in &c.at {
        let old = format!("{at}.old");
        if before {
            let _ = h.rename(at, &old);
        } else if !h.exists(at) {
            let _ = h.rename(&old, at); // it did not work: back to what was there
        }
    }
}

// ---- Netzy Lab ----

pub fn lab_version(h: &mut dyn Host) -> Option<String> {
    let p = place(h);
    let f = p.join(&[&p.lab(), "data", "flutter_assets", "version.json"]);
    let v = h.read(&f).ok().and_then(|t| serde_json::from_str::<Value>(t.trim_start_matches('\u{feff}')).ok());
    match v.as_ref().and_then(|v| v["version"].as_str()) {
        Some(v) => Some(v.into()),
        // The program is there, but half: "?" is older than everything, so it is put in order.
        None => h.exists(&p.lab_program()).then(|| "?".into()),
    }
}

/// The packages of Netzy Lab stand on the page of netzy, under tags of their own: lab-v0.2.5.
fn lab_open(h: &mut dyn Host) -> Option<String> {
    let v = fetch(h, &format!("https://api.github.com/repos/{REPO}/releases?per_page=50")).ok()?;
    let mut best: Option<String> = None;
    for r in v.as_array()?.iter().filter(|r| r["draft"] != true && r["assets"].as_array().is_some_and(|a| !a.is_empty())) {
        if let Some(t) = r["tag_name"].as_str().and_then(|t| t.strip_prefix("lab-v")) {
            if best.as_ref().is_none_or(|b| newer(t, b)) {
                best = Some(t.into());
            }
        }
    }
    best
}

fn lab_address(v: &str, file: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/lab-v{v}/{file}")
}

/// The newest Netzy Lab there is for everybody, and without one the newest this account can get.
pub fn lab_latest(h: &mut dyn Host) -> Result<String, String> {
    if let Some(v) = lab_open(h) {
        return Ok(v);
    }
    let r = catch(h, &["gh", "release", "view", "--repo", LAB, "--json", "tagName", "--jq", ".tagName"]);
    match r {
        Ok(t) if !t.trim().is_empty() => Ok(t.trim().trim_start_matches('v').to_string()),
        Ok(_) => Err("Netzy Lab has no release yet".into()),
        Err(e) if e.contains("gh auth login") || e.contains("not logged") => Err("GitHub asks who you are: gh auth login".into()),
        Err(e) if e.contains("Could not resolve") || e.contains("404") || e.contains("Not Found") => Err("Netzy Lab is not open to everybody yet; this GitHub account cannot see it".into()),
        Err(e) if e.contains("No such file") || e.contains("not found") || e.contains("cannot find") || e.contains("ENOENT") => {
            Err("Netzy Lab comes through GitHub's program gh, which is not installed: https://cli.github.com".into())
        }
        Err(e) => Err(e.lines().next().unwrap_or("GitHub does not answer").to_string()),
    }
}

/// A package of the system is replaced by the next package; this needs the administrator and is left to the user.
fn by_package(h: &mut dyn Host, v: &str) -> String {
    let (file, with) = [
        ("/usr/bin/pacman", format!("netzy-lab_v{v}_linux-x86_64.pkg.tar.zst"), "pacman -U"),
        ("/usr/bin/apt", format!("netzy-lab_v{v}_linux-x86_64.deb"), "apt install"),
        ("/usr/bin/zypper", format!("netzy-lab_v{v}_linux-x86_64.rpm"), "zypper install --allow-unsigned-rpm"),
        ("/usr/bin/dnf", format!("netzy-lab_v{v}_linux-x86_64.rpm"), "dnf install"),
    ]
    .into_iter()
    .find(|x| h.exists(x.0))
    .map(|x| (x.1, x.2))
    .unwrap_or((format!("netzy-lab_v{v}_linux-x86_64.rpm"), "rpm -U"));
    let get = if lab_open(h).as_deref() == Some(v) { format!("curl -fL -o /tmp/{file} {}", lab_address(v, &file)) } else { format!("gh release download v{v} -R {LAB} -p {file} -D /tmp --clobber") };
    format!("Netzy Lab was installed as a package here, and the next package replaces it:\n    {get}\n    sudo {with} /tmp/{file}")
}

/// Downloads Netzy Lab and installs it for this user.
/// On Windows a running program cannot be replaced: with `after`, the installation waits for that process to end.
pub fn lab_install(h: &mut dyn Host, v: &str, after: Option<u64>) -> Result<(), String> {
    let p = place(h);
    if p.packaged {
        return Err(by_package(h, v));
    }
    let asset = p.lab_asset(v).ok_or("on this system Netzy Lab is not installed by nz; its packages are on https://github.com/bayramkotan/netzy/releases")?;
    let dir = p.temp();
    h.write(&p.join(&[&dir, "about.txt"]), "Files of netzy update. May be deleted.\n")?;
    let file = p.join(&[&dir, &asset]);
    if lab_open(h).as_deref() == Some(v) {
        catch(h, &["curl", "-fsSL", "-o", &file, &lab_address(v, &asset)])?;
    } else {
        let tag = format!("v{v}");
        catch(h, &["gh", "release", "download", &tag, "--repo", LAB, "--pattern", &asset, "--dir", &dir, "--clobber"])?;
    }
    catch(h, &["tar", "-xf", &file, "-C", &dir])?;
    let made = p.join(&[&dir, asset.trim_end_matches(".tar.gz").trim_end_matches(".zip")]);
    if p.windows {
        let script = p.join(&[&made, "install.ps1"]);
        let mut cmd = vec!["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script.as_str()];
        let pid = after.map(|n| n.to_string());
        if let Some(pid) = &pid {
            cmd.extend(["-After", pid.as_str()]);
            return h.exec(&cmd, How::Detach).map(|_| ());
        }
        catch(h, &cmd)?;
        catch(h, &["cmd", "/C", "rmdir", "/S", "/Q", &dir]).ok();
    } else {
        catch(h, &["sh", &p.join(&[&made, "install.sh"])])?;
        catch(h, &["rm", "-r", &made, &file]).ok();
    }
    match lab_version(h) {
        Some(x) if x == v => Ok(()),
        x => Err(format!("after the installation Netzy Lab is {}, not {v}", x.unwrap_or("missing".into()))),
    }
}

/// What a program that updates Netzy Lab from inside needs.
pub fn lab_ask(h: &mut dyn Host, request: &str) -> String {
    let q: Value = serde_json::from_str(request).unwrap_or_default();
    let wait = q["pid"].as_u64().filter(|_| place(h).windows);
    let r = match q["do"].as_str().unwrap_or("") {
        "check" => lab_latest(h).map(|v| json!({"latest": v, "installed": lab_version(h)})),
        "install" => lab_latest(h).and_then(|v| lab_install(h, &v, wait).map(|_| json!({"latest": v, "leave": wait.is_some()}))),
        _ => Err("check or install".into()),
    };
    match r {
        Ok(v) => json!({"ok": true, "result": v}).to_string(),
        Err(e) => json!({"ok": false, "error": e}).to_string(),
    }
}

// ---- the commands ----

fn paint(h: &mut dyn Host, code: &str, t: &str) -> String {
    if h.color() { format!("\x1b[{code}m{t}\x1b[0m") } else { t.into() }
}

pub fn update(h: &mut dyn Host, check: bool, as_json: bool) -> Result<i32, String> {
    let p = place(h);
    let mut list = copies(h, &p);
    let mut known: Vec<(Kind, Result<String, String>)> = vec![];
    for c in &mut list {
        if c.kind == Kind::Lab {
            c.latest = Ok(c.version.clone());
            continue;
        }
        let k = if matches!(c.kind, Kind::Pipx | Kind::Uv) { Kind::Pip } else { c.kind };
        if !known.iter().any(|x| x.0 == k) {
            let v = latest(h, k);
            known.push((k, v));
        }
        c.latest = known.iter().find(|x| x.0 == k).unwrap().1.clone();
    }
    let lab = lab_version(h);
    let lab_new = lab.as_ref().map(|_| lab_latest(h));
    let old = |c: &Copy| c.kind != Kind::Lab && c.latest.as_ref().is_ok_and(|l| c.version == "?" || newer(l, &c.version));
    let lab_old = matches!((&lab, &lab_new), (Some(a), Some(Ok(b))) if newer(b, a));
    if as_json {
        let rows: Vec<Value> = list.iter().map(|c| json!({"paths": c.at, "source": c.kind.name(), "installed": c.version, "latest": c.latest.as_ref().ok(), "error": c.latest.as_ref().err(), "update": old(c)})).collect();
        let v = json!({"copies": rows, "lab": lab.as_ref().map(|v| json!({"path": p.lab(), "installed": v, "latest": lab_new.as_ref().and_then(|x| x.as_ref().ok()), "error": lab_new.as_ref().and_then(|x| x.as_ref().err()), "update": lab_old}))});
        h.print(&format!("{}\n", serde_json::to_string_pretty(&v).unwrap()));
        return Ok(i32::from(list.iter().any(old) || lab_old));
    }
    if list.is_empty() {
        h.print("No netzy was found on the PATH. This copy runs from elsewhere.\n");
    }
    let mut rows: Vec<[String; 5]> = vec![];
    for c in &list {
        let (new, word) = match &c.latest {
            Ok(_) if c.kind == Kind::Lab => ("-".into(), "comes with Netzy Lab"),
            Ok(l) if old(c) => (l.clone(), "update"),
            Ok(l) if newer(&c.version, l) => (l.clone(), "newer than the published one"),
            Ok(l) => (l.clone(), "up to date"),
            Err(e) => ("?".into(), e.as_str()),
        };
        rows.push([format!("netzy, {}", c.kind.name()), c.version.clone(), new, word.into(), p.short(&c.at[0])]);
    }
    if let (Some(v), Some(n)) = (&lab, &lab_new) {
        let (new, word) = match n {
            Ok(l) => (l.clone(), if lab_old { "update" } else { "up to date" }),
            Err(e) => ("?".into(), e.as_str()),
        };
        rows.push(["Netzy Lab".into(), v.clone(), new, word.into(), p.short(&p.lab())]);
    }
    rows.insert(0, ["PROGRAM", "INSTALLED", "NEWEST", "STATE", "PLACE"].map(String::from));
    let wide: Vec<usize> = (0..4).map(|k| rows.iter().map(|r| r[k].chars().count()).max().unwrap_or(0)).collect();
    for (n, r) in rows.iter().enumerate() {
        let line: String = (0..4).map(|k| format!("{:w$}  ", r[k], w = wide[k])).collect::<String>() + &r[4];
        let line = if n == 0 { paint(h, "2", &line) } else if r[3] == "update" { paint(h, "33", &line) } else { line };
        h.print(&format!("{line}\n"));
    }
    // Two copies: which one answers when `netzy` is typed.
    if list.len() > 1 {
        let first = p.short(&list[0].at[0]);
        h.print(&format!("There are {} copies of netzy; the command starts the first: {first}\n", list.len()));
    }
    if lab.is_none() && p.lab_asset(MINE).is_some() {
        h.print("Netzy Lab, the graphical program, is not on this computer. This gets it: nz gui\n");
    }
    let todo: Vec<&Copy> = list.iter().filter(|c| old(c)).collect();
    if todo.is_empty() && !lab_old {
        return Ok(i32::from(list.iter().any(|c| c.latest.is_err())));
    }
    news(h, todo.iter().map(|c| c.version.as_str()).chain(lab.as_deref()).filter(|v| *v != "?").min_by_key(|v| numbers(v)).unwrap_or(MINE));
    if check {
        h.print("Update with: netzy update\n");
        return Ok(1);
    }
    let mut bad = 0;
    for c in todo {
        let to = c.latest.clone().unwrap();
        h.print(&format!("\nnetzy {} ({}) -> {to}\n", c.version, c.kind.name()));
        let r = update_copy(h, &p, c, &to).and_then(|_| match version_of(h, &p, &c.at[0]) {
            v if v == to => Ok(()),
            v => Err(format!("{} still reports {v}", p.short(&c.at[0]))),
        });
        done(h, r, &format!("netzy {to}"), &mut bad);
    }
    if let (true, Some(Ok(to))) = (lab_old, &lab_new) {
        h.print(&format!("\nNetzy Lab {} -> {to}\n", lab.clone().unwrap_or_default()));
        let r = lab_install(h, to, None);
        done(h, r, &format!("Netzy Lab {to}"), &mut bad);
    }
    Ok(bad)
}

fn done(h: &mut dyn Host, r: Result<(), String>, what: &str, bad: &mut i32) {
    let t = match r {
        Ok(()) => paint(h, "32", &format!("  {what} is installed")),
        Err(e) => {
            *bad = 1;
            paint(h, "31", &format!("  did not work: {e}"))
        }
    };
    h.print(&format!("{t}\n"));
}

/// The titles of the releases since `from`.
fn news(h: &mut dyn Host, from: &str) {
    let Ok(v) = fetch(h, &format!("https://api.github.com/repos/{REPO}/releases?per_page=20")) else { return };
    let new: Vec<String> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| !r["tag_name"].as_str().unwrap_or("").starts_with("lab-"))
        .filter(|r| newer(r["tag_name"].as_str().unwrap_or("0"), from))
        .map(|r| r["name"].as_str().filter(|n| !n.is_empty()).or(r["tag_name"].as_str()).unwrap_or("").to_string())
        .collect();
    if !new.is_empty() {
        h.print(&format!("\nNew since {from}:\n{}", new.iter().map(|t| format!("  {t}\n")).collect::<String>()));
    }
}

/// Opens Netzy Lab, and first brings it to the version of this netzy.
pub fn gui(h: &mut dyn Host, file: Option<&str>) -> Result<i32, String> {
    let p = place(h);
    let have = lab_version(h);
    let behind = have.as_ref().is_none_or(|v| newer(MINE, v));
    if behind {
        h.print(&match &have {
            None => "Netzy Lab is not installed here yet. Getting it...\n".to_string(),
            Some(v) if v == "?" => "Netzy Lab is not complete here. Installing it again...\n".to_string(),
            Some(v) => format!("Netzy Lab is {v}, netzy is {MINE}. Updating Netzy Lab...\n"),
        });
        let r = lab_latest(h).and_then(|v| match &have {
            Some(o) if !newer(&v, o) => Err(format!("{v} is the newest Netzy Lab there is")),
            _ => lab_install(h, &v, None).map(|_| v),
        });
        match (r, &have) {
            (Ok(v), _) => h.print(&format!("Netzy Lab {v} is installed.\n")),
            (Err(e), None) => return Err(e),
            (Err(e), Some(_)) => h.error(&format!("nz: {e}; opening the installed one")),
        }
    }
    let program = p.lab_program();
    let mut cmd = vec![program.as_str()];
    let full = file.map(|f| h.real(f));
    cmd.extend(full.as_deref());
    h.exec(&cmd, How::Detach).map_err(|e| format!("Netzy Lab does not start: {e}"))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Key;
    use std::collections::HashMap;

    /// A computer that is only a list of files and answers.
    struct Pc {
        os: &'static str,
        path: Vec<&'static str>,
        files: HashMap<&'static str, &'static str>,
        links: HashMap<&'static str, &'static str>,
        ran: Vec<String>,
        out: String,
    }
    impl Host for Pc {
        fn read(&mut self, p: &str) -> Result<String, String> {
            self.files.get(p).map(|s| s.to_string()).ok_or("no".into())
        }
        fn write(&mut self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn exists(&mut self, p: &str) -> bool {
            self.files.contains_key(p) || self.links.contains_key(p)
        }
        fn print(&mut self, t: &str) {
            self.out += t;
        }
        fn error(&mut self, t: &str) {
            self.out += t;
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
            80
        }
        fn raw(&mut self, _: bool) {}
        fn key(&mut self) -> Option<Key> {
            None
        }
        fn info(&mut self) -> Value {
            json!({"os": self.os, "arch": "x86_64", "home": if self.os == "windows" { "C:\\Users\\b" } else { "/home/b" }, "data": "C:\\Users\\b\\AppData\\Local", "path": self.path})
        }
        fn real(&mut self, p: &str) -> String {
            self.links.get(p).copied().unwrap_or(p).into()
        }
        fn exec(&mut self, cmd: &[&str], _: How) -> Result<(i32, String), String> {
            let c = cmd.join(" ");
            self.ran.push(c.clone());
            Ok((0, if c.ends_with("--version") {
                "netzy 0.0.1".into()
            } else if c.starts_with("gh release view") {
                "v9.0.0".into()
            } else if c.contains("releases/latest") {
                r#"{"tag_name":"v9.0.0"}"#.into()
            } else if self.out.starts_with("open") && c.contains("/releases?") {
                r#"[{"tag_name":"v9.9.0","assets":[1]},{"tag_name":"lab-v9.2.0","assets":[]},{"tag_name":"lab-v9.1.0","assets":[1]},{"tag_name":"lab-v9.0.9","assets":[1]}]"#.into()
            } else {
                "[]".into()
            }))
        }
    }

    const VERSION: &str = r#"{"version":"0.1.0"}"#;

    #[test]
    fn a_package_of_the_system_is_left_to_its_package_manager() {
        let mut h = Pc {
            os: "linux",
            path: vec!["/usr/bin"],
            files: HashMap::from([("/usr/lib/netzy-lab/netzy_lab", ""), ("/usr/lib/netzy-lab/data/flutter_assets/version.json", VERSION), ("/usr/bin/apt", "")]),
            links: HashMap::from([("/usr/bin/nz", "/usr/lib/netzy-lab/nz"), ("/usr/bin/netzy", "/usr/lib/netzy-lab/nz")]),
            ran: vec![],
            out: String::new(),
        };
        assert_eq!(update(&mut h, false, false), Ok(1));
        assert!(h.out.contains("comes with Netzy Lab") && h.out.contains("sudo apt install /tmp/netzy-lab_v9.0.0_linux-x86_64.deb"), "{}", h.out);
        assert!(!h.ran.iter().any(|c| c.starts_with("gh release download") || c.starts_with("curl -fSL")), "{:?}", h.ran);
        // It is still the one that opens.
        assert_eq!(gui(&mut h, None), Ok(0));
        assert_eq!(h.ran.last().unwrap(), "/usr/lib/netzy-lab/netzy_lab");
    }

    #[test]
    fn everybody_gets_netzy_lab_without_an_account() {
        let mut h = Pc {
            os: "linux",
            path: vec!["/usr/bin"],
            files: HashMap::new(),
            links: HashMap::new(),
            ran: vec![],
            out: "open".into(),
        };
        assert_eq!(lab_latest(&mut h), Ok("9.1.0".into()));
        // The installation of this computer leaves nothing behind, and that is said; what matters is where the file came from.
        assert!(lab_install(&mut h, "9.1.0", None).is_err());
        assert!(h.ran.iter().any(|c| c.starts_with("curl -fsSL -o") && c.ends_with("/releases/download/lab-v9.1.0/netzy-lab_v9.1.0_linux-x86_64.tar.gz")), "{:?}", h.ran);
        assert!(!h.ran.iter().any(|c| c.starts_with("gh ")), "{:?}", h.ran);
    }

    #[test]
    fn the_nz_of_netzy_lab_is_not_updated_by_itself() {
        let dir = "C:\\Users\\b\\AppData\\Local\\Microsoft\\WindowsApps";
        let mut h = Pc {
            os: "windows",
            path: vec![dir, "C:\\tools"],
            files: HashMap::from([
                ("C:\\Users\\b\\AppData\\Local\\Microsoft\\WindowsApps\\nz.cmd", "@\"C:\\Users\\b\\AppData\\Local\\Programs\\netzy-lab\\nz.exe\" %*"),
                ("C:\\tools\\nz.exe", ""),
            ]),
            links: HashMap::new(),
            ran: vec![],
            out: String::new(),
        };
        let p = place(&mut h);
        let kinds: Vec<Kind> = copies(&mut h, &p).iter().map(|c| c.kind).collect();
        assert_eq!(kinds, [Kind::Lab, Kind::File]);
    }
}
