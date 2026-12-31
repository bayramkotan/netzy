//! Files, terminal and keyboard of a real computer.
use crate::cli::Host;
use crate::edit::Key;
use crate::update::How;
use serde_json::{json, Value};
use crate::console::Wire;
use crossterm::event::{poll, read, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use std::io::{self, BufRead, IsTerminal, Write};

pub struct Native;

impl Host for Native {
    fn read(&mut self, path: &str) -> Result<String, String> {
        if path == "-" {
            return io::read_to_string(io::stdin()).map_err(|e| e.to_string());
        }
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    }
    fn write(&mut self, path: &str, text: &str) -> Result<(), String> {
        let p = std::path::Path::new(path);
        if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{path}: {e}"))?;
        }
        std::fs::write(p, text).map_err(|e| format!("{path}: {e}"))
    }
    fn bytes(&mut self, path: &str, b: &[u8]) -> Result<(), String> {
        std::fs::write(path, b).map_err(|e| format!("{path}: {e}"))
    }
    fn exists(&mut self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }
    fn print(&mut self, text: &str) {
        let mut o = io::stdout().lock();
        if o.write_all(text.as_bytes()).and_then(|_| o.flush()).is_err() {
            std::process::exit(0); // `nz ... | head` closed the pipe
        }
    }
    fn wait(&mut self, ms: u64) -> bool {
        std::thread::sleep(std::time::Duration::from_millis(ms));
        true
    }
    fn error(&mut self, text: &str) {
        eprintln!("{text}");
    }
    fn line(&mut self) -> Option<String> {
        let mut s = String::new();
        let n = io::stdin().lock().read_line(&mut s).ok()?;
        (n > 0).then(|| s.trim_end_matches(['\r', '\n']).to_string())
    }
    fn tty(&mut self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }
    fn color(&mut self) -> bool {
        io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
    }
    fn columns(&mut self) -> usize {
        terminal::size().map(|s| s.0 as usize).unwrap_or(80)
    }
    fn raw(&mut self, on: bool) {
        let _ = if on { terminal::enable_raw_mode() } else { terminal::disable_raw_mode() };
    }
    fn info(&mut self) -> Value {
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
        let path: Vec<String> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).map(|d| d.to_string_lossy().into_owned()).collect()).unwrap_or_default();
        json!({"os": std::env::consts::OS, "arch": std::env::consts::ARCH, "home": home, "data": std::env::var("LOCALAPPDATA").unwrap_or_default(), "path": path})
    }
    fn exec(&mut self, cmd: &[&str], how: How) -> Result<(i32, String), String> {
        let mut c = std::process::Command::new(cmd[0]);
        c.args(&cmd[1..]);
        let say = |e: io::Error| if e.kind() == io::ErrorKind::NotFound { format!("{} not found", cmd[0]) } else { format!("{}: {e}", cmd[0]) };
        use std::process::Stdio;
        match how {
            How::Show => c.status().map(|s| (s.code().unwrap_or(-1), String::new())).map_err(say),
            How::Catch => {
                #[cfg(windows)]
                std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no window flashes up
                let o = c.stdin(Stdio::null()).output().map_err(say)?;
                let good = o.status.success();
                let mut t = String::from_utf8_lossy(&o.stdout).into_owned();
                if !good {
                    t += &String::from_utf8_lossy(&o.stderr);
                }
                Ok((o.status.code().unwrap_or(-1), t))
            }
            How::Detach => {
                #[cfg(unix)]
                std::os::unix::process::CommandExt::process_group(&mut c, 0);
                #[cfg(windows)]
                std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0200); // no window, a group of its own
                c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(|_| (0, String::new())).map_err(say)
            }
        }
    }
    fn serial(&mut self) -> Result<Vec<Value>, String> {
        crate::desk::list()
    }
    fn wire(&mut self, port: &str, baud: u32) -> Result<Box<dyn Wire>, String> {
        Ok(Box::new(crate::desk::Serial::open(port, baud)?))
    }
    fn ssh(&mut self, to: &str, password: Option<&str>, old: bool, via: crate::ssh::Via) -> Result<Box<dyn Wire>, String> {
        let alone = !self.tty();
        Ok(Box::new(crate::ssh::Ssh::open(to, password, old, alone, via)?))
    }
    fn read_bytes(&mut self, path: &str) -> Result<Vec<u8>, String> {
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))
    }
    fn discover(&mut self, area: Option<&str>, word: &str, port: u16, seen: &mut dyn FnMut(&Value)) -> Result<(String, Vec<Value>), String> {
        let (s, area) = crate::scout::Search::start(area, word, port)?;
        loop {
            let v = s.state();
            seen(&v);
            if v["done"] == true {
                return Ok((area, v["found"].as_array().cloned().unwrap_or_default()));
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    fn terminal(&mut self, mut w: Box<dyn Wire>) -> Result<(), String> {
        terminal::enable_raw_mode().map_err(|e| e.to_string())?;
        let r = typing(&mut *w);
        let _ = terminal::disable_raw_mode();
        r
    }
    fn secret(&mut self) -> Option<String> {
        if !self.tty() {
            return self.line();
        }
        terminal::enable_raw_mode().ok()?;
        let mut s = String::new();
        let r = loop {
            match self.key() {
                Some(Key::Enter) => break Some(s),
                Some(Key::Char(c)) => s.push(c),
                Some(Key::Backspace) => drop(s.pop()),
                Some(Key::Ctrl('c')) | None => break None,
                _ => {}
            }
        };
        let _ = terminal::disable_raw_mode();
        r
    }
    fn real(&mut self, path: &str) -> String {
        let p = std::fs::canonicalize(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or(path.into());
        // Windows writes \\?\C:\... , which other programs do not like.
        p.strip_prefix("\\\\?\\").map(String::from).unwrap_or(p)
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        std::fs::rename(from, to).map_err(|e| format!("{from}: {e}"))
    }
    fn copy(&mut self, from: &str, to: &str) -> Result<(), String> {
        // Beside it first, then in one step: a running program keeps its old file.
        let new = format!("{to}.new");
        std::fs::copy(from, &new).and_then(|_| std::fs::rename(&new, to)).map_err(|e| format!("{to}: {e}"))
    }
    fn key(&mut self) -> Option<Key> {
        loop {
            let Event::Key(k) = read().ok()? else { continue };
            if k.kind == KeyEventKind::Release {
                continue;
            }
            let ctrl = k.modifiers.contains(KeyModifiers::CONTROL) && !k.modifiers.contains(KeyModifiers::ALT);
            return Some(match k.code {
                KeyCode::Char(c) if ctrl => match c.to_ascii_lowercase() {
                    'j' | 'm' => Key::Enter, // a pasted line break
                    c => Key::Ctrl(c),
                },
                KeyCode::Char(c) => Key::Char(c),
                KeyCode::Enter => Key::Enter,
                KeyCode::Tab => Key::Tab,
                KeyCode::Backspace => Key::Backspace,
                KeyCode::Delete => Key::Delete,
                KeyCode::Left => Key::Left,
                KeyCode::Right => Key::Right,
                KeyCode::Up => Key::Up,
                KeyCode::Down => Key::Down,
                KeyCode::Home => Key::Home,
                KeyCode::End => Key::End,
                _ => Key::Other,
            });
        }
    }
}

/// Keys to the device, characters to the screen, until Ctrl+].
fn typing(w: &mut dyn Wire) -> Result<(), String> {
    let mut o = io::stdout();
    loop {
        let b = w.take()?;
        if !b.is_empty() {
            let _ = o.write_all(&b).and_then(|_| o.flush());
        }
        while poll(std::time::Duration::ZERO).unwrap_or(false) {
            let Ok(Event::Key(k)) = read() else { continue };
            if k.kind == KeyEventKind::Release {
                continue;
            }
            let ctrl = k.modifiers.contains(KeyModifiers::CONTROL) && !k.modifiers.contains(KeyModifiers::ALT);
            let bytes: Vec<u8> = match k.code {
                KeyCode::Char(']' | '5') if ctrl => return Ok(()),
                KeyCode::Char(c) if ctrl => vec![c.to_ascii_uppercase() as u8 & 0x1f],
                KeyCode::Char(c) => c.to_string().into_bytes(),
                KeyCode::Enter => b"\r".to_vec(),
                KeyCode::Tab => b"\t".to_vec(),
                KeyCode::Backspace => vec![8],
                KeyCode::Delete => vec![127],
                KeyCode::Esc => vec![27],
                KeyCode::Up => b"\x1b[A".to_vec(),
                KeyCode::Down => b"\x1b[B".to_vec(),
                KeyCode::Right => b"\x1b[C".to_vec(),
                KeyCode::Left => b"\x1b[D".to_vec(),
                KeyCode::Home => vec![1],
                KeyCode::End => vec![5],
                _ => continue,
            };
            w.send(&bytes)?;
        }
    }
}

pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    crate::cli::run(&args, &mut Native)
}
