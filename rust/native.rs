//! Files, terminal and keyboard of a real computer.
use crate::cli::Host;
use crate::edit::Key;
use crossterm::event::{read, Event, KeyCode, KeyEventKind, KeyModifiers};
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
    fn exists(&mut self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }
    fn print(&mut self, text: &str) {
        let mut o = io::stdout().lock();
        if o.write_all(text.as_bytes()).and_then(|_| o.flush()).is_err() {
            std::process::exit(0); // `nz ... | head` closed the pipe
        }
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

pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    crate::cli::run(&args, &mut Native)
}
