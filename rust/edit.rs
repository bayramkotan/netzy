//! A small line editor: history, Tab and an immediate `?`, as on a device console.
use crate::cli::Host;

#[derive(Debug, Clone, PartialEq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Enter,
    Tab,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    Other,
}

pub enum Line {
    Text(String),
    /// Ctrl-C: forget the line.
    Cancel,
    /// Ctrl-Z: run the line, then leave configuration mode.
    Finish(String),
    End,
}

pub trait Assist {
    fn help(&mut self, line: &str) -> Option<String>;
    fn complete(&mut self, line: &str) -> Option<String>;
}

pub fn read(h: &mut dyn Host, prompt: &str, history: &[String], a: &mut dyn Assist) -> Line {
    if !h.tty() {
        h.print(prompt);
        return match h.line() {
            Some(l) => {
                h.print(&format!("{l}\n"));
                Line::Text(l)
            }
            None => {
                h.print("\n");
                Line::End
            }
        };
    }
    // Junos and SR Linux say where one is on a line above.
    let prompt = match prompt.rsplit_once('\n') {
        Some((above, own)) => {
            h.print(&format!("{above}\n"));
            own
        }
        None => prompt,
    };
    h.raw(true);
    let r = edit(h, prompt, history, a);
    h.raw(false);
    h.print("\n");
    r
}

fn edit(h: &mut dyn Host, prompt: &str, history: &[String], a: &mut dyn Assist) -> Line {
    let mut buf: Vec<char> = vec![];
    let mut at = 0;
    let mut past = history.len();
    let mut draft: Vec<char> = vec![];
    loop {
        draw(h, prompt, &buf, at);
        let Some(k) = h.key() else { return Line::End };
        let line = |b: &[char]| b.iter().collect::<String>();
        match k {
            Key::Enter => return Line::Text(line(&buf)),
            Key::Ctrl('c') => return Line::Cancel,
            Key::Ctrl('z') => return Line::Finish(line(&buf)),
            Key::Ctrl('d') if buf.is_empty() => return Line::End,
            Key::Char('?') => match a.help(&line(&buf[..at])) {
                Some(t) => {
                    draw(h, prompt, &buf, buf.len());
                    h.print(&format!("?\r\n{}\r\n\r\n", t.replace('\n', "\r\n")));
                }
                None => {
                    buf.insert(at, '?');
                    at += 1;
                }
            },
            Key::Tab => {
                if let Some(t) = a.complete(&line(&buf[..at])) {
                    let rest = buf.split_off(at);
                    buf = t.chars().collect();
                    at = buf.len();
                    buf.extend(rest);
                }
            }
            Key::Char(c) => {
                buf.insert(at, c);
                at += 1;
            }
            Key::Backspace | Key::Ctrl('h') if at > 0 => {
                at -= 1;
                buf.remove(at);
            }
            Key::Delete | Key::Ctrl('d') if at < buf.len() => {
                buf.remove(at);
            }
            Key::Left | Key::Ctrl('b') => at = at.saturating_sub(1),
            Key::Right | Key::Ctrl('f') => at = (at + 1).min(buf.len()),
            Key::Home | Key::Ctrl('a') => at = 0,
            Key::End | Key::Ctrl('e') => at = buf.len(),
            Key::Ctrl('u') => {
                buf.drain(..at);
                at = 0;
            }
            Key::Ctrl('k') => buf.truncate(at),
            Key::Ctrl('w') => {
                let mut b = at;
                while b > 0 && buf[b - 1] == ' ' {
                    b -= 1;
                }
                while b > 0 && buf[b - 1] != ' ' {
                    b -= 1;
                }
                buf.drain(b..at);
                at = b;
            }
            Key::Up | Key::Ctrl('p') if past > 0 => {
                if past == history.len() {
                    draft = buf.clone();
                }
                past -= 1;
                buf = history[past].chars().collect();
                at = buf.len();
            }
            Key::Down | Key::Ctrl('n') if past < history.len() => {
                past += 1;
                buf = if past == history.len() { draft.clone() } else { history[past].chars().collect() };
                at = buf.len();
            }
            _ => {}
        }
    }
}

/// Draws the line in one row; a long one scrolls sideways.
fn draw(h: &mut dyn Host, prompt: &str, buf: &[char], at: usize) {
    let room = h.columns().saturating_sub(prompt.chars().count() + 1).max(10);
    let from = at.saturating_sub(room);
    let shown: String = buf[from..].iter().take(room).collect();
    let back = shown.chars().count() - (at - from);
    let left = if back > 0 { format!("\x1b[{back}D") } else { String::new() };
    h.print(&format!("\r\x1b[K{prompt}{shown}{left}"));
}
