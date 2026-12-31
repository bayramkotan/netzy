//! Command tables: abbreviations, `?` help and completion for any vendor dialect.
use crate::net::{Ip, Vlans};

/// `modes`: letters of the modes a command belongs to. `only`: letters of the device kinds, empty for all.
/// In a pattern, capitals and `<1-9>` are parameters: A.B.C.D MASK PREFIX (10.0.0.1/24) WORD LINE IFACE VLANS.
pub struct Cmd {
    pub modes: &'static str,
    pub only: &'static str,
    pub pat: &'static str,
    pub id: &'static str,
}

#[derive(Debug, PartialEq)]
pub enum Match {
    Ok(&'static str, Vec<String>),
    /// Position in the line where it stops making sense.
    Invalid(usize),
    Incomplete,
    Ambiguous,
}

pub struct Table<'a> {
    pub cmds: Vec<&'a Cmd>,
    /// Turns what was typed into a full interface name.
    pub iface: &'a dyn Fn(&str) -> Option<String>,
    /// Interface types to offer.
    pub types: Vec<String>,
}

#[derive(Clone)]
struct Tok {
    at: usize,
    text: String,
}

fn tokens(line: &str) -> Vec<Tok> {
    let mut out: Vec<Tok> = vec![];
    let mut inside = false;
    for (at, c) in line.char_indices() {
        if c.is_whitespace() {
            inside = false;
        } else if inside {
            out.last_mut().unwrap().text.push(c);
        } else {
            out.push(Tok { at, text: c.into() });
            inside = true;
        }
    }
    out
}

fn is_param(spec: &str) -> bool {
    spec.starts_with('<') || matches!(spec, "A.B.C.D" | "WORD" | "LINE" | "IFACE" | "VLANS" | "MASK" | "PREFIX" | "X:X::X" | "X:X::X/N")
}

type Alive<'a> = Vec<(&'a Cmd, Vec<&'static str>, Vec<String>)>;

impl<'a> Table<'a> {
    fn start(&self) -> Alive<'a> {
        self.cmds.iter().map(|c| (*c, c.pat.split(' ').collect(), vec![])).collect()
    }

    /// Follows `toks` and returns what is still possible, and how far a LINE parameter swallowed the rest.
    fn walk(&self, line: &str, toks: &[Tok]) -> Result<(Alive<'a>, usize), Match> {
        let mut alive = self.start();
        let mut depth = 0;
        let mut i = 0;
        while i < toks.len() {
            let t = &toks[i];
            let low = t.text.to_lowercase();
            let here: Vec<&'static str> = alive.iter().filter_map(|a| a.1.get(depth).copied()).collect();
            let mut lits: Vec<&str> = here.iter().copied().filter(|s| !is_param(s) && s.to_lowercase().starts_with(&low)).collect();
            lits.sort();
            lits.dedup();
            let exact = lits.iter().find(|l| l.to_lowercase() == low).copied();
            let hit = match (exact, lits.len()) {
                (Some(l), _) => Some(l),
                (None, 1) => Some(lits[0]),
                (None, 0) => None,
                _ => return Err(Match::Ambiguous),
            };
            if let Some(l) = hit {
                alive.retain(|a| a.1.get(depth) == Some(&l));
                depth += 1;
                i += 1;
                continue;
            }
            // Parameters, the most specific first.
            let mut taken = None;
            for spec in ["X:X::X/N", "X:X::X", "PREFIX", "A.B.C.D", "MASK", "<", "IFACE", "VLANS", "WORD", "LINE"] {
                let Some(full) = here.iter().find(|h| if spec == "<" { h.starts_with('<') } else { **h == spec }) else { continue };
                let one = Some((t.text.clone(), 1));
                let got = match spec {
                    "X:X::X" => t.text.parse::<crate::six::Ip6>().ok().map(|a| (a.to_string(), 1)),
                    "X:X::X/N" => crate::six::Net6::parse(&t.text).map(|n| (n.to_string(), 1)),
                    "A.B.C.D" => t.text.parse::<Ip>().ok().and(one),
                    "PREFIX" => t.text.split_once('/').filter(|(a, m)| a.parse::<Ip>().is_ok() && m.parse::<u8>().is_ok_and(|m| m <= 32)).and(one),
                    // 255.255.255.0 or 24
                    "MASK" => match t.text.trim_start_matches('/').parse::<Ip>() {
                        Ok(m) => crate::net::len_of(m).and(one),
                        Err(_) => t.text.trim_start_matches('/').parse::<u8>().ok().filter(|n| *n <= 32).and(one),
                    },
                    "<" => {
                        let (a, b) = full[1..full.len() - 1].split_once('-').unwrap();
                        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse().unwrap());
                        t.text.parse::<u64>().ok().filter(|n| (a..=b).contains(n)).and(one)
                    }
                    "IFACE" => (self.iface)(&t.text).map(|n| (n, 1)).or_else(|| {
                        let next = toks.get(i + 1).filter(|n| n.text.starts_with(|c: char| c.is_ascii_digit()))?;
                        t.text.chars().all(|c| c.is_ascii_alphabetic() || c == '-').then_some(())?;
                        (self.iface)(&format!("{}{}", t.text, next.text)).map(|n| (n, 2))
                    }),
                    "VLANS" => Vlans::parse(&t.text).and(one),
                    "WORD" => one,
                    _ => Some((line[t.at..].trim_end().to_string(), toks.len() - i)),
                };
                if let Some((v, n)) = got {
                    taken = Some((*full, v, n));
                    break;
                }
            }
            let Some((spec, value, n)) = taken else {
                // "interface gigabitethernet" without its number is unfinished, not wrong.
                let half = here.contains(&"IFACE") && i + 1 == toks.len() && self.types(&low).next().is_some();
                return Err(if half { Match::Incomplete } else { Match::Invalid(t.at) });
            };
            alive.retain(|a| a.1.get(depth) == Some(&spec));
            for a in &mut alive {
                a.2.push(value.clone());
            }
            depth += 1;
            i += n;
        }
        Ok((alive, depth))
    }

    fn types(&self, low: &str) -> impl Iterator<Item = String> + '_ {
        let low = low.to_string();
        self.types.iter().filter(move |t| t.to_lowercase().starts_with(&low)).cloned()
    }

    /// The words of a line written out in full, and the command when the line is complete.
    #[allow(clippy::type_complexity)]
    pub fn canon(&self, line: &str) -> Result<(Vec<String>, Option<(&'a Cmd, Vec<String>)>), Match> {
        let toks = tokens(line);
        let (alive, depth) = self.walk(line, &toks)?;
        let Some(one) = alive.first() else { return Err(Match::Invalid(0)) };
        let mut args = one.2.iter();
        let words = one.1[..depth].iter().map(|s| if is_param(s) { args.next().cloned().unwrap_or_default() } else { s.to_string() }).collect();
        Ok((words, alive.iter().find(|a| a.1.len() == depth).map(|a| (a.0, a.2.clone()))))
    }

    pub fn find(&self, line: &str) -> Match {
        let toks = tokens(line);
        match self.walk(line, &toks) {
            Err(m) => m,
            Ok((alive, depth)) => match alive.into_iter().find(|a| a.1.len() == depth) {
                Some((c, _, args)) => Match::Ok(c.id, args),
                None => Match::Incomplete,
            },
        }
    }

    /// What can follow: words and parameters, `<cr>` when the line is complete as it is.
    pub fn next(&self, line: &str) -> Result<Vec<String>, Match> {
        let mut toks = tokens(line);
        let open = !line.is_empty() && !line.ends_with(char::is_whitespace);
        let last = if open { toks.pop().map(|t| t.text.to_lowercase()).unwrap_or_default() } else { String::new() };
        let (alive, depth) = self.walk(line, &toks)?;
        let mut out: Vec<String> = vec![];
        for a in &alive {
            match a.1.get(depth) {
                Some(&"IFACE") => out.extend(self.types(&last)),
                Some(s) if is_param(s) => {
                    if !open {
                        out.push(s.to_string())
                    }
                }
                Some(s) if s.to_lowercase().starts_with(&last) => out.push(s.to_string()),
                None if !open => out.push("<cr>".into()),
                _ => {}
            }
        }
        out.sort_by_key(|s| (s == "<cr>", s.to_lowercase()));
        out.dedup();
        Ok(out)
    }

    /// The rest of the last word when only one word fits.
    pub fn complete(&self, line: &str) -> Option<String> {
        if line.is_empty() || line.ends_with(char::is_whitespace) {
            return None;
        }
        let words = self.next(line).ok()?;
        let last = line.rsplit(char::is_whitespace).next()?;
        let [one] = words.as_slice() else { return None };
        let typ = self.types.contains(one);
        Some(format!("{}{one}{}", &line[..line.len() - last.len()], if typ { "" } else { " " }))
    }
}
