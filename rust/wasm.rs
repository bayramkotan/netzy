//! The engine for JavaScript, without a binding generator: text goes in and out through shared memory.
use crate::cli::Host;
use crate::edit::Key;
use crate::update::How;
use crate::Engine;
use serde_json::{json, Value};

#[link(wasm_import_module = "netzy")]
extern "C" {
    /// Asks JavaScript for a file, a key or a line. Returns a block made with `nz_alloc`: four bytes of length, then text.
    fn host(ptr: *const u8, len: usize) -> *mut u8;
}

#[no_mangle]
pub extern "C" fn nz_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` and `len` must come from `nz_alloc`.
#[no_mangle]
pub unsafe extern "C" fn nz_free(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

unsafe fn take(ptr: *mut u8, len: usize) -> String {
    let b = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
    String::from_utf8_lossy(&b).into_owned()
}

fn give(s: &str) -> *mut u8 {
    let mut b = (s.len() as u32).to_le_bytes().to_vec();
    b.extend(s.as_bytes());
    Box::into_raw(b.into_boxed_slice()) as *mut u8
}

#[no_mangle]
pub extern "C" fn nz_new() -> *mut Engine {
    Box::into_raw(Box::default())
}

/// # Safety
/// `e` must come from `nz_new` and not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn nz_drop(e: *mut Engine) {
    drop(Box::from_raw(e));
}

/// # Safety
/// `e` must come from `nz_new`, `ptr` and `len` from `nz_alloc`; the request is freed here.
#[no_mangle]
pub unsafe extern "C" fn nz_call(e: *mut Engine, ptr: *mut u8, len: usize) -> *mut u8 {
    let q = take(ptr, len);
    give(&(*e).call_text(&q))
}

/// # Safety
/// `ptr` and `len` from `nz_alloc`: a JSON list of arguments.
#[no_mangle]
pub unsafe extern "C" fn nz_cli(ptr: *mut u8, len: usize) -> i32 {
    let args: Vec<String> = serde_json::from_str(&take(ptr, len)).unwrap_or_default();
    crate::cli::run(&args, &mut Js)
}

struct Js;

fn ask(q: Value) -> Value {
    let q = q.to_string();
    unsafe {
        let p = host(q.as_ptr(), q.len());
        let len = u32::from_le_bytes(*(p as *const [u8; 4])) as usize;
        let b = Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, len + 4));
        serde_json::from_slice(&b[4..]).unwrap_or(Value::Null)
    }
}

fn result(v: Value) -> Result<String, String> {
    match v["error"].as_str() {
        Some(e) => Err(e.into()),
        None => Ok(v["ok"].as_str().unwrap_or("").into()),
    }
}

impl Host for Js {
    fn read(&mut self, path: &str) -> Result<String, String> {
        result(ask(json!({"do": "read", "path": path})))
    }
    fn read_bytes(&mut self, path: &str) -> Result<Vec<u8>, String> {
        crate::record::bytes(&result(ask(json!({"do": "read", "path": path, "raw": true})))?).ok_or(format!("{path} cannot be read"))
    }
    fn write(&mut self, path: &str, text: &str) -> Result<(), String> {
        result(ask(json!({"do": "write", "path": path, "text": text}))).map(|_| ())
    }
    fn bytes(&mut self, path: &str, b: &[u8]) -> Result<(), String> {
        result(ask(json!({"do": "write", "path": path, "base64": crate::chat::base64(b)}))).map(|_| ())
    }
    fn exists(&mut self, path: &str) -> bool {
        ask(json!({"do": "exists", "path": path})) == true
    }
    fn print(&mut self, text: &str) {
        ask(json!({"do": "print", "text": text}));
    }
    fn wait(&mut self, ms: u64) -> bool {
        ask(json!({"do": "wait", "ms": ms}));
        true
    }
    fn error(&mut self, text: &str) {
        ask(json!({"do": "error", "text": text}));
    }
    fn line(&mut self) -> Option<String> {
        ask(json!({"do": "line"})).as_str().map(String::from)
    }
    fn tty(&mut self) -> bool {
        ask(json!({"do": "tty"})) == true
    }
    fn color(&mut self) -> bool {
        ask(json!({"do": "color"})) == true
    }
    fn columns(&mut self) -> usize {
        ask(json!({"do": "columns"})).as_u64().unwrap_or(80) as usize
    }
    fn raw(&mut self, on: bool) {
        ask(json!({"do": "raw", "on": on}));
    }
    fn info(&mut self) -> Value {
        ask(json!({"do": "info"}))
    }
    fn exec(&mut self, cmd: &[&str], how: How) -> Result<(i32, String), String> {
        let how = match how {
            How::Show => "show",
            How::Catch => "catch",
            How::Detach => "detach",
        };
        let r = ask(json!({"do": "exec", "cmd": cmd, "how": how}));
        match r["error"].as_str() {
            Some(e) => Err(e.into()),
            None => Ok((r["code"].as_i64().unwrap_or(-1) as i32, r["text"].as_str().unwrap_or("").into())),
        }
    }
    fn real(&mut self, path: &str) -> String {
        ask(json!({"do": "real", "path": path})).as_str().unwrap_or(path).into()
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        result(ask(json!({"do": "rename", "from": from, "to": to}))).map(|_| ())
    }
    fn copy(&mut self, from: &str, to: &str) -> Result<(), String> {
        result(ask(json!({"do": "copy", "from": from, "to": to}))).map(|_| ())
    }
    fn key(&mut self) -> Option<Key> {
        let k = ask(json!({"do": "key"}));
        let k = k.as_str()?;
        Some(match k {
            "enter" => Key::Enter,
            "tab" => Key::Tab,
            "backspace" => Key::Backspace,
            "delete" => Key::Delete,
            "left" => Key::Left,
            "right" => Key::Right,
            "up" => Key::Up,
            "down" => Key::Down,
            "home" => Key::Home,
            "end" => Key::End,
            _ => match (k.strip_prefix("ctrl+"), k.strip_prefix("char:")) {
                (Some(c), _) => Key::Ctrl(c.chars().next()?),
                (_, Some(c)) => Key::Char(c.chars().next()?),
                _ => Key::Other,
            },
        })
    }
}
