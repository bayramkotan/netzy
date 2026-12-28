//! Serial ports of Linux and macOS, without a library that would need the frameworks of a Mac to build.
use std::ffi::CString;
use std::io;
use std::path::Path;

pub struct Tty(i32);

impl Tty {
    pub fn open(name: &str, baud: u32) -> io::Result<Tty> {
        let speed = match baud {
            1200 => libc::B1200,
            2400 => libc::B2400,
            4800 => libc::B4800,
            9600 => libc::B9600,
            19200 => libc::B19200,
            38400 => libc::B38400,
            57600 => libc::B57600,
            115200 => libc::B115200,
            230400 => libc::B230400,
            _ => return Err(io::Error::other(format!("{baud} is not a usual speed; 9600 and 115200 are"))),
        };
        let path = CString::new(name).map_err(io::Error::other)?;
        // Without NONBLOCK a port would wait for a modem that is not there.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let t = Tty(fd);
        let ok = |r: i32| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
        unsafe {
            let mut s: libc::termios = std::mem::zeroed();
            ok(libc::tcgetattr(fd, &mut s))?;
            // 8 bits, no parity, one stop bit, no flow control: what every console speaks.
            libc::cfmakeraw(&mut s);
            s.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
            s.c_cflag &= !(libc::CRTSCTS | libc::CSTOPB | libc::PARENB);
            s.c_iflag &= !(libc::IXON | libc::IXOFF);
            ok(libc::cfsetspeed(&mut s, speed))?;
            ok(libc::tcsetattr(fd, libc::TCSANOW, &s))?;
            ok(libc::ioctl(fd, libc::TIOCEXCL as _))?;
            libc::tcflush(fd, libc::TCIOFLUSH);
        }
        Ok(t)
    }

    fn wait(&self, events: i16, ms: i32) -> io::Result<bool> {
        let mut p = libc::pollfd { fd: self.0, events, revents: 0 };
        match unsafe { libc::poll(&mut p, 1, ms) } {
            n if n < 0 => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(e) }
            }
            0 => Ok(false),
            _ if p.revents & events != 0 => Ok(true),
            _ => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        }
    }

    pub fn write(&mut self, mut b: &[u8]) -> io::Result<()> {
        while !b.is_empty() {
            if !self.wait(libc::POLLOUT, 3000)? {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            match unsafe { libc::write(self.0, b.as_ptr().cast(), b.len()) } {
                n if n < 0 => {
                    let e = io::Error::last_os_error();
                    if !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                        return Err(e);
                    }
                }
                n => b = &b[n as usize..],
            }
        }
        Ok(())
    }

    /// Waits a moment. Nothing there is not an error.
    pub fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if !self.wait(libc::POLLIN, 20)? {
            return Ok(0);
        }
        match unsafe { libc::read(self.0, b.as_mut_ptr().cast(), b.len()) } {
            n if n < 0 => {
                let e = io::Error::last_os_error();
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) { Ok(0) } else { Err(e) }
            }
            // Something was announced and nothing came: the cable was pulled.
            0 => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            n => Ok(n as usize),
        }
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Port, whether it hangs on USB, what the adapter says about itself.
pub fn list() -> Vec<(String, bool, String)> {
    let names = |dir: &str| -> Vec<String> { std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect() };
    let mut out: Vec<(String, bool, String)> = if cfg!(target_os = "macos") {
        names("/dev")
            .into_iter()
            .filter(|n| n.starts_with("cu.") && !n.contains("Bluetooth") && !n.contains("debug") && !n.contains("wlan"))
            .map(|n| (format!("/dev/{n}"), n.contains("usb"), String::new()))
            .collect()
    } else {
        names("/sys/class/tty").into_iter().filter_map(|n| adapter(Path::new("/sys/class/tty"), &n)).collect()
    };
    out.sort();
    out
}

/// Linux shows every device as a folder; the adapter is one of the folders above the port.
fn adapter(base: &Path, name: &str) -> Option<(String, bool, String)> {
    let at = std::fs::canonicalize(base.join(name).join("device")).ok()?;
    let text = |p: &Path, f: &str| std::fs::read_to_string(p.join(f)).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    let port = format!("/dev/{name}");
    let mut p = Some(at.as_path());
    while let Some(d) = p.filter(|d| d.starts_with("/sys/devices") || d.starts_with(base)) {
        if d.join("idVendor").exists() {
            let about = [text(d, "manufacturer"), text(d, "product")].into_iter().flatten().collect::<Vec<_>>().join(" ");
            return Some((port, true, about.replace('_', " ")));
        }
        p = d.parent();
    }
    // Sockets for ports the board does not have are listed as well: type 0 is "nothing there".
    (text(&base.join(name), "type").is_some_and(|t| t != "0")).then_some((port, false, String::new()))
}
