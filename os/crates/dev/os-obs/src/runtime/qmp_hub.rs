//! Pure-QMP JSON client (`qmp_capabilities`, `send-key`, `input-send-event` abs/rel/btn,
//! `screendump`, `quit`) and thread-safe `QmpMuxServer` allowing concurrent live monitor,
//! frame-exporter, and CLI control over a single QEMU QMP UNIX socket (`#[cfg(unix)]`, with
//! clean non-unix stubs so Windows `cargo check`/`test` builds 100%).

use std::path::Path;

use crate::engine::audit::escape_json_str;

/// Map legacy QEMU/HMP key names (`ret`, `spc`, `ctrl-c`, `alt-x`, `meta_l-x`, `a`, `slash`, etc.)
/// into canonical QMP `KeyValue` QCode strings.
#[must_use]
pub fn normalize_qcode(tok: &str) -> &str {
    match tok {
        "enter" => "ret",
        "space" | " " => "spc",
        "escape" => "esc",
        "dot" | "." => "dot",
        "slash" | "/" => "slash",
        "comma" | "," => "comma",
        "semicolon" | ";" | "colon" | ":" => "semicolon",
        other => other,
    }
}

/// Build a QMP `send-key` JSON command from a hyphen-separated chord (e.g. `"alt-x"`, `"ctrl-c"`,
/// `"meta_l-x"`, `"shift-semicolon"`, `"ret"`).
#[must_use]
pub fn build_send_key_cmd(chord: &str, hold_ms: u32) -> String {
    let mut keys = Vec::new();
    for part in chord.split('-') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let q = escape_json_str(normalize_qcode(p));
        keys.push(format!("{{\"type\":\"qcode\",\"data\":\"{q}\"}}"));
    }
    format!(
        "{{\"execute\":\"send-key\",\"arguments\":{{\"keys\":[{}],\"hold-time\":{}}}}}",
        keys.join(","),
        hold_ms.max(10)
    )
}

/// Build a QMP `input-send-event` absolute pointer move command (`x_abs`, `y_abs` in `0..=32767`).
#[must_use]
pub fn build_abs_move_cmd(x_abs: u32, y_abs: u32) -> String {
    let x = x_abs.min(32_767);
    let y = y_abs.min(32_767);
    format!(
        "{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"abs\",\"data\":{{\"axis\":\"x\",\"value\":{x}}}}},{{\"type\":\"abs\",\"data\":{{\"axis\":\"y\",\"value\":{y}}}}}]}}}}"
    )
}

/// Build a QMP `input-send-event` relative pointer move command (`dx`, `dy`).
#[must_use]
pub fn build_rel_move_cmd(dx: i32, dy: i32) -> String {
    format!(
        "{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"rel\",\"data\":{{\"axis\":\"x\",\"value\":{dx}}}}},{{\"type\":\"rel\",\"data\":{{\"axis\":\"y\",\"value\":{dy}}}}}]}}}}"
    )
}

/// Build a QMP `input-send-event` mouse button press/release command (`"left"|"right"|"middle"|"wheel-up"|"wheel-down"`).
#[must_use]
pub fn build_mouse_btn_cmd(button: &str, down: bool) -> String {
    let btn = escape_json_str(button);
    format!(
        "{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"btn\",\"data\":{{\"down\":{down},\"button\":\"{btn}\"}}}}]}}}}"
    )
}

/// Build a QMP `input-send-event` scroll-wheel step command (`up == true` -> `"wheel-up"`, else `"wheel-down"`).
#[must_use]
pub fn build_mouse_wheel_cmd(up: bool, down: bool) -> String {
    build_mouse_btn_cmd(if up { "wheel-up" } else { "wheel-down" }, down)
}

/// Build a QMP `screendump` command saving P6 PPM to `ppm_path`.
#[must_use]
pub fn build_screendump_cmd(ppm_path: &Path) -> String {
    let p = escape_json_str(&ppm_path.to_string_lossy().replace('\\', "/"));
    format!("{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":\"{p}\"}}}}")
}

/// Convert an ASCII character into its QMP key chord (`'A'` -> `"shift-a"`, `'-'` -> `"minus"`, etc.).
#[must_use]
pub fn ascii_char_to_chord(ch: char) -> Option<String> {
    match ch {
        'a'..='z' | '0'..='9' => Some(ch.to_string()),
        'A'..='Z' => Some(format!("shift-{}", ch.to_ascii_lowercase())),
        ' ' => Some("spc".to_owned()),
        '\n' | '\r' => Some("ret".to_owned()),
        '\t' => Some("tab".to_owned()),
        '-' => Some("minus".to_owned()),
        '_' => Some("shift-minus".to_owned()),
        '=' => Some("equal".to_owned()),
        '+' => Some("shift-equal".to_owned()),
        '.' => Some("dot".to_owned()),
        ',' => Some("comma".to_owned()),
        '/' => Some("slash".to_owned()),
        '\\' => Some("backslash".to_owned()),
        ';' => Some("semicolon".to_owned()),
        ':' => Some("shift-semicolon".to_owned()),
        '|' => Some("shift-backslash".to_owned()),
        '[' => Some("bracket_left".to_owned()),
        ']' => Some("bracket_right".to_owned()),
        '\'' => Some("apostrophe".to_owned()),
        '"' => Some("shift-apostrophe".to_owned()),
        '#' => Some("shift-3".to_owned()),
        '!' => Some("shift-1".to_owned()),
        '?' => Some("shift-slash".to_owned()),
        '(' => Some("shift-9".to_owned()),
        ')' => Some("shift-0".to_owned()),
        _ => None,
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::fs;
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use super::{
        ascii_char_to_chord, build_abs_move_cmd, build_mouse_btn_cmd, build_mouse_wheel_cmd,
        build_rel_move_cmd, build_screendump_cmd, build_send_key_cmd,
    };

    /// Synchronous QMP UNIX socket client with automatic `qmp_capabilities` handshake.
    pub struct QmpClient {
        reader: BufReader<UnixStream>,
        writer: UnixStream,
    }

    impl QmpClient {
        /// Connect with retry until `timeout` expires (waits for QEMU to create QMP socket).
        pub fn connect_retry(sock_path: &Path, timeout: Duration) -> io::Result<Self> {
            let deadline = Instant::now() + timeout;
            loop {
                match UnixStream::connect(sock_path) {
                    Ok(stream) => {
                        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                        let writer = stream.try_clone()?;
                        let mut client = Self {
                            reader: BufReader::new(stream),
                            writer,
                        };
                        client.handshake()?;
                        return Ok(client);
                    }
                    Err(e) => {
                        if Instant::now() >= deadline {
                            return Err(e);
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }

        fn read_json_line(&mut self) -> io::Result<String> {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "QMP socket closed",
                ));
            }
            Ok(line)
        }

        fn handshake(&mut self) -> io::Result<()> {
            let _greeting = self.read_json_line()?;
            let _ = self.execute_raw("{\"execute\":\"qmp_capabilities\"}")?;
            Ok(())
        }

        /// Send one raw QMP JSON command and drain async `{"event":...}` lines until `return`/`error`.
        pub fn execute_raw(&mut self, json_cmd: &str) -> io::Result<String> {
            self.writer.write_all(json_cmd.as_bytes())?;
            self.writer.write_all(b"\n")?;
            self.writer.flush()?;
            for _ in 0..64 {
                let line = self.read_json_line()?;
                if line.contains("\"return\"") || line.contains("\"error\"") {
                    return Ok(line);
                }
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "QMP response not received after 64 async events",
            ))
        }

        pub fn send_key(&mut self, chord: &str, hold_ms: u32) -> io::Result<()> {
            let cmd = build_send_key_cmd(chord, hold_ms);
            let resp = self.execute_raw(&cmd)?;
            if resp.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP send-key error: {resp}")));
            }
            Ok(())
        }

        pub fn send_text(&mut self, text: &str, delay_ms: u64) -> io::Result<()> {
            for ch in text.chars() {
                if let Some(chord) = ascii_char_to_chord(ch) {
                    self.send_key(&chord, 30)?;
                    if delay_ms > 0 {
                        thread::sleep(Duration::from_millis(delay_ms));
                    }
                }
            }
            Ok(())
        }

        pub fn mouse_move_abs(&mut self, x_abs: u32, y_abs: u32) -> io::Result<()> {
            let resp = self.execute_raw(&build_abs_move_cmd(x_abs, y_abs))?;
            if resp.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP abs move error: {resp}")));
            }
            Ok(())
        }

        pub fn mouse_move_rel(&mut self, dx: i32, dy: i32) -> io::Result<()> {
            let resp = self.execute_raw(&build_rel_move_cmd(dx, dy))?;
            if resp.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP rel move error: {resp}")));
            }
            Ok(())
        }

        pub fn mouse_click_abs(
            &mut self,
            x_abs: u32,
            y_abs: u32,
            button: &str,
            hold_ms: u64,
        ) -> io::Result<()> {
            self.mouse_move_abs(x_abs, y_abs)?;
            thread::sleep(Duration::from_millis(60));
            let r1 = self.execute_raw(&build_mouse_btn_cmd(button, true))?;
            if r1.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP mouse down error: {r1}")));
            }
            thread::sleep(Duration::from_millis(hold_ms.max(40)));
            let r2 = self.execute_raw(&build_mouse_btn_cmd(button, false))?;
            if r2.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP mouse up error: {r2}")));
            }
            Ok(())
        }

        pub fn mouse_wheel(&mut self, steps: i32) -> io::Result<()> {
            if steps == 0 {
                return Ok(());
            }
            let up = steps > 0;
            let count = steps.unsigned_abs().min(32);
            for _ in 0..count {
                let r1 = self.execute_raw(&build_mouse_wheel_cmd(up, true))?;
                if r1.contains("\"error\"") {
                    return Err(io::Error::other(format!("QMP wheel press error: {r1}")));
                }
                thread::sleep(Duration::from_millis(20));
                let r2 = self.execute_raw(&build_mouse_wheel_cmd(up, false))?;
                if r2.contains("\"error\"") {
                    return Err(io::Error::other(format!("QMP wheel release error: {r2}")));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Ok(())
        }

        pub fn screendump(&mut self, ppm_path: &Path) -> io::Result<()> {
            let resp = self.execute_raw(&build_screendump_cmd(ppm_path))?;
            if resp.contains("\"error\"") {
                return Err(io::Error::other(format!("QMP screendump error: {resp}")));
            }
            Ok(())
        }

        pub fn quit(&mut self) -> io::Result<()> {
            let _ = self.execute_raw("{\"execute\":\"quit\"}");
            Ok(())
        }
    }

    /// Multi-client UNIX socket multiplexer brokering concurrent QMP commands to one QEMU instance.
    pub struct QmpMuxServer {
        mux_path: PathBuf,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl QmpMuxServer {
        pub fn start(
            upstream_qmp_path: &Path,
            mux_listen_path: &Path,
            connect_timeout: Duration,
        ) -> io::Result<Self> {
            let client = QmpClient::connect_retry(upstream_qmp_path, connect_timeout)?;
            let shared = Arc::new(Mutex::new(client));
            if mux_listen_path.exists() {
                let _ = fs::remove_file(mux_listen_path);
            }
            let listener = UnixListener::bind(mux_listen_path)?;
            listener.set_nonblocking(true)?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let up = Arc::clone(&shared);
                            thread::spawn(move || {
                                let _ = handle_mux_peer(stream, up);
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(Self {
                mux_path: mux_listen_path.to_path_buf(),
                stop,
                worker: Some(worker),
            })
        }

        #[must_use]
        pub fn mux_path(&self) -> &Path {
            &self.mux_path
        }
    }

    impl Drop for QmpMuxServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.worker.take() {
                let _ = h.join();
            }
            let _ = fs::remove_file(&self.mux_path);
        }
    }

    fn handle_mux_peer(stream: UnixStream, upstream: Arc<Mutex<QmpClient>>) -> io::Result<()> {
        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);
        writer.write_all(b"{\"QMP\":{\"version\":{\"package\":\"gateos-qmp-mux\"}}}\n")?;
        writer.flush()?;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("qmp_capabilities") {
                writer.write_all(b"{\"return\":{}}\n")?;
                writer.flush()?;
                continue;
            }
            let resp = match upstream.lock() {
                Ok(mut guard) => guard.execute_raw(t)?,
                Err(_) => "{\"error\":{\"desc\":\"mux mutex poisoned\"}}\n".to_owned(),
            };
            writer.write_all(resp.as_bytes())?;
            if !resp.ends_with('\n') {
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod non_unix_impl {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    pub struct QmpClient;

    impl QmpClient {
        pub fn connect_retry(_sock_path: &Path, _timeout: Duration) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn execute_raw(&mut self, _json_cmd: &str) -> io::Result<String> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn send_key(&mut self, _chord: &str, _hold_ms: u32) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn send_text(&mut self, _text: &str, _delay_ms: u64) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn mouse_move_abs(&mut self, _x_abs: u32, _y_abs: u32) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn mouse_move_rel(&mut self, _dx: i32, _dy: i32) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn mouse_click_abs(
            &mut self,
            _x_abs: u32,
            _y_abs: u32,
            _button: &str,
            _hold_ms: u64,
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn mouse_wheel(&mut self, _steps: i32) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn screendump(&mut self, _ppm_path: &Path) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QMP UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn quit(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub struct QmpMuxServer {
        mux_path: PathBuf,
    }

    impl QmpMuxServer {
        pub fn start(
            _upstream: &Path,
            mux_listen_path: &Path,
            _timeout: Duration,
        ) -> io::Result<Self> {
            let _ = mux_listen_path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QmpMuxServer requires Linux/WSL2",
            ))
        }

        #[must_use]
        pub fn mux_path(&self) -> &Path {
            &self.mux_path
        }
    }
}

#[cfg(not(unix))]
pub use non_unix_impl::{QmpClient, QmpMuxServer};
#[cfg(unix)]
pub use unix_impl::{QmpClient, QmpMuxServer};
