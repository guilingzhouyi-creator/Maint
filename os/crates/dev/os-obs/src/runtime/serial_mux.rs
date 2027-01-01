//! Dual-channel COM1 (text console/traps + interactive UNIX socket) + COM2 (`GOS1` binary stream)
//! reader, transcript collector, and O(1) bundle audit helpers.

use std::fs;
use std::io;
use std::path::Path;

use crate::codec::stream_reader::{DecodedGos1, Gos1StreamDecoder};
use crate::engine::audit::{AuditReport, Gos1Auditor};

/// Combined bundle view loaded from a single isolated run directory (`com1.log` + `com2.gos1`).
#[derive(Debug, Clone)]
pub struct RunBundleSnapshot {
    pub com1_text: String,
    pub frames: Vec<DecodedGos1>,
    pub audit: AuditReport,
}

/// Read `com1.log` (lossy UTF-8) and decode+audit `com2.gos1` from a run bundle directory.
pub fn load_and_audit_bundle(com1_path: &Path, com2_path: &Path) -> io::Result<RunBundleSnapshot> {
    let com1_text = if com1_path.is_file() {
        String::from_utf8_lossy(&fs::read(com1_path)?).into_owned()
    } else {
        String::new()
    };
    let mut auditor = Gos1Auditor::new();
    auditor.scan_com1_text(&com1_text);
    let mut frames = Vec::new();
    if com2_path.is_file() {
        let stats = Gos1StreamDecoder::decode_file(com2_path, |rec| {
            auditor.ingest(&rec);
            frames.push(rec);
        })?;
        auditor.set_decode_stats(stats);
    }
    Ok(RunBundleSnapshot {
        com1_text,
        frames,
        audit: auditor.finish(),
    })
}

/// Stream-audit `com2.gos1` with O(1) bounded memory (never buffers frames in RAM — safe for 10M+ frames).
pub fn stream_audit_files(com1_path: Option<&Path>, com2_path: &Path) -> io::Result<AuditReport> {
    let mut auditor = Gos1Auditor::new();
    if let Some(p1) = com1_path
        && p1.is_file()
    {
        let raw = fs::read(p1)?;
        auditor.scan_com1_text(&String::from_utf8_lossy(&raw));
    }
    let stats = Gos1StreamDecoder::decode_file(com2_path, |rec| {
        auditor.ingest(&rec);
    })?;
    auditor.set_decode_stats(stats);
    Ok(auditor.finish())
}

#[cfg(unix)]
mod unix_serial {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Interactive COM1 UNIX socket client that accumulates the full COM1 transcript and supports
    /// marker waiting, bulk/paced command injection, and saving to `com1.log`.
    pub struct Com1SerialClient {
        stream: UnixStream,
        buf: Vec<u8>,
    }

    impl Com1SerialClient {
        pub fn connect_retry(sock_path: &Path, timeout: Duration) -> io::Result<Self> {
            let deadline = Instant::now() + timeout;
            loop {
                match UnixStream::connect(sock_path) {
                    Ok(stream) => {
                        stream.set_read_timeout(Some(Duration::from_millis(80)))?;
                        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                        return Ok(Self {
                            stream,
                            buf: Vec::with_capacity(64 * 1024),
                        });
                    }
                    Err(e) => {
                        if Instant::now() >= deadline {
                            return Err(e);
                        }
                        thread::sleep(Duration::from_millis(40));
                    }
                }
            }
        }

        pub fn drain(&mut self, dur: Duration) {
            let end = Instant::now() + dur;
            let mut tmp = [0u8; 4096];
            loop {
                match self.stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        if Instant::now() >= end {
                            break;
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
                if Instant::now() >= end {
                    break;
                }
            }
        }

        pub fn wait_for(&mut self, marker: &str, timeout: Duration) -> bool {
            let needle = marker.as_bytes();
            if needle.is_empty() {
                return true;
            }
            let end = Instant::now() + timeout;
            while Instant::now() < end {
                self.drain(Duration::from_millis(80));
                if self.buf.windows(needle.len()).any(|w| w == needle) {
                    return true;
                }
            }
            false
        }

        pub fn send_bytes(&mut self, bytes: &[u8], wait_after: Duration) -> io::Result<()> {
            self.stream.write_all(bytes)?;
            self.stream.flush()?;
            if !wait_after.is_zero() {
                self.drain(wait_after);
            }
            Ok(())
        }

        pub fn send_paced(
            &mut self,
            bytes: &[u8],
            per_byte: Duration,
            wait_after: Duration,
        ) -> io::Result<()> {
            for &b in bytes {
                self.stream.write_all(&[b])?;
                self.stream.flush()?;
                if !per_byte.is_zero() {
                    self.drain(per_byte);
                }
            }
            if !wait_after.is_zero() {
                self.drain(wait_after);
            }
            Ok(())
        }

        #[must_use]
        pub fn transcript_lossy(&self) -> String {
            String::from_utf8_lossy(&self.buf).into_owned()
        }

        pub fn save_to_file(&self, path: &Path) -> io::Result<()> {
            fs::write(path, &self.buf)
        }
    }
}

#[cfg(not(unix))]
mod non_unix_serial {
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    pub struct Com1SerialClient;

    impl Com1SerialClient {
        pub fn connect_retry(_sock_path: &Path, _timeout: Duration) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "COM1 UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn drain(&mut self, _dur: Duration) {}

        pub fn wait_for(&mut self, _marker: &str, _timeout: Duration) -> bool {
            false
        }

        pub fn send_bytes(&mut self, _bytes: &[u8], _wait_after: Duration) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "COM1 UNIX sockets require Linux/WSL2",
            ))
        }

        pub fn send_paced(
            &mut self,
            _bytes: &[u8],
            _per_byte: Duration,
            _wait_after: Duration,
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "COM1 UNIX sockets require Linux/WSL2",
            ))
        }

        #[must_use]
        pub fn transcript_lossy(&self) -> String {
            String::new()
        }

        pub fn save_to_file(&self, _path: &Path) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(not(unix))]
pub use non_unix_serial::Com1SerialClient;
#[cfg(unix)]
pub use unix_serial::Com1SerialClient;
