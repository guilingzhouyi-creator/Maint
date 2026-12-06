#![cfg(windows)]

use maint_core::error::MaintError;
use maint_win32::network_win::probe_https_headers;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const TARGET: &str = "https://probe.example.invalid/";

fn proxy_exchange(
    reply: impl FnOnce(&mut TcpStream) -> std::io::Result<()> + Send + 'static,
) -> Result<(maint_core::error::Result<u16>, Duration), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let proxy = listener.local_addr()?.to_string();
    let server = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(12)))?;
        let mut reader = BufReader::new(&mut stream);
        let mut first_line = String::new();
        reader.read_line(&mut first_line)?;
        if !first_line.starts_with("CONNECT probe.example.invalid:443 HTTP/") {
            return Err(std::io::Error::other(format!(
                "unexpected request: {first_line:?}"
            )));
        }
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header)? == 0 || header == "\r\n" {
                break;
            }
            if header
                .to_ascii_lowercase()
                .starts_with("proxy-authorization:")
            {
                return Err(std::io::Error::other("probe sent proxy credentials"));
            }
        }
        reply(&mut stream)
    });
    let start = Instant::now();
    let result = probe_https_headers(&proxy, TARGET);
    let elapsed = start.elapsed();
    server.join().map_err(|_| "proxy fixture thread failed")??;
    Ok((result, elapsed))
}

#[test]
fn recognizes_proxy_authentication_without_credentials() -> Result<(), Box<dyn std::error::Error>> {
    let (result, _) = proxy_exchange(|stream| {
        stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    })?;
    let status = result?;
    if status != 407 {
        return Err(format!("expected HTTP 407, got {status}").into());
    }
    Ok(())
}

#[test]
fn connect_rejection_is_not_a_target_status() -> Result<(), Box<dyn std::error::Error>> {
    let (result, _) = proxy_exchange(|stream| {
        stream.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
    })?;
    if !matches!(result, Err(MaintError::Win32 { .. })) {
        return Err(format!("expected CONNECT failure, got {result:?}").into());
    }
    Ok(())
}

#[test]
fn tls_failure_after_connect_retains_native_error() -> Result<(), Box<dyn std::error::Error>> {
    let (result, _) = proxy_exchange(|stream| {
        stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut header = [0; 5];
        stream.read_exact(&mut header)?;
        if header[0] != 22 {
            return Err(std::io::Error::other("expected a TLS handshake record"));
        }
        let record_length = u16::from_be_bytes([header[3], header[4]]) as usize;
        stream.read_exact(&mut vec![0; record_length])?;
        // Send a fatal handshake_failure alert in a TLS 1.2 record.
        stream.write_all(&[21, 3, 3, 0, 2, 2, 40])?;
        let _ = stream.flush();
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let mut drain = [0u8; 64];
        let _ = stream.read(&mut drain);
        Ok(())
    })?;
    if !matches!(
        result,
        Err(MaintError::Win32 {
            code: 12029 | 12030 | 12157 | 12175,
            ..
        })
    ) {
        return Err(format!("expected native TLS failure, got {result:?}").into());
    }
    Ok(())
}

#[test]
fn rejects_non_loopback_proxies_and_unsafe_target_urls() -> Result<(), Box<dyn std::error::Error>> {
    for (proxy, target) in [
        ("192.0.2.1:8080", TARGET),
        ("127.0.0.1:0", TARGET),
        ("127.0.0.1:8080", "http://probe.example.invalid/"),
        (
            "127.0.0.1:8080",
            "https://user:secret@probe.example.invalid/",
        ),
        ("127.0.0.1:8080", "https://probe.example.invalid/?secret"),
        ("127.0.0.1:8080", "https://probe.example.invalid/#secret"),
    ] {
        match probe_https_headers(proxy, target) {
            Err(MaintError::InvalidConfig(message)) if !message.contains("secret") => {}
            _ => return Err("expected a sanitized invalid-configuration error".into()),
        }
    }
    Ok(())
}

#[test]
fn stalls_are_cancelled_at_the_total_deadline() -> Result<(), Box<dyn std::error::Error>> {
    let (result, elapsed) = proxy_exchange(|stream| {
        let mut buf = [0; 1];
        match stream.read(&mut buf) {
            Ok(0) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
            other => Err(std::io::Error::other(format!(
                "expected the proxy connection to close: {other:?}"
            ))),
        }
    })?;
    if !matches!(result, Err(MaintError::Win32 { code: 12002, .. })) {
        return Err(format!("expected WinHTTP timeout, got {result:?}").into());
    }
    if !(Duration::from_secs(7)..Duration::from_secs(9)).contains(&elapsed) {
        return Err(format!("expected eight-second deadline, got {elapsed:?}").into());
    }
    Ok(())
}
