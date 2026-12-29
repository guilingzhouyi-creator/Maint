#[cfg(not(unix))]
use maint_core::error::MaintError;
use maint_core::error::Result;
use maint_core::{IpcBusListener, IpcBusListenerPort};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
struct UdsClient {
    id: u64,
    stream: std::os::unix::net::UnixStream,
    buf: maint_core::open_bus::ipc::ControlBuffer,
}

#[cfg(unix)]
struct UdsBusListener {
    listener: std::os::unix::net::UnixListener,
    sock_path: PathBuf,
    identity: (u64, u64),
    next_id: u64,
    clients: Vec<UdsClient>,
}

#[cfg(unix)]
impl Drop for UdsBusListener {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.sock_path)
            .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.sock_path);
        }
    }
}

#[cfg(unix)]
impl IpcBusListener for UdsBusListener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        let mut accepted = Vec::new();
        while self.clients.len() < 16
            && let Ok((stream, _)) = self.listener.accept()
        {
            if stream.set_nonblocking(true).is_err() {
                break;
            }
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.clients.push(UdsClient {
                id,
                stream,
                buf: Default::default(),
            });
            accepted.push(id);
        }
        accepted
    }

    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        use std::io::Read;
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut dead = Vec::new();
        for c in &mut self.clients {
            match c.stream.read(&mut tmp) {
                Ok(0) => dead.push(c.id),
                Ok(n) => {
                    if !c
                        .buf
                        .feed(&tmp[..n], |line| out.push((c.id, line.to_owned())))
                    {
                        dead.push(c.id);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => dead.push(c.id),
            }
        }
        if !dead.is_empty() {
            self.clients.retain(|c| !dead.contains(&c.id));
        }
        out
    }

    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool {
        use std::io::Write;
        let Some(c) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return false;
        };
        let payload = format!("{line}\n");
        if c.stream.write_all(payload.as_bytes()).is_err() {
            // write_all may have emitted a prefix. Never append a second frame.
            self.clients.retain(|client| client.id != client_id);
            return false;
        }
        true
    }

    fn client_ids(&self) -> Vec<u64> {
        self.clients.iter().map(|c| c.id).collect()
    }

    fn is_client_connected(&self) -> bool {
        !self.clients.is_empty()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixIpcBusListenerPort;

impl IpcBusListenerPort for PosixIpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcBusListener>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let raw = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
            let sock_path = PathBuf::from(raw);
            if let Some(parent) = sock_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            // An occupied path may name another listener or a regular file.
            let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
            let m = std::fs::symlink_metadata(&sock_path)?;
            if !m.file_type().is_socket() {
                return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse).into());
            }
            let server = UdsBusListener {
                listener,
                sock_path,
                identity: (m.dev(), m.ino()),
                next_id: 1,
                clients: Vec::new(),
            };
            std::fs::set_permissions(&server.sock_path, std::fs::Permissions::from_mode(0o600))?;
            server.listener.set_nonblocking(true)?;
            Ok(Box::new(server))
        }
        #[cfg(not(unix))]
        {
            Err(MaintError::InvalidConfig(format!(
                "PosixIpcBusListenerPort requires a Unix host (endpoint `{endpoint}`)"
            )))
        }
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &["unix", ".sock"]
    }
}
