#![cfg(unix)]
use maint_core::{IpcBusListenerPort, open_bus::ipc::MAX_CONTROL_BYTES};
use maint_posix::PosixIpcBusListenerPort;
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
};

fn exercise() -> Option<()> {
    let dir = tempfile::tempdir().ok()?;
    let path = dir.path().join("events.sock");
    let endpoint = path.to_str()?;
    let port = PosixIpcBusListenerPort;
    fs::write(&path, "keep").ok()?;
    assert!(port.bind(endpoint).is_err());
    assert_eq!(fs::read_to_string(&path).ok()?.as_str(), "keep");
    fs::remove_file(&path).ok()?;
    symlink(dir.path().join("missing"), &path).ok()?;
    assert!(port.bind(endpoint).is_err());
    assert!(path.is_symlink());
    fs::remove_file(&path).ok()?;
    let mut listener = port.bind(endpoint).ok()?;
    assert_eq!(
        fs::metadata(&path).ok()?.permissions().mode() & 0o777,
        0o600
    );
    assert!(port.bind(endpoint).is_err());
    let mut c = UnixStream::connect(&path).ok()?;
    let id = *listener.poll_accept_all().first()?;
    let cmd = "操作\n".as_bytes();
    c.write_all(&cmd[..2]).ok()?;
    assert!(listener.poll_inbound_client_lines().is_empty());
    c.write_all(&cmd[2..]).ok()?;
    assert_eq!(
        listener.poll_inbound_client_lines(),
        [(id, "操作".to_owned())]
    );
    c.write_all(&vec![b'a'; MAX_CONTROL_BYTES + 1]).ok()?;
    for _ in 0..40 {
        assert!(listener.poll_inbound_client_lines().is_empty());
    }
    assert!(!listener.is_client_connected());
    let clients = (0..17)
        .map(|_| UnixStream::connect(&path))
        .collect::<std::io::Result<Vec<_>>>()
        .ok()?;
    assert_eq!(listener.poll_accept_all().len(), 16);
    assert!(listener.poll_accept_all().is_empty());
    drop(clients);
    assert!(!listener.try_push_to_client(id + 1, "test"));
    assert!(!listener.client_ids().contains(&(id + 1)));
    fs::remove_file(&path).ok()?;
    fs::write(&path, "replacement").ok()?;
    drop(listener);
    assert_eq!(fs::read_to_string(&path).ok()?.as_str(), "replacement");
    Some(())
}
#[test]
fn local_socket_bounds_clients_and_preserves_foreign_paths() {
    assert!(exercise().is_some());
}
