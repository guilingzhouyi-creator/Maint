use maint_core::open_bus::ipc::{ControlBuffer, MAX_CONTROL_BYTES};

#[test]
fn unicode_commands_survive_every_read_boundary() {
    let bytes = "  数据⚙️\r\n\n订阅\n".as_bytes();
    for cut in 0..=bytes.len() {
        let mut b = ControlBuffer::default();
        let mut lines = Vec::new();
        for chunk in [&bytes[..cut], &bytes[cut..]] {
            assert!(b.feed(chunk, |s| lines.push(s.to_owned())));
        }
        assert_eq!(lines, ["数据⚙️", "订阅"]);
    }
}

#[test]
fn exact_byte_limit_is_inclusive_and_invalid_data_fails_closed() {
    let mut b = ControlBuffer::default();
    let mut lens = Vec::new();
    let max = vec![b'a'; MAX_CONTROL_BYTES];
    assert!(b.feed(&max, |s| lens.push(s.len())));
    assert!(b.feed(b"\n", |s| lens.push(s.len())));
    assert!(b.feed(&max, |s| lens.push(s.len())));
    assert!(!b.feed(b"x\nnext\n", |s| lens.push(s.len())));
    b.clear();
    assert!(!b.feed(b"\xff\n", |s| lens.push(s.len())));
    assert_eq!(lens, [MAX_CONTROL_BYTES]);
}
