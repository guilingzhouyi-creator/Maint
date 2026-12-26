//! Unit tests for `#![no_std]` Win11 binary codecs and hysteresis buffer shrink tracker.

use maint_primitives::{
    PCW_PROCESSOR_BASE_ID, PCW_PROCESSOR_NUMERATOR_ID, PcwFreqSample, WindowedShrinkTracker,
    decode_pcw_freq_counterset, decode_process_disk_counters_trailer,
};

#[test]
fn process_disk_counters_trailer_validates_bounds_and_rejects_legacy() {
    let header = 16usize;
    let threads = 1usize;
    let thread_sz = 8usize;
    let trailer_off = header + threads * thread_sz; // 24
    let name_off = trailer_off + 40; // 64
    let mut rec = vec![0u8; name_off + 12];
    for (i, val) in [100u64, 200, 3, 4, 5].into_iter().enumerate() {
        let s = trailer_off + i * 8;
        rec[s..s + 8].copy_from_slice(&val.to_le_bytes());
    }
    let decoded =
        decode_process_disk_counters_trailer(&rec, header, threads, thread_sz, name_off, 12);
    assert!(decoded.is_some());
    let Some(c) = decoded else {
        return;
    };
    assert_eq!(c.read_bytes, 100);
    assert_eq!(c.write_bytes, 200);
    assert_eq!(c.read_ops, 3);
    assert_eq!(c.write_ops, 4);
    assert_eq!(c.flush_ops, 5);

    assert!(
        decode_process_disk_counters_trailer(&rec, header, threads, thread_sz, trailer_off + 8, 12)
            .is_none()
    );
    assert!(
        decode_process_disk_counters_trailer(&rec, header, threads, thread_sz, name_off, 64)
            .is_none()
    );
}

#[test]
fn pcw_freq_decoder_and_wraparound_work_without_heap() {
    let prev = PcwFreqSample {
        instance_id: 7,
        numerator: 1_000_000,
        base: u32::MAX - 100,
    };
    let next = PcwFreqSample {
        instance_id: 7,
        numerator: 1_000_000 + 3_200 * 500,
        base: 399,
    };
    assert_eq!(next.mhz_since(prev), Some(3_200));
    assert_eq!(
        PcwFreqSample {
            instance_id: 8,
            ..next
        }
        .mhz_since(prev),
        None
    );

    let mut f1 = Vec::new();
    f1.extend_from_slice(&16u32.to_le_bytes());
    f1.extend_from_slice(&PCW_PROCESSOR_NUMERATOR_ID.to_le_bytes());
    f1.extend_from_slice(&8u16.to_le_bytes());
    f1.extend_from_slice(&9_600_000u64.to_le_bytes());

    let mut f2 = Vec::new();
    f2.extend_from_slice(&12u32.to_le_bytes());
    f2.extend_from_slice(&PCW_PROCESSOR_BASE_ID.to_le_bytes());
    f2.extend_from_slice(&4u16.to_le_bytes());
    f2.extend_from_slice(&3_000u32.to_le_bytes());

    let name_utf16: Vec<u8> = "_Total\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let fields_off = 16 + name_utf16.len();
    let row_sz = fields_off + f1.len() + f2.len();
    let mut row = Vec::new();
    row.extend_from_slice(&(row_sz as u32).to_le_bytes());
    row.extend_from_slice(&7u32.to_le_bytes());
    row.extend_from_slice(&(fields_off as u32).to_le_bytes());
    row.extend_from_slice(&2u32.to_le_bytes());
    row.extend_from_slice(&name_utf16);
    row.extend_from_slice(&f1);
    row.extend_from_slice(&f2);

    let set_sz = 12 + row.len();
    let mut set = Vec::new();
    set.extend_from_slice(&(set_sz as u32).to_le_bytes());
    set.extend_from_slice(&12u32.to_le_bytes());
    set.extend_from_slice(&1u32.to_le_bytes());
    set.extend_from_slice(&row);

    let root_sz = 12 + set.len();
    let mut root = Vec::new();
    root.extend_from_slice(&(root_sz as u32).to_le_bytes());
    root.extend_from_slice(&12u32.to_le_bytes());
    root.extend_from_slice(&1u32.to_le_bytes());
    root.extend_from_slice(&set);

    let mut seen = Vec::new();
    let res = decode_pcw_freq_counterset(
        &root,
        PCW_PROCESSOR_NUMERATOR_ID,
        PCW_PROCESSOR_BASE_ID,
        |name, sample| seen.push((name.to_owned(), sample)),
    );
    assert_eq!(res, Some(()));
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "_Total");
    assert_eq!(seen[0].1.numerator, 9_600_000);
    assert_eq!(seen[0].1.base, 3_000);
}

#[test]
fn windowed_shrink_tracker_avoids_jitter() {
    let mut tr = WindowedShrinkTracker::new(4, 1_024);
    assert_eq!(tr.observe(100, 16_384), None);
    assert_eq!(tr.observe(120, 16_384), None);
    assert_eq!(tr.observe(80, 16_384), None);
    assert_eq!(tr.observe(90, 16_384), Some(1_024));
    assert_eq!(tr.observe(9_000, 16_384), None);
    assert_eq!(tr.observe(100, 16_384), None);
    assert_eq!(tr.observe(100, 16_384), None);
    assert_eq!(tr.observe(100, 16_384), None);
}

#[test]
fn mft_run_list_decodes_positive_negative_and_sparse_runs() {
    // Run 1: len=0x10 (1B), off=0x100 (2B positive) -> header=0x21
    // Run 2: sparse (off_bytes=0), len=0x04 -> header=0x01
    // Run 3: len=0x08 (1B), off=-0x80 (1B signed: 0x80) -> header=0x11
    let raw = [0x21, 0x10, 0x00, 0x01, 0x01, 0x04, 0x11, 0x08, 0x80, 0x00];
    let runs = maint_primitives::decode_mft_run_list(&raw);
    assert!(runs.is_some());
    let Some(list) = runs else { return };
    assert_eq!(list.len(), 3);
    assert_eq!((list[0].lcn, list[0].clusters), (0x0100, 0x10));
    assert_eq!((list[1].lcn, list[1].clusters), (0, 0x04));
    assert_eq!((list[2].lcn, list[2].clusters), (0x0080, 0x08));
}

#[test]
fn fast_fx_hasher_distinguishes_inputs() {
    let mut h1 = maint_primitives::FastFxHasher64::new();
    h1.write_bytes(b"maint-win32-telemetry");
    let mut h2 = maint_primitives::FastFxHasher64::new();
    h2.write_bytes(b"maint-win32-telemetrz");
    assert_ne!(h1.finish(), h2.finish());
}
