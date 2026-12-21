//! Zero-heap streaming reply & structured table formatting helpers for Ring 1 `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::{ConsoleIpcReplyV2, ConsoleStreamChunkInlineV2};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTableV2;
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::stream_abi::{
    STREAM_FLAG_EOF, STREAM_FLAG_FIRST, StreamBackpressureMode, StreamChunkHeaderV2,
};

pub fn push_reply_line(
    reply: &mut ConsoleIpcReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    text: &[u8],
) {
    let idx = usize::from(reply.chunk_count);
    if idx >= reply.chunks.len() {
        return;
    }
    let len = text.len().min(128);
    let mut payload = [0u8; 128];
    payload[..len].copy_from_slice(&text[..len]);
    let flags = if idx == 0 { STREAM_FLAG_FIRST } else { 0 };
    let header = StreamChunkHeaderV2 {
        flags,
        stream_id: 1,
        job_id: 0,
        req_seq,
        chunk_seq: (idx as u32) + 1,
        origin_domain_id: domain_id,
        origin_realm: ProcessRealm::GovernanceControl as u8,
        freshness: freshness as u8,
        backpressure_mode: StreamBackpressureMode::DropOldestWithGapMarker as u8,
        payload_len: len as u8,
        row_offset: idx as u16,
        row_count: 1,
        dropped_chunks_total: 0,
        render_epoch,
        produced_tick: tick,
        ..StreamChunkHeaderV2::default()
    }
    .seal();
    reply.chunks[idx] = ConsoleStreamChunkInlineV2 { header, payload };
    reply.chunk_count = reply.chunk_count.saturating_add(1);
}

pub fn finalize_reply_eof(reply: &mut ConsoleIpcReplyV2) {
    let cnt = usize::from(reply.chunk_count);
    if cnt > 0 && cnt <= reply.chunks.len() {
        let last = &mut reply.chunks[cnt - 1];
        last.header.flags |= STREAM_FLAG_EOF;
        last.header = last.header.seal();
    }
    reply.stream_complete = 1;
}

// ALLOW_REASON: bare-metal scalar reply formatter avoids heap wrapper boilerplate.
#[allow(clippy::too_many_arguments)]
pub fn push_error_reply(
    reply: &mut ConsoleIpcReplyV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    err: KernelErrorCode,
    label: &str,
) {
    reply.status = err.as_u16();
    let mut buf = [0u8; 128];
    let mut pos = copy_ascii_at(&mut buf, 0, "ERR(");
    pos = write_u64_dec(&mut buf, pos, u64::from(err.as_u16()));
    pos = copy_ascii_at(&mut buf, pos, "): ");
    pos = copy_ascii_at(&mut buf, pos, label);
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &buf[..pos],
    );
}

pub fn stream_table_into_reply(
    table: &IdlResultTableV2,
    req_seq: u32,
    domain_id: u16,
    freshness: DataFreshness,
    render_epoch: u32,
    tick: u64,
    reply: &mut ConsoleIpcReplyV2,
) {
    let mut title_buf = [0u8; 128];
    let mut tp = copy_ascii_at(&mut title_buf, 0, table.title_str());
    tp = copy_ascii_at(&mut title_buf, tp, " [");
    tp = copy_ascii_at(&mut title_buf, tp, freshness.label());
    tp = copy_ascii_at(&mut title_buf, tp, "]");
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &title_buf[..tp],
    );

    let mut hdr_buf = [0u8; 128];
    let mut hp = 0usize;
    for c in table.columns() {
        if hp > 0 {
            hp = copy_ascii_at(&mut hdr_buf, hp, " | ");
        }
        hp = copy_ascii_at(&mut hdr_buf, hp, c.title_str());
    }
    push_reply_line(
        reply,
        req_seq,
        domain_id,
        freshness,
        render_epoch,
        tick,
        &hdr_buf[..hp],
    );

    for r in 0..usize::from(table.row_count) {
        let Some(cells) = table.row_slice(r) else {
            break;
        };
        let mut row_buf = [0u8; 128];
        let mut rp = 0usize;
        for (ci, cell) in cells.iter().enumerate() {
            if ci > 0 {
                rp = copy_ascii_at(&mut row_buf, rp, " | ");
            }
            rp = cell.format_plain_into(&mut row_buf, rp);
        }
        push_reply_line(
            reply,
            req_seq,
            domain_id,
            freshness,
            render_epoch,
            tick,
            &row_buf[..rp],
        );
    }
}
