//! Ring 2 -> Ring 1 `storage.list` IDL catalog client split from `os-explorer-bin/src/lib.rs`.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{DOMAIN_STORAGE, OP_STORAGE_LIST};
use os_abi::idl::IdlCell;
use os_abi::pipe_stage_abi::PipeStageList;
use os_user_rt::app::Ring2LoopHost;
use os_user_rt::idl::IdlCallSpec;

use crate::{ExplorerApp, MAX_ROWS, ROW_STR_CAP};

impl ExplorerApp {
    /// Refresh live catalog rows via Ring 1 `storage.list` IDL call.
    pub fn refresh_catalog(&mut self, host: &mut Ring2LoopHost<'_>) {
        if self.list_schema_fp == 0 {
            return;
        }
        let seq = self.req_seq;
        self.req_seq = self.req_seq.wrapping_add(1).max(1);
        let spec = IdlCallSpec {
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_LIST,
            req_seq: seq,
            request_flags: 0,
            schema_fingerprint: self.list_schema_fp,
            pipe_stages: PipeStageList::new(),
            wire_args: &[],
        };
        let _ = host.call_ring1_idl(&spec, |reply, tt, _hb| {
            if tt.validate(seq).is_ok() && tt.table.col_count > 0 {
                let n = usize::from(tt.table.row_count).min(MAX_ROWS);
                self.row_count = n as u8;
                for i in 0..n {
                    let mut line = [0u8; ROW_STR_CAP];
                    let mut p = 0usize;
                    if let Some(row) = tt.table.row_slice(i) {
                        if let IdlCell::U64(id) = row[0] {
                            p = copy_ascii_at(&mut line, p, "#");
                            p = write_u64_dec(&mut line, p, id);
                            p = copy_ascii_at(&mut line, p, "  ");
                        }
                        if let Some(name) = row[1].as_text() {
                            p = copy_ascii_at(&mut line, p, name);
                        }
                        if row.len() >= 3
                            && let Some(kind) = row[2].as_text()
                        {
                            p = copy_ascii_at(&mut line, p, "  [");
                            p = copy_ascii_at(&mut line, p, kind);
                            p = copy_ascii_at(&mut line, p, "]");
                        }
                    }
                    self.rows[i] = line;
                    self.row_lens[i] = p as u8;
                }
                if self.selected >= self.row_count && self.row_count > 0 {
                    self.selected = self.row_count - 1;
                }
                self.dirty = true;
            }
            (i32::from(reply.status), false, false, reply.status == 0)
        });
    }
}
