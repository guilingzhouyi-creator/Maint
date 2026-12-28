//! Offline upstream differential tests comparing GateOS `os_boot_uefi` ELF64 `PT_LOAD`
//! parsers against upstream `object::read::elf::ElfFile64` across synthetic valid binaries,
//! hostile/W^X-violating binaries, and real compiled bare-metal GateOS ELFs.

use std::path::PathBuf;

use object::LittleEndian;
use object::elf::{FileHeader64, PF_W, PF_X, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};
use os_abi::constants::{
    KERN_DAEMON_MIN_BASE_VA, KERN_DRV_BLK_BASE_VA, KERN_HIGHER_HALF_MIN, KERN_RING1_SYSD_BASE_VA,
    KERN_USER_CONSOLE_BASE_VA,
};
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{
    Elf64ParsedImage, parse_and_validate_blkdrv_elf64, parse_and_validate_daemon_elf64,
    parse_and_validate_elf64, parse_and_validate_sysd_elf64, parse_and_validate_user_elf64,
};

fn build_synthetic_elf64(entry: u64, segs: &[(u64, u64, u64, u32)]) -> Vec<u8> {
    let phoff = 64u64;
    let phentsize = 56u16;
    let phnum = segs.len() as u16;
    let data_start = 4096usize;
    let mut total_size = data_start;
    for &(_, flen, _, _) in segs {
        total_size = total_size.max(data_start + flen as usize);
    }
    let mut buf = vec![0u8; total_size];
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&phoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());

    for (i, &(vaddr, flen, mlen, flags)) in segs.iter().enumerate() {
        let off = phoff as usize + i * usize::from(phentsize);
        buf[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&(data_start as u64).to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&flen.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&mlen.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&4096u64.to_le_bytes());
    }
    buf
}

fn assert_parity_with_upstream_object(raw: &[u8], parsed: &Elf64ParsedImage) {
    let hdr_res = FileHeader64::<LittleEndian>::parse(raw);
    assert!(
        hdr_res.is_ok(),
        "upstream object failed to parse ELF64 header"
    );
    let Ok(hdr) = hdr_res else {
        return;
    };
    let endian = LittleEndian;
    assert_eq!(hdr.e_entry(endian), parsed.entry_vaddr);
    let ph_res = hdr.program_headers(endian, raw);
    assert!(ph_res.is_ok(), "upstream object failed to parse PHDRs");
    let Ok(phdrs) = ph_res else {
        return;
    };
    let ref_loads: Vec<_> = phdrs
        .iter()
        .filter(|p| p.p_type(endian) == PT_LOAD)
        .collect();
    assert_eq!(ref_loads.len(), parsed.load_count);
    for (idx, ph) in ref_loads.iter().enumerate() {
        let seg = parsed.load_segments[idx];
        assert_eq!(ph.p_vaddr(endian), seg.vaddr);
        assert_eq!(ph.p_offset(endian), parsed.file_offsets[idx]);
        assert_eq!(ph.p_filesz(endian), seg.file_len);
        assert_eq!(ph.p_memsz(endian), seg.mem_len);
        assert_eq!(ph.p_flags(endian), seg.flags);
        assert_ne!(
            seg.flags & (PF_W | PF_X),
            PF_W | PF_X,
            "strict W^X violated on segment {idx}"
        );
    }
}

type ElfParserFn = fn(&[u8]) -> Result<Elf64ParsedImage, KernelErrorCode>;

#[test]
fn elf64_synthetic_images_match_upstream_object_across_all_five_privilege_windows() {
    let cases: &[(&str, u64, ElfParserFn)] = &[
        (
            "kernel",
            KERN_HIGHER_HALF_MIN + 0x1000,
            parse_and_validate_elf64,
        ),
        (
            "sysd",
            KERN_RING1_SYSD_BASE_VA + 0x1000,
            parse_and_validate_sysd_elf64,
        ),
        (
            "console",
            KERN_USER_CONSOLE_BASE_VA + 0x1000,
            parse_and_validate_user_elf64,
        ),
        (
            "blkdrv",
            KERN_DRV_BLK_BASE_VA + 0x1000,
            parse_and_validate_blkdrv_elf64,
        ),
        (
            "daemon",
            KERN_DAEMON_MIN_BASE_VA + 0x1000,
            parse_and_validate_daemon_elf64,
        ),
    ];

    for &(label, base, parser) in cases {
        let raw = build_synthetic_elf64(
            base + 0x20,
            &[
                (base, 0x1000, 0x1000, 5),     // PF_R | PF_X (.text)
                (base + 0x2000, 0, 0x2000, 6), // PF_R | PF_W (.bss, 0 B .data)
            ],
        );
        let parsed = parser(&raw);
        assert!(parsed.is_ok(), "{label} synthetic ELF failed: {parsed:?}");
        if let Ok(img) = parsed {
            assert_parity_with_upstream_object(&raw, &img);
        }

        // Negative W^X vector: upstream `object` parses headers, but GateOS MUST reject PF_W|PF_X!
        let wx_raw = build_synthetic_elf64(base + 0x20, &[(base, 0x1000, 0x1000, 7)]);
        assert!(FileHeader64::<LittleEndian>::parse(wx_raw.as_slice()).is_ok());
        assert!(
            parser(&wx_raw).is_err(),
            "{label} parser MUST reject W^X PF_R|PF_W|PF_X segment"
        );
    }
}

#[test]
fn compiled_baremetal_gateos_elfs_match_upstream_object_when_present() {
    let target_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/x86_64-unknown-none/release-baremetal");
    let bins: &[(&str, ElfParserFn)] = &[
        ("os-kernel", parse_and_validate_elf64),
        ("os-sysd-bin", parse_and_validate_sysd_elf64),
        ("os-storaged-bin", parse_and_validate_daemon_elf64),
        ("os-logd-bin", parse_and_validate_daemon_elf64),
        ("os-compd-bin", parse_and_validate_daemon_elf64),
        ("os-desktop-bin", parse_and_validate_user_elf64),
        ("os-console-bin", parse_and_validate_user_elf64),
        ("os-blkdrv-bin", parse_and_validate_blkdrv_elf64),
    ];

    for &(bin, parser) in bins {
        let p = target_dir.join(bin);
        let Ok(raw) = std::fs::read(&p) else {
            continue;
        };
        let parsed = parser(&raw);
        assert!(
            parsed.is_ok(),
            "GateOS parser rejected compiled {bin}: {parsed:?}"
        );
        if let Ok(img) = parsed {
            assert_parity_with_upstream_object(&raw, &img);
            // Enforce 0 B .data invariant across all writable PT_LOAD segments.
            for seg in &img.load_segments[..img.load_count] {
                if (seg.flags & PF_W) != 0 {
                    assert_eq!(seg.file_len, 0, "{bin} must have 0 B initialized .data");
                }
            }
        }
    }
}
