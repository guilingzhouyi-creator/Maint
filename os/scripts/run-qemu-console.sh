#!/usr/bin/env bash
set -euo pipefail

# Native OS Dual-Mode QEMU + OVMF Launcher (Hardware-Isolated Dual-CPL3: SYSD.ELF CR3#1 + CONSOLE.ELF CR3#2)
# Usage:
#   bash os/scripts/run-qemu-console.sh gui   # Opens live WSLg GTK/SDL QEMU window with real keyboard
#   bash os/scripts/run-qemu-console.sh ci    # Headless Mode 1 (Dual-CPL3 selfcheck) + Mode 2 (interactive + GOP check)

MODE="${1:-ci}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
if [[ ! -f "${OVMF_CODE}" && -f "/usr/share/OVMF/OVMF_CODE.fd" ]]; then
    OVMF_CODE="/usr/share/OVMF/OVMF_CODE.fd"
fi

if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "ERROR: Missing OVMF firmware at ${OVMF_CODE}" >&2
    exit 1
fi

PROFILE_DIR="release-baremetal"
BOOT_EFI="${OS_DIR}/target/x86_64-unknown-uefi/${PROFILE_DIR}/os-boot-uefi.efi"
KERNEL_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-kernel"
SYSD_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-sysd-bin"
CONSOLE_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-console-bin"
EXPLORER_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-explorer-bin"
BLKDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-blkdrv-bin"
INPUTDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-inputdrv-bin"
GPUDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-gpudrv-bin"

if [[ ! -f "${BOOT_EFI}" || ! -f "${KERNEL_ELF}" || ! -f "${SYSD_ELF}" || ! -f "${CONSOLE_ELF}" || ! -f "${EXPLORER_ELF}" || ! -f "${BLKDRV_ELF}" || ! -f "${INPUTDRV_ELF}" || ! -f "${GPUDRV_ELF}" ]]; then
    echo "ERROR: Build all 8 release-baremetal artifacts first (os-boot-uefi.efi, os-kernel, os-sysd-bin, os-console-bin, os-explorer-bin, os-blkdrv-bin, os-inputdrv-bin, os-gpudrv-bin)." >&2
    exit 1
fi

stage_esp() {
    local esp_dir="$1"
    local boot_mode="$2"
    local include_blkdrv="${3:-no}"
    rm -rf "${esp_dir}"
    mkdir -p "${esp_dir}/EFI/BOOT" "${esp_dir}/EFI/OS"
    cp "${BOOT_EFI}" "${esp_dir}/EFI/BOOT/BOOTX64.EFI"
    cp "${KERNEL_ELF}" "${esp_dir}/EFI/OS/KERNEL.ELF"
    cp "${SYSD_ELF}" "${esp_dir}/EFI/OS/SYSD.ELF"
    cp "${CONSOLE_ELF}" "${esp_dir}/EFI/OS/CONSOLE.ELF"
    if [[ "${include_blkdrv}" == "yes" ]]; then
        cp "${BLKDRV_ELF}" "${esp_dir}/EFI/OS/BLKDRV.ELF"
    fi
    if [[ -f "${INPUTDRV_ELF}" ]]; then
        cp "${INPUTDRV_ELF}" "${esp_dir}/EFI/OS/INPUTDRV.ELF"
    fi
    if [[ -f "${EXPLORER_ELF}" ]]; then
        cp "${EXPLORER_ELF}" "${esp_dir}/EFI/OS/EXPLORER.ELF"
    fi
    if [[ "${boot_mode}" == "INTERACTIVE" ]]; then
        printf "INTERACTIVE\n" > "${esp_dir}/EFI/OS/BOOTMODE.CFG"
    fi
}

if [[ "${MODE}" == "gui" ]]; then
    ESP_DIR="/tmp/nativeos-esp-gui"
    GUI_DISK_IMG="${GUI_DISK_IMG:-/tmp/nativeos-gui-disk.img}"
    QEMU_DISK_ARGS=()
    if [[ "${GUI_NO_DISK:-0}" != "1" ]]; then
        stage_esp "${ESP_DIR}" "INTERACTIVE" "yes"
        if [[ ! -f "${GUI_DISK_IMG}" ]]; then
            truncate -s 16M "${GUI_DISK_IMG}"
        fi
        QEMU_DISK_ARGS=(
            -device intel-iommu,caching-mode=on,intremap=off
            -drive "if=none,id=d0,format=raw,file=${GUI_DISK_IMG}"
            -device virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off
        )
    else
        stage_esp "${ESP_DIR}" "INTERACTIVE" "no"
    fi
    DISPLAY_OPT="gtk,zoom-to-fit=off"
    if ! qemu-system-x86_64 -display help 2>/dev/null | grep -q "^gtk"; then
        DISPLAY_OPT="sdl"
    fi
    echo "[NativeOS] Launching Dual-CPL3 Console (SYSD.ELF CR3#1 + CONSOLE.ELF CR3#2 + BLKDRV.ELF CR3#3) in QEMU (${DISPLAY_OPT})..."
    echo "[NativeOS] Click window to type: console.help, sys.status, dev.list, disk.list, storage.mount, workspace.activate, power.halt"
    exec qemu-system-x86_64 \
        -machine q35 \
        -cpu max \
        -m 256M \
        -vga std \
        -display "${DISPLAY_OPT}" \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_DIR}" \
        "${QEMU_DISK_ARGS[@]}" \
        -device virtio-keyboard-pci \
        -device virtio-mouse-pci \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial stdio \
        -no-reboot
fi

# Mode 1: Headless CI Self-Check (Real Dual-CPL3 SYSD.ELF + CONSOLE.ELF self-check -> exit 33)
ESP_M1="/tmp/nativeos-esp-ci-m1"
LOG_M1="/tmp/nativeos-ci-m1.log"
stage_esp "${ESP_M1}" "SELFCHECK"
set +e
timeout 25 qemu-system-x86_64 \
    -machine q35 -cpu max -m 256M -vga std -display none \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_M1}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial file:"${LOG_M1}" \
    -no-reboot
RC1=$?
set -e
echo "=== MODE 1 SERIAL LOG (rc=${RC1}) ==="
cat "${LOG_M1}"
if [[ "${RC1}" -ne 33 ]]; then
    echo "FAIL: Mode 1 expected exit 33, got ${RC1}" >&2
    exit 1
fi
for marker in \
    "OS_BOOT_UEFI_H0_OK" \
    "OS_BOOT_UEFI_ELF_LOADED" \
    "OS_BOOT_UEFI_SYSD_LOADED" \
    "OS_BOOT_UEFI_CONSOLE_LOADED" \
    "OS_BOOT_UEFI_PT_AUDITED" \
    "OS_KERNEL_CPL3_SYSCALL_OK" \
    "OS_KERNEL_ACPI_PCIE_OK" \
    "OS_KERNEL_DUAL_CPL3_LAUNCH" \
    "OS_KERNEL_RING2_ESCALATION_BLOCKED" \
    "OS_KERNEL_WATCHDOG_RERENDER_OK" \
    "OS_KERNEL_TIMER_PREEMPT_OK" \
    "OS_KERNEL_USER_CONSOLE_LAUNCH" \
    "OS_USER_CONSOLE_SELFCHECK_OK" \
    "OS_KERNEL_LOOP_OK"; do
    if ! grep -q "${marker}" "${LOG_M1}"; then
        echo "FAIL: Mode 1 missing marker ${marker}" >&2
        exit 1
    fi
done
echo "[PASS] Mode 1 (Dual-CPL3 SYSD.ELF + CONSOLE.ELF selfcheck exit=33)"

# Mode 2: Interactive Dual-CPL3 Console + Typed Pipelines + Non-Halt T2 + Approved T2 power.halt + GOP Check
ESP_M2="/tmp/nativeos-esp-ci-m2"
LOG_M2="/tmp/nativeos-ci-m2.log"
PPM_M2="/tmp/nativeos-ci-m2.ppm"
MON_SOCK="/tmp/nativeos-ci-m2-mon.sock"
SER_SOCK="/tmp/nativeos-ci-m2-ser.sock"
stage_esp "${ESP_M2}" "INTERACTIVE"
rm -f "${PPM_M2}" "${MON_SOCK}" "${SER_SOCK}" "${LOG_M2}"

python3 - "${OVMF_CODE}" "${ESP_M2}" "${LOG_M2}" "${PPM_M2}" "${MON_SOCK}" "${SER_SOCK}" <<'PY'
import os, socket, subprocess, sys, time

ovmf, esp, log_p, ppm_p, mon_sock, ser_sock = sys.argv[1:7]
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M", "-vga", "std", "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-serial", f"unix:{ser_sock},server=on,wait=off",
    "-monitor", f"unix:{mon_sock},server=on,wait=off",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(80):
        if os.path.exists(ser_sock) and os.path.exists(mon_sock):
            break
        time.sleep(0.05)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.setblocking(False)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.setblocking(False)

    buf = b""
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            chunk = ser.recv(4096)
            if chunk:
                buf += chunk
                if b"OS_KERNEL_INTERACTIVE_READY" in buf:
                    break
        except BlockingIOError:
            time.sleep(0.05)
    assert b"OS_KERNEL_INTERACTIVE_READY" in buf, f"Never reached interactive ready: {buf!r}"

    # Wait briefly for Dual-CPL3 initial SlateDark fullscreen paint, then run real zero-mock production IDL workflows!
    time.sleep(0.8)
    for line in [
        b"sys.status\n",
        b"dev.list\n",
        b"dev.list |> where bus == pcie\n",
        b"dev.tree\n",
        b"sched.stats --view cpus\n",
        b"sched.stats --view slots\n",
        b"proc.list\n",
        b"mem.stats --detail true\n",
        b"fw.list\n",
        b"gov.policy.inspect --section isolation\n",
        b"rescue.diag\n",
        b"idl.inspect --name dev.list\n",
        b"storage.list --include-self true\n",
        b"storage.list --parent-id 2\n",
        b"storage.mount --volume-id 10 --target /mnt/data --mode ro\n",
        b"workspace.activate --name build-only\n",
        b"jobs.list\n",
    ]:
        for ch in line:
            ser.sendall(bytes([ch]))
            time.sleep(0.010)
        time.sleep(0.18)

    # Verify non-blocking T2 approval modal: deny first ('d'), then approve ('a'), OS stays alive!
    for ch in b"storage.disk.format --device-id 1\n":
        ser.sendall(bytes([ch]))
        time.sleep(0.015)
    time.sleep(0.25)
    ser.sendall(b"d")
    time.sleep(0.25)
    assert proc.poll() is None, "Denied T2 approval (`storage.disk.format`) erroneously exited the OS!"

    for ch in b"storage.disk.format --device-id 1\n":
        ser.sendall(bytes([ch]))
        time.sleep(0.015)
    time.sleep(0.25)
    ser.sendall(b"a")
    time.sleep(0.35)
    assert proc.poll() is None, "Non-halt T2 approval (`storage.disk.format`) erroneously halted the OS!"

    # Capture live UEFI GOP framebuffer via QEMU monitor screendump.
    mon.sendall(f"screendump {ppm_p}\n".encode("ascii"))
    time.sleep(0.6)
    assert os.path.exists(ppm_p) and os.path.getsize(ppm_p) > 100_000, "GOP screendump missing"

    # Trigger T2 `power.halt` -> Ring 1 Layer 2 approval card -> press 'a' -> OS_SYSD_HALT_AUTHORIZED!
    for ch in b"power.halt\n":
        ser.sendall(bytes([ch]))
        time.sleep(0.015)
    time.sleep(0.25)
    ser.sendall(b"a")

    rc = proc.wait(timeout=10)
    try:
        while True:
            chunk = ser.recv(4096)
            if not chunk:
                break
            buf += chunk
    except BlockingIOError:
        pass
    with open(log_p, "wb") as f:
        f.write(buf)
    print(f"=== MODE 2 SERIAL LOG (rc={rc}) ===")
    print(buf.decode("utf-8", errors="replace"))
    assert rc == 33, f"Expected Mode 2 exit 33, got {rc}"
    assert b"OS_KERNEL_ACPI_PCIE_OK" in buf, "Missing OS_KERNEL_ACPI_PCIE_OK"
    assert b"OS_KERNEL_DUAL_CPL3_LAUNCH" in buf, "Missing OS_KERNEL_DUAL_CPL3_LAUNCH"
    assert b"OS_SYSD_HALT_AUTHORIZED" in buf, "Missing OS_SYSD_HALT_AUTHORIZED"
    assert b"OS_USER_CONSOLE_HALT_REQ" in buf, "Missing OS_USER_CONSOLE_HALT_REQ"

    # Pixel-level verification of SlateDark fullscreen frameless terminal (NO top tab bar!).
    with open(ppm_p, "rb") as f:
        magic = f.readline().strip()
        assert magic == b"P6", f"Unexpected PPM magic {magic!r}"
        dims = f.readline().strip().split()
        w, h = int(dims[0]), int(dims[1])
        maxv = int(f.readline().strip())
        raw = f.read()
    assert maxv == 255 and len(raw) >= w * h * 3
    bg = (0x1E, 0x1E, 0x2E)
    header_fg = (0xCD, 0xD6, 0xF4)
    path_pink = (0xF5, 0xC2, 0xE7)
    blue_cmd = (0x89, 0xB4, 0xFA)
    old_top_bar = (0x16, 0x24, 0x36)

    bg_count = fg_count = pink_count = blue_count = old_bar_count = 0
    for i in range(0, w * h * 3, 3):
        px = (raw[i], raw[i+1], raw[i+2])
        if px == bg:
            bg_count += 1
        elif px == header_fg:
            fg_count += 1
        elif px == path_pink:
            pink_count += 1
        elif px == blue_cmd:
            blue_count += 1
        elif px == old_top_bar:
            old_bar_count += 1
    print(f"GOP_PIXELS {w}x{h}: bg(#1E1E2E)={bg_count} fg(#CDD6F4)={fg_count} pink(#F5C2E7)={pink_count} blue(#89B4FA)={blue_count} old_bar={old_bar_count}")
    assert old_bar_count == 0, "Old top status bar pixels detected; must be pure fullscreen!"
    assert bg_count > (w * h) * 0.85, f"Expected SlateDark #1E1E2E backdrop dominance, got {bg_count}/{w*h}"
    assert fg_count > 50, f"Expected rendered header/text pixels (#CDD6F4), got {fg_count}"
    assert pink_count > 20, f"Expected rendered short-path pixels (#F5C2E7), got {pink_count}"
    assert blue_count > 50, f"Expected rendered blue chevron/table title pixels (#89B4FA), got {blue_count}"
    print("[PASS] Mode 2 (Interactive Dual-CPL3 SYSD.ELF + CONSOLE.ELF + non-halt T2 + authorized T2 power.halt exit=33)")
finally:
    if proc.poll() is None:
        proc.kill()
PY

# Mode 4 + Mode 5: Real Intel VT-d (GCMD.TE) + Isolated CPL3 BLKDRV.ELF (CR3 #3 / ASID=3)
# Cold-Reboot Persistence (Boot #1 -> #2) + Injected #PF Containment & Auto-Restart (Boot #2 -> #3)
ESP_M4="/tmp/nativeos-esp-ci-m4"
DISK_M4="/tmp/nativeos-ci-m4-disk.img"
LOG_M4_1="/tmp/nativeos-ci-m4-boot1.log"
LOG_M4_2="/tmp/nativeos-ci-m4-boot2.log"
LOG_M5_3="/tmp/nativeos-ci-m5-boot3.log"
rm -f "${DISK_M4}" "${LOG_M4_1}" "${LOG_M4_2}" "${LOG_M5_3}"
truncate -s 16M "${DISK_M4}"

run_blkdrv_boot() {
    local boot_idx="$1"
    local log_file="$2"
    shift 2
    # Re-stage clean ESP with BLKDRV.ELF per boot (DISK_M4 persists across cold reboots!)
    stage_esp "${ESP_M4}" "SELFCHECK" "yes"
    set +e
    timeout 30 qemu-system-x86_64 \
        -machine q35 -cpu max -m 256M -vga std -display none \
        -device intel-iommu,caching-mode=on,intremap=off \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_M4}" \
        -drive if=none,id=d0,format=raw,file="${DISK_M4}" \
        -device virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial file:"${log_file}" \
        -no-reboot
    local rc=$?
    set -e
    echo "=== MODE 4/5 BOOT #${boot_idx} SERIAL LOG (rc=${rc}) ==="
    cat "${log_file}"
    if [[ "${rc}" -ne 33 ]]; then
        echo "FAIL: Mode 4/5 Boot #${boot_idx} expected exit 33, got ${rc}" >&2
        exit 1
    fi
    for marker in \
        "OS_BOOT_UEFI_BLKDRV_LOADED" \
        "OS_KERNEL_ACPI_PCIE_OK" \
        "OS_KERNEL_VTD_DENY_OK" \
        "OS_KERNEL_VTD_DMA_ENFORCED_OK" \
        "OS_KERNEL_BLKDRV_BOUND_OK" \
        "OS_USER_CONSOLE_SELFCHECK_OK" \
        "OS_KERNEL_LOOP_OK" \
        "$@"; do
        if ! grep -q "${marker}" "${log_file}"; then
            echo "FAIL: Mode 4/5 Boot #${boot_idx} missing marker ${marker}" >&2
            exit 1
        fi
    done
}

run_blkdrv_boot 1 "${LOG_M4_1}" "OS_BLK_PERSIST_WRITE_OK"
run_blkdrv_boot 2 "${LOG_M4_2}" "OS_BLK_PERSIST_RECOVER_OK" "OS_KERNEL_DRIVER_FAULT_CONTAINED" "OS_SYSD_DRIVER_RESTART_OK"
run_blkdrv_boot 3 "${LOG_M5_3}" "OS_BLK_PERSIST_RECOVER_OK" "OS_SYSD_DRIVER_RESTART_OK"
echo "[PASS] Mode 4+5 (Intel VT-d + Isolated CPL3 BLKDRV.ELF CR3#3 Persistence + #PF Fault Containment + Auto-Restart Recovery)"

# Mode 6: Real SMP Multi-Core (`-smp 2`, AP bring-up + Vector 0xFE TLB shootdown + Hybrid work-stealing)
ESP_M6="/tmp/nativeos-esp-ci-m6"
LOG_M6="/tmp/nativeos-ci-m6.log"
rm -f "${LOG_M6}"
stage_esp "${ESP_M6}" "SELFCHECK"
set +e
timeout 30 qemu-system-x86_64 \
    -machine q35 -smp 2 -cpu max -m 256M -vga std -display none \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_M6}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial file:"${LOG_M6}" \
    -no-reboot
rc_m6=$?
set -e
echo "=== MODE 6 SMP SERIAL LOG (rc=${rc_m6}) ==="
cat "${LOG_M6}"
if [[ "${rc_m6}" -ne 33 ]]; then
    echo "FAIL: Mode 6 SMP expected exit 33, got ${rc_m6}" >&2
    exit 1
fi
for marker in \
    "OS_KERNEL_ACPI_PCIE_OK" \
    "OS_KERNEL_SMP_AP_ONLINE_OK" \
    "OS_KERNEL_TLB_SHOOTDOWN_OK" \
    "OS_KERNEL_SMP_STEAL_OK" \
    "OS_USER_CONSOLE_SELFCHECK_OK" \
    "OS_KERNEL_LOOP_OK"; do
    if ! grep -q "${marker}" "${LOG_M6}"; then
        echo "FAIL: Mode 6 SMP missing marker ${marker}" >&2
        exit 1
    fi
done
echo "[PASS] Mode 6 (Real SMP -smp 2 AP Bring-Up + Vector 0xFE TLB Shootdown + Hybrid Work-Stealing exit=33)"
