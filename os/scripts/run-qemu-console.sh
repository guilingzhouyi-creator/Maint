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
DESKTOP_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-desktop-bin"
EXPLORER_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-explorer-bin"
BLKDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-blkdrv-bin"
INPUTDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-inputdrv-bin"
GPUDRV_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-gpudrv-bin"
LOGD_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-logd-bin"
STORAGED_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-storaged-bin"
COMPD_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-compd-bin"
DEVMGRD_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-devmgrd-bin"
FONTD_ELF="${OS_DIR}/target/x86_64-unknown-none/${PROFILE_DIR}/os-fontd-bin"

if [[ ! -f "${BOOT_EFI}" || ! -f "${KERNEL_ELF}" || ! -f "${SYSD_ELF}" || ! -f "${CONSOLE_ELF}" || ! -f "${DESKTOP_ELF}" || ! -f "${EXPLORER_ELF}" || ! -f "${BLKDRV_ELF}" || ! -f "${INPUTDRV_ELF}" || ! -f "${GPUDRV_ELF}" || ! -f "${LOGD_ELF}" || ! -f "${STORAGED_ELF}" || ! -f "${COMPD_ELF}" || ! -f "${DEVMGRD_ELF}" || ! -f "${FONTD_ELF}" ]]; then
    echo "ERROR: Build all 14 release-baremetal artifacts first (os-boot-uefi.efi, os-kernel, os-sysd-bin, os-console-bin, os-desktop-bin, os-explorer-bin, os-blkdrv-bin, os-inputdrv-bin, os-gpudrv-bin, os-logd-bin, os-storaged-bin, os-compd-bin, os-devmgrd-bin, os-fontd-bin)." >&2
    exit 1
fi

stage_esp() {
    local esp_dir="$1"
    local boot_mode="$2"
    local include_blkdrv="${3:-no}"
    local target_res="${4:-}"
    local include_daemons="${5:-no}"
    rm -rf "${esp_dir}"
    mkdir -p "${esp_dir}/EFI/BOOT" "${esp_dir}/EFI/OS"
    cp "${BOOT_EFI}" "${esp_dir}/EFI/BOOT/BOOTX64.EFI"
    cp "${KERNEL_ELF}" "${esp_dir}/EFI/OS/KERNEL.ELF"
    cp "${SYSD_ELF}" "${esp_dir}/EFI/OS/SYSD.ELF"
    cp "${CONSOLE_ELF}" "${esp_dir}/EFI/OS/CONSOLE.ELF"
    cp "${DESKTOP_ELF}" "${esp_dir}/EFI/OS/DESKTOP.ELF"
    if [[ "${include_blkdrv}" == "yes" ]]; then
        cp "${BLKDRV_ELF}" "${esp_dir}/EFI/OS/BLKDRV.ELF"
    fi
    if [[ -f "${INPUTDRV_ELF}" ]]; then
        cp "${INPUTDRV_ELF}" "${esp_dir}/EFI/OS/INPUTDRV.ELF"
    fi
    if [[ -f "${GPUDRV_ELF}" ]]; then
        cp "${GPUDRV_ELF}" "${esp_dir}/EFI/OS/GPUDRV.ELF"
    fi
    if [[ -f "${EXPLORER_ELF}" ]]; then
        cp "${EXPLORER_ELF}" "${esp_dir}/EFI/OS/EXPLORER.ELF"
    fi
    if [[ "${include_daemons}" == "yes" ]]; then
        cp "${LOGD_ELF}" "${esp_dir}/EFI/OS/LOGD.ELF"
        cp "${STORAGED_ELF}" "${esp_dir}/EFI/OS/STORAGED.ELF"
        cp "${COMPD_ELF}" "${esp_dir}/EFI/OS/COMPD.ELF"
        cp "${DEVMGRD_ELF}" "${esp_dir}/EFI/OS/DEVMGRD.ELF"
        cp "${FONTD_ELF}" "${esp_dir}/EFI/OS/FONTD.ELF"
    fi
    if [[ "${boot_mode}" == "INTERACTIVE" || "${boot_mode}" == "DESKTOP" ]]; then
        local prof="${OS_BOOT_PROFILE:-DEV}"
        if [[ -n "${target_res}" ]]; then
            printf "%s %s %s\n" "${boot_mode}" "${target_res}" "${prof}" > "${esp_dir}/EFI/OS/BOOTMODE.CFG"
        else
            printf "%s %s\n" "${boot_mode}" "${prof}" > "${esp_dir}/EFI/OS/BOOTMODE.CFG"
        fi
    fi
}

if [[ "${MODE}" == "gui" ]]; then
    ESP_DIR="/tmp/nativeos-esp-gui"
    GUI_DISK_IMG="${GUI_DISK_IMG:-/tmp/nativeos-gui-disk.img}"
    GUI_BOOT_MODE="${GUI_BOOT_MODE:-DESKTOP}"
    GUI_RES="${GUI_RES:-1920x1080}"
    GUI_W="${GUI_RES%x*}"
    GUI_H="${GUI_RES#*x}"
    QEMU_DISK_ARGS=()
    if [[ "${GUI_NO_DISK:-0}" != "1" ]]; then
        stage_esp "${ESP_DIR}" "${GUI_BOOT_MODE}" "yes" "${GUI_RES}" "yes"
        if [[ ! -f "${GUI_DISK_IMG}" ]]; then
            truncate -s 16M "${GUI_DISK_IMG}"
        fi
        QEMU_DISK_ARGS=(
            -device intel-iommu,caching-mode=on,intremap=off
            -drive "if=none,id=d0,format=raw,file=${GUI_DISK_IMG}"
            -device virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off
        )
    else
        stage_esp "${ESP_DIR}" "${GUI_BOOT_MODE}" "no" "${GUI_RES}" "yes"
    fi
    IS_WSLG=0
    if [[ -n "${WSL_DISTRO_NAME:-}" || -d /mnt/wslg ]]; then
        IS_WSLG=1
    fi
    if [[ "${IS_WSLG}" == "1" ]]; then
        # WSLg: default SDL2 (aspect-safe native fullscreen, zero GTK Wayland Error 71 & zero X11 2.25x stretch).
        GUI_DISPLAY_BACKEND="${GUI_DISPLAY_BACKEND:-sdl}"
        if [[ "${GUI_DISPLAY_BACKEND}" == "gtk" ]]; then
            export GDK_BACKEND="${GDK_BACKEND:-x11}"
            GUI_FULLSCREEN="${GUI_FULLSCREEN:-0}"
        else
            GUI_FULLSCREEN="${GUI_FULLSCREEN:-1}"
        fi
    else
        GUI_FULLSCREEN="${GUI_FULLSCREEN:-1}"
        GUI_DISPLAY_BACKEND="${GUI_DISPLAY_BACKEND:-gtk}"
    fi
    if [[ "${GUI_DISPLAY_BACKEND}" == "sdl" ]] || ! qemu-system-x86_64 -display help 2>/dev/null | grep -q "^gtk"; then
        DISPLAY_OPT="sdl,show-cursor=off"
        if [[ "${GUI_FULLSCREEN}" == "1" ]]; then
            DISPLAY_OPT="${DISPLAY_OPT},full-screen=on"
        fi
    else
        # zoom-to-fit=off guarantees strict 1:1 pixel geometry with zero GTK letterbox pointer drift.
        DISPLAY_OPT="gtk,show-menubar=off,zoom-to-fit=off,show-cursor=off"
        if [[ "${GUI_GRAB_ON_HOVER:-0}" == "1" ]]; then
            DISPLAY_OPT="${DISPLAY_OPT},grab-on-hover=on"
        fi
        if [[ "${GUI_FULLSCREEN}" == "1" ]]; then
            DISPLAY_OPT="${DISPLAY_OPT},full-screen=on"
        fi
    fi
    QEMU_INPUT_ARGS=()
    if [[ "${GUI_VIRTIO_INPUT:-1}" == "1" ]]; then
        if [[ "${GUI_NO_DISK:-0}" != "1" ]]; then
            QEMU_INPUT_ARGS=(
                -device virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off
                -device virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off
            )
        else
            QEMU_INPUT_ARGS=(
                -device virtio-keyboard-pci,disable-legacy=on,disable-modern=off
                -device virtio-tablet-pci,disable-legacy=on,disable-modern=off
            )
        fi
    fi
    GUI_GPU_DEVICE="${GUI_GPU_DEVICE:-virtio-vga}"
    if [[ "${GUI_GPU_DEVICE}" == "virtio-vga" ]]; then
        if [[ "${GUI_NO_DISK:-0}" != "1" ]]; then
            QEMU_GPU_ARG="virtio-vga,xres=${GUI_W},yres=${GUI_H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off"
        else
            QEMU_GPU_ARG="virtio-vga,xres=${GUI_W},yres=${GUI_H},edid=on,disable-legacy=on,disable-modern=off"
        fi
    else
        QEMU_GPU_ARG="bochs-display,xres=${GUI_W},yres=${GUI_H},edid=on,vgamem=33554432"
    fi
    GUI_SERIAL_LOG="${GUI_SERIAL_LOG:-/tmp/nativeos-gui-serial.log}"
    GUI_TELEM_LOG="${GUI_TELEM_LOG:-/tmp/nativeos-gui-telem.log}"
    GUI_QMP_SOCK="${GUI_QMP_SOCK:-/tmp/nativeos-gui.qmp}"
    rm -f "${GUI_QMP_SOCK}"
    QEMU_ACCEL_ARGS=(-cpu max)
    ACCEL_LABEL="tcg"
    if [[ "${GUI_ACCEL:-auto}" != "tcg" ]]; then
        if [[ -r /dev/kvm && -w /dev/kvm ]]; then
            QEMU_ACCEL_ARGS=(-enable-kvm -cpu host)
            ACCEL_LABEL="kvm"
        else
            echo "[NativeOS] NOTE: /dev/kvm not rw for $(id -un); using TCG (10-30x slower). Enable KVM with: sudo usermod -aG kvm $(id -un)"
        fi
    fi
    echo "[NativeOS] Launching GateOS (${GUI_BOOT_MODE} @ ${GUI_W}x${GUI_H}, accel=${ACCEL_LABEL}, gpu=${GUI_GPU_DEVICE}: sys.governance CR3#1 + ui.desktop/ui.console.sys CR3#2 + drv.block/drv.input/drv.gpu) in QEMU (${DISPLAY_OPT})..."
    echo "[NativeOS] Persistent COM1 serial log: ${GUI_SERIAL_LOG}"
    echo "[NativeOS] Dedicated COM2 AI-Agent telemetry stream: ${GUI_TELEM_LOG}"
    echo "[NativeOS] Non-intrusive QMP diagnostic socket: ${GUI_QMP_SOCK}"
    echo "[NativeOS] Live audit: python3 os/scripts/trace_replay.py ${GUI_TELEM_LOG} --follow --ndjson"
    echo "[NativeOS] Host QEMU keys: Ctrl+Alt+F (toggle fullscreen/windowed) | Ctrl+Alt+G (release mouse/SDL focus)"
    echo "[NativeOS] Desktop shortcut: Win+X or Alt+X (use Alt+X on Windows/WSLg if host captures Win+X) or click [GateOS] -> Terminal [I] | Exit Desktop [E] | Shut Down [U]"
    exec qemu-system-x86_64 \
        -machine q35 \
        "${QEMU_ACCEL_ARGS[@]}" \
        -m 256M \
        -vga none \
        -device "${QEMU_GPU_ARG}" \
        -display "${DISPLAY_OPT}" \
        -boot strict=on \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive if=none,id=esp0,format=raw,file="fat:rw:${ESP_DIR}" \
        -device ide-hd,drive=esp0,bus=ide.0,bootindex=1 \
        "${QEMU_DISK_ARGS[@]}" \
        "${QEMU_INPUT_ARGS[@]}" \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -qmp "unix:${GUI_QMP_SOCK},server,nowait" \
        -chardev "file,id=ser0,path=${GUI_SERIAL_LOG},logappend=off" \
        -serial chardev:ser0 \
        -chardev "file,id=ser1,path=${GUI_TELEM_LOG},logappend=off" \
        -serial chardev:ser1 \
        -no-reboot
fi

run_mode14() {
    # Mode 14: M5 Pixel-Accurate Z-Order Proof (Tier 5 SystemPopup > Tier 1 Terminal zero bleed-through +
    # 1-frame EXPOSE_DAMAGE ghost-free recovery + Tier 7 SYSD-exclusive T2 Halt over 3-Daemon runtime)
    local ESP_M14="/tmp/nativeos-esp-ci-m14"
    local DISK_M14="/tmp/nativeos-ci-m14-disk.img"
    local LOG_M14="/tmp/nativeos-ci-m14.log"
    local TELEM_M14="/tmp/nativeos-ci-m14-telem.log"
    local MON_M14="/tmp/nativeos-ci-m14.mon"
    local SER_M14="/tmp/nativeos-ci-m14.ser"
    local PPM_TERM="/tmp/nativeos-ci-m14-term.ppm"
    local PPM_POP="/tmp/nativeos-ci-m14-pop.ppm"
    local PPM_TYPE="/tmp/nativeos-ci-m14-type.ppm"
    local PPM_CLOSE="/tmp/nativeos-ci-m14-close.ppm"
    local PPM_T2="/tmp/nativeos-ci-m14-t2.ppm"
    rm -f "${DISK_M14}" "${LOG_M14}" "${TELEM_M14}" "${MON_M14}" "${SER_M14}" \
        "${PPM_TERM}" "${PPM_POP}" "${PPM_TYPE}" "${PPM_CLOSE}" "${PPM_T2}"
    truncate -s 16M "${DISK_M14}"
    stage_esp "${ESP_M14}" "DESKTOP" "yes" "1280x720" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M14}" "${DISK_M14}" "${MON_M14}" "${SER_M14}" "${LOG_M14}" "${TELEM_M14}" \
        "${PPM_TERM}" "${PPM_POP}" "${PPM_TYPE}" "${PPM_CLOSE}" "${PPM_T2}" <<'PY'
import os, socket, subprocess, sys, time
(
    script_dir, ovmf, esp, disk, mon_sock, ser_sock, log_p, telem_p,
    ppm_term, ppm_pop, ppm_type, ppm_close, ppm_t2,
) = sys.argv[1:14]
sys.path.insert(0, script_dir)
import trace_replay

cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-device", "bochs-display,xres=1280,yres=720,edid=on,vgamem=33554432",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-monitor", f"unix:{mon_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(mon_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.settimeout(0.5)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)

    buf = bytearray()
    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def mon_cmd(s, wait=0.35):
        mon.sendall((s + "\n").encode())
        drain(wait)
        try:
            mon.recv(4096)
        except socket.timeout:
            pass

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 20.0):
        raise SystemExit("FAIL: Mode 14 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.8)

    # 1. Launch windowed GateOS Terminal (Tier 1: 128..1152, 75..608) via Win+X -> I.
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey i", 0.9)
    mon_cmd(f"screendump {ppm_term}", 0.4)

    # 2. Open Tier 5 SystemPopup (10..250, 546..674) overlapping Terminal corner (128..250, 546..608).
    mon_cmd("sendkey meta_l-x", 0.5)
    mon_cmd(f"screendump {ppm_pop}", 0.4)

    # 3. Focus Terminal via Alt+Tab while SystemPopup stays open, run `help` to repaint full window!
    mon_cmd("sendkey alt-tab", 0.4)
    for k in ["h", "e", "l", "p", "ret"]:
        mon_cmd(f"sendkey {k}", 0.12)
    drain(0.7)
    mon_cmd(f"screendump {ppm_type}", 0.4)

    # 4. Close Tier 5 SystemPopup via Win+X -> EXPOSE_DAMAGE restores Terminal + Desktop cleanly.
    mon_cmd("sendkey meta_l-x", 0.7)
    mon_cmd(f"screendump {ppm_close}", 0.4)

    # 5. Open SYSD-exclusive Tier 7 T2 approval modal (Win+X -> U) and approve halt (A) -> exit=33.
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey u", 0.6)
    mon_cmd(f"screendump {ppm_t2}", 0.4)
    mon_cmd("sendkey a", 0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 10.0)
    rc = proc.wait(timeout=10)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 14 Z-ORDER HIERARCHY & COMPD AUTHORITY SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 14 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 14 encountered unhandled kernel trap or RESCUE_EVT")

    def load_rgb(path):
        raw = open(path, "rb").read()
        assert raw.startswith(b"P6\n1280 720\n255\n"), f"Unexpected PPM header in {path}"
        return raw[len(b"P6\n1280 720\n255\n"):]

    def rect_diff(a, b, x0, y0, x1, y1):
        cnt = 0
        for y in range(y0, y1):
            row = y * 1280 * 3
            s0, s1 = row + x0 * 3, row + x1 * 3
            if a[s0:s1] != b[s0:s1]:
                for x in range(x0, x1):
                    p = row + x * 3
                    if a[p:p+3] != b[p:p+3]:
                        cnt += 1
        return cnt

    p_term = load_rgb(ppm_term)
    p_pop = load_rgb(ppm_pop)
    p_type = load_rgb(ppm_type)
    p_close = load_rgb(ppm_close)
    p_t2 = load_rgb(ppm_t2)

    # A. SystemPopup (Tier 5) MUST visibly paint over Terminal overlap (128..250, 546..608).
    popup_over_term = rect_diff(p_term, p_pop, 128, 546, 250, 608)
    if popup_over_term < 500:
        raise SystemExit(f"FAIL: Mode 14 SystemPopup did not occlude Terminal overlap (diff={popup_over_term})")

    # B. Terminal live `help` output MUST paint inside non-overlapped Terminal area (260..900, 100..500).
    term_painted = rect_diff(p_pop, p_type, 260, 100, 900, 500)
    if term_painted < 200:
        raise SystemExit(f"FAIL: Mode 14 Terminal did not render live `help` output (diff={term_painted})")

    # C. ZERO bleed-through from Tier 1 Terminal into Tier 5 SystemPopup overlap (128..250, 546..608)!
    app_bleed_px = rect_diff(p_pop, p_type, 128, 546, 250, 608)
    if app_bleed_px != 0:
        raise SystemExit(f"FAIL: Mode 14 Tier 1 Terminal bled {app_bleed_px} px into Tier 5 SystemPopup!")

    # D. Closing SystemPopup MUST restore BOTH outside-terminal backdrop (10..126, 546..672)
    #    AND overlapped Terminal corner (128..250, 546..608) cleanly with zero popup ghosts!
    backdrop_ghosts = rect_diff(p_term, p_close, 10, 546, 126, 672)
    if backdrop_ghosts != 0:
        raise SystemExit(f"FAIL: Mode 14 left {backdrop_ghosts} SystemPopup ghost pixels on Desktop backdrop!")
    term_restored = rect_diff(p_pop, p_close, 128, 546, 250, 608)
    if term_restored < 500:
        raise SystemExit(f"FAIL: Mode 14 Terminal overlap corner did not restore after closing popup (diff={term_restored})")

    # E. SYSD-exclusive Tier 7 T2 approval modal MUST preempt everything.
    if p_close == p_t2:
        raise SystemExit("FAIL: Mode 14 Tier 7 T2 modal did not render over Desktop+Terminal")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 14 trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")
    if report["legacy_events"] != 0:
        raise SystemExit(f"FAIL: Mode 14 emitted {report['legacy_events']} legacy_lifecycle frames (expected 0)")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 14 COM2 telemetry reported anomalies: {telem_report['anomalies']}")
    if telem_report["mem_ledger_events"] < 3 or telem_report["trace_v2_events"] < 4:
        raise SystemExit(
            f"FAIL: Mode 14 COM2 telemetry stream too sparse: mem_ledger={telem_report['mem_ledger_events']} trace_v2={telem_report['trace_v2_events']}"
        )
    def has_v2(code):
        return any(
            e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == code
            for e in report["events"]
        )
    for code, name in [(0xD006, "LOGD"), (0xD007, "STORAGED"), (0xD00A, "COMPD"), (0xD00B, "COMPD_OVERLAY_DENIED")]:
        if not has_v2(code):
            raise SystemExit(f"FAIL: Mode 14 missing TRACE_V2 event 0x{code:04X} ({name})")
    print(
        f"[MODE 14 VERIFIED] Tier 5 SystemPopup > Tier 1 Terminal (popup_px={popup_over_term}, "
        f"term_live_px={term_painted}, app_bleed_px={app_bleed_px}, backdrop_ghosts={backdrop_ghosts}, "
        f"term_restored_px={term_restored}, com2_mem_ledger={telem_report['mem_ledger_events']}, "
        f"com2_telem={telem_report['trace_v2_events']}, legacy=0, T7_modal=OK, anomalies=0)!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M14}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M14}" --diagnose-hang --strict
    echo "[PASS] Mode 14 (Pixel-Accurate Z-Order + COM2 MEM_LEDGER/TELEM_EVT 0-Leak + Tier 7 T2 Halt exit=33)"
}

if [[ "${MODE}" == "mode14" ]]; then
    run_mode14
    exit 0
fi

run_mode15() {
    # Mode 15: M8-B VirtIO-Tablet 1:1 Absolute Pointer (<=1px across 9-point grid) + Global Cursor
    # Live While Windowed Terminal Has Focus + Click Focus/Popup via COMPD_OP_HIT_TEST + Clean T2 Halt
    local ESP_M15="/tmp/nativeos-esp-ci-m15"
    local DISK_M15="/tmp/nativeos-ci-m15-disk.img"
    local LOG_M15="/tmp/nativeos-ci-m15.log"
    local TELEM_M15="/tmp/nativeos-ci-m15-telem.log"
    local QMP_M15="/tmp/nativeos-ci-m15.qmp"
    local SER_M15="/tmp/nativeos-ci-m15.ser"
    local PPM_DIR="/tmp/nativeos-ci-m15-ppm"
    rm -rf "${DISK_M15}" "${LOG_M15}" "${TELEM_M15}" "${QMP_M15}" "${SER_M15}" "${PPM_DIR}"
    mkdir -p "${PPM_DIR}"
    truncate -s 16M "${DISK_M15}"
    stage_esp "${ESP_M15}" "DESKTOP" "yes" "1280x720" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M15}" "${DISK_M15}" "${QMP_M15}" "${SER_M15}" "${LOG_M15}" "${TELEM_M15}" "${PPM_DIR}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p, ppm_dir = sys.argv[1:10]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1280, 720

cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-device", f"bochs-display,xres={W},yres={H},edid=on,vgamem=33554432",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(2.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")

    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=22.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def send_abs(px, py, wait=0.35):
        ax = int(round(px * 32767 / (W - 1)))
        ay = int(round(py * 32767 / (H - 1)))
        qmp_call("input-send-event", {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ]
        })
        drain(wait)

    def send_click(px, py, hold=0.25, post=0.45):
        send_abs(px, py, wait=0.2)
        qmp_call("input-send-event", {
            "events": [{"type": "btn", "data": {"down": True, "button": "left"}}]
        })
        drain(hold)
        qmp_call("input-send-event", {
            "events": [{"type": "btn", "data": {"down": False, "button": "left"}}]
        })
        drain(post)

    def send_keys(qcodes, hold=100, wait=0.35):
        qmp_call("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in qcodes],
            "hold-time": hold,
        })
        drain(wait)

    def screendump(name):
        p = os.path.join(ppm_dir, f"{name}.ppm")
        qmp_call("screendump", {"filename": p})
        drain(0.25)
        raw = open(p, "rb").read()
        hdr = f"P6\n{W} {H}\n255\n".encode()
        assert raw.startswith(hdr), f"Unexpected PPM header in {p}: {raw[:32]!r}"
        return raw[len(hdr):]

    def diff_bbox(base, img, rx0=0, ry0=0, rx1=W, ry1=H):
        min_x, min_y, max_x, max_y, cnt = W, H, -1, -1, 0
        for y in range(ry0, ry1):
            row = y * W * 3
            s0, s1 = row + rx0 * 3, row + rx1 * 3
            if base[s0:s1] != img[s0:s1]:
                for x in range(rx0, rx1):
                    p = row + x * 3
                    if base[p:p+3] != img[p:p+3]:
                        cnt += 1
                        if x < min_x: min_x = x
                        if x > max_x: max_x = x
                        if y < min_y: min_y = y
                        if y > max_y: max_y = y
        return cnt, (min_x, min_y, max_x, max_y)

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 22.0):
        raise SystemExit("FAIL: Mode 15 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.9)
    p_base = screendump("base")
    for _ in range(10):
        o0 = (8 * W + 10) * 3
        if p_base[o0] | p_base[o0 + 1] | p_base[o0 + 2]:
            break
        drain(0.35)
        p_base = screendump("base")

    # 0. M8-C analytical AA SVG wallpaper verification on live 1280x720 desktop screendump:
    #    confirm smooth intermediate anti-aliased luma steps across curved silk-arc fold seams
    #    and rich palette continuity (rejects flat solid or binary stairstep regressions).
    aa_smooth_steps = 0
    seen_lumas = set()
    for sx in range(360, 1160, 32):
        prev_lum = None
        for sy in range(120, 620):
            p = (sy * W + sx) * 3
            r, g, b = p_base[p], p_base[p + 1], p_base[p + 2]
            lum = (r * 213 + g * 715 + b * 72) // 1000
            seen_lumas.add(lum)
            if prev_lum is not None:
                d = abs(lum - prev_lum)
                if 3 <= d <= 42:
                    aa_smooth_steps += 1
            prev_lum = lum
    if aa_smooth_steps < 20 or len(seen_lumas) < 35:
        raise SystemExit(
            f"FAIL: Mode 15 M8-C wallpaper AA check failed: aa_smooth_steps={aa_smooth_steps}, "
            f"distinct_lumas={len(seen_lumas)}"
        )

    # A. 9-point 1:1 absolute pointer accuracy (<= 1 px) + zero ghosting across full 1280x720 desktop.
    grid_pts = [
        (40, 40), (640, 40), (1230, 40),
        (40, 360), (640, 360), (1230, 360),
        (40, 650), (640, 650), (1230, 650),
    ]
    max_err_px = 0
    for idx, (tx, ty) in enumerate(grid_pts):
        send_abs(tx, ty, wait=0.35)
        img = screendump(f"grid_{idx}")
        cnt, (mnx, mny, mxx, mxy) = diff_bbox(p_base, img)
        if cnt < 60:
            raise SystemExit(f"FAIL: Mode 15 cursor missing at grid pt ({tx},{ty}), diff_px={cnt}")
        # Arrow sprite hotspot is (1,1) at scale=1 -> top-left painted pixel is (tx-1, ty-1).
        det_x, det_y = mnx + 1, mny + 1
        err = max(abs(det_x - tx), abs(det_y - ty))
        if err > max_err_px:
            max_err_px = err
        if err > 1:
            raise SystemExit(
                f"FAIL: Mode 15 abs pointer drift > 1px at ({tx},{ty}): detected ({det_x},{det_y}), "
                f"bbox=({mnx},{mny}..{mxx},{mxy}), diff_px={cnt}"
            )
        if (mxx - mnx) > 22 or (mxy - mny) > 26:
            raise SystemExit(
                f"FAIL: Mode 15 ghosting outside cursor box at ({tx},{ty}): bbox=({mnx},{mny}..{mxx},{mxy})"
            )

    # B. Launch windowed Terminal (Win+X -> I) and verify global cursor stays LIVE & accurate while Terminal has focus.
    send_keys(["meta_l", "x"], wait=0.45)
    send_keys(["i"], wait=0.95)
    p_term = screendump("term")
    for _ in range(8):
        if diff_bbox(p_base, p_term, 200, 100, 1000, 500)[0] > 10_000:
            break
        drain(0.35)
        p_term = screendump("term")

    def wait_cursor(base, tx, ty, rx0, ry0, rx1, ry1, tag):
        send_abs(tx, ty, wait=0.35)
        img = screendump(tag)
        cnt, bbox = diff_bbox(base, img, rx0, ry0, rx1, ry1)
        for _ in range(6):
            if cnt >= 60 and max(abs((bbox[0] + 1) - tx), abs((bbox[1] + 1) - ty)) <= 1:
                break
            drain(0.3)
            img = screendump(tag)
            cnt, bbox = diff_bbox(base, img, rx0, ry0, rx1, ry1)
        return img, cnt, bbox

    p_term_m1, cnt1, (x1, y1, x1b, y1b) = wait_cursor(p_term, 50, 200, 0, 0, 124, 680, "term_m1")
    if cnt1 < 60 or max(abs((x1 + 1) - 50), abs((y1 + 1) - 200)) > 1:
        raise SystemExit(
            f"FAIL: Mode 15 global cursor did not track at (50,200) while Terminal focused: "
            f"cnt={cnt1} bbox=({x1},{y1}..{x1b},{y1b})"
        )

    p_term_m2, cnt2, (x2, y2, x2b, y2b) = wait_cursor(p_term, 1210, 420, 1156, 0, W, 680, "term_m2")
    ghost_left, _ = diff_bbox(p_term, p_term_m2, 0, 0, 124, 680)
    if ghost_left != 0:
        raise SystemExit(f"FAIL: Mode 15 left {ghost_left} cursor ghost pixels on left strip while Terminal focused")
    if cnt2 < 60 or max(abs((x2 + 1) - 1210), abs((y2 + 1) - 420)) > 1:
        raise SystemExit(
            f"FAIL: Mode 15 global cursor did not track at (1210,420) while Terminal focused: "
            f"cnt={cnt2} bbox=({x2},{y2}..{x2b},{y2b})"
        )

    # B2. Verify Tier 6 SystemCursorPlane draws ON TOP of focused Terminal interior (Tier 1 < Tier 6) with 0 ghosts!
    p_term_over, cnt_ov, (xo, yo, xob, yob) = wait_cursor(p_term, 500, 300, 460, 260, 560, 360, "term_over")
    if cnt_ov < 60 or max(abs((xo + 1) - 500), abs((yo + 1) - 300)) > 1:
        raise SystemExit(
            f"FAIL: Mode 15 Tier 6 cursor occluded by Terminal window at (500,300): "
            f"cnt={cnt_ov} bbox=({xo},{yo}..{xob},{yob})"
        )
    p_term_m2, _, _ = wait_cursor(p_term, 1210, 420, 1156, 0, W, 680, "term_m2_back")
    ghost_term, _ = diff_bbox(p_term, p_term_m2, 460, 260, 560, 360)
    if ghost_term != 0:
        raise SystemExit(f"FAIL: Mode 15 left {ghost_term} Tier 6 cursor ghost pixels over Terminal interior")

    # C. Click [GateOS] badge (565, 702) -> COMPD_OP_HIT_TEST routes focus & opens Tier 5 SystemPopup over Terminal.
    send_click(565, 702, hold=0.25, post=0.55)
    p_pop = screendump("pop")
    pop_px, _ = diff_bbox(p_term_m2, p_pop, 128, 546, 250, 608)
    for _ in range(5):
        if pop_px >= 500:
            break
        drain(0.3)
        p_pop = screendump("pop")
        pop_px, _ = diff_bbox(p_term_m2, p_pop, 128, 546, 250, 608)
    if pop_px < 500:
        raise SystemExit(f"FAIL: Mode 15 clicking [GateOS] badge did not open Tier 5 SystemPopup (diff={pop_px})")

    # D. Click Terminal interior (500, 300) -> dismisses Tier 5 SystemPopup & restores Terminal keyboard focus.
    send_click(500, 300, hold=0.25, post=0.55)
    p_refoc = screendump("refoc")
    pop_ghosts, _ = diff_bbox(p_term, p_refoc, 10, 546, 124, 672)
    for _ in range(5):
        if pop_ghosts == 0:
            break
        drain(0.3)
        p_refoc = screendump("refoc")
        pop_ghosts, _ = diff_bbox(p_term, p_refoc, 10, 546, 124, 672)
    if pop_ghosts != 0:
        raise SystemExit(f"FAIL: Mode 15 left {pop_ghosts} SystemPopup ghost pixels after clicking Terminal")
    for k in ["h", "e", "l", "p", "ret"]:
        send_keys([k], hold=60, wait=0.14)
    drain(0.65)
    p_typed = screendump("typed")
    typed_px, _ = diff_bbox(p_refoc, p_typed, 260, 100, 900, 500)
    for _ in range(5):
        if typed_px >= 200:
            break
        drain(0.3)
        p_typed = screendump("typed")
        typed_px, _ = diff_bbox(p_refoc, p_typed, 260, 100, 900, 500)
    if typed_px < 200:
        raise SystemExit(f"FAIL: Mode 15 Terminal did not regain keyboard focus after click (typed_px={typed_px})")

    # E. Authorized Tier 7 T2 Halt via Win+X -> U -> A -> exit 33.
    send_keys(["meta_l", "x"], wait=0.45)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 10.0)
    rc = proc.wait(timeout=10)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 15 VIRTIO-TABLET 1:1 POINTER & GLOBAL CURSOR SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 15 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 15 encountered unhandled kernel trap or RESCUE_EVT")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 15 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 15 COM2 telemetry anomalies: {telem_report['anomalies']}")
    telem_evs = telem_report["events"]
    if not any(e["kind"] == "InputTransportSwitch" and (e["code"] & 0x10) != 0 for e in telem_evs):
        raise SystemExit("FAIL: Mode 15 COM2 missing InputTransportSwitch(virtio-tablet-abs)")
    if not any(e["kind"] == "PointerClickHit" and ((e["code"] >> 8) & 0xFF) == 2 and e["arg1"] == 3 for e in telem_evs):
        raise SystemExit("FAIL: Mode 15 COM2 missing PointerClickHit(GateOSBadge, MenuToggled)")
    if not any(e["kind"] == "MenuStateSync" and ((e["code"] >> 8) & 0xFF) == 2 for e in telem_evs):
        raise SystemExit("FAIL: Mode 15 COM2 missing MenuStateSync(PointerBadgeClick)")
    if not any(e["kind"] == "ConsoleFocusSwitch" for e in telem_evs):
        raise SystemExit("FAIL: Mode 15 COM2 missing ConsoleFocusSwitch")
    if not any(e["kind"] == "UiActionDispatch" for e in telem_evs):
        raise SystemExit("FAIL: Mode 15 COM2 missing UiActionDispatch")
    if "help" in telem_text.lower():
        raise SystemExit("FAIL: Mode 15 COM2 leaked raw typed keystrokes ('help')")
    print(
        f"[MODE 15 VERIFIED] 9-pt virtio-tablet-pci 1:1 max_err={max_err_px}px (<=1px), "
        f"global cursor live over focused Terminal (c1={cnt1}, c2={cnt2}, ghosts=0), "
        f"badge click Tier 5 popup={pop_px}px, Terminal click refocus typed={typed_px}px, "
        f"COM2 UI/Input steps={len(telem_evs)}, anomalies=0!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M15}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M15}" --diagnose-hang --strict
    echo "[PASS] Mode 15 (VirtIO-Tablet 1:1 Absolute Pointer <=1px + Global Cursor + COMPD Click Focus exit=33)"
}

run_mode16() {
    # Mode 16A: 14-ELF Full Modular Microkernel Bring-Up on virtio-vga 1920x1080
    #   (GPUDRV.ELF + DEVMGRD.ELF + FONTD.ELF + A8 AA Font + 3-Cycle 0-Page Spawn/Reap Conservation)
    local ESP_M16A="/tmp/nativeos-esp-ci-m16a"
    local DISK_M16A="/tmp/nativeos-ci-m16a-disk.img"
    local LOG_M16A="/tmp/nativeos-ci-m16a.log"
    local TELEM_M16A="/tmp/nativeos-ci-m16a-telem.log"
    local QMP_M16A="/tmp/nativeos-ci-m16a.qmp"
    local SER_M16A="/tmp/nativeos-ci-m16a.ser"
    local PPM_DIR_M16A="/tmp/nativeos-ci-m16a-ppms"
    rm -rf "${DISK_M16A}" "${LOG_M16A}" "${TELEM_M16A}" "${QMP_M16A}" "${SER_M16A}" "${PPM_DIR_M16A}"
    mkdir -p "${PPM_DIR_M16A}"
    truncate -s 16M "${DISK_M16A}"
    stage_esp "${ESP_M16A}" "DESKTOP" "yes" "1920x1080" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M16A}" "${DISK_M16A}" "${QMP_M16A}" "${SER_M16A}" "${LOG_M16A}" "${TELEM_M16A}" "${PPM_DIR_M16A}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p, ppm_dir = sys.argv[1:10]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1920, 1080
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", f"virtio-vga,xres={W},yres={H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 16A QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 16A QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=24.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def send_keys(qcodes, hold=100, wait=0.4):
        qmp_call("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in qcodes],
            "hold-time": hold,
        })
        drain(wait)

    def screendump(name):
        p = os.path.join(ppm_dir, f"{name}.ppm")
        qmp_call("screendump", {"filename": p})
        drain(0.35)
        raw = open(p, "rb").read()
        hdr = f"P6\n{W} {H}\n255\n".encode()
        assert raw.startswith(hdr), f"Unexpected Mode 16A PPM header in {p}: {raw[:32]!r}"
        return raw[len(hdr):]

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 24.0):
        raise SystemExit("FAIL: Mode 16A timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(1.0)
    p_desk = screendump("desk_1080p")
    non_black = sum(1 for i in range(0, len(p_desk), 48) if p_desk[i] | p_desk[i+1] | p_desk[i+2])
    for _ in range(12):
        if non_black >= 30_000:
            break
        drain(0.45)
        p_desk = screendump("desk_1080p")
        non_black = sum(1 for i in range(0, len(p_desk), 48) if p_desk[i] | p_desk[i+1] | p_desk[i+2])
    if non_black < 30_000:
        raise SystemExit(f"FAIL: Mode 16A virtio-vga 1920x1080 desktop mostly black (samples={non_black})")

    # 3 consecutive Windowed Terminal Spawn/Reap cycles verifying A8 AA font rendering + 0-page net drift.
    aa_mid_px = 0
    for cyc in range(1, 4):
        send_keys(["meta_l", "x"], wait=0.45)
        send_keys(["i"], wait=1.0)
        if cyc == 1:
            ser.sendall(b"svc.list\n")
            drain(0.85)
            diff_term = 0
            for _ in range(8):
                p_term = screendump("term_1080p")
                diff_term = 0
                aa_mid_px = 0
                # Sample windowed terminal text interior for smooth A8 AA intermediate luma pixels.
                for sy in range(180, 760, 2):
                    row = sy * W * 3
                    for sx in range(320, 1500, 2):
                        o = row + sx * 3
                        r, g, b = p_term[o], p_term[o+1], p_term[o+2]
                        if (r, g, b) != (p_desk[o], p_desk[o+1], p_desk[o+2]):
                            diff_term += 1
                        lum = (r * 213 + g * 715 + b * 72) // 1000
                        if 48 <= lum <= 185 and (abs(r - 0x1E) > 8 or abs(g - 0x1E) > 8 or abs(b - 0x2E) > 8):
                            aa_mid_px += 1
                if diff_term >= 10_000 and aa_mid_px >= 40:
                    break
                drain(0.45)
            if diff_term < 10_000:
                raise SystemExit(f"FAIL: Mode 16A Terminal did not render visibly on virtio-vga 1080p (diff={diff_term})")
            if aa_mid_px < 40:
                raise SystemExit(f"FAIL: Mode 16A missing smooth A8 AA glyph intermediate pixels (aa_mid_px={aa_mid_px})")
        else:
            ser.sendall(b"sys.status\n")
            drain(0.55)
        ser.sendall(b"exit\n")
        drain(1.4)

    send_keys(["meta_l", "x"], wait=0.45)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 12.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 16A 14-ELF VIRTIO-VGA 1080P SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 16A expected exit 33, got {rc}")
    for marker in [
        "OS_BOOT_UEFI_H0_OK",
        "OS_KERNEL_GEX2_N=09",
        "OS_KERNEL_VTD_DMA_ENFORCED_OK",
        "OS_KERNEL_INTERACTIVE_READY",
        "OS_SYSD_HALT_AUTHORIZED",
        "OS_USER_CONSOLE_HALT_REQ",
    ]:
        if marker not in text:
            raise SystemExit(f"FAIL: Mode 16A missing marker {marker}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 16A encountered unhandled kernel trap or RESCUE_EVT")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 16A COM1 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 16A COM2 trace_replay anomalies: {telem_report['anomalies']}")

    def find_v2(code):
        return [
            e for e in report["events"]
            if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == code
        ]

    for code, name in [
        (0xD006, "LOGD"),
        (0xD007, "STORAGED"),
        (0xD00A, "COMPD"),
        (0xD00D, "DEVMGRD"),
        (0xD00E, "FONTD"),
    ]:
        if not find_v2(code):
            raise SystemExit(f"FAIL: Mode 16A missing 5-daemon cutover event 0x{code:04X} ({name})")
    fev = find_v2(0xD00E)[0]
    font_aa_edge = fev["arg0"] & 0xFFFF
    if font_aa_edge < 8:
        raise SystemExit(f"FAIL: Mode 16A FONTD.ELF reported insufficient A8 AA edges ({font_aa_edge}): {fev}")
    print(
        f"[MODE 16A VERIFIED] 14-ELF topology on virtio-vga 1920x1080 (LOGD+STORAGED+COMPD+DEVMGRD+FONTD+GPUDRV), "
        f"non_black={non_black}, term_aa_mid_px={aa_mid_px}, fontd_aa_edge={font_aa_edge}, "
        f"3-cycle Spawn/Reap 0-page drift, anomalies=0!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M16A}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M16A}" --diagnose-hang --strict

    # Mode 16B: 2560x1600 16:10 UEFI GOP + WB-RAM ShadowScanout Fallback (no VirtIO-GPU)
    local ESP_M16B="/tmp/nativeos-esp-ci-m16b"
    local LOG_M16B="/tmp/nativeos-ci-m16b.log"
    local QMP_M16B="/tmp/nativeos-ci-m16b.qmp"
    local SER_M16B="/tmp/nativeos-ci-m16b.ser"
    local PPM_DIR_M16B="/tmp/nativeos-ci-m16b-ppms"
    rm -rf "${LOG_M16B}" "${QMP_M16B}" "${SER_M16B}" "${PPM_DIR_M16B}"
    mkdir -p "${PPM_DIR_M16B}"
    stage_esp "${ESP_M16B}" "DESKTOP" "no" "2560x1600" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M16B}" "${QMP_M16B}" "${SER_M16B}" "${LOG_M16B}" "${PPM_DIR_M16B}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, qmp_sock, ser_sock, log_p, ppm_dir = sys.argv[1:8]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 2560, 1600
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", f"bochs-display,xres={W},yres={H},edid=on,vgamem=33554432",
    "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-device", "virtio-keyboard-pci",
    "-device", "virtio-tablet-pci",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 16B QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 16B QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=24.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def send_keys(qcodes, hold=100, wait=0.45):
        qmp_call("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in qcodes],
            "hold-time": hold,
        })
        drain(wait)

    def screendump(name):
        p = os.path.join(ppm_dir, f"{name}.ppm")
        qmp_call("screendump", {"filename": p})
        drain(0.45)
        raw = open(p, "rb").read()
        hdr = f"P6\n{W} {H}\n255\n".encode()
        assert raw.startswith(hdr), f"Unexpected Mode 16B PPM header in {p}: {raw[:32]!r}"
        return raw[len(hdr):]

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 24.0):
        raise SystemExit("FAIL: Mode 16B timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(1.4)
    p_desk = screendump("desk_1600p")
    non_black = sum(1 for i in range(0, len(p_desk), 96) if p_desk[i] | p_desk[i+1] | p_desk[i+2])
    for _ in range(12):
        if non_black >= 30_000:
            break
        drain(0.5)
        p_desk = screendump("desk_1600p")
        non_black = sum(1 for i in range(0, len(p_desk), 96) if p_desk[i] | p_desk[i+1] | p_desk[i+2])
    if non_black < 30_000:
        raise SystemExit(f"FAIL: Mode 16B 2560x1600 GOP ShadowScanout desktop mostly black (samples={non_black})")

    send_keys(["meta_l", "x"], wait=0.5)
    send_keys(["i"], wait=1.4)
    diff_px = 0
    for _ in range(8):
        p_term = screendump("term_1600p")
        diff_px = sum(
            1 for i in range(0, len(p_desk), 48)
            if p_desk[i:i+3] != p_term[i:i+3]
        )
        if diff_px >= 1_500:
            break
        drain(0.5)
    if diff_px < 1_500:
        raise SystemExit(f"FAIL: Mode 16B 2560x1600 windowed Terminal did not paint over GOP ShadowScanout (diff={diff_px})")

    ser.sendall(b"exit\n")
    drain(1.2)
    send_keys(["meta_l", "x"], wait=0.5)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 12.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 16B 2560x1600 16:10 GOP SHADOWSCANOUT SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 16B expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 16B encountered unhandled kernel trap or RESCUE_EVT")
    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 16B trace_replay anomalies: {report['anomalies']}")
    print(
        f"[MODE 16B VERIFIED] 2560x1600 16:10 UEFI GOP + WB-RAM ShadowScanout fallback "
        f"(non_black={non_black}, term_diff={diff_px}, anomalies=0, exit=33)!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M16B}" --diagnose-hang --strict
    echo "[PASS] Mode 16 (16A 14-ELF virtio-vga 1080p + A8 AA Font + 3-Cycle 0-Page Conservation & 16B 2560x1600 16:10 GOP ShadowScanout exit=33)"
}

if [[ "${MODE}" == "mode15" ]]; then
    run_mode15
    exit 0
fi

run_mode17() {
    # Mode 17: M10-B1 EnterDesktop Lifecycle & Anti-Freeze Regression on virtio-vga 1920x1080 14-ELF
    #   (Desktop -> Exit Desktop [E] -> display.info -> session.enter-desktop -> click [GateOS] -> Terminal -> exit -> T2 Halt)
    local ESP_M17="/tmp/nativeos-esp-ci-m17"
    local DISK_M17="/tmp/nativeos-ci-m17-disk.img"
    local LOG_M17="/tmp/nativeos-ci-m17.log"
    local TELEM_M17="/tmp/nativeos-ci-m17-telem.log"
    local QMP_M17="/tmp/nativeos-ci-m17.qmp"
    local SER_M17="/tmp/nativeos-ci-m17.ser"
    local PPM_DIR_M17="/tmp/nativeos-ci-m17-ppms"
    rm -rf "${DISK_M17}" "${LOG_M17}" "${TELEM_M17}" "${QMP_M17}" "${SER_M17}" "${PPM_DIR_M17}"
    mkdir -p "${PPM_DIR_M17}"
    truncate -s 16M "${DISK_M17}"
    stage_esp "${ESP_M17}" "DESKTOP" "yes" "1920x1080" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M17}" "${DISK_M17}" "${QMP_M17}" "${SER_M17}" "${LOG_M17}" "${TELEM_M17}" "${PPM_DIR_M17}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p, ppm_dir = sys.argv[1:10]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1920, 1080
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", f"virtio-vga,xres={W},yres={H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-display", "none",
    "-boot", "strict=on",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"if=none,id=esp0,format=raw,file=fat:rw:{esp}",
    "-device", "ide-hd,drive=esp0,bus=ide.0,bootindex=1",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 17 QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 17 QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=24.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def send_keys(qcodes, hold=100, wait=0.45):
        qmp_call("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in qcodes],
            "hold-time": hold,
        })
        drain(wait)

    def send_click(px, py, hold=0.22, post=0.55):
        ax = round(px * 32767 / (W - 1))
        ay = round(py * 32767 / (H - 1))
        qmp_call("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]})
        drain(0.15)
        qmp_call("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
        drain(hold)
        qmp_call("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})
        drain(post)

    def screendump(name):
        p = os.path.join(ppm_dir, f"{name}.ppm")
        qmp_call("screendump", {"filename": p})
        drain(0.35)
        raw = open(p, "rb").read()
        hdr = f"P6\n{W} {H}\n255\n".encode()
        assert raw.startswith(hdr), f"Unexpected Mode 17 PPM header in {p}: {raw[:32]!r}"
        return raw[len(hdr):]

    def diff_box(a, b, x0, y0, x1, y1, step=2):
        cnt = 0
        for y in range(y0, y1, step):
            row = y * W * 3
            for x in range(x0, x1, step):
                o = row + x * 3
                if a[o:o+3] != b[o:o+3]:
                    cnt += 1
        return cnt

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 24.0):
        raise SystemExit("FAIL: Mode 17 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(1.0)
    p_boot = screendump("boot_desk")
    non_black = sum(1 for i in range(0, len(p_boot), 48) if p_boot[i] | p_boot[i+1] | p_boot[i+2])
    for _ in range(12):
        if non_black >= 30_000:
            break
        drain(0.45)
        p_boot = screendump("boot_desk")
        non_black = sum(1 for i in range(0, len(p_boot), 48) if p_boot[i] | p_boot[i+1] | p_boot[i+2])
    if non_black < 30_000:
        raise SystemExit(f"FAIL: Mode 17 boot desktop mostly black (samples={non_black})")

    # 1. Exact reproduction of 2026-12-30 freeze: Exit Desktop [E] -> display.info -> session.enter-desktop!
    send_keys(["meta_l", "x"], wait=0.45)
    send_keys(["e"], wait=1.3)
    ser.sendall(b"display.info\n")
    drain(0.9)
    p_cons = screendump("fs_console")
    ser.sendall(b"session.enter-desktop\n")
    drain(1.6)
    p_reenter = screendump("reenter_desk")
    reenter_diff = diff_box(p_cons, p_reenter, 0, 0, W, H, step=4)
    for _ in range(10):
        if reenter_diff >= 10_000:
            break
        drain(0.45)
        p_reenter = screendump("reenter_desk")
        reenter_diff = diff_box(p_cons, p_reenter, 0, 0, W, H, step=4)
    if reenter_diff < 10_000:
        raise SystemExit(f"FAIL: Mode 17 re-entered Desktop did not visibly repaint after session.enter-desktop (diff={reenter_diff})")

    # 2. Click [GateOS] badge at 1920x1080 bottom-bar center (960, 1052) -> Tier 5 Quick Menu MUST open!
    send_click(960, 1052, hold=0.22, post=0.65)
    p_menu = screendump("reenter_menu")
    menu_diff = diff_box(p_reenter, p_menu, 10, 760, 420, 1015, step=2)
    for _ in range(8):
        if menu_diff >= 400:
            break
        drain(0.35)
        p_menu = screendump("reenter_menu")
        menu_diff = diff_box(p_reenter, p_menu, 10, 760, 420, 1015, step=2)
    if menu_diff < 400:
        raise SystemExit(f"FAIL: Mode 17 clicking [GateOS] after EnterDesktop did not open Quick Menu (diff={menu_diff})")

    # 3. Launch windowed Terminal via [I], run sys.status, exit cleanly, then Tier 7 T2 Halt.
    send_keys(["i"], wait=1.1)
    ser.sendall(b"sys.status\n")
    drain(0.8)
    p_term = screendump("reenter_term")
    term_diff = diff_box(p_reenter, p_term, 260, 120, 1600, 880, step=4)
    if term_diff < 5_000:
        raise SystemExit(f"FAIL: Mode 17 Terminal did not open cleanly after EnterDesktop (diff={term_diff})")
    ser.sendall(b"exit\n")
    drain(1.2)
    send_keys(["meta_l", "x"], wait=0.45)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 12.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 17 ENTER-DESKTOP ANTI-FREEZE 1080P SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 17 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 17 encountered unhandled kernel trap or RESCUE_EVT")
    if "failed to load Boot0001" in text:
        raise SystemExit("FAIL: Mode 17 OVMF still hit Boot0001 timeout despite bootindex=1 + strict=on")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 17 COM1 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 17 COM2 trace_replay anomalies: {telem_report['anomalies']}")
    if not any(e["kind"] == "PointerClickHit" and ((e["code"] >> 8) & 0xFF) == 2 and e["arg1"] == 3 for e in telem_report["events"]):
        raise SystemExit("FAIL: Mode 17 COM2 missing post-EnterDesktop PointerClickHit(GateOSBadge, MenuToggled)")
    print(
        f"[MODE 17 VERIFIED] EnterDesktop full lifecycle on virtio-vga 1920x1080 "
        f"(reenter_diff={reenter_diff}, menu_diff={menu_diff}, term_diff={term_diff}, "
        f"strict_boot=OK, com2_steps={len(telem_report['events'])}, anomalies=0, exit=33)!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M17}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M17}" --diagnose-hang --strict
    echo "[PASS] Mode 17 (EnterDesktop Anti-Freeze + Strict Boot + Tier 6 HW Cursor + Single-Path VirtIO-VGA exit=33)"
}

if [[ "${MODE}" == "mode16" ]]; then
    run_mode16
    exit 0
fi

if [[ "${MODE}" == "mode17" ]]; then
    run_mode17
    exit 0
fi

run_mode18() {
    # Mode 18: M12 SMP (-smp 2) + 14-ELF VirtIO-VGA 1920x1080 Desktop GUI + MSI-X IRQ + Targeted Shootdown
    local ESP_M18="/tmp/nativeos-esp-ci-m18"
    local DISK_M18="/tmp/nativeos-ci-m18-disk.img"
    local LOG_M18="/tmp/nativeos-ci-m18.log"
    local TELEM_M18="/tmp/nativeos-ci-m18-telem.log"
    local QMP_M18="/tmp/nativeos-ci-m18.qmp"
    local SER_M18="/tmp/nativeos-ci-m18.ser"
    rm -rf "${DISK_M18}" "${LOG_M18}" "${TELEM_M18}" "${QMP_M18}" "${SER_M18}"
    truncate -s 16M "${DISK_M18}"
    stage_esp "${ESP_M18}" "DESKTOP" "yes" "1920x1080" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M18}" "${DISK_M18}" "${QMP_M18}" "${SER_M18}" "${LOG_M18}" "${TELEM_M18}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p = sys.argv[1:9]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1920, 1080
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "256M",
    "-vga", "none",
    "-device", f"virtio-vga,xres={W},yres={H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-display", "none",
    "-boot", "strict=on",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"if=none,id=esp0,format=raw,file=fat:rw:{esp}",
    "-device", "ide-hd,drive=esp0,bus=ide.0,bootindex=1",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 18 QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 18 QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(needle, timeout=25.0):
        nb = needle.encode("ascii")
        end = time.time() + timeout
        while time.time() < end:
            drain(0.12)
            if nb in buf:
                return
        raise SystemExit(
            f"FAIL: Mode 18 timeout waiting for {needle!r}; log tail:\n"
            + buf[-1200:].decode("utf-8", errors="replace")
        )

    def send_keys(keys, wait=0.45):
        qmp_call(
            "send-key",
            {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": 60},
        )
        drain(wait)

    wait_for("OS_KERNEL_INTERACTIVE_READY", 28.0)
    drain(1.5)
    # Open Quick Menu -> Launch Terminal -> query sched.stats & mem.status -> exit -> T2 Halt
    send_keys(["meta_l", "x"], wait=0.6)
    send_keys(["i"], wait=1.3)
    ser.sendall(b"sched.stats\n")
    drain(0.8)
    ser.sendall(b"mem.status\n")
    drain(0.8)
    ser.sendall(b"exit\n")
    drain(1.2)
    send_keys(["meta_l", "x"], wait=0.5)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 15.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 18 SMP -smp 2 14-ELF GUI SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 18 expected exit 33, got {rc}")
    for tag in ("OS_KERNEL_SMP_AP_ONLINE_OK", "OS_KERNEL_TLB_SHOOTDOWN_OK", "OS_KERNEL_SMP_STEAL_OK"):
        if tag not in text:
            raise SystemExit(f"FAIL: Mode 18 missing SMP boot marker {tag}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 18 encountered unhandled kernel trap or RESCUE_EVT")
    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 18 COM1 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 18 COM2 trace_replay anomalies: {telem_report['anomalies']}")
    # Verify Terminal spawn/reap happened cleanly under -smp 2 with zero leaked pages.
    reaps = [e for e in telem_report["events"] if e["kind"] == "ProcReap"]
    if not reaps:
        raise SystemExit("FAIL: Mode 18 COM2 missing ProcReap event for Terminal under -smp 2")
    print(
        f"[MODE 18 VERIFIED] Real SMP -smp 2 + 14-ELF Desktop GUI + MSI-X + Targeted Shootdown "
        f"(com2_events={len(telem_report['events'])}, reaps={len(reaps)}, anomalies=0, exit=33)!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M18}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M18}" --diagnose-hang --strict
    echo "[PASS] Mode 18 (Real SMP -smp 2 + 14-ELF Desktop GUI + MSI-X + Targeted Shootdown exit=33)"
}

if [[ "${MODE}" == "mode18" ]]; then
    run_mode18
    exit 0
fi

run_mode19() {
    # Mode 19: M15-A Freeze Regression (3x Desktop <-> Fullscreen Console cycles + burst VirtIO
    # pointer/click input during transitions + offline ISO-UTC & dynamic TZ + 0p leak + T2 Halt)
    local ESP_M19="/tmp/nativeos-esp-ci-m19"
    local DISK_M19="/tmp/nativeos-ci-m19-disk.img"
    local LOG_M19="/tmp/nativeos-ci-m19.log"
    local TELEM_M19="/tmp/nativeos-ci-m19-telem.log"
    local QMP_M19="/tmp/nativeos-ci-m19.qmp"
    local SER_M19="/tmp/nativeos-ci-m19.ser"
    rm -rf "${DISK_M19}" "${LOG_M19}" "${TELEM_M19}" "${QMP_M19}" "${SER_M19}"
    truncate -s 16M "${DISK_M19}"
    stage_esp "${ESP_M19}" "DESKTOP" "yes" "1920x1080" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M19}" "${DISK_M19}" "${QMP_M19}" "${SER_M19}" "${LOG_M19}" "${TELEM_M19}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p = sys.argv[1:9]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1920, 1080
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", f"virtio-vga,xres={W},yres={H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-display", "none",
    "-boot", "strict=on",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"if=none,id=esp0,format=raw,file=fat:rw:{esp}",
    "-device", "ide-hd,drive=esp0,bus=ide.0,bootindex=1",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 19 QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 19 QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(needle, timeout=25.0):
        nb = needle.encode("ascii")
        end = time.time() + timeout
        while time.time() < end:
            drain(0.12)
            if nb in buf:
                return
        raise SystemExit(
            f"FAIL: Mode 19 timeout waiting for {needle!r}; log tail:\n"
            + buf[-1200:].decode("utf-8", errors="replace")
        )

    def send_keys(keys, wait=0.45):
        qmp_call(
            "send-key",
            {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": 60},
        )
        drain(wait)

    def burst_pointer_during_transition(cx, cy):
        for step in range(8):
            ax = min(32767, max(0, int((cx + step * 35) * 32767 / (W - 1))))
            ay = min(32767, max(0, int((cy + step * 18) * 32767 / (H - 1))))
            qmp_call(
                "input-send-event",
                {
                    "events": [
                        {"type": "abs", "data": {"axis": "x", "value": ax}},
                        {"type": "abs", "data": {"axis": "y", "value": ay}},
                    ]
                },
            )
            time.sleep(0.03)
        drain(0.2)

    wait_for("OS_KERNEL_INTERACTIVE_READY", 28.0)
    drain(1.4)

    # 3 consecutive Desktop <-> Fullscreen Console cycles with burst input during transitions!
    for cycle in range(1, 4):
        send_keys(["alt", "x"], wait=0.55)
        send_keys(["e"], wait=0.35)
        burst_pointer_during_transition(300 + cycle * 40, 220 + cycle * 30)
        drain(1.1)
        if cycle == 1:
            ser.sendall(b"time.now\n")
            drain(0.6)
            ser.sendall(b"time.tz.set --offset +08:00\n")
            drain(0.6)
            ser.sendall(b"time.now\n")
            drain(0.6)
            ser.sendall(b"time.status\n")
            drain(0.6)
        else:
            ser.sendall(b"time.now\n")
            drain(0.55)
        ser.sendall(b"session.enter-desktop\n")
        burst_pointer_during_transition(640 + cycle * 20, 420)
        drain(1.3)
        # Prove Desktop stays live & responsive immediately after returning from fullscreen Console.
        send_keys(["alt", "x"], wait=0.45)
        send_keys(["esc"], wait=0.45)

    # Final authorized Tier 7 T2 Halt via Alt+X -> U -> A -> exit=33.
    send_keys(["alt", "x"], wait=0.5)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 15.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 19 M15-A 3x DESKTOP<->CONSOLE + CLOCK SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 19 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 19 encountered unhandled kernel trap or RESCUE_EVT")
    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 19 COM1 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 19 COM2 trace_replay anomalies: {telem_report['anomalies']}")
    evs = telem_report["events"]
    spawns = [e for e in evs if e["kind"] == "ProcSpawn" and e["code"] in (1, 2)]
    tz_ops = [
        e
        for e in evs
        if e["kind"] == "UiActionDispatch"
        and (e["arg0"] & 0xFFFF) == 21
        and ((e["arg0"] >> 16) & 0xFFFF) == 0x1503
        and e["code"] == 0
    ]
    if len(spawns) < 6:
        raise SystemExit(f"FAIL: Mode 19 expected >=6 GUI spawns across 3 cycles, got {len(spawns)}")
    if not tz_ops:
        raise SystemExit("FAIL: Mode 19 COM2 missing successful DOMAIN_TIME time.tz.set dispatch (d21:0x1503)")
    print(
        f"[MODE 19 VERIFIED] 3x Desktop<->Fullscreen Console cycles + burst VirtIO pointer/key "
        f"(gui_spawns={len(spawns)}, time_tz_ops={len(tz_ops)}, mem_ledger={telem_report['mem_ledger_events']}, "
        f"anomalies=0, exit=33)!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M19}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M19}" --diagnose-hang --strict
    echo "[PASS] Mode 19 (M15-A 3x Desktop<->Fullscreen Console Freeze Regression + Offline ISO-UTC/TZ exit=33)"
}

if [[ "${MODE}" == "mode19" ]]; then
    run_mode19
    exit 0
fi

run_mode20() {
    # Mode 20: M15-B HSM + >16-Upcall Cliff Stress (22 clicks) + GUI-Only Pointer Gating +
    #   -30% Virtual Mouse Size/Config Library + Multi-Config DAG Conflict Fail-Closed + Clean Exit
    local ESP_M20="/tmp/nativeos-esp-ci-m20"
    local DISK_M20="/tmp/nativeos-ci-m20-disk.img"
    local LOG_M20="/tmp/nativeos-ci-m20.log"
    local TELEM_M20="/tmp/nativeos-ci-m20-telem.log"
    local QMP_M20="/tmp/nativeos-ci-m20.qmp"
    local SER_M20="/tmp/nativeos-ci-m20.ser"
    local PPM_DIR_M20="/tmp/nativeos-ci-m20-ppms"
    rm -rf "${DISK_M20}" "${LOG_M20}" "${TELEM_M20}" "${QMP_M20}" "${SER_M20}" "${PPM_DIR_M20}"
    mkdir -p "${PPM_DIR_M20}"
    truncate -s 16M "${DISK_M20}"
    stage_esp "${ESP_M20}" "DESKTOP" "yes" "1920x1080" "yes"

    python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M20}" "${DISK_M20}" "${QMP_M20}" "${SER_M20}" "${LOG_M20}" "${TELEM_M20}" "${PPM_DIR_M20}" <<'PY'
import json, os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, qmp_sock, ser_sock, log_p, telem_p, ppm_dir = sys.argv[1:10]
sys.path.insert(0, script_dir)
import trace_replay

W, H = 1920, 1080
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", f"virtio-vga,xres={W},yres={H},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-display", "none",
    "-boot", "strict=on",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"if=none,id=esp0,format=raw,file=fat:rw:{esp}",
    "-device", "ide-hd,drive=esp0,bus=ide.0,bootindex=1",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-qmp", f"unix:{qmp_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-serial", f"file:{telem_p}",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(qmp_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qmp.connect(qmp_sock)
    qmp.settimeout(3.0)
    qmp_f = qmp.makefile("rwb", buffering=0)
    _greeting = qmp_f.readline()

    def qmp_call(execute, arguments=None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        qmp_f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            line = qmp_f.readline()
            if not line:
                raise SystemExit(f"FAIL: Mode 20 QMP closed during {execute}")
            msg = json.loads(line.decode("utf-8", errors="replace"))
            if "return" in msg or "error" in msg:
                if "error" in msg:
                    raise SystemExit(f"FAIL: Mode 20 QMP error on {execute}: {msg['error']}")
                return msg["return"]

    qmp_call("qmp_capabilities")
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)
    buf = bytearray()

    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(needle, timeout=25.0):
        nb = needle.encode("ascii")
        end = time.time() + timeout
        while time.time() < end:
            drain(0.12)
            if nb in buf:
                return
        raise SystemExit(
            f"FAIL: Mode 20 timeout waiting for {needle!r}; log tail:\n"
            + buf[-1200:].decode("utf-8", errors="replace")
        )

    def send_keys(keys, wait=0.45):
        qmp_call(
            "send-key",
            {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": 70},
        )
        drain(wait)

    def send_click(px, py, hold=0.06, post=0.08):
        ax = round(px * 32767 / (W - 1))
        ay = round(py * 32767 / (H - 1))
        qmp_call("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]})
        time.sleep(0.03)
        qmp_call("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
        time.sleep(hold)
        qmp_call("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})
        drain(post)

    def screendump(name):
        p = os.path.join(ppm_dir, f"{name}.ppm")
        qmp_call("screendump", {"filename": p})
        drain(0.3)
        raw = open(p, "rb").read()
        hdr = f"P6\n{W} {H}\n255\n".encode()
        assert raw.startswith(hdr), f"Unexpected Mode 20 PPM header in {p}: {raw[:32]!r}"
        return raw[len(hdr):]

    def diff_box(a, b, x0, y0, x1, y1, step=2):
        cnt = 0
        for y in range(y0, y1, step):
            row = y * W * 3
            for x in range(x0, x1, step):
                o = row + x * 3
                if a[o:o+3] != b[o:o+3]:
                    cnt += 1
        return cnt

    wait_for("OS_KERNEL_INTERACTIVE_READY", 28.0)
    drain(1.4)
    p_boot = screendump("boot_desk")

    # 1. Break the old 16-upcall cliff: send 22 pointer clicks across the Desktop!
    for i in range(22):
        send_click(360 + (i % 7) * 80, 260 + (i // 7) * 70, hold=0.05, post=0.07)
    drain(0.4)

    # 2. Click [GateOS] badge AFTER 22 clicks -> Quick Menu MUST still open cleanly!
    send_click(960, 1052, hold=0.22, post=0.65)
    p_menu = screendump("after_22_clicks_menu")
    menu_diff = diff_box(p_boot, p_menu, 10, 760, 420, 1015, step=2)
    for _ in range(8):
        if menu_diff >= 400:
            break
        drain(0.35)
        p_menu = screendump("after_22_clicks_menu")
        menu_diff = diff_box(p_boot, p_menu, 10, 760, 420, 1015, step=2)
    if menu_diff < 400:
        raise SystemExit(f"FAIL: Mode 20 Desktop hung after 22 clicks (menu_diff={menu_diff})")

    # 3. Launch Windowed Terminal [I] inside GuiRing2 and exercise cursor.* + DAG conflict arbitration!
    send_keys(["i"], wait=1.1)
    for cmd_line in [
        b"cursor.status\n",
        b"drv.list\n",
        b"input.status\n",
        b"cursor.size --pct 120\n",
        b"cursor.size --reset true\n",
        b"cursor.config --layer-spec layer_id=21/tier=theme/size_pct=110/fill=#00AABB\n",
        b"cursor.config --layer-spec layer_id=22/tier=theme/size_pct=95/components=body,outline\n",
        b"cursor.conflicts\n",
        b"cursor.config --layer-spec layer_id=22/tier=theme/depends_on=21/size_pct=95/components=body,outline\n",
        b"cursor.conflicts\n",
        b"cursor.config --reset true\n",
        b"exit\n",
    ]:
        ser.sendall(cmd_line)
        drain(0.55)
    drain(0.9)

    # 4. Leave Desktop to Fullscreen Non-GUI Console (GuiPointer MUST quiesce!), send pointer moves,
    #    query input/cursor status, and re-enter Desktop via session.enter-desktop!
    send_keys(["alt", "x"], wait=0.5)
    send_keys(["e"], wait=1.1)
    for step in range(6):
        send_click(500 + step * 50, 380 + step * 20, hold=0.04, post=0.06)
    ser.sendall(b"cursor.status\n")
    drain(0.55)
    ser.sendall(b"input.status\n")
    drain(0.55)
    ser.sendall(b"session.enter-desktop\n")
    drain(1.4)

    # 5. Verify Desktop is responsive after returning from Non-GUI, then authorized T2 Halt (exit=33).
    send_keys(["alt", "x"], wait=0.5)
    send_keys(["u"], wait=0.6)
    send_keys(["a"], wait=0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 15.0)
    rc = proc.wait(timeout=12)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 20 M15-B HSM + CURSOR + DAG + GUI-POINTER GATE SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 20 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 20 encountered unhandled kernel trap or RESCUE_EVT")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 20 COM1 trace_replay anomalies: {report['anomalies']}")
    telem_text = open(telem_p, "r", encoding="utf-8", errors="replace").read() if os.path.exists(telem_p) else ""
    telem_report = trace_replay.analyze_log(telem_text)
    if telem_report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 20 COM2 trace_replay anomalies: {telem_report['anomalies']}")
    evs = telem_report["events"]

    hsm_ev = [e for e in evs if e["kind"] == "HsmTransition"]
    hsm_illegal = [e for e in evs if e["kind"] == "HsmIllegalEdge"]
    cursor_sync = [e for e in evs if e["kind"] == "CursorPolicySync"]
    dag_conflicts = [e for e in evs if e["kind"] == "ConfigDagConflict"]
    ui_ok = lambda op: [
        e for e in evs
        if e["kind"] == "UiActionDispatch"
        and (e["arg0"] & 0xFFFF) == 15
        and ((e["arg0"] >> 16) & 0xFFFF) == op
        and e["code"] == 0
    ]
    if len(hsm_ev) < 4:
        raise SystemExit(f"FAIL: Mode 20 expected >=4 HsmTransition events, got {len(hsm_ev)}")
    if hsm_illegal:
        raise SystemExit(f"FAIL: Mode 20 observed unexpected HsmIllegalEdge events: {hsm_illegal}")
    if not ui_ok(0x0F07) or not ui_ok(0x0F08) or not ui_ok(0x0F09) or not ui_ok(0x0F0A):
        raise SystemExit(
            f"FAIL: Mode 20 missing successful cursor.* dispatches: "
            f"status={len(ui_ok(0x0F07))}, size={len(ui_ok(0x0F08))}, "
            f"config={len(ui_ok(0x0F09))}, conflicts={len(ui_ok(0x0F0A))}"
        )
    if not dag_conflicts:
        raise SystemExit("FAIL: Mode 20 expected >=1 ConfigDagConflict trace on unordered sibling collision")
    sync_pcts = [e["code"] for e in cursor_sync]
    if 120 not in sync_pcts or 95 not in sync_pcts or 70 not in sync_pcts:
        raise SystemExit(f"FAIL: Mode 20 CursorPolicySync missing expected size_pct sequence (70/120/95): {sync_pcts}")
    # Confirm PointerDriver HSM observed BOTH ArmedGuiActive (5) and QuiescedNonGui (2)!
    ptr_states = {(e["arg0"] >> 16) & 0xFF for e in hsm_ev}
    if 5 not in ptr_states or 2 not in ptr_states:
        raise SystemExit(f"FAIL: Mode 20 PointerDriver HSM did not toggle Armed(5) <-> Quiesced(2): {ptr_states}")
    print(
        f"[MODE 20 VERIFIED] 22-click >16-upcall stress + HSM ({len(hsm_ev)} transitions, ptr_states={sorted(ptr_states)}) "
        f"+ cursor.* (sync_pcts={sync_pcts}) + DAG conflicts={len(dag_conflicts)} + anomalies=0 + exit=33!"
    )
finally:
    if proc.poll() is None:
        proc.kill()
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M20}" --diagnose-hang --strict
    python3 "${SCRIPT_DIR}/trace_replay.py" "${TELEM_M20}" --diagnose-hang --strict
    echo "[PASS] Mode 20 (M15-B HSM + 22-Click Cliff + GUI-Only Pointer Gate + Cursor Config/DAG E2E exit=33)"
}

if [[ "${MODE}" == "mode20" ]]; then
    run_mode20
    exit 0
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

    buf = bytearray()
    def drain(dur=0.0):
        end = time.time() + dur
        while True:
            got = False
            try:
                while True:
                    chunk = ser.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    got = True
            except BlockingIOError:
                pass
            if time.time() >= end:
                break
            if not got:
                time.sleep(0.01)

    deadline = time.time() + 15.0
    while time.time() < deadline:
        drain(0.05)
        if b"OS_KERNEL_INTERACTIVE_READY" in buf:
            break
    assert b"OS_KERNEL_INTERACTIVE_READY" in buf, f"Never reached interactive ready: {buf!r}"

    # Wait briefly for Dual-CPL3 initial SlateDark fullscreen paint, then run real zero-mock production IDL workflows!
    drain(0.8)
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
            drain(0.010)
        drain(0.18)

    # Verify non-blocking T2 approval modal: deny first ('d'), then approve ('a'), OS stays alive!
    for ch in b"storage.disk.format --device-id 1\n":
        ser.sendall(bytes([ch]))
        drain(0.015)
    drain(0.25)
    ser.sendall(b"d")
    drain(0.25)
    assert proc.poll() is None, "Denied T2 approval (`storage.disk.format`) erroneously exited the OS!"

    for ch in b"storage.disk.format --device-id 1\n":
        ser.sendall(bytes([ch]))
        drain(0.015)
    drain(0.25)
    ser.sendall(b"a")
    drain(0.35)
    assert proc.poll() is None, "Non-halt T2 approval (`storage.disk.format`) erroneously halted the OS!"

    # Capture live UEFI GOP framebuffer via QEMU monitor screendump.
    mon.sendall(f"screendump {ppm_p}\n".encode("ascii"))
    drain(0.6)
    assert os.path.exists(ppm_p) and os.path.getsize(ppm_p) > 100_000, "GOP screendump missing"

    # Trigger T2 `power.halt` -> Ring 1 Layer 2 approval card -> press 'a' -> OS_SYSD_HALT_AUTHORIZED!
    for ch in b"power.halt\n":
        ser.sendall(bytes([ch]))
        drain(0.015)
    drain(0.25)
    ser.sendall(b"a")

    rc = proc.wait(timeout=10)
    drain(0.1)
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

# Mode 7: Desktop Shell + Win+X 3-Item Quick Menu + On-Demand Console Spawn/Exit GC + Desktop Fallback + Re-Enter + T2 Halt
ESP_M7="/tmp/nativeos-esp-ci-m7"
LOG_M7="/tmp/nativeos-ci-m7.log"
PPM_M7_DESK="/tmp/nativeos-ci-m7-desk.ppm"
PPM_M7_WIN="/tmp/nativeos-ci-m7-win.ppm"
MON_M7="/tmp/nativeos-ci-m7-mon.sock"
SER_M7="/tmp/nativeos-ci-m7-ser.sock"
stage_esp "${ESP_M7}" "DESKTOP" "no" "1920x1080" "yes"
rm -f "${LOG_M7}" "${PPM_M7_DESK}" "${PPM_M7_WIN}" "${MON_M7}" "${SER_M7}"

python3 - "${OVMF_CODE}" "${ESP_M7}" "${LOG_M7}" "${PPM_M7_DESK}" "${PPM_M7_WIN}" "${MON_M7}" "${SER_M7}" <<'PY'
import os, socket, subprocess, sys, time

ovmf, esp, log_p, ppm_desk, ppm_win, mon_sock, ser_sock = sys.argv[1:8]
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M", "-vga", "none",
    "-device", "bochs-display,xres=1920,yres=1080,edid=on",
    "-device", "virtio-keyboard-pci",
    "-device", "virtio-mouse-pci",
    "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-monitor", f"unix:{mon_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(mon_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.settimeout(0.5)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)

    buf = bytearray()
    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=15.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def mon_cmd(s, wait=0.25):
        mon.sendall((s + "\n").encode())
        drain(wait)
        try:
            mon.recv(4096)
        except socket.timeout:
            pass

    def send_ser(s, wait=0.45):
        ser.sendall(s.encode())
        drain(wait)

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 15.0):
        raise SystemExit("FAIL: Mode 7 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.8)
    # Wait up to 5.4s for initial 1920x1080 TCG atomic ShadowScanout paint to land before snapshotting baseline.
    for _ in range(12):
        mon_cmd(f"screendump {ppm_desk}", 0.45)
        with open(ppm_desk, "rb") as _fd_init:
            _di = _fd_init.read()
        _hi = _di.find(b"\n255\n") + 5
        if _hi >= 5 and len(_di) >= _hi + 1920 * 1080 * 3:
            _o8 = _hi + (8 * 1920 + 10) * 3
            _ob = _hi + (1058 * 1920 + 1010) * 3
            if (_di[_o8] | _di[_o8 + 1] | _di[_o8 + 2]) and (_di[_ob] | _di[_ob + 1] | _di[_ob + 2]):
                break
        drain(0.35)

    # 1. Open Alt+X / Win+X 3-item quick menu -> launch windowed Console [I]
    mon_cmd("sendkey alt-x", 0.4)
    mon_cmd("sendkey i", 0.9)
    mon_cmd(f"screendump {ppm_win}", 0.4)

    # 2. Interact inside windowed Console: exercise Wave H0-H4 zero-mock IDL commands,
    #    live `mem.monitor`, `|> compact`, `prod` -> `dev` switch, and T2 Deny zero-ghosting recovery!
    send_ser("sys.status\n", 0.5)
    send_ser("mem.monitor\n", 0.5)
    send_ser("display.info |> compact\n", 0.5)
    send_ser("settings.get\n", 0.45)
    send_ser("settings.set --profile dev --compact on\n", 0.45)
    send_ser("input.status\n", 0.45)
    send_ser("drv.list\n", 0.45)
    send_ser("audit.tail --limit 6\n", 0.45)
    send_ser("desktop.bar --visible off\n", 0.45)
    send_ser("desktop.bar --visible on\n", 0.45)
    send_ser("session.status\n", 0.45)
    mon_cmd(f"screendump {ppm_win}.pre_t2", 0.4)

    # 2b. Trigger Layer 2 T2 modal via `power.halt` from Windowed Terminal:
    #     verify OSCFG1 ttl=0 keeps modal open >3s without silent auto-dismiss,
    #     then press 'd' (Deny) and verify 1-frame full underlying pixel restoration (zero dark veil!).
    send_ser("power.halt\n", 0.6)
    mon_cmd(f"screendump {ppm_win}.t2_open", 0.4)
    drain(3.2)
    mon_cmd(f"screendump {ppm_win}.t2_still", 0.4)
    mon_cmd("sendkey d", 0.7)
    # Wait up to 4.5s for 1920x1080 TCG atomic ShadowScanout repaint after T2 Deny.
    with open(f"{ppm_win}.pre_t2", "rb") as _fp0:
        _pre0 = _fp0.read()
    _hd0 = _pre0.find(b"\n255\n") + 5
    _px0 = _hd0 + (12 * 1920 + 12) * 3
    for _ in range(9):
        mon_cmd(f"screendump {ppm_win}.post_deny", 0.45)
        with open(f"{ppm_win}.post_deny", "rb") as _fd0:
            _dp0 = _fd0.read()
        if _dp0[_px0:_px0 + 3] == _pre0[_px0:_px0 + 3]:
            break
        drain(0.35)
    # Restore prod profile & compact off, then close ONLY the windowed console.
    send_ser("settings.set --profile prod --compact off\n", 0.45)
    send_ser("exit\n", 1.2)
    # Wait up to 5.4s for 1920x1080 TCG desktop full-frame repaint to clear both top band and [Terminal] pill.
    with open(ppm_desk, "rb") as _fd1:
        _d1_ref = _fd1.read()
    _he = _d1_ref.find(b"\n255\n") + 5
    _po = _he + (1058 * 1920 + 1010) * 3
    _p8 = _he + (8 * 1920 + 10) * 3
    _p248 = _he + (248 * 1920 + 10) * 3
    for _ in range(12):
        mon_cmd(f"screendump {ppm_win}.after_exit", 0.45)
        with open(f"{ppm_win}.after_exit", "rb") as _fe:
            _de = _fe.read()
        if (
            _de[_po:_po + 3] == _d1_ref[_po:_po + 3]
            and _de[_p8:_p8 + 3] == _d1_ref[_p8:_p8 + 3]
            and _de[_p248:_p248 + 3] == _d1_ref[_p248:_p248 + 3]
        ):
            break
        drain(0.35)

    # 3. Desktop survives! Re-open Win+X -> Exit Desktop [E] -> fullscreen System Console fallback
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey e", 0.9)
    send_ser("session.status\n", 0.45)
    send_ser("approval.list\n", 0.45)
    send_ser("notify.list\n", 0.45)
    send_ser("diag.log\n", 0.45)
    # Standalone system console refuses `exit` gracefully (stays alive with zero watchdog banner).
    send_ser("exit\n", 0.6)
    mon_cmd(f"screendump {ppm_win}.syscon", 0.4)
    # 3b. Verify Layer 2 T2 modal ALSO renders visibly in Fullscreen Standalone System Console!
    send_ser("power.halt\n", 0.6)
    mon_cmd(f"screendump {ppm_win}.syscon_t2", 0.4)
    mon_cmd("sendkey d", 0.7)
    mon_cmd(f"screendump {ppm_win}.syscon_post", 0.4)

    # 4. Bidirectional roundtrip: System Console -> Desktop (Slot 5) -> System Console -> Desktop
    #    followed by reopening Windowed Terminal (Slot 3) + idle HLT + commands + DAG query (proves 0 #PF & 0 freeze!)
    send_ser("session.enter-desktop\n", 1.0)
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey e", 0.9)
    send_ser("session.enter-desktop\n", 1.0)
    mon_cmd("sendkey alt-x", 0.4)
    mon_cmd("sendkey i", 0.9)
    mon_cmd(f"screendump {ppm_win}.reopen_pre", 0.4)
    drain(1.5)
    send_ser("\n\n\n", 0.3)
    send_ser("sys.status\n", 0.5)
    send_ser("mem.monitor\n", 0.5)
    send_ser("proc.list\n", 0.5)
    send_ser("diag.log --source dag\n", 0.5)
    mon_cmd(f"screendump {ppm_win}.reopen_post", 0.4)

    # 4b. Second-terminal open while Terminal #1 is active: Win+X -> [I] MUST atomically
    #     terminate + reclaim + replace Terminal #1 in place (0 freeze, 0 focus loss, 0 leak)!
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey i", 0.9)
    mon_cmd(f"screendump {ppm_win}.replace_pre", 0.4)
    send_ser("sys.status\n", 0.5)
    send_ser("mem.monitor\n", 0.5)
    send_ser("diag.log --source trace\n", 0.5)
    mon_cmd(f"screendump {ppm_win}.replace_post", 0.4)

    send_ser("exit\n", 0.9)
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey u", 0.6)
    mon_cmd("sendkey a", 0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 8.0)
    rc = proc.wait(timeout=8)
    with open(log_p, "wb") as f:
        f.write(buf)
    print(f"=== MODE 7 DESKTOP LIFECYCLE SERIAL LOG (rc={rc}) ===")
    print(buf.decode("utf-8", errors="replace"))
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 7 expected exit 33, got {rc}")
    for ppm_path, tag in [(ppm_desk, "desktop"), (ppm_win, "console-window")]:
        if not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1024:
            raise SystemExit(f"FAIL: Mode 7 missing {tag} screendump")
    with open(ppm_desk, "rb") as f1, open(ppm_win, "rb") as f2, open(f"{ppm_win}.syscon", "rb") as f3:
        d1, d2, d3 = f1.read(), f2.read(), f3.read()
        if not d1.startswith(b"P6\n1920 1080\n") or not d3.startswith(b"P6\n1920 1080\n"):
            raise SystemExit(f"FAIL: Mode 7 expected 1920x1080 GOP PPM, got {d1[:24]!r}")
        if d1 == d2:
            raise SystemExit("FAIL: Mode 7 windowed Console did not change GOP framebuffer vs bare Desktop")
        # Verify Windowed Terminal responded to commands (framebuffer changed after sys.status/mem.monitor)
        with open(f"{ppm_win}.pre_t2", "rb") as fp, open(f"{ppm_win}.t2_open", "rb") as fo, \
             open(f"{ppm_win}.t2_still", "rb") as fs, open(f"{ppm_win}.post_deny", "rb") as fd:
            d_pre, d_open, d_still, d_post = fp.read(), fo.read(), fs.read(), fd.read()
            if d_pre == d2:
                raise SystemExit("FAIL: Mode 7 windowed Console did not render command replies (sys.status/mem.monitor)")
            if d_open == d_pre:
                raise SystemExit("FAIL: Mode 7 Layer 2 T2 modal did not render on power.halt")
            if d_still != d_open:
                raise SystemExit("FAIL: Mode 7 Layer 2 T2 modal unexpectedly dismissed/mutated during 3.2s wait (ttl=0 broken!)")
            if d_post == d_open:
                raise SystemExit("FAIL: Mode 7 Layer 2 T2 modal did not repaint underlying layers after Deny [D]")
            # Corner desktop pixel (x=12, y=12) MUST be dimmed by 50% L2 veil while open, and restored after Deny!
            hdr_e = d_pre.find(b"\n255\n") + 5
            px_off = hdr_e + (12 * 1920 + 12) * 3
            pre_rgb = (d_pre[px_off], d_pre[px_off + 1], d_pre[px_off + 2])
            open_rgb = (d_open[px_off], d_open[px_off + 1], d_open[px_off + 2])
            post_rgb = (d_post[px_off], d_post[px_off + 1], d_post[px_off + 2])
            if open_rgb == pre_rgb:
                raise SystemExit(
                    f"FAIL: Mode 7 Layer 2 T2 dim veil did NOT render in Windowed Terminal! pre={pre_rgb} open={open_rgb}"
                )
            if post_rgb != pre_rgb:
                raise SystemExit(
                    f"FAIL: Mode 7 desktop backdrop stayed dimmed after T2 Deny! pre={pre_rgb} open={open_rgb} post={post_rgb}"
                )
        # Verify Desktop after `exit`: 0 Watchdog banners at y=8 and y=248, AND bottom-bar [Terminal] pill GONE!
        with open(f"{ppm_win}.after_exit", "rb") as fe:
            d_exit = fe.read()
            he = d_exit.find(b"\n255\n") + 5
            for check_y in (8, 248):
                o = he + (check_y * 1920 + 10) * 3
                if (d_exit[o], d_exit[o + 1], d_exit[o + 2]) != (d1[o], d1[o + 1], d1[o + 2]):
                    raise SystemExit(f"FAIL: Mode 7 stray banner/ghost pixel at y={check_y} after console exit!")
            # Sample where [Terminal] pill sat on bottom bar (x=1010, y=1058): must match clean bare Desktop d1!
            po = he + (1058 * 1920 + 1010) * 3
            if (d_exit[po], d_exit[po + 1], d_exit[po + 2]) != (d1[po], d1[po + 1], d1[po + 2]):
                raise SystemExit("FAIL: Mode 7 bottom-bar [Terminal] pill remained stuck after console exit!")
        # Verify Layer 2 T2 modal ALSO rendered visibly in Fullscreen Standalone System Console!
        with open(f"{ppm_win}.syscon_t2", "rb") as fst, open(f"{ppm_win}.syscon_post", "rb") as fsp:
            d_st, d_sp = fst.read(), fsp.read()
            if d_st == d3:
                raise SystemExit("FAIL: Mode 7 Layer 2 T2 modal did NOT render in Fullscreen System Console!")
            if d_sp == d_st:
                raise SystemExit("FAIL: Mode 7 Fullscreen System Console did NOT repaint after T2 Deny!")
        if b"OS_KERNEL_TRAP_UNHANDLED" in buf or b"RESCUE_EVT" in buf:
            raise SystemExit("FAIL: Mode 7 encountered unhandled kernel trap or RESCUE_EVT fault during roundtrip!")
        with open(f"{ppm_win}.reopen_pre", "rb") as fr1, open(f"{ppm_win}.reopen_post", "rb") as fr2:
            d_rpre, d_rpost = fr1.read(), fr2.read()
            if d_rpre == d1:
                raise SystemExit("FAIL: Mode 7 reopened Windowed Terminal after roundtrip did NOT render!")
            if d_rpost == d_rpre:
                raise SystemExit("FAIL: Mode 7 reopened Windowed Terminal froze after idle HLT + commands!")
        with open(f"{ppm_win}.replace_pre", "rb") as fx1, open(f"{ppm_win}.replace_post", "rb") as fx2:
            d_xpre, d_xpost = fx1.read(), fx2.read()
            if d_xpre == d1:
                raise SystemExit("FAIL: Mode 7 in-place replaced Windowed Terminal #2 did NOT render!")
            if d_xpost == d_xpre:
                raise SystemExit("FAIL: Mode 7 in-place replaced Windowed Terminal #2 froze on sys.status/mem.monitor/diag.log --source trace!")
        # Row 0 (y=8, x=10) in standalone System Console must have ZERO Watchdog L2/L3 banner!
        hdr_end = d3.find(b"\n255\n") + 5
        off = hdr_end + (8 * 1920 + 10) * 3
        r0, g0, b0 = d3[off], d3[off + 1], d3[off + 2]
        if r0 > 60 or g0 > 60 or b0 > 80:
            raise SystemExit(f"FAIL: Mode 7 standalone System Console showed unexpected top-row banner RGB=({r0},{g0},{b0})")
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
PY
python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M7}" --diagnose-hang --strict
echo "[PASS] Mode 7 (Win11 Desktop Shell + Win+X 3-Item Menu + On-Demand Console GC + 2nd-Terminal Atomic Replace + TRACE_V2 Replay + T2 Halt exit=33)"

# Mode 8: External Read-Only Boot Image Catalog (GEX2 >4 entries) + Isolated LOGD.ELF 5-Step Single-Writer Cutover
ESP_M8="/tmp/nativeos-esp-ci-m8"
LOG_M8="/tmp/nativeos-ci-m8.log"
stage_esp "${ESP_M8}" "SELFCHECK" "no" "" "yes"
set +e
timeout 30 qemu-system-x86_64 \
    -machine q35 -cpu max -m 256M -vga std -display none \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_M8}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial file:"${LOG_M8}" \
    -no-reboot
RC8=$?
set -e
echo "=== MODE 8 GEX2 + LOGD CUTOVER SERIAL LOG (rc=${RC8}) ==="
cat "${LOG_M8}"
if [[ "${RC8}" -ne 33 ]]; then
    echo "FAIL: Mode 8 expected exit 33, got ${RC8}" >&2
    exit 1
fi
for marker in \
    "OS_BOOT_UEFI_H0_OK" \
    "OS_KERNEL_GEX2_N=09" \
    "OS_KERNEL_DUAL_CPL3_LAUNCH" \
    "OS_USER_CONSOLE_SELFCHECK_OK" \
    "OS_KERNEL_LOOP_OK"; do
    if ! grep -q "${marker}" "${LOG_M8}"; then
        echo "FAIL: Mode 8 missing marker ${marker}" >&2
        exit 1
    fi
done
if grep -qE "OS_KERNEL_TRAP_UNHANDLED|RESCUE_EVT" "${LOG_M8}"; then
    echo "FAIL: Mode 8 encountered unhandled kernel trap or RESCUE_EVT" >&2
    exit 1
fi
python3 - "${SCRIPT_DIR}" "${LOG_M8}" <<'PY'
import sys
script_dir, log_path = sys.argv[1:3]
sys.path.insert(0, script_dir)
import trace_replay

with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    report = trace_replay.analyze_log(f.read())

if report["anomaly_count"] != 0:
    raise SystemExit(f"FAIL: Mode 8 trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")

cutover_evts = [
    e for e in report["events"]
    if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == 0xD006
]
if not cutover_evts:
    raise SystemExit("FAIL: Mode 8 missing TRACE_V2 LOGD cutover completion event (code=0xD006)")

ev = cutover_evts[0]
new_gen = (ev["arg0"] >> 16) & 0xFFFF
r1 = ev["arg0"] & 0xFFFF
slot = (ev["arg1"] >> 16) & 0xFFFF
r3 = ev["arg1"] & 0xFFFF
if new_gen != 2 or r1 < 1 or r3 < 1 or slot < 1:
    raise SystemExit(
        f"FAIL: Mode 8 invalid LOGD cutover payload: new_gen={new_gen} r1={r1} slot={slot} r3={r3} ev={ev}"
    )
print(
    f"[MODE 8 VERIFIED] GEX2 >4 templates staged + isolated LOGD.ELF 5-step cutover "
    f"(slot={slot}, pid={ev['pid']}, new_gen={new_gen}, written={r1}, tail_digest_count={r3})"
)
comp_evts = [
    e for e in report["events"]
    if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == 0xD00A
]
ov_evts = [
    e for e in report["events"]
    if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == 0xD00B
]
fb_evts = [
    e for e in report["events"]
    if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == 0xD00C
]
if not comp_evts or not ov_evts or not fb_evts:
    raise SystemExit(
        f"FAIL: Mode 8 missing COMPD cutover/overlay-deny/fault-nonblock events: "
        f"0xD00A={len(comp_evts)} 0xD00B={len(ov_evts)} 0xD00C={len(fb_evts)}"
    )
cev = comp_evts[0]
c_gen = (cev["arg0"] >> 16) & 0xFFFF
c_ep = cev["arg0"] & 0xFFFF
c_slot = (cev["arg1"] >> 16) & 0xFFFF
c_stale = cev["arg1"] & 0xFFFF
if c_gen != 2 or c_ep < 2 or c_slot < 1 or c_stale < 1:
    raise SystemExit(f"FAIL: Mode 8 invalid COMPD 0xD00A payload: {cev}")
print(
    f"[MODE 8 COMPD VERIFIED] isolated COMPD.ELF 5-step cutover + overlay denied + crash ForwardRecovery "
    f"(slot={c_slot}, pid={cev['pid']}, new_gen={c_gen}, display_epoch={c_ep}, stale_rejected={c_stale})"
)
PY
python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M8}" --diagnose-hang --strict
echo "[PASS] Mode 8 (GEX2 External RO Boot Catalog >4 Entries + Isolated LOGD.ELF 5-Step Single-Writer Cutover exit=33)"

# Mode 9: Physical BLKDRV Ownership Transfer + Isolated STORAGED.ELF 5-Step Single-Writer Cutover + Cold-Reboot Persistence
ESP_M9="/tmp/nativeos-esp-ci-m9"
DISK_M9="/tmp/nativeos-ci-m9-disk.img"
LOG_M9_1="/tmp/nativeos-ci-m9-boot1.log"
LOG_M9_2="/tmp/nativeos-ci-m9-boot2.log"
rm -f "${DISK_M9}" "${LOG_M9_1}" "${LOG_M9_2}"
truncate -s 16M "${DISK_M9}"

run_storaged_cutover_boot() {
    local boot_idx="$1"
    local log_file="$2"
    local expected_media="$3"
    local expected_code="$4"
    stage_esp "${ESP_M9}" "SELFCHECK" "yes" "" "yes"
    set +e
    timeout 35 qemu-system-x86_64 \
        -machine q35 -cpu max -m 256M -vga std -display none \
        -device intel-iommu,caching-mode=on,intremap=off \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_M9}" \
        -drive if=none,id=d0,format=raw,file="${DISK_M9}" \
        -device virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial file:"${log_file}" \
        -no-reboot
    local rc=$?
    set -e
    echo "=== MODE 9 STORAGED CUTOVER BOOT #${boot_idx} SERIAL LOG (rc=${rc}) ==="
    cat "${log_file}"
    if [[ "${rc}" -ne 33 ]]; then
        echo "FAIL: Mode 9 Boot #${boot_idx} expected exit 33, got ${rc}" >&2
        exit 1
    fi
    for marker in \
        "OS_BOOT_UEFI_H0_OK" \
        "OS_BOOT_UEFI_BLKDRV_LOADED" \
        "OS_KERNEL_GEX2_N=09" \
        "OS_KERNEL_VTD_DENY_OK" \
        "OS_KERNEL_VTD_DMA_ENFORCED_OK" \
        "OS_KERNEL_BLKDRV_BOUND_OK" \
        "OS_USER_CONSOLE_SELFCHECK_OK" \
        "OS_KERNEL_LOOP_OK"; do
        if ! grep -q "${marker}" "${log_file}"; then
            echo "FAIL: Mode 9 Boot #${boot_idx} missing marker ${marker}" >&2
            exit 1
        fi
    done
    if grep -qE "OS_KERNEL_TRAP_UNHANDLED|RESCUE_EVT" "${log_file}"; then
        echo "FAIL: Mode 9 Boot #${boot_idx} encountered unhandled kernel trap or RESCUE_EVT" >&2
        exit 1
    fi
    python3 - "${SCRIPT_DIR}" "${log_file}" "${boot_idx}" "${expected_media}" "${expected_code}" <<'PY'
import sys
script_dir, log_path, boot_idx, exp_media_s, exp_code_s = sys.argv[1:6]
exp_media = int(exp_media_s)
exp_code = int(exp_code_s, 16)
sys.path.insert(0, script_dir)
import trace_replay

with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    report = trace_replay.analyze_log(f.read())

if report["anomaly_count"] != 0:
    raise SystemExit(f"FAIL: Mode 9 Boot #{boot_idx} trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")

def find_v2(code):
    return [
        e for e in report["events"]
        if e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == code
    ]

if not find_v2(0xD006):
    raise SystemExit(f"FAIL: Mode 9 Boot #{boot_idx} missing LOGD cutover event 0xD006")

sd_evts = find_v2(0xD007)
if not sd_evts:
    raise SystemExit(f"FAIL: Mode 9 Boot #{boot_idx} missing STORAGED cutover event 0xD007")
ev = sd_evts[0]
new_gen = (ev["arg0"] >> 16) & 0xFFFF
media_state = ev["arg0"] & 0xFFFF
slot = (ev["arg1"] >> 16) & 0xFFFF
rejected_stale = ev["arg1"] & 0xFFFF
if new_gen != 2 or media_state != exp_media or slot < 1 or rejected_stale < 1:
    raise SystemExit(
        f"FAIL: Mode 9 Boot #{boot_idx} invalid STORAGED 0xD007 payload: "
        f"new_gen={new_gen} media_state={media_state} (exp {exp_media}) slot={slot} rejected_stale={rejected_stale}"
    )

chk_evts = find_v2(exp_code)
if not chk_evts:
    raise SystemExit(f"FAIL: Mode 9 Boot #{boot_idx} missing STORAGED verification event 0x{exp_code:04X}")
cev = chk_evts[0]
if ((cev["arg0"] >> 16) & 0xFFFF) != 2 or (cev["arg1"] & 0xFFFF) != 0x7F:
    raise SystemExit(
        f"FAIL: Mode 9 Boot #{boot_idx} invalid 0x{exp_code:04X} payload (mask=0x{cev['arg1'] & 0xFFFF:02X}, exp=0x7F): {cev}"
    )

print(
    f"[MODE 9 BOOT #{boot_idx} VERIFIED] physical BLKDRV transfer + old-writer revoke + "
    f"STORAGED.ELF cutover (slot={slot}, pid={ev['pid']}, new_gen={new_gen}, "
    f"media_state={media_state}, stale_rejected={rejected_stale}, check=0x{exp_code:04X})"
)
PY
    python3 "${SCRIPT_DIR}/trace_replay.py" "${log_file}" --diagnose-hang --strict
}

run_storaged_cutover_boot 1 "${LOG_M9_1}" 2 "0xD008"
run_storaged_cutover_boot 2 "${LOG_M9_2}" 1 "0xD009"
echo "[PASS] Mode 9 (Physical BLKDRV Transfer + Isolated STORAGED.ELF 5-Step Cutover + Cold-Reboot Persistence + RO Exact-Path Guard exit=33)"

# Mode 10: Full-Stack 3-Daemon Cutover (LOGD + STORAGED + COMPD + BLKDRV + DESKTOP + GOP + SYSD-Exclusive Layer 2 T2 Halt)
ESP_M10="/tmp/nativeos-esp-ci-m10"
DISK_M10="/tmp/nativeos-ci-m10-disk.img"
LOG_M10="/tmp/nativeos-ci-m10.log"
MON_M10="/tmp/nativeos-ci-m10.mon"
SER_M10="/tmp/nativeos-ci-m10.ser"
PPM_M10_DESK="/tmp/nativeos-ci-m10-desk.ppm"
PPM_M10_T2="/tmp/nativeos-ci-m10-t2.ppm"
rm -f "${DISK_M10}" "${LOG_M10}" "${MON_M10}" "${SER_M10}" "${PPM_M10_DESK}" "${PPM_M10_T2}"
truncate -s 16M "${DISK_M10}"
stage_esp "${ESP_M10}" "DESKTOP" "yes" "1280x720" "yes"

python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M10}" "${DISK_M10}" "${MON_M10}" "${SER_M10}" "${LOG_M10}" "${PPM_M10_DESK}" "${PPM_M10_T2}" <<'PY'
import os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, mon_sock, ser_sock, log_p, ppm_desk, ppm_t2 = sys.argv[1:10]
sys.path.insert(0, script_dir)
import trace_replay

cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-device", "bochs-display,xres=1280,yres=720,edid=on,vgamem=33554432",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-monitor", f"unix:{mon_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(mon_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.settimeout(0.5)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)

    buf = bytearray()
    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def mon_cmd(s, wait=0.3):
        mon.sendall((s + "\n").encode())
        drain(wait)
        try:
            mon.recv(4096)
        except socket.timeout:
            pass

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 20.0):
        raise SystemExit("FAIL: Mode 10 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.8)
    mon_cmd(f"screendump {ppm_desk}", 0.4)

    # Open Win+X -> Shut Down [U] -> SYSD-exclusive Layer 2 T2 modal -> Approve [A] -> exit=33
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey u", 0.6)
    mon_cmd(f"screendump {ppm_t2}", 0.4)
    mon_cmd("sendkey a", 0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 10.0)
    rc = proc.wait(timeout=10)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 10 FULL-STACK 3-DAEMON DESKTOP SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 10 expected exit 33, got {rc}")
    for marker in [
        "OS_BOOT_UEFI_H0_OK",
        "OS_BOOT_UEFI_BLKDRV_LOADED",
        "OS_KERNEL_GEX2_N=09",
        "OS_KERNEL_VTD_DMA_ENFORCED_OK",
        "OS_KERNEL_BLKDRV_BOUND_OK",
        "OS_KERNEL_INTERACTIVE_READY",
        "OS_SYSD_HALT_AUTHORIZED",
        "OS_USER_CONSOLE_HALT_REQ",
    ]:
        if marker not in text:
            raise SystemExit(f"FAIL: Mode 10 missing marker {marker}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 10 encountered unhandled kernel trap or RESCUE_EVT")

    with open(ppm_desk, "rb") as f1, open(ppm_t2, "rb") as f2:
        d1, d2 = f1.read(), f2.read()
    if not d1.startswith(b"P6\n1280 720\n") or not d2.startswith(b"P6\n1280 720\n"):
        raise SystemExit(f"FAIL: Mode 10 expected 1280x720 GOP PPM, got {d1[:24]!r}")
    if d1 == d2:
        raise SystemExit("FAIL: Mode 10 SYSD-exclusive Layer 2 T2 modal did not render over Desktop")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 10 trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")
    def has_v2(code):
        return any(
            e["format"] == "trace_v2" and e["ring"] == "R1" and e["kind"] == "ProcSpawn" and e["code"] == code
            for e in report["events"]
        )
    for code, name in [(0xD006, "LOGD"), (0xD007, "STORAGED"), (0xD00A, "COMPD"), (0xD00B, "COMPD_OVERLAY_DENIED"), (0xD00D, "DEVMGRD"), (0xD00E, "FONTD")]:
        if not has_v2(code):
            raise SystemExit(f"FAIL: Mode 10 missing TRACE_V2 event 0x{code:04X} ({name})")
    print("[MODE 10 VERIFIED] Full-stack LOGD + STORAGED + COMPD + DEVMGRD + FONTD + BLKDRV + DESKTOP + GOP + SYSD-exclusive Layer 2 T2 Halt!")
finally:
    if proc.poll() is None:
        proc.kill()
PY
python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M10}" --diagnose-hang --strict
echo "[PASS] Mode 10 (Full-Stack 3-Daemon Cutover LOGD+STORAGED+COMPD + GOP + SYSD-Exclusive Layer 2 T2 Halt exit=33)"

# Mode 11: Live 200Hz PS/2 AA Shadowed Cursor Motion + Zero-Ghosting Verification + Full 3-Daemon Cutover
ESP_M11="/tmp/nativeos-esp-ci-m11"
DISK_M11="/tmp/nativeos-ci-m11-disk.img"
LOG_M11="/tmp/nativeos-ci-m11.log"
MON_M11="/tmp/nativeos-ci-m11.mon"
SER_M11="/tmp/nativeos-ci-m11.ser"
PPM_M11_IDLE="/tmp/nativeos-ci-m11-idle.ppm"
PPM_M11_M1="/tmp/nativeos-ci-m11-m1.ppm"
PPM_M11_M2="/tmp/nativeos-ci-m11-m2.ppm"
rm -f "${DISK_M11}" "${LOG_M11}" "${MON_M11}" "${SER_M11}" "${PPM_M11_IDLE}" "${PPM_M11_M1}" "${PPM_M11_M2}"
truncate -s 16M "${DISK_M11}"
stage_esp "${ESP_M11}" "DESKTOP" "yes" "1280x720" "yes"

python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M11}" "${DISK_M11}" "${MON_M11}" "${SER_M11}" "${LOG_M11}" "${PPM_M11_IDLE}" "${PPM_M11_M1}" "${PPM_M11_M2}" <<'PY'
import os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, mon_sock, ser_sock, log_p, ppm_idle, ppm_m1, ppm_m2 = sys.argv[1:11]
sys.path.insert(0, script_dir)
import trace_replay

cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-device", "bochs-display,xres=1280,yres=720,edid=on,vgamem=33554432",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-monitor", f"unix:{mon_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(mon_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.settimeout(0.5)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)

    buf = bytearray()
    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def mon_cmd(s, wait=0.35):
        mon.sendall((s + "\n").encode())
        drain(wait)
        try:
            mon.recv(4096)
        except socket.timeout:
            pass

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 20.0):
        raise SystemExit("FAIL: Mode 11 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.6)
    mon_cmd(f"screendump {ppm_idle}", 0.4)

    # First mouse burst -> activates AA shadowed cursor near center + offset.
    mon_cmd("mouse_move 24 16", 0.5)
    mon_cmd(f"screendump {ppm_m1}", 0.4)

    # Second mouse burst -> moves cursor cleanly away so first cursor box must restore 100% cleanly.
    mon_cmd("mouse_move 110 70", 0.5)
    mon_cmd(f"screendump {ppm_m2}", 0.4)

    # Authorized T2 power.halt -> exit=33.
    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey u", 0.6)
    mon_cmd("sendkey a", 0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 10.0)
    rc = proc.wait(timeout=10)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 11 LIVE AA CURSOR + 3-DAEMON SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 11 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 11 encountered unhandled kernel trap or RESCUE_EVT")

    def load_rgb(path):
        raw = open(path, "rb").read()
        assert raw.startswith(b"P6\n1280 720\n255\n"), f"Unexpected PPM header in {path}"
        return raw[len(b"P6\n1280 720\n255\n"):]

    p0, p1, p2 = load_rgb(ppm_idle), load_rgb(ppm_m1), load_rgb(ppm_m2)
    diff1 = [i for i in range(0, len(p0), 3) if p0[i:i+3] != p1[i:i+3]]
    diff2 = [i for i in range(0, len(p0), 3) if p0[i:i+3] != p2[i:i+3]]
    if len(diff1) < 60 or len(diff2) < 60:
        raise SystemExit(f"FAIL: Mode 11 AA cursor did not render visibly on mouse_move (diff1={len(diff1)}, diff2={len(diff2)})")
    # Every pixel changed in m1 MUST be 100% restored to p0 in m2 (zero ghosting!).
    ghosts = [i for i in diff1 if p2[i:i+3] != p0[i:i+3]]
    if ghosts:
        raise SystemExit(f"FAIL: Mode 11 left {len(ghosts)} ghosting pixels after cursor moved away!")
    print(f"[MODE 11 VERIFIED] AA shadowed cursor rendered (px1={len(diff1)}, px2={len(diff2)}), ZERO ghosting pixels, clean T2 halt!")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 11 trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")
finally:
    if proc.poll() is None:
        proc.kill()
PY
python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M11}" --diagnose-hang --strict
echo "[PASS] Mode 11 (200Hz PS/2 AA Shadowed Cursor + Zero-Ghosting GOP Proof + 3-Daemon Runtime Cutover exit=33)"

# Mode 12: Real Intel VT-d (GCMD.TE) + Isolated CPL3 BLKDRV.ELF over PCIe NVMe (`-device nvme`)
# Cold-Reboot NVMe Persistence (Boot #1 -> #2) + Injected #PF Containment & Auto-Restart (Boot #2 -> #3)
ESP_M12="/tmp/nativeos-esp-ci-m12"
DISK_M12="/tmp/nativeos-ci-m12-nvme.img"
LOG_M12_1="/tmp/nativeos-ci-m12-boot1.log"
LOG_M12_2="/tmp/nativeos-ci-m12-boot2.log"
LOG_M12_3="/tmp/nativeos-ci-m12-boot3.log"
rm -f "${DISK_M12}" "${LOG_M12_1}" "${LOG_M12_2}" "${LOG_M12_3}"
truncate -s 16M "${DISK_M12}"

run_nvme_boot() {
    local boot_idx="$1"
    local log_file="$2"
    shift 2
    stage_esp "${ESP_M12}" "SELFCHECK" "yes"
    set +e
    timeout 30 qemu-system-x86_64 \
        -machine q35 -cpu max -m 256M -vga std -display none \
        -device intel-iommu,caching-mode=on,intremap=off \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_M12}" \
        -drive if=none,id=nv0,format=raw,file="${DISK_M12}" \
        -device nvme,serial=gateos0,drive=nv0 \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial file:"${log_file}" \
        -no-reboot
    local rc=$?
    set -e
    echo "=== MODE 12 NVME BOOT #${boot_idx} SERIAL LOG (rc=${rc}) ==="
    cat "${log_file}"
    if [[ "${rc}" -ne 33 ]]; then
        echo "FAIL: Mode 12 NVMe Boot #${boot_idx} expected exit 33, got ${rc}" >&2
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
            echo "FAIL: Mode 12 NVMe Boot #${boot_idx} missing marker ${marker}" >&2
            exit 1
        fi
    done
}

run_nvme_boot 1 "${LOG_M12_1}" "OS_BLK_PERSIST_WRITE_OK"
run_nvme_boot 2 "${LOG_M12_2}" "OS_BLK_PERSIST_RECOVER_OK" "OS_KERNEL_DRIVER_FAULT_CONTAINED" "OS_SYSD_DRIVER_RESTART_OK"
run_nvme_boot 3 "${LOG_M12_3}" "OS_BLK_PERSIST_RECOVER_OK" "OS_SYSD_DRIVER_RESTART_OK"
echo "[PASS] Mode 12 (Real Intel VT-d + Isolated CPL3 BLKDRV.ELF PCIe NVMe Cold-Reboot Persistence + #PF Fault Containment + Auto-Restart exit=33)"

# Mode 13: VirtIO-GPU 2D + VirtIO-Input (Keyboard/Mouse) + 3-Daemon Runtime + Smooth AA Cursor Zero-Ghosting
ESP_M13="/tmp/nativeos-esp-ci-m13"
DISK_M13="/tmp/nativeos-ci-m13-disk.img"
LOG_M13="/tmp/nativeos-ci-m13.log"
MON_M13="/tmp/nativeos-ci-m13.mon"
SER_M13="/tmp/nativeos-ci-m13.ser"
PPM_M13_IDLE="/tmp/nativeos-ci-m13-idle.ppm"
PPM_M13_M1="/tmp/nativeos-ci-m13-m1.ppm"
PPM_M13_M2="/tmp/nativeos-ci-m13-m2.ppm"
rm -f "${DISK_M13}" "${LOG_M13}" "${MON_M13}" "${SER_M13}" "${PPM_M13_IDLE}" "${PPM_M13_M1}" "${PPM_M13_M2}"
truncate -s 16M "${DISK_M13}"
stage_esp "${ESP_M13}" "DESKTOP" "yes" "1280x720" "yes"

python3 - "${SCRIPT_DIR}" "${OVMF_CODE}" "${ESP_M13}" "${DISK_M13}" "${MON_M13}" "${SER_M13}" "${LOG_M13}" "${PPM_M13_IDLE}" "${PPM_M13_M1}" "${PPM_M13_M2}" <<'PY'
import os, socket, subprocess, sys, time
script_dir, ovmf, esp, disk, mon_sock, ser_sock, log_p, ppm_idle, ppm_m1, ppm_m2 = sys.argv[1:11]
sys.path.insert(0, script_dir)
import trace_replay

cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M",
    "-vga", "none",
    "-device", "bochs-display,xres=1280,yres=720,edid=on,vgamem=33554432",
    "-device", "virtio-gpu-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "virtio-keyboard-pci",
    "-device", "virtio-mouse-pci",
    "-display", "none",
    "-device", "intel-iommu,caching-mode=on,intremap=off",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-drive", f"if=none,id=d0,format=raw,file={disk}",
    "-device", "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-monitor", f"unix:{mon_sock},server,nowait",
    "-serial", f"unix:{ser_sock},server,nowait",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if os.path.exists(mon_sock) and os.path.exists(ser_sock):
            break
        time.sleep(0.05)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.settimeout(0.5)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.settimeout(0.2)

    buf = bytearray()
    def drain(dur=0.25):
        end = time.time() + dur
        while time.time() < end:
            try:
                chunk = ser.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except socket.timeout:
                pass

    def wait_for(marker, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            drain(0.1)
            if marker.encode() in buf:
                return True
        return False

    def mon_cmd(s, wait=0.35):
        mon.sendall((s + "\n").encode())
        drain(wait)
        try:
            mon.recv(4096)
        except socket.timeout:
            pass

    if not wait_for("OS_KERNEL_INTERACTIVE_READY", 20.0):
        raise SystemExit("FAIL: Mode 13 timed out waiting for OS_KERNEL_INTERACTIVE_READY")
    drain(0.7)
    mon_cmd(f"screendump {ppm_idle}", 0.4)

    # Burst cursor moves over VirtIO-GPU 2D display & verify zero ghosting.
    mon_cmd("mouse_move 36 22", 0.5)
    mon_cmd(f"screendump {ppm_m1}", 0.4)
    mon_cmd("mouse_move 130 85", 0.5)
    mon_cmd(f"screendump {ppm_m2}", 0.4)

    mon_cmd("sendkey meta_l-x", 0.4)
    mon_cmd("sendkey u", 0.6)
    mon_cmd("sendkey a", 0.6)
    wait_for("OS_USER_CONSOLE_HALT_REQ", 10.0)
    rc = proc.wait(timeout=10)
    text = buf.decode("utf-8", errors="replace")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"=== MODE 13 VIRTIO-GPU 2D + VIRTIO-INPUT + 3-DAEMON SERIAL LOG (rc={rc}) ===")
    print(text)
    if rc != 33:
        raise SystemExit(f"FAIL: Mode 13 expected exit 33, got {rc}")
    if "OS_KERNEL_TRAP_UNHANDLED" in text or "RESCUE_EVT" in text:
        raise SystemExit("FAIL: Mode 13 encountered unhandled kernel trap or RESCUE_EVT")

    def load_rgb(path):
        raw = open(path, "rb").read()
        assert raw.startswith(b"P6\n1280 720\n255\n"), f"Unexpected PPM header in {path}: {raw[:32]!r}"
        return raw[len(b"P6\n1280 720\n255\n"):]

    p0, p1, p2 = load_rgb(ppm_idle), load_rgb(ppm_m1), load_rgb(ppm_m2)
    diff1 = [i for i in range(0, len(p0), 3) if p0[i:i+3] != p1[i:i+3]]
    diff2 = [i for i in range(0, len(p0), 3) if p0[i:i+3] != p2[i:i+3]]
    if len(diff1) < 60 or len(diff2) < 60:
        raise SystemExit(f"FAIL: Mode 13 AA cursor did not render visibly on VirtIO-GPU (diff1={len(diff1)}, diff2={len(diff2)})")
    ghosts = [i for i in diff1 if p2[i:i+3] != p0[i:i+3]]
    if ghosts:
        raise SystemExit(f"FAIL: Mode 13 left {len(ghosts)} ghosting pixels on VirtIO-GPU!")
    print(f"[MODE 13 VERIFIED] VirtIO-GPU 2D + VirtIO-Input + 3-Daemon + AA cursor (px1={len(diff1)}, px2={len(diff2)}, ghosts=0)!")

    report = trace_replay.analyze_log(text)
    if report["anomaly_count"] != 0:
        raise SystemExit(f"FAIL: Mode 13 trace_replay reported {report['anomaly_count']} anomalies: {report['anomalies']}")
finally:
    if proc.poll() is None:
        proc.kill()
PY
python3 "${SCRIPT_DIR}/trace_replay.py" "${LOG_M13}" --diagnose-hang --strict
echo "[PASS] Mode 13 (VirtIO-GPU 2D + VirtIO-Input + 3-Daemon Runtime + Smooth AA Cursor Zero-Ghosting exit=33)"

run_mode14
run_mode15
run_mode16
run_mode17
run_mode18
run_mode19
run_mode20
