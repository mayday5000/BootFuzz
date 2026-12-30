#!/usr/bin/env bash
# prepare_qemu_repro.sh
# Prepare a hardened, multi-architecture QEMU reproduction directory.
#
# Fixes over v74:
#   - Strict input validation & safe quoting (eliminates heredoc command injection)
#   - Passes firmware.fd on ALL supported architectures (including i386, aarch64,
#     arm, riscv64/32, mips*, ppc*, sparc)
#   - Uses bus-appropriate storage devices per board (no invalid virtio-blk-device
#     on MIPS malta or SPARC SS-5)
#   - Actually wires `-f fatdir|raw|qcow2` and `--monitor-port PORT`
#   - Captures real serial console output to qemu_serial.log via -chardev logfile

set -euo pipefail

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] <boot_image> <payload>

Prepare a self-contained directory that can boot the given firmware/image
under QEMU with the supplied payload, ready for interactive debugging.

Options:
  -o, --output DIR     Output directory (default: ./qemu_repro)
  -p, --port PORT      GDB stub TCP port 1-65535 (default: 1234)
  -m, --memory SIZE    Guest RAM, e.g. 512M or 1G (default: 512M)
  -a, --arch ARCH      Target architecture (default: x86_64):
                       x86_64, i386, aarch64, arm, riscv64, riscv32,
                       mips, mipsel, mips64, mips64el, ppc, ppc64, sparc
  -f, --format FMT     Payload disk format: fatdir | raw | qcow2 (default: fatdir)
  --monitor-port PORT  QEMU monitor TCP port 1-65535 (default: 4444)
  -h, --help           Show this help

Arguments:
  boot_image           Firmware or boot image (OVMF_CODE.fd, extracted volume, etc.)
  payload              Test binary to stage on the lab volume
EOF
}

OUTPUT="./qemu_repro"
GDB_PORT="1234"
MEMORY="512M"
ARCH="x86_64"
FORMAT="fatdir"
MONITOR_PORT="4444"

require_arg() {
    if [[ "$2" -lt 2 ]]; then
        echo "error: option $1 requires an argument" >&2
        exit 1
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output)       require_arg "$1" $#; OUTPUT="$2"; shift 2 ;;
        -p|--port)         require_arg "$1" $#; GDB_PORT="$2"; shift 2 ;;
        -m|--memory)       require_arg "$1" $#; MEMORY="$2"; shift 2 ;;
        -a|--arch)         require_arg "$1" $#; ARCH="$2"; shift 2 ;;
        -f|--format)       require_arg "$1" $#; FORMAT="$2"; shift 2 ;;
        --monitor-port)    require_arg "$1" $#; MONITOR_PORT="$2"; shift 2 ;;
        -h|--help)         usage; exit 0 ;;
        --)                shift; break ;;
        -*)                echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *)                 break ;;
    esac
done

if [[ $# -lt 2 ]]; then
    usage
    exit 1
fi

# Strict validation to prevent shell injection and misconfiguration.
validate_port() {
    local label="$1" val="$2"
    if [[ ! "$val" =~ ^[0-9]+$ ]] || (( val < 1 || val > 65535 )); then
        echo "error: invalid ${label}: '${val}' (expected integer 1..65535)" >&2
        exit 1
    fi
}

validate_port "GDB port" "$GDB_PORT"
validate_port "monitor port" "$MONITOR_PORT"

if [[ ! "$MEMORY" =~ ^[0-9]+[KMGkmg]?$ ]]; then
    echo "error: invalid memory size '${MEMORY}' (expected e.g. 256M, 512M, 1G)" >&2
    exit 1
fi

case "$ARCH" in
    x86_64|i386|aarch64|arm|riscv64|riscv32|mips|mipsel|mips64|mips64el|ppc|ppc64|sparc) ;;
    *) echo "error: unsupported arch '${ARCH}'" >&2; exit 1 ;;
esac

case "$FORMAT" in
    fatdir|raw|qcow2) ;;
    *) echo "error: unsupported format '${FORMAT}' (expected fatdir, raw, or qcow2)" >&2; exit 1 ;;
esac

BOOT_IMAGE="$1"
PAYLOAD="$2"

if [[ ! -f "$BOOT_IMAGE" ]]; then
    echo "error: boot image not found: $BOOT_IMAGE" >&2
    exit 1
fi
if [[ ! -f "$PAYLOAD" ]]; then
    echo "error: payload not found: $PAYLOAD" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISKS_DIR="${SCRIPT_DIR}/../samples/qemu_disks"
CHECKER="${SCRIPT_DIR}/check_qemu_disks.sh"
PAD_HELPER="${SCRIPT_DIR}/pad_firmware.sh"

if [[ "$FORMAT" != "fatdir" && -f "$CHECKER" ]]; then
    bash "$CHECKER" -f "$FORMAT" "$DISKS_DIR"
fi

mkdir -p "$OUTPUT"
if [[ -f "$PAD_HELPER" ]]; then
    bash "$PAD_HELPER" "$BOOT_IMAGE" "$OUTPUT/firmware.fd"
else
    cp "$BOOT_IMAGE" "$OUTPUT/firmware.fd"
fi
cp "$PAYLOAD" "$OUTPUT/payload.bin"

# Copy writable OVMF_VARS if available for x86_64/i386
HAS_VARS=0
if [[ "$ARCH" == "x86_64" || "$ARCH" == "i386" ]]; then
    if [[ -f "${DISKS_DIR}/ovmf_vars_x64.fd" ]]; then
        cp "${DISKS_DIR}/ovmf_vars_x64.fd" "$OUTPUT/ovmf_vars.fd"
        HAS_VARS=1
    fi
fi

# Stage disk image when raw/qcow2 format was requested
DISK_FILE=""
if [[ "$FORMAT" == "raw" || "$FORMAT" == "qcow2" ]]; then
    EXT="img"
    [[ "$FORMAT" == "qcow2" ]] && EXT="qcow2"
    DISK_ARCH="x64"
    case "$ARCH" in
        aarch64|arm)      DISK_ARCH="aarch64" ;;
        riscv64|riscv32)  DISK_ARCH="riscv64" ;;
        *)                DISK_ARCH="x64" ;;
    esac
    SRC_DISK="${DISKS_DIR}/fat_payload_${DISK_ARCH}.${EXT}"
    if [[ -f "$SRC_DISK" ]]; then
        DISK_FILE="payload_disk.${EXT}"
        cp "$SRC_DISK" "$OUTPUT/${DISK_FILE}"
    else
        echo "[!] Expected disk ${SRC_DISK} not found; falling back to fatdir" >&2
        FORMAT="fatdir"
    fi
fi

# Write validated configuration into launcher using safe single-quoted heredoc + printf %q.
{
    echo "#!/usr/bin/env bash"
    echo "# Auto-generated by BootFuzz prepare_qemu_repro.sh"
    echo "set -euo pipefail"
    printf 'ARCH=%q\n' "$ARCH"
    printf 'MEMORY=%q\n' "$MEMORY"
    printf 'GDB_PORT=%q\n' "$GDB_PORT"
    printf 'MONITOR_PORT=%q\n' "$MONITOR_PORT"
    printf 'FORMAT=%q\n' "$FORMAT"
    printf 'DISK_FILE=%q\n' "$DISK_FILE"
    printf 'HAS_VARS=%q\n' "$HAS_VARS"
    cat <<'LAUNCHER'
cd "$(dirname "$0")"

LOGFILE="qemu_serial.log"
DEBUGLOG="qemu_debug.log"
DUMPFILE="guest_crash.dump"

echo "[*] Starting QEMU ($ARCH, format=$FORMAT)"
echo "[*] GDB stub listening on tcp::${GDB_PORT}"
echo "[*] Monitor listening on 127.0.0.1:${MONITOR_PORT}"
echo "[*] Serial console log -> $LOGFILE (QEMU debug -> $DEBUGLOG)"

DRIVE_SPEC="if=none,id=hd0,file=fat:rw:./,format=raw"
if [[ "$FORMAT" == "raw" && -n "$DISK_FILE" ]]; then
    DRIVE_SPEC="if=none,id=hd0,file=${DISK_FILE},format=raw"
elif [[ "$FORMAT" == "qcow2" && -n "$DISK_FILE" ]]; then
    DRIVE_SPEC="if=none,id=hd0,file=${DISK_FILE},format=qcow2"
fi

QEMU_ARGS=()
case "$ARCH" in
    x86_64)
        QEMU_BIN="qemu-system-x86_64"
        QEMU_ARGS=(-machine q35,smm=on,accel=tcg
                   -drive if=pflash,format=raw,readonly=on,file=firmware.fd)
        if [[ "$HAS_VARS" -eq 1 && -f ovmf_vars.fd ]]; then
            QEMU_ARGS+=(-drive if=pflash,format=raw,file=ovmf_vars.fd)
        fi
        QEMU_ARGS+=(-drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    i386)
        QEMU_BIN="qemu-system-i386"
        QEMU_ARGS=(-machine q35,accel=tcg
                   -drive if=pflash,format=raw,readonly=on,file=firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    aarch64)
        QEMU_BIN="qemu-system-aarch64"
        QEMU_ARGS=(-machine virt,gic-version=3,virtualization=on -cpu cortex-a53
                   -drive if=pflash,format=raw,readonly=on,file=firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-device,drive=hd0)
        ;;
    arm)
        QEMU_BIN="qemu-system-arm"
        QEMU_ARGS=(-machine virt -cpu cortex-a15
                   -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-device,drive=hd0)
        ;;
    riscv64)
        QEMU_BIN="qemu-system-riscv64"
        QEMU_ARGS=(-machine virt -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-device,drive=hd0)
        ;;
    riscv32)
        QEMU_BIN="qemu-system-riscv32"
        QEMU_ARGS=(-machine virt -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-device,drive=hd0)
        ;;
    mips)
        QEMU_BIN="qemu-system-mips"
        QEMU_ARGS=(-machine malta -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    mipsel)
        QEMU_BIN="qemu-system-mipsel"
        QEMU_ARGS=(-machine malta -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    mips64)
        QEMU_BIN="qemu-system-mips64"
        QEMU_ARGS=(-machine malta -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    mips64el)
        QEMU_BIN="qemu-system-mips64el"
        QEMU_ARGS=(-machine malta -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    ppc)
        QEMU_BIN="qemu-system-ppc"
        QEMU_ARGS=(-machine g3beige -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    ppc64)
        QEMU_BIN="qemu-system-ppc64"
        QEMU_ARGS=(-machine pseries -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device virtio-blk-pci,drive=hd0)
        ;;
    sparc)
        QEMU_BIN="qemu-system-sparc"
        # SS-5 uses SCSI (no PCI / virtio-mmio bus).
        QEMU_ARGS=(-machine SS-5 -bios firmware.fd
                   -drive "$DRIVE_SPEC" -device scsi-hd,drive=hd0)
        ;;
    *)
        echo "error: unsupported arch $ARCH" >&2
        exit 1
        ;;
esac

"${QEMU_BIN}" \
    "${QEMU_ARGS[@]}" \
    -m "$MEMORY" \
    -nographic \
    -chardev "stdio,id=ser0,mux=on,logfile=${LOGFILE}" \
    -serial chardev:ser0 \
    -gdb "tcp::${GDB_PORT}" \
    -d guest_errors,unimp \
    -D "$DEBUGLOG" \
    -monitor "telnet:127.0.0.1:${MONITOR_PORT},server,nowait" \
    "$@"

echo "[*] Session ended. Serial log: $LOGFILE"
echo "[*] To capture a guest memory dump while running:"
echo "    echo 'dump-guest-memory $DUMPFILE' | nc 127.0.0.1 ${MONITOR_PORT}"
LAUNCHER
} > "$OUTPUT/run_qemu.sh"

chmod +x "$OUTPUT/run_qemu.sh"

BOOT_BASE="$(basename "$BOOT_IMAGE")"
PAY_BASE="$(basename "$PAYLOAD")"
OUT_BASE="$(basename "$OUTPUT")"

cat > "$OUTPUT/README_REPRO.md" <<EOF
# QEMU Reproduction Environment

Generated by BootFuzz.

- Architecture: \`${ARCH}\`
- Firmware:     \`${BOOT_BASE}\` (padded to 0x1000 alignment as \`firmware.fd\`)
- Payload:      \`${PAY_BASE}\` (staged as \`payload.bin\`)
- Disk format:  \`${FORMAT}\`
- GDB port:     ${GDB_PORT}
- Monitor port: ${MONITOR_PORT}
- Memory:       ${MEMORY}

## Interactive run with GDB and logging

\`\`\`bash
cd ${OUT_BASE}
./run_qemu.sh
\`\`\`

- Serial console output is logged to \`qemu_serial.log\`; QEMU guest debug events go to \`qemu_debug.log\`.
- Attach GDB with: \`gdb -ex "target remote :${GDB_PORT}"\`
- Request a guest memory dump while running:
  \`\`\`bash
  echo 'dump-guest-memory guest_crash.dump' | nc 127.0.0.1 ${MONITOR_PORT}
  \`\`\`
EOF

echo "[+] Reproduction directory created: $OUTPUT"
echo "[+] Launch with: cd $OUTPUT && ./run_qemu.sh"
echo "[+] See $OUTPUT/README_REPRO.md for GDB, logging, and crash-dump instructions"
