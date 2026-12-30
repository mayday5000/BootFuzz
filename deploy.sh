#!/usr/bin/env bash
# deploy.sh
# Idempotent environment setup for BootFuzz on Linux and macOS.
# Installs required packages, multi-arch QEMU, OVMF, FAT tools, Python deps
# (including pytest and brotli), and builds scripts/afl_fv_harness.

set -euo pipefail

echo "=== BootFuzz deploy.sh ==="
export PATH="$HOME/.local/bin:$PATH"

install_python_deps() {
    local pkg mod
    for pair in \
        "capstone:capstone" \
        "keystone:keystone-engine" \
        "yaml:pyyaml" \
        "brotli:brotli" \
        "pytest:pytest"; do
        mod="${pair%%:*}"
        pkg="${pair##*:}"
        if ! python3 -c "import ${mod}" 2>/dev/null; then
            echo "Installing ${pkg}..."
            python3 -m pip install --user "${pkg}"
        fi
    done

    # Optional analysis helpers (best-effort)
    command -v ROPgadget >/dev/null 2>&1 || python3 -m pip install --user ROPgadget || true
    command -v ropper >/dev/null 2>&1 || python3 -m pip install --user ropper || true
    python3 -c "import pwn" 2>/dev/null || python3 -m pip install --user pwntools || true
}

# macOS (Homebrew)
if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "Detected macOS."
    if ! command -v brew >/dev/null 2>&1; then
        echo "[!] Homebrew not found. Install it from https://brew.sh then re-run ./deploy.sh"
        echo "    Manual: python3 -m pip install --user capstone keystone-engine pyyaml brotli pytest"
        exit 1
    fi
    echo "Installing QEMU, mtools, and AFL++ via Homebrew (idempotent)..."
    brew list qemu >/dev/null 2>&1 || brew install qemu
    brew list mtools >/dev/null 2>&1 || brew install mtools || true
    brew list afl++ >/dev/null 2>&1 || brew install afl++ || true
    brew list python@3.12 >/dev/null 2>&1 || brew list python@3.11 >/dev/null 2>&1 || brew install python@3.12 || true

    install_python_deps

    chmod +x scripts/*.sh scripts/*.py 2>/dev/null || true
    if [[ "${BOOTFUZZ_SKIP_HARNESS_BUILD:-0}" != "1" && -x scripts/build_afl_harness.sh ]]; then
        bash scripts/build_afl_harness.sh || true
    fi
    echo ""
    echo "macOS environment ready (Homebrew qemu + pip Python deps)."
    echo "Run tests with: make test"
    exit 0
fi

# Linux package manager detection
if command -v apt-get >/dev/null 2>&1; then
    PKG="apt"
elif command -v dnf >/dev/null 2>&1; then
    PKG="dnf"
elif command -v pacman >/dev/null 2>&1; then
    PKG="pacman"
else
    echo "Unsupported package manager. Install qemu-system, ovmf, python3, and python3-pip manually."
    PKG="none"
fi

need_update=0
for bin in python3 gcc qemu-system-x86_64 qemu-system-aarch64 qemu-system-arm qemu-system-riscv64 qemu-system-riscv32 qemu-img; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        need_update=1
        break
    fi
done

if [[ "$need_update" -eq 1 && "$PKG" != "none" ]]; then
    if ! command -v sudo >/dev/null 2>&1; then
        echo "[!] sudo not available; skipping system package install."
    elif [[ "$PKG" == "apt" ]]; then
        echo "Installing base packages, OVMF, FAT tools, and multi-arch QEMU..."
        sudo apt-get update -qq
        sudo apt-get install -y -qq \
            build-essential python3 python3-pip python3-venv python3-pytest \
            ovmf dosfstools mtools \
            qemu-system-x86 qemu-system-arm qemu-system-misc \
            qemu-efi-aarch64 qemu-efi-riscv64 \
            opensbi u-boot-qemu
    elif [[ "$PKG" == "dnf" ]]; then
        echo "Installing base packages, OVMF, and multi-arch QEMU..."
        sudo dnf install -y \
            gcc gcc-c++ python3 python3-pip python3-pytest \
            dosfstools mtools \
            qemu-system-x86 qemu-system-aarch64 qemu-system-arm \
            qemu-system-riscv edk2-aarch64 edk2-ovmf
    elif [[ "$PKG" == "pacman" ]]; then
        echo "Installing base packages, OVMF, and multi-arch QEMU..."
        sudo pacman -Sy --noconfirm \
            base-devel python python-pip python-pytest \
            dosfstools mtools \
            qemu-system-x86 qemu-system-arm qemu-system-riscv \
            edk2-armvirt edk2-ovmf
    fi
fi

install_python_deps

# AFL++ (optional best-effort)
if ! command -v afl-fuzz >/dev/null 2>&1; then
    echo "Installing AFL++..."
    if ! command -v sudo >/dev/null 2>&1; then
        echo "  [--] sudo not available; install afl++ manually"
    elif [[ "$PKG" == "apt" ]]; then
        sudo apt-get install -y -qq afl++ || sudo apt-get install -y -qq afl || true
    elif [[ "$PKG" == "dnf" ]]; then
        sudo dnf install -y afl++ || sudo dnf install -y afl || true
    elif [[ "$PKG" == "pacman" ]]; then
        sudo pacman -S --noconfirm afl++ || true
    else
        echo "  [--] afl-fuzz not found; install AFL++ manually for your distribution"
    fi
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo "[*] cargo not found; libAFL requires Rust. Install rustup if you need libAFL."
else
    echo "[ok] cargo present; libAFL can be added to a harness with: cargo add libafl"
fi

chmod +x scripts/*.sh scripts/*.py 2>/dev/null || true

if [[ -x scripts/build_afl_harness.sh ]]; then
    bash scripts/build_afl_harness.sh
fi

echo ""
echo "Environment ready."
echo "QEMU binaries present:"
for bin in qemu-system-x86_64 qemu-system-aarch64 qemu-system-arm qemu-system-riscv64 qemu-system-riscv32 qemu-img; do
    if command -v "$bin" >/dev/null 2>&1; then
        echo "  [ok] $bin"
    else
        echo "  [--] $bin (not found; install manually if needed)"
    fi
done
echo ""
echo "Run tests with: make test"
echo "Analyze a sample: python3 scripts/analyze_crash.py --arch aarch64 samples/good_ovmf_like.bin"
