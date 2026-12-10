#!/usr/bin/env bash
# deploy.sh
# Idempotent environment setup for BootFuzz on Linux and macOS.
# Installs required packages, multi-arch QEMU system emulators, and Python dependencies if missing.

set -euo pipefail

echo "=== BootFuzz deploy.sh ==="
export PATH="$HOME/.local/bin:$PATH"

# macOS (Homebrew). Linux package managers are handled below.
if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "Detected macOS."
    if ! command -v brew >/dev/null 2>&1; then
        echo "[!] Homebrew not found. Install it from https://brew.sh then re-run ./deploy.sh"
        echo "    Manual: python3 -m pip install --user capstone keystone-engine pyyaml"
        exit 1
    fi
    echo "Installing QEMU and build tools via Homebrew (idempotent)..."
    brew list qemu >/dev/null 2>&1 || brew install qemu
    brew list python@3.12 >/dev/null 2>&1 || brew list python@3.11 >/dev/null 2>&1 || brew install python@3.12 || true
    # Capstone / Keystone / PyYAML
    python3 -c "import capstone" 2>/dev/null || python3 -m pip install --user capstone
    python3 -c "import keystone" 2>/dev/null || python3 -m pip install --user keystone-engine
    python3 -c "import yaml" 2>/dev/null || python3 -m pip install --user pyyaml
    python3 -c "import pwn" 2>/dev/null || python3 -m pip install --user pwntools || true
    command -v ROPgadget >/dev/null 2>&1 || python3 -m pip install --user ROPgadget || true
    command -v ropper >/dev/null 2>&1 || python3 -m pip install --user ropper || true
    chmod +x scripts/*.sh scripts/*.py 2>/dev/null || true
    echo ""
    echo "macOS environment ready (Homebrew qemu + pip Python deps)."
    echo "Run tests with: make test"
    exit 0
fi

# Detect package manager
if command -v apt-get >/dev/null 2>&1; then
    PKG="apt"
elif command -v dnf >/dev/null 2>&1; then
    PKG="dnf"
elif command -v pacman >/dev/null 2>&1; then
    PKG="pacman"
else
    echo "Unsupported package manager. Install qemu-system, python3, and python3-pip manually."
    PKG="none"
fi

need_update=0

# Core tools
if ! command -v python3 >/dev/null 2>&1 || ! command -v g++ >/dev/null 2>&1; then
    need_update=1
fi

# Multi-arch QEMU binaries
for bin in qemu-system-x86_64 qemu-system-aarch64 qemu-system-arm qemu-system-riscv64 qemu-system-riscv32; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        need_update=1
        break
    fi
done

if [[ "$need_update" -eq 1 && "$PKG" != "none" ]]; then
    if ! command -v sudo >/dev/null 2>&1; then
        echo "[!] sudo not available; skipping system package install. Install QEMU and build tools manually if needed."
    elif [[ "$PKG" == "apt" ]]; then
        echo "Installing base packages and multi-arch QEMU..."
        sudo apt-get update -qq
        sudo apt-get install -y -qq \
            build-essential python3 python3-pip python3-venv \
            qemu-system-x86 qemu-system-arm qemu-system-misc \
            qemu-efi-aarch64 qemu-efi-riscv64 \
            opensbi u-boot-qemu \
            || true
    elif [[ "$PKG" == "dnf" ]]; then
        echo "Installing base packages and multi-arch QEMU..."
        sudo dnf install -y \
            gcc-c++ python3 python3-pip \
            qemu-system-x86 qemu-system-aarch64 qemu-system-arm \
            qemu-system-riscv \
            edk2-aarch64 edk2-ovmf \
            || true
    elif [[ "$PKG" == "pacman" ]]; then
        echo "Installing base packages and multi-arch QEMU..."
        sudo pacman -Sy --noconfirm \
            base-devel python python-pip \
            qemu-system-x86 qemu-system-arm qemu-system-riscv \
            edk2-armvirt edk2-ovmf \
            || true
    fi
fi

# Capstone and PyYAML via pip (idempotent)
if ! python3 -c "import capstone" 2>/dev/null; then
    echo "Installing Capstone..."
    python3 -m pip install --user capstone
fi
if ! python3 -c "import keystone" 2>/dev/null; then
    echo "Installing Keystone..."
    python3 -m pip install --user keystone-engine
fi
if ! python3 -c "import yaml" 2>/dev/null; then
    echo "Installing PyYAML..."
    python3 -m pip install --user pyyaml
fi

# ROP tools (idempotent)
if ! command -v ROPgadget >/dev/null 2>&1; then
    echo "Installing ROPgadget..."
    python3 -m pip install --user ROPgadget || true
fi
if ! command -v ropper >/dev/null 2>&1; then
    echo "Installing ropper..."
    python3 -m pip install --user ropper || true
fi
if ! python3 -c "import pwn" 2>/dev/null; then
    echo "Installing pwntools..."
    python3 -m pip install --user pwntools || true
fi
# exrop is optional (symbolic, x86-64); install only if not present
if ! python3 -c "import Exrop" 2>/dev/null; then
    echo "Installing exrop (optional symbolic ROP)..."
    python3 -m pip install --user git+https://github.com/d4em0n/exrop.git || true
fi

# AFL++ (idempotent)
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

# libAFL is a Rust library crate (not a binary). Ensure cargo is present and
# the crate can be resolved; do not cargo-install it.
if ! command -v cargo >/dev/null 2>&1; then
    echo "[*] cargo not found; libAFL requires Rust. Install rustup if you need libAFL."
else
    echo "[ok] cargo present; libAFL can be added to a harness with: cargo add libafl"
fi

# Make scripts executable
chmod +x scripts/*.sh 2>/dev/null || true
chmod +x scripts/*.py 2>/dev/null || true

if [[ "$(uname -s)" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
    brew list afl++ >/dev/null 2>&1 || brew install afl++ || true
fi
if [[ -x scripts/build_afl_harness.sh ]]; then
    bash scripts/build_afl_harness.sh || true
fi
echo ""
echo "Environment ready."
echo "QEMU binaries present:"
for bin in qemu-system-x86_64 qemu-system-aarch64 qemu-system-arm qemu-system-riscv64 qemu-system-riscv32; do
    if command -v "$bin" >/dev/null 2>&1; then
        echo "  [ok] $bin"
    else
        echo "  [--] $bin (not found; install manually if needed)"
    fi
done
echo ""
echo "ROP / AFL tools:"
for t in ROPgadget ropper afl-fuzz; do
    if command -v "$t" >/dev/null 2>&1; then
        echo "  [ok] $t"
    else
        echo "  [--] $t"
    fi
done
python3 -c "import pwn" 2>/dev/null && echo "  [ok] pwntools" || echo "  [--] pwntools"
python3 -c "import Exrop" 2>/dev/null && echo "  [ok] exrop" || echo "  [--] exrop"
command -v cargo >/dev/null 2>&1 && echo "  [ok] cargo (libAFL available as crate)" || echo "  [--] cargo / libAFL"
echo ""
echo "Run tests with: make test"
echo "Analyze a sample: python3 scripts/analyze_crash.py --arch aarch64 samples/good_ovmf_like.bin"
