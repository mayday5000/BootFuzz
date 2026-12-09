# deploy.ps1
# Idempotent environment setup for BootFuzz on Windows.
# Requires Python 3. Optionally installs QEMU via winget or chocolatey if available.

Write-Host "=== BootFuzz deploy.ps1 ==="

# Ensure Python is available
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Python not found. Please install Python 3 from python.org and re-run."
    exit 1
}

# Install Keystone if missing
python -c "import keystone" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Keystone..."
    python -m pip install --user keystone-engine
}

# Install Capstone if missing
python -c "import capstone" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Capstone..."
    python -m pip install --user capstone
}

# Install PyYAML if missing
python -c "import yaml" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing PyYAML..."
    python -m pip install --user pyyaml
}

# ROP tools (idempotent)
if (-not (Get-Command ROPgadget -ErrorAction SilentlyContinue)) {
    Write-Host "Installing ROPgadget..."
    python -m pip install --user ROPgadget
}
if (-not (Get-Command ropper -ErrorAction SilentlyContinue)) {
    Write-Host "Installing ropper..."
    python -m pip install --user ropper
}
python -c "import pwn" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing pwntools..."
    python -m pip install --user pwntools
}
python -c "import Exrop" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing exrop (optional)..."
    python -m pip install --user git+https://github.com/d4em0n/exrop.git
}

# AFL++ / libAFL (Windows: check; install via choco/winget or cargo when available)
if (-not (Get-Command afl-fuzz -ErrorAction SilentlyContinue)) {
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "Installing AFL++ via chocolatey..."
        choco install afl-fuzz -y 2>$null
    } else {
        Write-Host "[--] afl-fuzz not found. On Windows install AFL++ manually or use WSL."
    }
}
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    Write-Host "[ok] cargo present; libAFL can be added to a harness with: cargo add libafl"
} else {
    Write-Host "[*] cargo not found; install Rust (rustup) if you need libAFL."
}

# Optional: QEMU via winget (idempotent check)
$qemuBins = @("qemu-system-x86_64", "qemu-system-aarch64", "qemu-system-riscv64")
$missing = $false
foreach ($b in $qemuBins) {
    if (-not (Get-Command $b -ErrorAction SilentlyContinue)) {
        $missing = $true
        break
    }
}

if ($missing) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Installing QEMU via winget (if not already present)..."
        winget install --id SoftwareFreedomConservancy.QEMU -e --accept-source-agreements --accept-package-agreements 2>$null
    } elseif (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "Installing QEMU via chocolatey..."
        choco install qemu -y 2>$null
    } else {
        Write-Host "QEMU not found. Install QEMU for Windows from https://www.qemu.org/download/ and ensure the system emulators are on PATH."
    }
}

Write-Host ""
Write-Host "Environment ready."
Write-Host "Analyze a sample: python scripts/analyze_crash.py --arch aarch64 samples/good_ovmf_like.bin"
