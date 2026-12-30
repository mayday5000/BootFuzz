# deploy.ps1
# Idempotent environment setup for BootFuzz on Windows.
# Requires Python 3.8+. Installs Python dependencies (Capstone, Keystone,
# PyYAML, Brotli, pytest, optional ROP helpers) and optionally QEMU via
# winget or chocolatey if available.

$ErrorActionPreference = "Continue"
Write-Host "=== BootFuzz deploy.ps1 ==="

# Prefer `py -3` over bare `python` to avoid the Windows Store stub.
$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 --version 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $PyCmd = @("py", "-3") }
}
if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python --version 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $PyCmd = @("python") }
}
if (-not $PyCmd) {
    Write-Host "Python 3 not found. Install Python 3.8+ from https://www.python.org/ and re-run."
    exit 1
}

function Invoke-Py {
    param([string[]]$PyArgs)
    if ($PyCmd.Count -eq 2) {
        & $PyCmd[0] $PyCmd[1] @PyArgs
    } else {
        & $PyCmd[0] @PyArgs
    }
}

$RequiredPkgs = @(
    @("capstone", "capstone"),
    @("keystone", "keystone-engine"),
    @("yaml", "pyyaml"),
    @("brotli", "brotli"),
    @("pytest", "pytest")
)

foreach ($pair in $RequiredPkgs) {
    $mod = $pair[0]
    $pkg = $pair[1]
    Invoke-Py @("-c", "import $mod") 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Installing $pkg..."
        Invoke-Py @("-m", "pip", "install", "--user", $pkg)
    }
}

# Optional helpers (best-effort)
if (-not (Get-Command ROPgadget -ErrorAction SilentlyContinue)) {
    Write-Host "Installing ROPgadget (optional)..."
    Invoke-Py @("-m", "pip", "install", "--user", "ROPgadget")
}
if (-not (Get-Command ropper -ErrorAction SilentlyContinue)) {
    Write-Host "Installing ropper (optional)..."
    Invoke-Py @("-m", "pip", "install", "--user", "ropper")
}

# Optional: QEMU via winget or chocolatey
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
        Write-Host "Installing QEMU via winget..."
        winget install --id SoftwareFreedomConservancy.QEMU -e --accept-source-agreements --accept-package-agreements 2>$null
    } elseif (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "Installing QEMU via chocolatey..."
        choco install qemu -y 2>$null
    } else {
        Write-Host "QEMU not found. Install QEMU for Windows from https://www.qemu.org/download/ and add it to PATH."
    }
}

Write-Host ""
Write-Host "Environment ready."
Write-Host "Run tests with: $($PyCmd -join ' ') -m pytest tests/ -q"
