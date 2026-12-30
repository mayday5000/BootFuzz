# build_windows_harness.ps1
# Build a hardened native Windows x86-64 PE binary from scripts/afl_fv_harness.c
# into release/bin/windows-x86_64/afl_fv_harness.exe using MSVC (Visual Studio)
# with strict warnings (/W4 /WX /GS /sdl) or a MinGW-w64 fallback.

[CmdletBinding()]
param(
    [string]$Output = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$SrcPath = Join-Path $RepoRoot "scripts\afl_fv_harness.c"

if (-not (Test-Path -LiteralPath $SrcPath -PathType Leaf)) {
    throw "Source file not found: $SrcPath"
}

if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = Join-Path $RepoRoot "release\bin\windows-x86_64\afl_fv_harness.exe"
}
$OutDir = Split-Path -Parent $Output
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

function Find-VcVars64 {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($installPath) {
            $cand = Join-Path $installPath "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path -LiteralPath $cand -PathType Leaf) {
                return $cand
            }
        }
    }
    $fallbackRoots = @(
        "C:\Program Files\Microsoft Visual Studio\2022",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022",
        "C:\Program Files (x86)\Microsoft Visual Studio\2019"
    )
    foreach ($root in $fallbackRoots) {
        foreach ($edition in @("Enterprise", "Professional", "Community", "BuildTools")) {
            $cand = Join-Path $root "$edition\VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path -LiteralPath $cand -PathType Leaf) {
                return $cand
            }
        }
    }
    return $null
}

$vcVars = Find-VcVars64
$objPath = Join-Path $env:TEMP ("afl_fv_harness_" + [guid]::NewGuid().ToString("N") + ".obj")

try {
    if ($vcVars) {
        Write-Host "[+] Building Windows x86-64 harness with MSVC ($vcVars)"
        $cmdLine = "`"$vcVars`" >nul && cl.exe /nologo /W4 /WX /O2 /GS /sdl /Fo`"$objPath`" /Fe`"$Output`" `"$SrcPath`" /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA"
        & cmd.exe /d /s /c $cmdLine
        if ($LASTEXITCODE -ne 0) {
            throw "MSVC cl.exe failed with exit code $LASTEXITCODE"
        }
    } elseif (Get-Command x86_64-w64-mingw32-gcc -ErrorAction SilentlyContinue) {
        Write-Host "[+] Building Windows x86-64 harness with x86_64-w64-mingw32-gcc"
        & x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion `
            -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef `
            -fstack-protector-strong -o $Output $SrcPath
        if ($LASTEXITCODE -ne 0) {
            throw "MinGW gcc failed with exit code $LASTEXITCODE"
        }
    } else {
        throw "No Windows C compiler found (install Visual Studio C++ Build Tools or MinGW-w64)."
    }
} finally {
    if (Test-Path -LiteralPath $objPath) {
        Remove-Item -LiteralPath $objPath -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Path -LiteralPath $Output -PathType Leaf)) {
    throw "Expected output binary was not created: $Output"
}

Write-Host "[+] Built $Output ($((Get-Item -LiteralPath $Output).Length) bytes)"

# Smoke-test built binary on real samples and error paths
$goodSample = Join-Path $RepoRoot "samples\good_ovmf_like.bin"
if (Test-Path -LiteralPath $goodSample -PathType Leaf) {
    & $Output $goodSample
    if ($LASTEXITCODE -ne 0) {
        throw "Smoke test failed on $goodSample (exit $LASTEXITCODE)"
    }
    Write-Host "[+] Smoke test passed: samples\good_ovmf_like.bin"
}

$lenovoSample = Join-Path $RepoRoot "samples\lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
if (Test-Path -LiteralPath $lenovoSample -PathType Leaf) {
    & $Output $lenovoSample
    if ($LASTEXITCODE -ne 0) {
        throw "Smoke test failed on $lenovoSample (exit $LASTEXITCODE)"
    }
    Write-Host "[+] Smoke test passed: samples\lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
}

# Verify non-regular file (directory) is cleanly rejected with exit code 2
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $null = & $Output (Join-Path $RepoRoot "samples") 2>&1
    $dirRc = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
if ($dirRc -eq 0) {
    throw "Expected non-zero exit code when passing a directory to afl_fv_harness.exe"
}
Write-Host "[+] Directory rejection check passed (exit $dirRc)"

# GitHub Actions propagates the last native exit code from the expected rejection test.
exit 0
