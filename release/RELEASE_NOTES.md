# BootFuzz v77 (`0.77.0`) Release Notes

**Release Date:** 2026-12-29
**Status:** Production-ready release (empirically verified on Linux/WSL Ubuntu and Windows x86-64)

## Bundled Release Artifacts (`release/`)

Prebuilt binaries are separated by target platform under `release/bin/`, alongside assembled payload fixtures and a verified SHA-256 manifest:

| Artifact | Platform | Description |
|---|---|---|
| `bin/linux-x86_64/afl_fv_harness` | Linux x86-64 | Hardened PIE UEFI FV/FFS parser & AFL++ harness compiled from `scripts/afl_fv_harness.c` |
| `bin/windows-x86_64/afl_fv_harness.exe` | Windows x86-64 | Native Windows MSVC PE binary compiled from `scripts/afl_fv_harness.c` (`/W4 /WX /O2 /GS /sdl`, `/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA`) |
| `payloads_bin/*.bin` | Multi-arch | Pre-assembled fixtures for all 8 structured `.S` files under `payloads/asm/` (`x86_64`, `i386`, `aarch64`, `mips`, `riscv64`) |
| `RELEASE_NOTES.md` | All | Changelog and verification instructions |
| `SHA256SUMS.txt` | All | SHA-256 digest manifest covering all release artifacts |

## What's New in v77

### Cross-Platform Native Binaries & Release Layout
- **Platform-Separated `release/bin/` Layout:** Ships native binaries under `release/bin/linux-x86_64/afl_fv_harness` and `release/bin/windows-x86_64/afl_fv_harness.exe`, removes nested `.tar.gz`/`.zip` archives from `release/`, and updates `SHA256SUMS.txt`.
- **Windows MSVC Support (`scripts/afl_fv_harness.c` + `scripts/build_windows_harness.ps1`):** Added portable regular-file sizing (`_stat64` / `stat`) and `fopen_s` under MSVC without custom preprocessor macros, plus `scripts/build_windows_harness.ps1` and a `windows-harness` CI job.

### Full-Codebase Hardening & Bug Fixes
- **FAT16 Cluster Scaling (`bootfuzz/fat_image.py`):** Dynamically selects `sectors_per_cluster` and iterates `sectors_per_fat` so cluster counts satisfy the FAT16 specification (`4085..65524`) across the full `4..2048` MiB range.
- **UEFI Scanner & Extractor (`scripts/ffs_fv_scanner.py`):** Recurses into `nested_volumes` when extracting PE/TE executables, validates `--extract` tokens strictly, narrows Brotli exception handling, and prevents empty unverified `_FVH` false positives from skipping subsequent real volumes.
- **Gadget Discovery (`scripts/generate_rop.py`, `scripts/build_rop_payload.py`):** Fixed x86 gadget start-address alignment when windows exceed 3 instructions, enforced `--arch` choices, added explicit UTF-8 file encoding, and eliminated non-ASCII console print failures on Windows codepages.
- **Input & Safety Guards (`bootfuzz/byte_reader.py`, `bootfuzz/asm_loader.py`, `scripts/rule_scanner.py`, `scripts/analyze_crash.py`, `scripts/generate_exploit.py`, `scripts/simple_fuzzer.py`):**
  - `ByteReader.open_file()` rejects non-regular files (directories) cleanly and normalizes `memoryview` buffers with `.cast("B")`.
  - `build_bmp()` validates `width`, `height`, and `bpp`.
  - `rule_scanner.py` cleanly rejects malformed odd-length hex/wildcard rules instead of shifting nibbles.
  - `analyze_crash.py` warns and flags `offset_out_of_range` when `--offset >= input_size`.
  - `generate_exploit.py` fails fast when `--module` points to a missing file and narrows subprocess exception handling.
  - `simple_fuzzer.py` scans binaries in bounded 64 KiB streaming chunks (O(1) RAM) when checking AFL++ instrumentation markers.

### Documentation & Testing
- **Restructured `README.md`:** Added Scope Note, **Core Capabilities**, **Tooling & Script Mapping** table, structured subsections for `ffs_fv_scanner.py` and QEMU disk scripts, moved **Target Architectures** before **Directory Layout**, and placed concise **Releases** before **License**.
- **Expanded Test Suite (`tests/test_v77_regressions.py` + `tests/test_release.py`):** Added regression coverage for FAT16 scaling, `GUID_CRC32`, `GUID_LZMA_F86`, nested FV extraction, authenticated NVRAM parsing, PKfail detection inside compressed FVs, rule wildcards, `build_bmp`/`ByteReader` edge cases, and native execution of both Linux and Windows binaries.

## Verify & Rebuild

```bash
# Verify SHA-256 digests of all release artifacts
(cd release && sha256sum -c SHA256SUMS.txt)

# Rebuild Linux binary, payloads, and manifest
make release
```

```powershell
# Rebuild Windows x86-64 binary with MSVC
.\scripts\build_windows_harness.ps1
```
