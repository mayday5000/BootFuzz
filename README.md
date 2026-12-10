<p align="center">
  <img src="assets/boot_fuzz_logo.jpg" alt="BootFuzz" width="180">
</p>

# BootFuzz

Boot Image Analysis, Fuzzing, and Exploitation Lab for Offensive Security Researchers

BootFuzz is a practical toolkit for Offensive Security Researchers. It takes a UEFI Platform/Firmware image, bootloader, router firmware, or extracted module and supports volume walking, module extraction, reconnaissance, mutation, crash analysis, optional ROP-buffer construction, and QEMU lab delivery. It does not automatically find vulnerabilities or emit ready-to-run exploits.

Technologies used:

- **Capstone** for multi-architecture disassembly of faulting regions
- **Keystone** for assembling textual stubs into binary payloads
- **Ghidra** (headless or manual) for loading boot images and modules with the correct processor config
- **QEMU** system emulation (x86_64, AArch64, ARM, RISC-V, MIPS, PowerPC, SPARC) for interactive labs with GDB, logging, and memory dumps
- **AFL++** — `./deploy.sh` installs AFL++ and builds `scripts/afl_fv_harness` with `afl-clang-fast` when that compiler is present. `--afl` then uses compiler instrumentation, else QEMU mode (`-Q`), else dumb mode
- **ROP tools** — ROPgadget, ropper, pwntools, and optional exrop for gadget search and chain generation
- **FwHunt-style YAML rules** for matching LogoFAIL, PKfail, FIT, SMM, DXE, and related patterns
- **PI Firmware Volume / FFS walker** (`scripts/ffs_fv_scanner.py`) for listing, checksums, nested decompress, and module extraction
- **SPI / image helpers** (`scripts/uefi_image.py`) for Intel Flash Descriptor regions, PE32/TE headers, UI names, and VSS/NVAR Secure Boot variables
- **UEFIExtract / Binwalk hand-off** — optional external tools for decompressed PE32 extraction and mixed-blob carving

## Purpose

Boot-stage code runs with high privileges and before most host defenses exist. Successful exploitation at this layer can yield persistence that survives OS reinstalls, Secure Boot bypasses, or early code execution. BootFuzz is built to help a researcher:

- Quickly inspect an unknown boot image or router firmware extracted from a device.
- Walk Firmware Volumes, check FV/FFS checksums, decompress nested sections, and extract module bodies (including PE32/TE) into a directory for the other tools.
- Map an Intel SPI flash descriptor and pull Secure Boot variables (`PK`, `KEK`, `db`, `dbx`) out of a VSS or NVAR store.
- Match the image (or an extracted module directory) against known vulnerability patterns (LogoFAIL, PKfail, FIT, SMM, option ROM, signature lists).
- Generate mutated inputs or CVE-class seeds that stress parsers.
- Disassemble faulting regions (Capstone) or load the image in Ghidra for deeper reversing.
- Build ROP chains and Secure Boot variable material when a control-flow hijack is available.
- Boot the target under QEMU with an interactive console, GDB, full logging, and guest-memory dumps.


## Target Architectures

BootFuzz is multi-architecture. The same analysis, assembly, fuzzing, and QEMU lab path works for:

| Architecture | Typical use | QEMU machine | Notes |
|--------------|-------------|--------------|-------|
| `x86_64` | UEFI / OVMF, classic x86 boot images | `q35` + pflash | Default. Capstone + Keystone + Ghidra processor `x86`. |
| `i386` | Legacy option ROMs, 32-bit bootloaders | `pc` / `q35` | 32-bit x86 mode. |
| `aarch64` | ARM64 virtualization, guest isolation, and ARM64 UEFI | `virt` (virtualization on, cortex-a53) | Suitable for ARM64 virtualization research, guest isolation testing, and early-boot analysis on virt machines. |
| `arm` | 32-bit ARM virt, older embedded bootloaders | `virt` (cortex-a15) | Thumb mode also selectable. |
| `riscv64` | RISC-V virt machines with OpenSBI + U-Boot / EDK II | `virt` + OpenSBI Platform/Firmware | Keystone and Capstone both support RV64. |
| `riscv32` | 32-bit RISC-V targets | `virt` + OpenSBI | Smaller address space. |
| `mips` | Classic big-endian MIPS routers (OpenWrt, many consumer APs) | `malta` | Capstone + Keystone + Ghidra MIPS. |
| `mipsel` | Little-endian MIPS (some embedded and IoT) | `malta` | Same tools, little-endian mode. |
| `mips64` / `mips64el` | 64-bit MIPS (higher-end routers, some servers) | `malta` | 64-bit variants. |
| `ppc` | PowerPC 32-bit (older Cisco, embedded, some network gear) | `g3beige` | Big-endian. |
| `ppc64` | PowerPC 64-bit | `pseries` | Big-endian. |
| `sparc` | SPARC (some embedded and older systems) | `SS-5` | Big-endian. |
| `sh4` | SuperH (some older routers and embedded devices) | — (analysis only) | Capstone disassembly; Keystone assembly not available for SH. |

Architecture is either supplied explicitly (`--arch` / `-a`) or auto-detected from ELF/PE magic and common instruction patterns. The analyzer can emit a local Ghidra processor config for the chosen architecture.

## Features

- **Capstone disassembly** – windowed disassembly around a fault offset for x86_64, i386, aarch64, arm, thumb, riscv64, riscv32, mips, mipsel, mips64, mips64el, ppc, ppc64, sparc, and sh4. Markdown + JSON reports.
- **Keystone assembly** – `scripts/assemble_payload.py` turns textual assembly into a binary payload for any supported architecture. Used when you need a hand-written stub or shellcode-style input.
- **AFL++** – `scripts/simple_fuzzer.py --afl` runs AFL++ for `--afl-seconds`. Mode order: instrumented C harness (`afl-clang-fast`), QEMU mode, dumb mode. `./deploy.sh` installs AFL++ and builds the harness. libAFL has no standard CLI.
- **QEMU image emulation** – `scripts/prepare_qemu_repro.sh` builds an interactive lab (GDB stub, serial logging, memory dump) for the selected architecture. aarch64 virt and riscv64 virt support virtualization and early-boot analysis; mips malta and ppc cover common router and IoT boards.
- **Ghidra target reversing / analysis** – `scripts/ghidra_loader.py` is aimed at boot images and extracted modules (the code that parses untrusted input). It auto-detects or accepts an architecture, writes a processor config, and can invoke Ghidra headless when `GHIDRA_HOME` is set. Payload analysis is supported but secondary.
- **YAML rule scanner** – FwHunt-style matching for LogoFAIL, PKfail, FIT, SMM callout, DXE protocol, option ROM, and signature-list patterns.
- **Platform Key / PKfail key management and verification** – the `keys/` directory contains the CERT/CC distributed AMI test Platform Key certificates (`AmiTestPk00.p7`–`AmiTestPk03.p7` and related content). `scripts/verify_pkfail.py` performs local string matching for the well-known “DO NOT TRUST” / “AMI Test PK” indicators inside a firmware image or extracted PK variable, and can optionally attempt a best-effort upload to Binarly’s pk.fail service (not an official client; may fail if the service changes). This supports detection and research of CVE-2024-8105 / VU#455367 style default-key issues before or during deeper analysis.
- **UEFI key / variable material** – `scripts/uefi_key_tool.py` prepares lab blobs for PK, KEK, db, and dbx (wrap an existing cert, emit a placeholder, or copy the built-in AMI test Platform Key). Output is a minimal `EFI_SIGNATURE_LIST` or a raw copy — not a valid UEFI authenticated variable. The interactive ROP builder calls it automatically.
- **ROP payload builder** – `scripts/build_rop_payload.py` scans the image for gadget candidates and function-name strings (`SetVariable`, `AllocatePool`, …), then emits a best-effort placeholder buffer for goals such as `setvariable`, `call`, `write_mem`, or `shellcode`. String offsets are not real function pointers.
- **Exploit helper generator** – PXE injector plus non-PXE branches (LogoFAIL image, FIT, SMM/DXE, bootloader, generic) and ROP chain generation (`--type rop` stages a helper; `scripts/generate_rop.py` searches gadgets via Capstone and optional ROPgadget/ropper, then writes a chain stub).
- **CVE-tailored payload generator** – reproducible lab inputs when a real fuzzer crash is not yet available.
- **Flash / ROM splicing** – `scripts/craft_attack_flash.py` writes a payload into a template at a chosen offset.
- **Module extraction** – `ffs_fv_scanner.py --interactive` lists FFS files by number and writes bodies into `<image>_modules`, including a recovered PE32/TE section. `uefi_extract.py` hands the image to UEFIExtract when it is installed. `binwalk_handoff.py` is the first pass for mixed blobs.
- **Section decompression** – LZMA, EFI/Tiano, and Brotli GUID-defined sections are decoded when the codec is available.
- **Firmware Volume walk** – `scripts/ffs_fv_scanner.py` parses PI FV headers, checks the FV and FFS checksums, walks FFS files and sections, decompresses LZMA/Tiano/EFI/Brotli, and walks the plain bytes again.
- **SPI and NVRAM** – `--ifd` lists Intel Flash Descriptor regions. `--nvram` finds VSS/NVAR stores and flags Secure Boot variables. `--guids` adds names from a CSV.
- **GDB symbol helper** – `scripts/gdb_load_symbol.py` prints an `add-symbol-file` line for the QEMU lab.
- **Idempotent deploy scripts** – install multi-arch QEMU, Capstone, Keystone, and related Platform/Firmware only if missing.

## Environment & Dependency Installation

### Linux

```bash
./deploy.sh
```

The script is idempotent. It installs `build-essential`, Python 3, and the Capstone Python package if they are missing.

### Windows

```powershell
.\deploy.ps1
```

Requires Python 3 already present. Capstone is installed via `pip` if absent. QEMU and ROP tools are not installed by this script — install QEMU separately on Windows.

### macOS

```bash
./deploy.sh
```

Requires [Homebrew](https://brew.sh). The script installs QEMU via `brew` and Capstone, Keystone, and PyYAML via `pip` if they are missing. Idempotent.

### Manual

```bash
python3 -m pip install --user capstone keystone-engine brotli pyyaml
```

## Building and Running Tests

```bash
make test
```


## How a Researcher Tests or Exploits a Boot Image

1. **Obtain the image**  
   Dump SPI flash, extract a BIOS capsule, or build a pre-fix commit of EDK II / U-Boot / GRUB.

2. **Reconnaissance**  
   Run the rule scanner and, for UEFI images, `verify_pkfail.py`.  
   Optionally load the image in Ghidra or run an exploratory Capstone pass.

3. **Mutation**  
   Generate mutants with `simple_fuzzer.py` or feed the image to an external fuzzer.

4. **Analysis**  
   When a crash or interesting offset appears, re-run the Capstone analyzer on that location.

5. **Delivery**  
   Turn the input into a helper with `generate_exploit.py` and boot it under QEMU with `prepare_qemu_repro.sh`.  
   Attach GDB and, if needed, dump guest memory.

6. **Optional ROP / Secure Boot material**  
   If you have a control-flow hijack, use `build_rop_payload.py` (interactive SetVariable / call / SMM) and `uefi_key_tool.py` to prepare PK/KEK/db material.

7. **Iteration**  
   Refine the payload, adjust mutations, or add YAML rules from what you observe.

See **Common Use Cases Flow** for concrete command sequences.

## Architecture

![BootFuzz Architecture](assets/architecture.jpg)

Complete flow from boot image through analysis, exploit-helper generation, and live QEMU interaction.

## Common Use Cases Flow

### When to use which tool

| Goal | Tool |
|------|------|
| Unknown SPI / UEFI image | `ffs_fv_scanner.py` (`--ifd`, `--nvram`, `--sections`) then `rule_scanner.py` |
| Unknown image / pure investigation | `rule_scanner.py` + `analyze_crash.py` + `simple_fuzzer.py` |
| Already know the vulnerability class | `generate_payload.py --cve …` |
| Have a payload, need to deliver it | `generate_exploit.py` |
| Have a control-flow hijack (optional) | `build_rop_payload.py` |


### Unknown router / boot image (no prior knowledge)

```
router.bin
    │
    ▼
1. Volume walk (IFD, NVRAM, FFS extract) then reconnaissance (rules + disassembly + optional Ghidra)
    │
    ▼
2. Mutation / fuzzing (if nothing obvious)
    │
    ▼
3. Crash analysis (Capstone)
    │
    ▼
4. Delivery / exploitation attempt (QEMU lab)
    │
    ▼
5. Optional ROP / key material (only if control-flow hijack)
```

**1. Reconnaissance**
```bash
python3 scripts/rule_scanner.py --rules rules/ router.bin
python3 scripts/analyze_crash.py --arch mips router.bin --report ./reports/router.md
python3 scripts/ghidra_loader.py --arch mips router.bin          # optional
python3 scripts/verify_pkfail.py router.bin                       # if UEFI
```
If a rule hits, jump to step 4 with a matching payload. Otherwise continue.

**2. Generate mutants**
```bash
python3 scripts/simple_fuzzer.py router.bin -n 200 -o ./mutants
python3 scripts/simple_fuzzer.py router.bin --afl --afl-seconds 60          # instrumented (default)
python3 scripts/simple_fuzzer.py router.bin --afl --afl-mode qemu --afl-seconds 60
python3 scripts/simple_fuzzer.py router.bin --afl --afl-mode dumb --afl-seconds 30
```

**3. Analyze a crash or interesting offset**
```bash
python3 scripts/analyze_crash.py --arch mips --offset 0x1234 mutants/mutant_0042.bin --report ./reports/crash.md
```

**4. Turn the interesting input into a delivery lab**
```bash
python3 scripts/generate_exploit.py mutants/mutant_0042.bin --type generic -o ./exploit_lab
./scripts/prepare_qemu_repro.sh -a mips -o ./qemu_lab router.bin ./exploit_lab/payload.bin
cd ./qemu_lab && ./run_qemu.sh
```

**5. Optional ROP / Secure Boot material** (only when you have a control-flow hijack)

Use `--interactive` to pick a variable, a discovered function, or an SMM target by number. `uefi_key_tool.py` can wrap a certificate you supply, emit a placeholder, or copy the built-in AMI test PK.
```bash
python3 scripts/build_rop_payload.py router.bin --arch mips --goal list -o ./rop_out
python3 scripts/build_rop_payload.py router.bin --goal setvariable --interactive -o ./rop_out
python3 scripts/uefi_key_tool.py --var PK --placeholder -o ./pk_material.bin
```

### Other common flows

**You already know the vulnerability class** (LogoFAIL, FIT, PXE, …)
```bash
python3 scripts/generate_payload.py --cve byovd -o byovd.bin
python3 scripts/generate_payload.py --cve mbr-bootkit -o mbr.bin
python3 scripts/generate_payload.py --cve hypervisor -o hv.bin
python3 scripts/generate_payload.py --cve measured-boot -o tpm.bin
python3 scripts/rule_scanner.py --rules rules/ --list-rules
python3 scripts/generate_payload.py --cve logofail-bmp -o logo.bin
python3 scripts/generate_exploit.py logo.bin --type logofail -o ./lab
./scripts/prepare_qemu_repro.sh -a x86_64 -o ./qemu router.bin ./lab/logofail.bmp
```

**Pure reconnaissance**
```bash
python3 scripts/rule_scanner.py --rules rules/ router.bin
python3 scripts/analyze_crash.py --arch mips router.bin --report ./reports/recon.md
python3 scripts/ghidra_loader.py --arch mips router.bin
```

**Crash offset from an external fuzzer**
```bash
python3 scripts/analyze_crash.py --arch aarch64 --offset 0x1a40 crashing_input.bin --report ./reports/crash.md
python3 scripts/generate_exploit.py crashing_input.bin --type generic -o ./lab
./scripts/prepare_qemu_repro.sh -a aarch64 -o ./qemu router.bin ./lab/payload.bin
```

**Hand-written stub**
```bash
python3 scripts/assemble_payload.py --arch riscv64 -i stub.s -o stub.bin
python3 scripts/generate_exploit.py stub.bin --type bootloader -o ./lab
```

**PKfail / default Platform Key check**
```bash
python3 scripts/verify_pkfail.py router.bin
python3 scripts/verify_pkfail.py --online router.bin
python3 scripts/verify_pkfail.py keys/AmiTestPk00.p7
```

**Full lab with GDB + memory dump** (after any of the above)
```bash
cd ./qemu && ./run_qemu.sh
# another terminal
gdb -ex "target remote :<port>"   # port from run_qemu.sh / README_REPRO.md (often 1234)
echo 'dump-guest-memory guest.dump' | nc 127.0.0.1 4444
```

**Rule of thumb**
- `payload.bin` = the bytes that hit the bug.
- `generate_exploit` = how to deliver those bytes.
- `build_rop_payload` / `generate_rop` = how to turn a control-flow hijack into useful actions (only when you need it).
- `uefi_key_tool` = how to prepare PK/KEK/db/dbx material for a SetVariable-style goal.

## QEMU Exploitation Environment

![QEMU Environment](assets/qemu-exploit-env.jpg)

Most helpers stage a payload on a FAT volume inside the guest. The PXE path is the exception: a host-side injector sends packets to QEMU. Serial console, GDB stub, log file, and memory dump are available in either case.

## Core Components

### Multi-architecture support

The analyzer, assembler, Ghidra loader, and QEMU lab accept an architecture parameter (or auto-detect it). The full set of supported architectures is listed in the Target Architectures section above. Pass `--arch` to the Python tools and `-a` / `--arch` to `prepare_qemu_repro.sh`. The deploy scripts install the corresponding QEMU system emulators when they are missing.

### Crash Analyzer

`scripts/analyze_crash.py` writes a Capstone disassembly report (Markdown + JSON). `scripts/byte_reader.py` is the bounds-checked reader used by analysis tools. Full options are in **Tools and Options Reference**.

### Mutational Fuzzer

`scripts/simple_fuzzer.py` creates mutated copies of a seed. `--afl` launches AFL++ in compiler-instrumentation mode by default (`--afl-mode qemu` for QEMU mode, `--afl-mode dumb` for crash-only). Full options are in **Tools and Options Reference**.

### Rule Scanner

`scripts/rule_scanner.py` matches a binary against FwHunt-style YAML rules (LogoFAIL, PKfail, FIT, SMM, DXE, option ROM, signature lists). A hit is a heuristic, not confirmation of a CVE. Full options are in **Tools and Options Reference**.

### Exploit Helper Generator

`scripts/generate_exploit.py` takes a crashing input or mutant and emits a helper that can be used against a live QEMU guest or a staged boot environment. The `rop` type stages a ROP-oriented helper; `scripts/generate_rop.py` performs the gadget search and writes a chain stub.

The generator has two families of output:

- **PXE path** (`--type pxe`): writes a small UDP packet-injector script that replays the payload toward the QEMU user-mode or tap network.
- **Non-PXE branches** (separate code paths):
  - `--type logofail` – stages a crafted BMP-style image plus placement instructions for the EFI System Partition.
  - `--type fit` – stages a FIT-like image wrapper and a small staging script for U-Boot or custom loaders.
  - `--type smm` / `--type dxe` – stages the payload and a loader instruction script for SMM or DXE module testing.
  - `--type bootloader` – stages the payload for use as a GRUB module or chainload target.
  - `--type generic` – copies the payload and writes a short README.

Each branch produces its own set of files and a README that describes how to deliver the input to the guest.

### Where payload.bin comes from

`generate_exploit.py` does not invent the payload. It consumes a binary that already exists:

1. **From the fuzzer** (normal path)  
   `scripts/simple_fuzzer.py` reads a seed and writes `mutant_0000.bin`, `mutant_0001.bin`, ...  
   When a mutant crashes the target (or matches a rule you care about), copy or rename that file to `payload.bin` and pass it to `generate_exploit.py`.

2. **From the CVE payload generator** (lab path)  
   When you do not yet have a real crash, `scripts/generate_payload.py` synthesizes a reproducible input for a known class (`pxe`, `logofail-bmp`, `logofail-png`, `fit`, `elf`, `siglist`, `smm`, `option-rom`, `pkfail`, `bootloader`).  
   The output is a `payload.bin` you can hand straight to `generate_exploit.py` or use as a new fuzzer seed.

Both paths produce the same kind of file: a binary that `generate_exploit.py` embeds or stages according to the chosen `--type`.


### QEMU Reproduction Lab

`scripts/prepare_qemu_repro.sh` builds a directory with the firmware, your payload, an interactive QEMU launcher (GDB stub + full logging), and instructions for requesting a guest memory dump. This is the environment in which you attempt to turn a crash into a controlled exploitation primitive.


### ROP tools (three entry points)

- `scripts/generate_rop.py` — low-level gadget search; writes `gadgets.txt` and `chain_stub.py`.
- `scripts/generate_exploit.py --type rop` — calls the above while staging a lab directory.
- `scripts/build_rop_payload.py` — higher-level builder (function-name scan + goal + optional key material). Emits a placeholder buffer, not a finished exploit.

### ROP Payload Builder

`scripts/build_rop_payload.py` is the higher-level tool that turns a control-flow hijack into a best-effort placeholder buffer. String hits are file offsets of names, not callable addresses.  
It scans the image for interesting function names (`SetVariable`, `AllocatePool`, `LocateProtocol`, `SmmCommunicate`, …), reuses the Capstone gadget search from `generate_rop.py`, and emits `final_payload.bin` for a chosen goal (`setvariable`, `call`, `write_mem`, `shellcode`, `smm`, or `list`).  
Pass `--interactive` to have it list common UEFI variables, discovered functions, or SMM targets and let you pick by number. It can also call `uefi_key_tool.py` to prepare PK/KEK/db/dbx material.

### UEFI Key / Variable Tool

`scripts/uefi_key_tool.py` prepares lab material for Secure Boot variables.  
It wraps an existing certificate or `.db` file into a minimal `EFI_SIGNATURE_LIST`, emits a recognizable placeholder blob, or copies the built-in CERT/CC AMI test Platform Key. This is not a valid UEFI authenticated variable. The interactive ROP builder invokes it automatically when you choose to generate or use a test key.

### PKfail Verifier

`scripts/verify_pkfail.py` scans a firmware image, extracted PK variable, or certificate for the well-known AMI test Platform Key strings (“DO NOT TRUST”, “AMI Test PK”).  
It supports an optional best-effort online check against Binarly’s pk.fail service. Use it early in reconnaissance on any UEFI image that may contain a default or test Platform Key.

### Ghidra Image Analysis

The Ghidra loader (`scripts/ghidra_loader.py`) is primarily intended for boot images, Platform/Firmware volumes, and extracted modules (DXE drivers, PEI modules, bootloaders, option ROMs). That is where the parser code lives; analyzing those modules shows the vulnerable functions, data flows, and call sites.

A small crafted payload can also be loaded when you need to inspect the exact bytes that will be fed to a parser, but that is secondary. The loader auto-detects architecture (or accepts `--arch`), writes a processor config, and can invoke Ghidra headless when `GHIDRA_HOME` is set.

## Tools and Options Reference

See **Common Use Cases Flow** above for end-to-end command sequences (unknown image, known CVE class, external crash, ROP, PKfail, Ghidra, full QEMU lab).


### deploy.sh / deploy.ps1

Idempotent environment bootstrap. Run once per machine.

| Script | What it checks / installs if missing |
|--------|--------------------------------------|
| `deploy.sh` (Linux) | build-essential, Python 3, Capstone, Keystone, multi-arch QEMU, ROP tools (ROPgadget, ropper, pwntools) |
| `deploy.ps1` (Windows) | Capstone / Keystone via pip (Python 3 must already be present) |
| `deploy.sh` (macOS) | Homebrew `qemu`, then Capstone / Keystone / PyYAML / ROP tools via pip |

No flags. Safe to re-run.

### verify_pkfail.py

| Option | Purpose |
|--------|---------|
| `target` (positional) | Firmware image, PK dump, or certificate |
| `--online` | Best-effort upload to pk.fail (not an official client) |
| `--keys DIR` | Directory of AmiTestPk*.p7 for the reference list (default `keys`) |


Local verification of Platform Key material for PKfail (CVE-2024-8105 / VU#455367).  
Scans a firmware image, extracted PK variable, or certificate file for the well-known AMI test Platform Key subject strings (“DO NOT TRUST”, “AMI Test PK”).  
When the optional `--online` flag is given and network is available, it also attempts a best-effort upload to Binarly’s pk.fail checker.  
Use it early in reconnaissance on any UEFI image that may contain a default or test Platform Key, and as a unit-test target for the keys under `keys/`.

```bash
python3 scripts/verify_pkfail.py keys/AmiTestPk00.p7
python3 scripts/verify_pkfail.py samples/pkfail_test_key.bin
python3 scripts/verify_pkfail.py --online samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd
```

### generate_rop.py

Low-level gadget search. Writes `gadgets.txt` and `chain_stub.py`.  
`generate_exploit.py --type rop --module <image>` calls this script.

| Option | Purpose |
|--------|---------|
| `module` (positional) | Boot image or extracted module to scan |
| `--arch ARCH` | Architecture for the Capstone scan (default `x86_64`) |
| `-o` / `--output DIR` | Output directory (default `./rop`) |
| `--limit N` | Max Capstone gadgets to report (default 15) |

```bash
python3 scripts/generate_rop.py --arch mips router.bin -o ./rop
```

External tools that improve results (optional):

- [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) — multi-arch gadget search + `--ropchain`
- [ropper](https://github.com/sashs/Ropper) — Capstone-based, supports x86/ARM/MIPS/PPC/SPARC
- pwntools `ROP` class (x86/x64)
- [exrop](https://github.com/d4em0n/exrop) (symbolic, x86-64)




### uefi_key_tool.py

Prepares lab material for PK / KEK / db / dbx.  
Output is a minimal `EFI_SIGNATURE_LIST` or a raw copy of a test cert — **not** a valid UEFI authenticated variable.

| Option | Purpose |
|--------|---------|
| `--var NAME` | `PK`, `KEK`, `db`, `dbx`, or `custom` (required) |
| `--input FILE` | Existing cert / .p7 / .der / .db to wrap |
| `--placeholder` | Emit a recognizable test blob instead |
| `--use-ami-test-pk` | Copy the built-in CERT/CC AMI test PK (PK only) |
| `-o` / `--output FILE` | Output path (required) |

```bash
# Placeholder test blob
python3 scripts/uefi_key_tool.py --var PK --placeholder -o ./pk_material.bin

# Wrap your own cert
python3 scripts/uefi_key_tool.py --var db --input mycert.der -o ./db_material.bin

# Use the built-in AMI test PK
python3 scripts/uefi_key_tool.py --var PK --use-ami-test-pk -o ./ami_pk.bin
```

The interactive mode of `build_rop_payload.py` calls this tool automatically when you choose “generate a placeholder” or “use the AMI test key”.

### build_rop_payload.py

| Option | Purpose |
|--------|---------|
| `module` (positional) | Boot image to scan |
| `--arch ARCH` | Architecture (default `x86_64`; same set as `generate_rop.py`) |
| `--goal GOAL` | `list`, `setvariable`, `call`, `write_mem`, `shellcode`, `smm` |
| `--interactive` | Prompt for variable / function / SMM choices |
| `--call-target ADDR` | Address for `--goal call` (hex or decimal) |
| `--write-addr ADDR` | Address for `--goal write_mem` |
| `--write-value VAL` | Value for `--goal write_mem` |
| `--shellcode FILE` | Bytes to append (required for a useful `shellcode` goal) |
| `--limit N` | Max gadgets to consider |
| `-o DIR` | Output directory |


Higher-level builder that ties gadget search, interesting-function discovery, and final byte-buffer emission together.

It calls the same Capstone scan used by `generate_rop.py`, looks for common UEFI/boot function names (`SetVariable`, `AllocatePool`, `LocateProtocol`, `SmmCommunicate`, …) as ASCII and UTF-16LE strings, then emits a best-effort chain for a chosen goal. Pass `--interactive` to have the script list common variables, discovered functions, or SMM targets and let you pick by number.

```bash
# Just list gadgets and interesting functions
python3 scripts/build_rop_payload.py router.bin --arch mips --goal list -o ./rop_out

# Try to build a chain that calls SetVariable (you still replace the real address)
python3 scripts/build_rop_payload.py router.bin --arch x86_64 --goal setvariable -o ./rop_out

# Call a concrete address you already know
python3 scripts/build_rop_payload.py router.bin --goal call --call-target 0x401234 -o ./rop_out

# Append shellcode

python3 scripts/build_rop_payload.py router.bin --goal shellcode --shellcode sc.bin -o ./rop_out

# Interactive mode: the script lists options and you type a number
python3 scripts/build_rop_payload.py router.bin --goal setvariable --interactive -o ./rop_out
python3 scripts/build_rop_payload.py router.bin --goal call --interactive -o ./rop_out
python3 scripts/build_rop_payload.py router.bin --goal smm --interactive -o ./rop_out
```

**What the prompts look like**

`--goal setvariable --interactive`
```
UEFI variable to set:
  1. PK            – Platform Key (Secure Boot root)
  2. KEK           – Key Exchange Key
  3. db            – Authorized signature database
  4. dbx           – Forbidden signature database
  5. BootOrder     – Boot order list
  6. Boot0000      – First boot entry
  7. SecureBoot    – Secure Boot enable flag
  8. SetupMode     – Setup mode flag
  9. Custom        – Type your own variable name
Select number: 1

Vendor GUID:
  1. 8BE4DF61-93CA-11D2-AA0D-00E098032B8C  – EFI Global Variable
  2. D719B2CB-3D3A-4596-A3BC-DAD00E67656F  – EFI Image Security Database
  3. Custom
Select number: 1

Attributes:
  1. 0x7  – NV | BS | RT (non-volatile, boot + runtime)
  ...

Material for PK:
  1. I already have a key/cert/.db file
  2. Use the built-in AMI test Platform Key (PK only)
  3. Generate a placeholder test blob for me
  4. Skip (no file)
```
Your choices (and any generated key material) are written into `README_ROP_PAYLOAD.txt`.

`--goal call --interactive`
```
Interesting functions found:
  1. SetVariable    @ file offset 0x0012ab40
  2. AllocatePool   @ file offset 0x0008f210
  3. SmmCommunicate @ file offset 0x000a1100
  4. LocateProtocol @ file offset 0x000b2200
Select number to use as call target: 2
```
**The offset shown is a file offset of a string, not a callable address. Do not use it as `--call-target` until you have resolved the real pointer.**

`--goal smm --interactive`
```
SMM target:
  1. SmmCommunicate  – Call SmmCommunicate (needs communicate buffer)
  2. Custom          – Supply your own SMM entry address
Communicate buffer size (decimal, Enter for 0x100): 256
```

Outputs:
- `interesting_functions.txt` – name hits and file offsets
- `rop/` – full gadget report from `generate_rop.py`
- `final_payload.bin` – the byte buffer (when `--goal` is not `list`)
- `README_ROP_PAYLOAD.txt` – explanation of what was built and the next commands

**Intent of each goal** (not a guarantee — you still need a real control-flow hijack and resolved addresses):

| Goal | Needs in the image | Typical result |
|------|--------------------|----------------|
| `setvariable` | Runtime Services `SetVariable` (or a callable pointer to it) | Persist a boot entry, clear or replace the Platform Key, disable Secure Boot |
| `call` | Any useful function address | Reuse existing firmware logic (protocol install, memory copy, …) |
| `write_mem` | A store / mov gadget | Patch a return address, a function pointer, or a security flag |
| `shellcode` | Executable landing zone or a stack pivot | Run arbitrary code you supply |
| SMM path | `SmmCommunicate` reachable | Attempt a callout into SMM if the interface is present |

The builder never claims the chain is correct; it gives you a starting buffer and documents the missing pieces (real function pointers, missing pop gadgets, NX, etc.). You still feed `final_payload.bin` to `generate_exploit.py` and `prepare_qemu_repro.sh` exactly like any other payload.


### ghidra_loader.py

Loads a boot image or extracted module into a Ghidra-ready config. Primary target is the firmware image or module that contains the parser.

| Option | Purpose |
|--------|---------|
| `input` (positional) | Boot image or extracted module |
| `--arch ARCH` | Force architecture (otherwise auto-detect) |
| `-o FILE` | Processor config JSON (default `ghidra_config.json`) |
| `--project DIR` | Ghidra project directory for headless import |
| `GHIDRA_HOME` | Environment variable; if set, headless analyzeHeadless is invoked |

Examples follow below.


### assemble_payload.py

Turns textual assembly into a binary payload with Keystone.

| Option | Purpose |
|--------|---------|
| `-i` / `--input FILE` | Assembly source |
| `-o` / `--output FILE` | Output binary |
| `--arch ARCH` | Target architecture |

```bash
python3 scripts/assemble_payload.py --arch riscv64 -i stub.s -o stub.bin
```

### check_qemu_disks.sh / generate_qemu_disks.sh

`check_qemu_disks.sh` verifies ready-made images under `samples/qemu_disks/` and calls `generate_qemu_disks.sh` if any are missing. Both accept `-h` and `-f raw|qcow2|both` (default `both`). Idempotent.

`generate_qemu_disks.sh` creates:
- raw placeholders `fat_payload_{x64,aarch64,riscv64}.img` (OEM string only, not a full FAT filesystem)
- qcow2 images `fat_payload_{x64,aarch64,riscv64}.qcow2` (via `qemu-img` when present)
- `ovmf_vars_x64.fd` (4 MiB raw placeholder)

```bash
bash scripts/check_qemu_disks.sh -h
bash scripts/generate_qemu_disks.sh -f qcow2
bash scripts/generate_qemu_disks.sh -f both ./samples/qemu_disks
```

`prepare_qemu_repro.sh` invokes the checker. Use `-f fatdir` (default, QEMU virtual FAT of the lab directory), `-f raw`, or `-f qcow2` to select the payload volume format. `--monitor-port` sets the TCP port for `dump-guest-memory` (default 4444).

### byte_reader.py

Internal bounds-checked reader used by analysis tools and tests. CLI: `python3 scripts/byte_reader.py --help`.


### craft_attack_flash.py

Splices a payload into a flash or ROM template at a chosen offset. Extends the image with zeros if the payload runs past the end.

| Option | Purpose |
|--------|---------|
| `template` (positional) | Flash/ROM template |
| `payload` (positional) | Bytes to splice |
| `-o` / `--output` | Output path |
| `--offset` | Hex or decimal offset (default `0`) |

```bash
python3 scripts/craft_attack_flash.py samples/rom_flash/rom1.bin payload.bin -o attack.bin --offset 0x1000
```

### ffs_fv_scanner.py

Walks UEFI Firmware Volumes and the FFS files inside them. It parses the PI Firmware Volume header (`_FVH`, length, block map, optional extended header), then walks 8-byte-aligned `EFI_FFS_FILE_HEADER` / `EFI_FFS_FILE_HEADER2` entries. With `--sections` it also walks `EFI_COMMON_SECTION_HEADER` entries inside each file. GUID-defined sections are decompressed when the codec is known: LZMA (`EE4E5898-…`) via the standard library, Tiano (`A31280AD-…`) and EFI standard compression (section type 0x01, type 1) via `scripts/efi_decompress.py`, and Brotli (`3D532050-…`) when the `brotli` package is installed. The extract path writes the plain bytes when decompression succeeds. CRC32 guided sections are noted as cleartext. Truncated or corrupt entries are reported and skipped. The FV header checksum (sum of UINT16 words) and the FFS header/data checksums are reported; a failing file is marked `[BAD_CKSUM]`. After a GUID-defined or compression section is decompressed, the plain bytes are walked again for nested sections and a nested volume (shown as `nested=N`).

| Option | Purpose |
|--------|---------|
| `input` (positional) | Firmware image or extracted volume |
| `--json` | Emit the volume/file/section tree as JSON |
| `--sections` | Also walk section headers inside each FFS file |
| `--interactive` | Number the files and extract on request |
| `--extract N[,M]` | Extract those file numbers without prompting |
| `--extract-all` | Extract every FFS body |
| `-o DIR` | Module directory (default `<image>_modules`) |
| `--include-deleted` | Also list deleted or incomplete FFS files |
| `--guids CSV` | Optional GUID,name table |
| `--nvram` | Scan for VSS/NVAR stores and print Secure Boot variables |
| `--ifd` | Parse an Intel Flash Descriptor and list regions |

Listing:

```text
[+] FV @ 0x0  length=0x100000  header=0x48  rev=2  hdr_cksum=ok  fs=8c8ce578-…
    1. DRIVER                    0x1a40  @ 0x48  12345678-…  PE32 x64
        SEC GUID_DEFINED          0x19f0  LZMA  plain=0x8000  nested=3
[+] 1 FFS file(s) across 1 volume(s)
```

A file with a failing header or data checksum is marked `[BAD_CKSUM]`. Deleted files stay hidden unless `--include-deleted` is set.

Extract:

```bash
python3 scripts/ffs_fv_scanner.py --ifd --nvram --sections firmware.fd
python3 scripts/ffs_fv_scanner.py --extract 1 -o ./fw_modules firmware.fd
# [+] Wrote ./fw_modules/001_RAW_12345678.bin (8 bytes)
```

Interactive:

```text
Actions:
  1. Extract one file (type its number)
  2. Extract all files
  3. Quit
Select action: 1
File number (1-12): 4
```

Bodies are written with the FFS header stripped. `INDEX.txt` maps each number to its GUID and filename. Feed the directory to the rule scanner:

```bash
python3 scripts/rule_scanner.py --rules rules/ --dir ./fw_modules
```


### uefi_image.py

Helpers used by the volume walker. Not usually run on its own.

- Intel Flash Descriptor region map (`--ifd` on the walker)
- PE32/PE32+ and TE header summary; extract writes the executable next to the FFS body
- UTF-16LE UI section names
- VSS and NVAR variable stores, with Secure Boot names (`PK`, `KEK`, `db`, `dbx`) flagged
- Built-in GUID names, extended by `--guids CSV`

### uefi_extract.py

Optional hand-off to `UEFIExtract` (UEFITool). Use it when you need decompressed PE32/TE modules. If the tool is not on `PATH` the script exits 2 and points you at the built-in walker.

| Option | Purpose |
|--------|---------|
| `input` | Firmware image |
| `-o DIR` | Dump directory (default `<image>_uefi`) |

```bash
python3 scripts/uefi_extract.py firmware.fd -o ./fw_uefi
```

### binwalk_handoff.py

Optional first pass for mixed or unknown blobs (router dumps, SPI images that are not a clean UEFI volume). If `binwalk` is not on `PATH` the script exits 2.

| Option | Purpose |
|--------|---------|
| `input` | Firmware or flash dump |
| `--extract` | Also carve (`-e`) |
| `-o DIR` | Working directory (default `<image>_binwalk`) |

```bash
python3 scripts/binwalk_handoff.py router.bin
python3 scripts/binwalk_handoff.py --extract router.bin -o ./router_carved
```

### gdb_load_symbol.py

Emits a GDB `add-symbol-file` line for a module at a known base. Paste it into the QEMU GDB session after `target remote`.

| Option | Purpose |
|--------|---------|
| `symbol_file` (positional) | ELF or EFI that contains symbols |
| `--base ADDR` | Load address (hex or decimal, required) |

```bash
python3 scripts/gdb_load_symbol.py BmpDecoderDxe.efi --base 0x10000000
# output:
# add-symbol-file BmpDecoderDxe.efi 0x10000000
```

### analyze_crash.py

Disassembles a region of a boot image or module with Capstone and writes Markdown + JSON reports.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `input` (positional) | Binary to examine | Entire file is read into memory |
| `--offset OFFSET` | Centre of the disassembly window | Hex (`0x1a4c`) or decimal. Default 0 (exploratory) |
| `--dir DIR` | Analyze every file in a module directory | One report per file, named from the module |
| `--window-before N` | Bytes of context before the offset | Default 16 |
| `--window-after N` | Bytes of context after the offset | Default 64 |
| `--report FILE` | Markdown report path | JSON is written next to it with `.json` suffix |
| `--arch ARCH` | Force architecture | Default: auto / x86_64. See Target Architectures |
| `--ghidra-config FILE` | Also write a Ghidra processor JSON | Optional; used by `ghidra_loader.py` |

**Examples**

Exploratory (no known offset):
```bash
python3 scripts/analyze_crash.py samples/cve-2026-97631-pxe-overflow.bin --report ./reports/explore.md
```
```
[+] Markdown report written to ./reports/explore.md
[+] JSON report written to ./reports/explore.json
```

Focused on a fuzzer-reported fault:
```bash
python3 scripts/analyze_crash.py firmware.bin --offset 0x1a4c --window-before 32 --window-after 96 --report ./reports/crash.md
```
```
[+] Markdown report written to ./reports/crash.md
[+] JSON report written to ./reports/crash.json
```

Larger context window:
```bash
python3 scripts/analyze_crash.py samples/cve-2026-33243-fit-bypass.bin --offset 0x10 --window-before 8 --window-after 128 --report ./reports/fit.md
```

### AFL++ modes

| Mode | Flag | When |
|------|------|------|
| Instrumented | default (`--afl`) | `scripts/afl_fv_harness` built with `afl-clang-fast`. Edge coverage of the FV/FFS walk. Best. |
| QEMU | `--afl-mode qemu` | `afl-qemu-trace` instruments any binary. No rebuild. |
| Dumb | `--afl-mode dumb` | Crash-only, no coverage. Last resort. |

Dumb mode means AFL++ only notices crashes. It does not know which inputs reached new code, so it cannot steer mutations. Compiler instrumentation inserts coverage probes at build time. QEMU mode does the same to an existing binary.

### simple_fuzzer.py

Creates mutated copies of a seed binary for testing parsers.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `seed` (positional) | Input binary | Read once; each mutant is derived from it |
| `-n` / `--count N` | Number of mutants | Default 10 |
| `-o` / `--output DIR` | Destination directory | Created if missing |
| `--intensity F` | Fraction of bytes to flip | 0.0–1.0, default 0.05 |
| `--seed-rng N` | Reproducible random sequence | Same seed + same intensity always yields the same mutants |
| `--afl` | Launch AFL++ | Default mode is compiler instrumentation |
| `--afl-mode MODE` | `instrumented` (default), `qemu`, or `dumb` | `qemu` passes `-Q`. Falls back if the toolchain is missing |
| `--afl-seconds N` | How long to run `afl-fuzz` | Default 30 |
| `--afl-target CMD` | Override the harness | Default is the FV/FFS walker |
| `--libafl` | Launch `libafl-fuzz` if it is on PATH | libAFL itself is a library, not a CLI |

**Examples**

Default intensity, 5 mutants:
```bash
python3 scripts/simple_fuzzer.py samples/cve-2026-97631-pxe-overflow.bin -n 5 -o ./mutants
```
```
[+] Wrote ./mutants/mutant_0000.bin (516 bytes)
[+] Wrote ./mutants/mutant_0001.bin (516 bytes)
...
[+] Generated 5 mutants in ./mutants
```

Low-intensity, reproducible:
```bash
python3 scripts/simple_fuzzer.py samples/cve-2026-97631-pxe-overflow.bin -n 3 --intensity 0.02 --seed-rng 42 -o ./mutants_repro
```
```
[+] Wrote ./mutants_repro/mutant_0000.bin (516 bytes)
[+] Wrote ./mutants_repro/mutant_0001.bin (516 bytes)
[+] Wrote ./mutants_repro/mutant_0002.bin (516 bytes)
[+] Generated 3 mutants in ./mutants_repro
```

High-intensity stress of a logo-style buffer:
```bash
python3 scripts/simple_fuzzer.py samples/cve-2026-97631-pxe-overflow.bin -n 10 --intensity 0.15 -o ./mutants_heavy
```

AFL++ (compiler instrumentation is the default):
```bash
./deploy.sh
bash scripts/build_afl_harness.sh
python3 scripts/simple_fuzzer.py firmware.fd --afl --afl-seconds 120
```
```
[*] AFL++ mode: instrumented
[*] AFL++: afl-fuzz -i ./mutants/afl_in -o ./mutants/afl_out -t 1000 -V 120 -- scripts/afl_fv_harness @@
[+] Starting afl-fuzz (instrumented) for 120s
```

QEMU mode (no rebuild; needs `afl-qemu-trace`):
```bash
python3 scripts/simple_fuzzer.py firmware.fd --afl --afl-mode qemu --afl-seconds 120
```

Crash-only, no coverage:
```bash
python3 scripts/simple_fuzzer.py firmware.fd --afl --afl-mode dumb --afl-seconds 30
```

If the requested mode's toolchain is missing, the script falls back and prints which mode it used. `--afl-target` replaces the harness. `--libafl` launches `libafl-fuzz` only when that binary is on `PATH`.

### rule_scanner.py

Matches a binary against FwHunt-style YAML rules (LogoFAIL, PKfail, custom patterns).

| Option | Purpose | How it works |
|--------|---------|--------------|
| `input` (positional) | Binary to scan | Whole file is searched |
| `--rules PATH` | Rule file or directory | Directory is scanned recursively for `*.yml` |
| `--quiet` | Suppress the summary line | Only matching lines are printed |
| `--json` | Emit matches as JSON | One JSON list on stdout |
| `--list-rules` | List loaded rule names and exit | Input file not required |

**Examples**

Scan with all rules:
```bash
python3 scripts/rule_scanner.py --rules rules/ samples/cve-2026-97631-pxe-overflow.bin
```
```
BRLY-LOGOFAIL-IMAGE-PARSER: hex_pattern:424d...
[+] Scanned cve-2026-97631-pxe-overflow.bin against the loaded rule(s); 1 match(es)
```

Single rule, quiet mode:
```bash
python3 scripts/rule_scanner.py --rules rules/logofail_image_parser.yml --quiet samples/cve-2026-97631-pxe-overflow.bin
```
```
BRLY-LOGOFAIL-IMAGE-PARSER: hex_pattern:424d...
```

No matches (exit code 1):
```bash
python3 scripts/rule_scanner.py --rules rules/ samples/good_ovmf_like.bin
```
```
[+] Scanned good_ovmf_like.bin against the loaded rule(s); 0 match(es)
```

### generate_payload.py

Creates a CVE-class or lab-class `payload.bin`. Only use it when you already know the class.

Classes: `pxe`, `logofail-bmp`, `logofail-png`, `fit`, `elf`, `siglist`, `smm`, `option-rom`, `pkfail`, `bootloader`, `rop-stub`, `stack-pivot`, `byovd`, `mbr-bootkit`, `hypervisor`, `measured-boot`.


Creates a CVE-tailored payload.bin for lab use.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `--cve CLASS` | Vulnerability class | One of: pxe, logofail-bmp, logofail-png, fit, elf, siglist, smm, option-rom, pkfail, bootloader |
| `-o` / `--output FILE` | Output path | Default `payload.bin` |

**Examples**

PXE-style:
```bash
python3 scripts/generate_payload.py --cve pxe -o ./payload.bin
```
```
[+] Wrote 516-byte pxe payload to ./payload.bin
[+] Next: python3 scripts/generate_exploit.py ./payload.bin --type ... -o ./exploit
```

LogoFAIL BMP:
```bash
python3 scripts/generate_payload.py --cve logofail-bmp -o ./logo.bin
```

### generate_exploit.py

Turns an existing payload into a delivery helper. The payload file is required. `--module` and `--arch` are only used with `--type rop`.

Types: `pxe`, `logofail`, `fit`, `smm`, `dxe`, `bootloader`, `rop`, `byovd`, `bootkit`, `hypervisor`, `measured`, `generic`. The last four stage the payload plus a short class note for the matching rule.



Generates an exploit helper from a crashing input or mutant. The `--type` argument selects the delivery branch.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `payload` (positional) | Crashing input / mutant | Read once and embedded or staged |
| `-o` / `--output DIR` | Output directory | Created if missing; default `./exploit` |
| `--type TYPE` | Delivery branch | `pxe`, `logofail`, `fit`, `smm`, `dxe`, `bootloader`, or `generic` |

**Examples**

PXE path:
```bash
python3 scripts/generate_exploit.py samples/cve-2026-97631-pxe-overflow.bin --type pxe -o ./exploit_pxe
```
```
[+] PXE injector written to ./exploit_pxe/pxe_injector.py
[+] Exploit helper directory: ./exploit_pxe
```

LogoFAIL branch:
```bash
python3 scripts/generate_exploit.py samples/known_issue_elf_header.bin --type logofail -o ./exploit_logo
```
```
[+] LogoFAIL image staged at ./exploit_logo/logofail.bmp
[+] Exploit helper directory: ./exploit_logo
```

FIT branch:
```bash
python3 scripts/generate_exploit.py samples/cve-2026-33243-fit-bypass.bin --type fit -o ./exploit_fit
```
```
[+] FIT helper staged at ./exploit_fit/fit_image.itb
[+] Exploit helper directory: ./exploit_fit
```

SMM / DXE / bootloader branches follow the same pattern and write a payload binary plus a short README and loader script.

### prepare_qemu_repro.sh

Builds an interactive QEMU lab directory.

| Option | Purpose | Default |
|--------|---------|---------|
| firmware (positional) | Boot image / .fd | required |
| payload (positional) | Payload to stage | required |
| `-o` / `--output DIR` | Lab directory | `./qemu_repro` |
| `-a` / `--arch ARCH` | Guest architecture | `x86_64` |
| `-p` / `--gdb-port N` | GDB stub port | 1234 |
| `-m` / `--memory SIZE` | Guest RAM | 512M |

Ports and the exact QEMU line are written to `run_qemu.sh` and `README_REPRO.md`.


Builds an interactive QEMU lab directory.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `-o` / `--output DIR` | Lab directory | Default `./qemu_repro` |
| `-p` / `--port PORT` | GDB stub TCP port | Default 1234 |
| `-m` / `--memory SIZE` | Guest RAM | Default 512M |
| `-h` / `--help` | Usage text | — |
| `boot_image` | Platform/Firmware / volume | Copied to `firmware.fd` |
| `payload` | Test input | Copied to `payload.bin` |

**Examples**

Standard lab:
```bash
./scripts/prepare_qemu_repro.sh -o ./qemu_repro samples/cve-2026-97631-pxe-overflow.bin samples/cve-2026-97631-pxe-overflow.bin
```
```
[+] Reproduction directory created: ./qemu_repro
[+] Launch with: cd ./qemu_repro && ./run_qemu.sh
[+] See ./qemu_repro/README_REPRO.md for GDB, logging, and crash-dump instructions
```

Custom GDB port and more memory:
```bash
./scripts/prepare_qemu_repro.sh -o ./qemu_lab -p 2345 -m 1G firmware.fd payload.bin
```
```
[+] Reproduction directory created: ./qemu_lab
[+] Launch with: cd ./qemu_lab && ./run_qemu.sh
```

### QEMU boot-session output example

After `cd ./qemu_repro && ./run_qemu.sh` you will see something similar to:

```
[*] Starting QEMU (interactive)
[*] GDB stub listening on tcp::<port>   # from run_qemu.sh (often 1234)
[*] Serial + monitor output -> qemu_serial.log
[*] If the guest panics, a memory dump will be written to guest_crash.dump

BdsDxe: loading Boot0001 "UEFI QEMU HARDDISK QM00001 "
BdsDxe: starting Boot0001 "UEFI QEMU HARDDISK QM00001 "
...
```

All of that text is also appended to `qemu_serial.log`.  
From a second terminal you can request a memory dump at any moment:

```bash
echo 'dump-guest-memory guest_crash.dump' | nc 127.0.0.1 <monitor-port>   # port from run_qemu.sh
```

The file `guest_crash.dump` then contains a raw snapshot of guest physical memory.


#### ghidra_loader.py examples

**Analyze a boot image (auto-detect architecture):**
```bash
python3 scripts/ghidra_loader.py firmware.fd -o ./ghidra_cfg.json
```
```
[+] Architecture: x86_64 (auto-detected)
[+] Ghidra config written to ./ghidra_cfg.json
```

**Analyze an extracted DXE module with explicit architecture:**
```bash
python3 scripts/ghidra_loader.py --arch aarch64 BmpDecoderDxe.efi -o ./ghidra_cfg.json
```
```
[+] Architecture: aarch64 (forced)
[+] Ghidra config written to ./ghidra_cfg.json
```

**Headless import when Ghidra is installed:**
```bash
export GHIDRA_HOME=/opt/ghidra
python3 scripts/ghidra_loader.py --arch mips firmware.bin --project ./ghidra_proj
```
```
[+] Architecture: mips (forced)
[+] Ghidra config written to ghidra_config.json
[*] Invoking Ghidra headless: /opt/ghidra/support/analyzeHeadless ...
```

**Also emit a config from the Capstone analyzer:**
```bash
python3 scripts/analyze_crash.py --arch aarch64 --ghidra-config ./analyzer_cfg.json firmware.bin --report ./reports/mod.md
```
```
[+] Ghidra config written to ./analyzer_cfg.json
[+] Markdown report written to ./reports/mod.md
[+] JSON report written to ./reports/mod.json
```

The resulting JSON config contains the processor, variant, size, and endianness that Ghidra should use for the import.

## Rules

Each YAML rule in `rules/` matches volume GUIDs, UTF-16LE strings, or hex patterns associated with a known vulnerability class. The scanner reports which conditions fired.

| Rule file | What it looks for | Example CVE / research |
|-----------|-------------------|------------------------|
| `logofail_image_parser.yml` | BMP magic and logo-related strings | LogoFAIL (Binarly BRLY-LOGOFAIL-2023-002 and related). Crafted boot logos processed by DXE image parsers can yield code execution before Secure Boot. |
| `logofail_png_parser.yml` | PNG magic and IHDR marker | LogoFAIL PNG integer-overflow variants. Oversized width/height fields in the IHDR chunk have been used to trigger heap overflows during DXE. |
| `logofail_gif_parser.yml` | GIF magic | LogoFAIL GIF parser issues reported by Binarly against AMI and other IBVs. |
| `pkfail_default_key.yml` | AMI / Platform Key strings | PKfail (Binarly). Devices shipped with test Platform Keys marked “DO NOT TRUST”; private keys later appeared in public leaks. |
| `default_secure_boot_key.yml` | PK / KEK / Test Key strings | Same class as PKfail; also covers leftover debug or test KEK entries. |
| `fit_image_parser.yml` | FDT magic and FIT-related strings | Synthetic lab stand-in CVE-2026-33243 (FIT hashed-nodes pattern; not an assigned CVE). |
| `smm_callout_heuristic.yml` | SMM / SMRAM / Communicate strings and a known volume GUID | Classic SMM callout issues (Binarly BRLY-2021-011 / CVE-2021-33627 and similar). Combined DXE/SMM drivers that call back into DXE from SMM. |
| `dxe_protocol_misuse.yml` | LocateProtocol / HandleProtocol strings and an HII protocol GUID | DXE protocol misuse patterns seen in several Binarly advisories (for example BRLY-2022-001). |
| `option_rom_overflow.yml` | Option ROM signature (55 AA) and PXE strings | Legacy option-ROM and PXE option buffer handling issues, including a PXE ICMP overflow pattern (synthetic lab stand-in CVE-2026-97631; not an assigned CVE). |
| `signature_list_truncated.yml` | Truncated EFI_SIGNATURE_LIST markers | Malformed signature list parsing (related to Secure Boot variable handling). |
| `byovd_monitor_driver.yml` | SIVX64 / ASTRA64 / ArgusMonitor | Public BYOVD hardware-monitor drivers (starred research). |
| `mbr_bootkit.yml` | 55 AA boot signature, BOOTKIT OEM | MBR bootkit class (public bootkit research). |
| `hypervisor_svm_vmx.yml` | VMRUN / VMXON / VMMCALL | AMD-V/SVM or Intel VT-x strings. |
| `measured_boot_tpm.yml` | TCG / EV_EFI | Measured-boot event-log markers. |
| `firmware_key_marker.yml` | PEM / cert prefix | Firmware signing cert or RSA key markers. |

Run the scanner against any binary:

```bash
python3 scripts/rule_scanner.py --rules rules/ samples/logofail_bmp_crafted.bin
python3 scripts/rule_scanner.py --rules rules/logofail_png_parser.yml samples/logofail_png_ihdr.bin
```


## Samples

Synthetic binaries and one real vulnerable firmware image. Use them as fuzzer seeds, analyzer inputs, or payloads for the exploit helper.

| File | Class | Notes |
|------|-------|-------|
| `good_ovmf_like.bin` | Clean stub | Negative control |
| `cve-2026-97631-pxe-overflow.bin` | PXE overflow | Oversized PXE option buffer |
| `logofail_bmp_crafted.bin` / `logofail_png_ihdr.bin` | LogoFAIL | BMP / PNG markers |
| `cve-2026-33243-fit-bypass.bin` / `fit_hashed_nodes.bin` | FIT | U-Boot style hashed-nodes pattern |
| `smm_communicate.bin` | SMM | Communicate-buffer marker |
| `option_rom_overflow.bin` | Option ROM | Oversized size field |
| `pkfail_test_key.bin` | PKfail | “DO NOT TRUST” / AMI test PK strings |
| `siglist_truncated.bin` | Signature list | Short EFI_SIGNATURE_LIST |
| `bootloader_grub_fragment.bin` | Bootloader | GRUB-style fragment |
| `byovd_monitor_marker.bin` | BYOVD | SIVX64 / ASTRA64 / ArgusMonitor strings |
| `mbr_bootkit_sector.bin` | MBR bootkit | 512-byte sector with 55 AA and BOOTKIT OEM |
| `hypervisor_svm_vmx.bin` | Hypervisor | VMRUN / VMXON / VMMCALL markers |
| `measured_boot_tpm.bin` | Measured boot | TCG event-log style strings |
| `byovd/*.sys` | BYOVD drivers | Public research copies from sai2fast/Vulnerable-Monitors |
| `rom_flash/rom1.bin` … `rom3.bin` | ROM | 1 MiB ROM images |
| `rom_flash/bl31.bin`, `bl32.bin`, `bl33.bin` | ATF stages | ARM Trusted Firmware style stages |
| `rom_flash/flash_header.bin` | Flash header | First 256 KiB of a flash image |
| `lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd` | Real LogoFAIL | Insyde BIOS LTCN25WW with vulnerable BmpDecoderDxe (CVE-2023-40238) |

**Quick examples**
```bash
python3 scripts/rule_scanner.py --rules rules/ samples/logofail_bmp_crafted.bin
python3 scripts/analyze_crash.py samples/cve-2026-97631-pxe-overflow.bin --offset 0x20 --report ./reports/pxe.md
python3 scripts/simple_fuzzer.py samples/cve-2026-97631-pxe-overflow.bin -n 5 -o ./mutants
python3 scripts/verify_pkfail.py samples/pkfail_test_key.bin
python3 scripts/verify_pkfail.py keys/AmiTestPk00.p7
./scripts/prepare_qemu_repro.sh -a aarch64 -o ./qemu_arm samples/good_ovmf_like.bin samples/logofail_bmp_crafted.bin
```

### Real LogoFAIL image

`samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd` is a historical Lenovo IdeaPad Slim 3 15IAH8 BIOS (LTCN25WW / Insyde) that contains BmpDecoderDxe vulnerable to LogoFAIL.  
Feed it to the rule scanner or analyzer; full reproduction still needs the DXE module extracted and loaded under a suitable OVMF setup.

### PKfail test keys (`keys/`)

CERT/CC AMI test Platform Key certificates (`AmiTestPk00.p7`–`AmiTestPk03.p7`).  
`verify_pkfail.py` detects the “DO NOT TRUST” / “AMI Test PK” markers locally and can optionally attempt a best-effort upload to pk.fail (not an official client).

### Ready-made QEMU disks (`samples/qemu_disks/`)

`scripts/check_qemu_disks.sh` creates missing images via `generate_qemu_disks.sh` (FAT payload volumes for x64/aarch64/riscv64 and a small OVMF_VARS placeholder).  
`prepare_qemu_repro.sh` calls the checker automatically.

```bash
bash scripts/check_qemu_disks.sh
```

## Toolchain Prerequisites

Installed by `deploy.sh` / `deploy.ps1` when missing (see **Environment & Dependency Installation**):

- Python 3.8+ with `capstone` and `keystone`
- Multi-arch QEMU system emulators
- ROP tools: ROPgadget, ropper, pwntools (exrop optional)

`./deploy.sh` installs AFL++ when the package manager has it, and builds the instrumented harness with `scripts/build_afl_harness.sh`.


## Directory Layout

```
BootFuzz/
├── README.md                      # This document
├── LICENSE                        # MIT License
├── Makefile                       # Test runner (make test)
├── deploy.sh                      # Idempotent Linux and macOS environment bootstrap
├── deploy.ps1                     # Idempotent Windows environment bootstrap
├── assets/                        # Logo and diagrams
│   ├── boot_fuzz_logo.jpg         # Project logo
│   ├── architecture.jpg
│   └── qemu-exploit-env.jpg
├── docs/                          # Additional notes (notable CVEs, etc.)
│   └── notable_cves.md
├── keys/                          # CERT/CC AMI test Platform Keys (PKfail)
│   ├── AmiTestPk00.p7 … AmiTestPk03.p7
│   ├── Ami-windowspk_content.bin
│   ├── CERTCC_README.md
│   └── firmware/                  # Firmware signing certs and RSA pubs
├── rules/                         # FwHunt-style YAML vulnerability rules
├── samples/                       # Synthetic payloads + real vulnerable firmware
│   ├── lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd
│   ├── logofail_*.bin / pkfail_test_key.bin / …
│   ├── qemu_disks/                # Ready-made FAT volumes and OVMF_VARS
│   ├── rom_flash/                 # ROM images, ATF stages, flash header
│   └── byovd/                     # Public BYOVD hardware-monitor drivers
├── scripts/                       # All analysis, fuzz, exploit, and lab tools
│   ├── analyze_crash.py           # Capstone windowed disassembly
│   ├── assemble_payload.py        # Keystone assembler
│   ├── build_rop_payload.py       # Interactive ROP / SetVariable / call / SMM builder
│   ├── byte_reader.py             # Bounds-checked reader used by parsers and tests
│   ├── check_qemu_disks.sh        # Verify ready-made QEMU disks exist
│   ├── craft_attack_flash.py      # Splice a payload into a flash template
│   ├── efi_decompress.py          # EFI standard and Tiano decompressors
│   ├── ffs_fv_scanner.py          # Walk FV/FFS volumes and extract modules
│   ├── gdb_load_symbol.py         # Emit a GDB add-symbol-file command
│   ├── generate_exploit.py        # Turn a payload into a delivery helper
│   ├── generate_payload.py        # CVE-class seed generator
│   ├── generate_qemu_disks.sh     # Create FAT volumes and OVMF variable store
│   ├── generate_rop.py            # Gadget search + chain stub
│   ├── ghidra_loader.py           # Ghidra headless / processor config
│   ├── prepare_qemu_repro.sh      # Build interactive QEMU lab
│   ├── rule_scanner.py            # YAML rule matcher
│   ├── simple_fuzzer.py           # Mutants plus AFL++ (instrumented / QEMU / dumb)
│   ├── uefi_image.py              # IFD, PE/TE, UI names, NVRAM helpers
│   ├── uefi_extract.py            # Optional UEFIExtract hand-off
│   ├── binwalk_handoff.py         # Optional binwalk first pass
│   ├── uefi_key_tool.py           # PK / KEK / db / dbx material builder
│   └── verify_pkfail.py           # Local + optional online PKfail check
└── tests/                         # Unit and effectiveness tests
    ├── fixtures/                  # Expected serial logs and markers
    ├── test_all.py                # Broad script/rule smoke tests
    ├── test_build_rop_payload.py  # ROP builder unit tests
    ├── test_byte_reader.py        # Bounds-checked reader
    ├── test_deploy_and_rop_arch.py # macOS deploy branch + ROP arches
    ├── test_effectiveness.py      # Rule hits and payload markers
    ├── test_keys_and_vulns.py     # PKfail / LogoFAIL verification
    ├── test_qemu_disks.py         # check/generate QEMU disk scripts
    ├── test_qemu_exploit.py       # Differential QEMU serial markers
    ├── test_uefi_key_tool.py      # PK/KEK/db material helper
    └── test_vulnerable_images_qemu.py # LogoFAIL / PKfail lab fixtures
```

## Sample Boot Images

Synthetic class markers are listed in the **Samples** table above (do not duplicate them here). They are not full firmware images.

### Real vulnerable IBV firmware

The package includes one full real-world vulnerable firmware image:

- **File**: `samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd`
- **Origin**: Lenovo IdeaPad Slim 3 15IAH8, BIOS version LTCN25WW (Insyde InsydeH2O)
- **Vulnerability**: Contains the vulnerable `BmpDecoderDxe` module (BRLY-LOGOFAIL-2023-002 / CVE-2023-40238). Crafted BMP images with negative/zero height or RLE compression trigger out-of-bounds writes during DXE logo parsing.
- **How obtained**: Public download from Lenovo support (older BIOS packages remain available via predictable URLs such as `https://download.lenovo.com/consumer/mobiles/ltcn25ww.exe`). Extract the `.fd` with 7-Zip.
- **Usage**: Feed the `.fd` to the rule scanner or analyzer. The 26 MiB image is not a drop-in OVMF pflash. Full LogoFAIL reproduction requires extracting `BmpDecoderDxe` (UEFITool), patching the infinite-loop check if needed, and loading it under a suitable firmware environment as described in public PoCs.

### Obtaining additional real vulnerable boot images

1. Clone the relevant open-source tree (EDK II, U-Boot, GRUB2, TF-A).
2. Check out a commit or tag **immediately before** the fix for the CVE of interest.
3. Build for a QEMU target (`OvmfPkgX64`, `qemu_arm64`, etc.).
4. Point BootFuzz’s analyzer, rule scanner, or QEMU preparer at the resulting binary.

See `docs/notable_cves.md` for the mapping between CVEs and upstream projects.

## Notable CVEs

A short catalog of boot-stage vulnerabilities suitable for lab reproduction is maintained in `docs/notable_cves.md`.

**Real issues referenced by this tree:**
- LogoFAIL / CVE-2023-40238 (Insyde BmpDecoderDxe — see the Lenovo sample)
- PKfail / CVE-2024-8105 (AMI test Platform Key)
- CVE-2020-10713 (BootHole – GRUB2)

**Synthetic lab stand-ins (not assigned CVEs):**
- CVE-2026-97631 (PXE-style overflow pattern)
- CVE-2026-33243 (FIT hashed-nodes pattern)
- CVE-2026-71972 (RLE8 splash pattern)
- CVE-2026-25262 (truncated ELF header pattern)

The synthetic samples exercise the analyzer against patterns associated with these classes. They are not proof of a real CVE.

## License

This project is licensed under the [MIT License](https://github.com/mayday5000/BootFuzz/blob/main/LICENSE). Copyright (c) 2026 Damian Andres Ulanowicz.

### Third-party materials

- Files under `keys/` (AmiTestPk*.p7, Ami-windowspk_content.bin, CERTCC_README.md) are taken from the CERT/CC PKfail repository (https://github.com/CERTCC/PKfail). They are provided for detection and research use only. See the original CERT/CC license and README for terms.
- The Lenovo IdeaPad Slim 3 BIOS image in `samples/` is a publicly available historical firmware used solely for LogoFAIL / CVE-2023-40238 research. It remains subject to the original vendor license.
- Binarly pk.fail is an online service; the local `verify_pkfail.py` script implements only string matching against publicly documented indicators. It is not an official Binarly product.
