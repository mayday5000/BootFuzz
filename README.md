# BootFuzz

Boot Image Analysis, Fuzzing, and Exploitation Lab for Offensive Security Researchers (Capstone, Keystone, Ghidra, QEMU, libAFL, ROPgadget)

BootFuzz is a practical toolkit for Offensive Security Researchers. It takes a UEFI Platform/Firmware image, bootloader, router firmware, or extracted module and supports the full loop from initial reconnaissance (rules, disassembly, Ghidra) through mutation, known-pattern detection, crash analysis, ROP-chain construction, and interactive QEMU exploitation.

Technologies used:

- **Capstone** for multi-architecture disassembly of faulting regions
- **Keystone** for assembling textual stubs into binary payloads
- **Ghidra** (headless or manual) for loading boot images and modules with the correct processor config
- **QEMU** system emulation (x86_64, AArch64, ARM, RISC-V, MIPS, PowerPC, SPARC) for interactive labs with GDB, logging, and memory dumps
- **libAFL / AFL++ hand-off** for coverage-guided fuzzing (mutants from `scripts/simple_fuzzer.py`)
- **ROP tools** — ROPgadget, ropper, pwntools, and optional exrop for gadget search and chain generation
- **FwHunt-style YAML rules** for matching LogoFAIL, PKfail, FIT, SMM, DXE, and related patterns

## Purpose

Boot-stage code runs with high privileges and before most host defenses exist. Successful exploitation at this layer can yield persistence that survives OS reinstalls, Secure Boot bypasses, or early code execution. BootFuzz is built to help a researcher:

- Quickly inspect an unknown boot image or router firmware extracted from a device.
- Match the image against known vulnerability patterns (LogoFAIL, PKfail, FIT, SMM, option ROM, signature lists).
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
- **libAFL / AFL++ hand-off** – `scripts/simple_fuzzer.py` produces mutants from a seed. It does not link against libAFL or AFL++. Pass `--afl` or `--libafl` to print the command for an external harness; the QEMU lab provides the execution environment.
- **QEMU image emulation** – `scripts/prepare_qemu_repro.sh` builds an interactive lab (GDB stub, serial logging, memory dump) for the selected architecture. aarch64 virt and riscv64 virt support virtualization and early-boot analysis; mips malta and ppc cover common router and IoT boards.
- **Ghidra target reversing / analysis** – `scripts/ghidra_loader.py` is aimed at boot images and extracted modules (the code that parses untrusted input). It auto-detects or accepts an architecture, writes a processor config, and can invoke Ghidra headless when `GHIDRA_HOME` is set. Payload analysis is supported but secondary.
- **YAML rule scanner** – FwHunt-style matching for LogoFAIL, PKfail, FIT, SMM callout, DXE protocol, option ROM, and signature-list patterns.
- **Platform Key / PKfail key management and verification** – the `keys/` directory contains the CERT/CC distributed AMI test Platform Key certificates (`AmiTestPk00.p7`–`AmiTestPk03.p7` and related content). `scripts/verify_pkfail.py` performs local string matching for the well-known “DO NOT TRUST” / “AMI Test PK” indicators inside a firmware image or extracted PK variable, and can optionally attempt an online check against Binarly’s pk.fail service. This supports detection and research of CVE-2024-8105 / VU#455367 style default-key issues before or during deeper analysis.
- **UEFI key / variable material** – `scripts/uefi_key_tool.py` prepares PK, KEK, db, and dbx blobs (wrap an existing cert, emit a placeholder, or copy the built-in AMI test Platform Key). The interactive ROP builder calls it automatically.
- **ROP payload builder** – `scripts/build_rop_payload.py` combines gadget search, interesting-function discovery (`SetVariable`, `AllocatePool`, …), and final byte-buffer emission for goals such as `setvariable`, `call`, `write_mem`, or `shellcode`.
- **Exploit helper generator** – PXE injector plus non-PXE branches (LogoFAIL image, FIT, SMM/DXE, bootloader, generic) and ROP chain generation (`--type rop` stages a helper; `scripts/generate_rop.py` searches gadgets via Capstone and optional ROPgadget/ropper, then writes a chain stub).
- **CVE-tailored payload generator** – reproducible lab inputs when a real fuzzer crash is not yet available.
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

Requires Python 3 already present. Capstone is installed via `pip` if absent.

### Manual

```bash
python3 -m pip install --user capstone
```

## Building and Running Tests

```bash
make test
```


## How a Researcher Tests or Exploits a Boot Image

A typical engagement looks like this:

1. **Obtain the image**  
   Dump SPI flash, extract a BIOS update capsule, or build a historical commit of EDK II / U-Boot / GRUB just before a known fix.

2. **Reconnaissance**  
   Run the rule scanner against the image to see whether it contains patterns associated with LogoFAIL, PKfail, or other published issues.  
   Optionally run an exploratory disassembly (no offset) to understand structure.

3. **Mutation and fuzzing**  
   Generate mutants of interesting regions (boot logo, PXE options, FIT nodes, signature lists) or feed the image to an external coverage-guided fuzzer.  
   The goal is to produce inputs that crash or misbehave inside parsers.

4. **Analysis**  
   When a crash or interesting fault appears, note the offset from the emulator or fuzzer log and re-run the Capstone analyzer on that location.  
   The report shows the surrounding instructions so you can decide whether the bug is exploitable.

5. **Reproduction and exploitation attempt**  
   Use the QEMU preparer to boot the original firmware together with the crashing payload.  
   Attach GDB, set breakpoints on the faulting code, and experiment with controlled inputs.  
   If the guest later runs an OS, request a memory dump from the QEMU monitor for further analysis.

6. **Iteration**  
   Refine the payload, adjust mutation strategy, or add new YAML rules based on what you observe.

This workflow is intentionally close to the process used by Platform/Firmware research teams (including the public Binarly advisories on LogoFAIL, PKfail, and related DXE issues).

## Architecture

![BootFuzz Architecture](assets/architecture.jpg)

Complete flow from boot image through analysis, exploit-helper generation, and live QEMU interaction.

## Research / Exploit Lab Flow

![Lab Flow](assets/lab-flow.jpg)

Typical path: obtain image → rule scan / Ghidra → mutate → analyze crash → generate exploit helper → optional ROP / key material → run in QEMU lab.

## Common Use Cases Flow

### Unknown router / boot image (no prior knowledge)

```
router.bin
    │
    ▼
1. Reconnaissance (rules + disassembly + optional Ghidra)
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
python3 scripts/simple_fuzzer.py router.bin --afl                  # print external command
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
```bash
python3 scripts/build_rop_payload.py router.bin --arch mips --goal list -o ./rop_out
python3 scripts/build_rop_payload.py router.bin --goal setvariable --interactive -o ./rop_out
python3 scripts/uefi_key_tool.py --var PK --placeholder -o ./pk_material.bin
```

### Other common flows

**You already know the vulnerability class** (LogoFAIL, FIT, PXE, …)
```bash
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
gdb -ex "target remote :1234"
echo 'dump-guest-memory guest.dump' | nc 127.0.0.1 4444
```

**Rule of thumb**
- `payload.bin` = the bytes that hit the bug.
- `generate_exploit` = how to deliver those bytes.
- `build_rop_payload` / `generate_rop` = how to turn a control-flow hijack into useful actions (only when you need it).
- `uefi_key_tool` = how to prepare PK/KEK/db/dbx material for a SetVariable-style goal.

## QEMU Exploitation Environment

![QEMU Environment](assets/qemu-exploit-env.jpg)

The exploit binary (for example a PXE packet injector) runs on the host and delivers input to the boot image executing inside QEMU. Serial console, GDB stub, log file, and memory dump are all available.

## Core Components

### Multi-architecture support

The analyzer, assembler, Ghidra loader, and QEMU lab accept an architecture parameter (or auto-detect it). The full set of supported architectures is listed in the Target Architectures section above. Pass `--arch` to the Python tools and `-a` / `--arch` to `prepare_qemu_repro.sh`. The deploy scripts install the corresponding QEMU system emulators when they are missing.

### Crash Analyzer

- `scripts/byte_reader.py` – bounds-checked reader used by analysis tools and tests
`scripts/analyze_crash.py` produces a Capstone disassembly report for a boot image or module.  
Omit `--offset` for an exploratory pass over the start of an unknown image. Supply `--offset` once a fuzzer or emulator has identified a faulting location. Markdown and JSON reports are written.

### Mutational Fuzzer

`scripts/simple_fuzzer.py` creates mutated copies of a seed. Use it to stress image parsers, option buffers, or signature structures before moving to a full coverage-guided fuzzer.

### Rule Scanner

`scripts/rule_scanner.py` matches the binary against YAML rules modelled on the FwHunt style. Current sample rules target LogoFAIL image-parser markers (BMP, PNG, GIF), PKfail-style default keys, FIT image structures, SMM callout heuristics, DXE protocol patterns, option-ROM signatures, and truncated signature-list markers. Add your own rules as you discover new patterns.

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


### ROP Payload Builder

`scripts/build_rop_payload.py` is the higher-level tool that turns a control-flow hijack into a usable byte buffer.  
It scans the image for interesting function names (`SetVariable`, `AllocatePool`, `LocateProtocol`, `SmmCommunicate`, …), reuses the Capstone gadget search from `generate_rop.py`, and emits `final_payload.bin` for a chosen goal (`setvariable`, `call`, `write_mem`, `shellcode`, `smm`, or `list`).  
Pass `--interactive` to have it list common UEFI variables, discovered functions, or SMM targets and let you pick by number. It can also call `uefi_key_tool.py` to prepare PK/KEK/db/dbx material.

### UEFI Key / Variable Tool

`scripts/uefi_key_tool.py` prepares lab material for Secure Boot variables.  
It wraps an existing certificate or `.db` file into a minimal `EFI_SIGNATURE_LIST`, emits a recognizable placeholder blob, or copies the built-in CERT/CC AMI test Platform Key. The interactive ROP builder invokes it automatically when you choose to generate or use a test key.

### PKfail Verifier

`scripts/verify_pkfail.py` scans a firmware image, extracted PK variable, or certificate for the well-known AMI test Platform Key strings (“DO NOT TRUST”, “AMI Test PK”).  
It supports an optional best-effort online check against Binarly’s pk.fail service. Use it early in reconnaissance on any UEFI image that may contain a default or test Platform Key.

### Ghidra Image Analysis

The Ghidra loader (`scripts/ghidra_loader.py`) is primarily intended for boot images, Platform/Firmware volumes, and extracted modules (DXE drivers, PEI modules, bootloaders, option ROMs). That is where the parser code lives; analyzing those modules shows the vulnerable functions, data flows, and call sites.

A small crafted payload can also be loaded when you need to inspect the exact bytes that will be fed to a parser, but that is secondary. The loader auto-detects architecture (or accepts `--arch`), writes a processor config, and can invoke Ghidra headless when `GHIDRA_HOME` is set.

## Disassembly (Capstone, x86_64)

```asm
...
```
```

### Generate mutants

**Input:**
```bash
python3 scripts/simple_fuzzer.py samples/known_issue_pxe_overflow.bin -n 5 -o /tmp/mutants/
```

**Output:**
```
[+] Wrote /tmp/mutants/mutant_0000.bin (516 bytes)
[+] Wrote /tmp/mutants/mutant_0001.bin (516 bytes)
...
[+] Generated 5 mutants in /tmp/mutants
```

### Rule-based scan (FwHunt-style)

**Input:**
```bash
python3 scripts/rule_scanner.py --rules rules/ samples/known_issue_pxe_overflow.bin
```

**Output (when a rule matches):**
```
BRLY-LOGOFAIL-IMAGE-PARSER: hex_pattern:424d...
[+] Scanned known_issue_pxe_overflow.bin against the loaded rule(s); 1 match(es)
```

### Prepare a QEMU reproduction directory

**Input:**
```bash
./scripts/prepare_qemu_repro.sh samples/good_ovmf_like.bin samples/known_issue_pxe_overflow.bin /tmp/qemu_repro
```

**Output:**
```
[+] QEMU reproduction directory prepared at: /tmp/qemu_repro
[+] See /tmp/qemu_repro/README_REPRO.md
```

The generated `README_REPRO.md` contains the exact `qemu-system-x86_64` command line.

## Scripts

See **Common Use Cases Flow** above for end-to-end command sequences (unknown image, known CVE class, external crash, ROP, PKfail, Ghidra, full QEMU lab).


### deploy.sh / deploy.ps1

Idempotent environment bootstrap. Checks for required compilers and the Capstone Python module; installs only what is missing. Run once per machine before using the analyzer or tests.

### scripts/generate_payload.py

Synthesizes a CVE-class `payload.bin` when you do not yet have a crashing mutant.  
Use it to create a reproducible lab input, then feed the result to `generate_exploit.py` or to the fuzzer as a new seed.

### scripts/generate_exploit.py

Turns a crashing input into a delivery helper. The `--type` flag selects the branch: `pxe` for a UDP injector, or one of the non-PXE branches (`logofail`, `fit`, `smm`, `dxe`, `bootloader`, `generic`) that stage an image or payload for the guest.

### scripts/verify_pkfail.py

Local verification of Platform Key material for PKfail (CVE-2024-8105 / VU#455367).  
Scans a firmware image, extracted PK variable, or certificate file for the well-known AMI test Platform Key subject strings (“DO NOT TRUST”, “AMI Test PK”).  
When the optional `--online` flag is given and network is available, it also attempts a best-effort upload to Binarly’s pk.fail checker.  
Use it early in reconnaissance on any UEFI image that may contain a default or test Platform Key, and as a unit-test target for the keys under `keys/`.

```bash
python3 scripts/verify_pkfail.py keys/AmiTestPk00.p7
python3 scripts/verify_pkfail.py samples/pkfail_test_key.bin
python3 scripts/verify_pkfail.py --online samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd
```

### scripts/prepare_qemu_repro.sh

Creates a self-contained directory containing the Platform/Firmware image, the payload, and a README with the exact QEMU command line. Use after the analyzer has identified a crashing input.

### scripts/generate_rop.py

Searches a boot image or module for simple ROP gadgets (Capstone scan, plus ROPgadget or ropper output when those tools are installed) and writes a chain stub. `scripts/generate_exploit.py --type rop --module <image>` invokes this script automatically.

External ROP tools worth installing for fuller results:

- [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) — multi-arch gadget search + `--ropchain`
- [ropper](https://github.com/sashs/Ropper) — Capstone-based, supports x86/ARM/MIPS/PPC/SPARC
- pwntools `ROP` class (x86/x64)
- [exrop](https://github.com/d4em0n/exrop) (symbolic, x86-64)




### scripts/uefi_key_tool.py

Prepares lab material for Secure Boot variables (PK, KEK, db, dbx).  
It can wrap a certificate you already have, emit a recognizable placeholder, or copy the built-in CERT/CC AMI test Platform Key.

```bash
# Placeholder test blob
python3 scripts/uefi_key_tool.py --var PK --placeholder -o ./pk_material.bin

# Wrap your own cert
python3 scripts/uefi_key_tool.py --var db --input mycert.der -o ./db_material.bin

# Use the built-in AMI test PK
python3 scripts/uefi_key_tool.py --var PK --use-ami-test-pk -o ./ami_pk.bin
```

The interactive mode of `build_rop_payload.py` calls this tool automatically when you choose “generate a placeholder” or “use the AMI test key”.

### scripts/build_rop_payload.py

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
The chosen file offset becomes the placeholder call target (with a clear warning that it is not the real function pointer).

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

**What you can actually exploit** once you have a control-flow hijack, a delivery method, and gadgets depends entirely on the image:

| Goal | Needs in the image | Typical result |
|------|--------------------|----------------|
| `setvariable` | Runtime Services `SetVariable` (or a callable pointer to it) | Persist a boot entry, clear or replace the Platform Key, disable Secure Boot |
| `call` | Any useful function address | Reuse existing firmware logic (protocol install, memory copy, …) |
| `write_mem` | A store / mov gadget | Patch a return address, a function pointer, or a security flag |
| `shellcode` | Executable landing zone or a stack pivot | Run arbitrary code you supply |
| SMM path | `SmmCommunicate` reachable | Attempt a callout into SMM if the interface is present |

The builder never claims the chain is correct; it gives you a starting buffer and documents the missing pieces (real function pointers, missing pop gadgets, NX, etc.). You still feed `final_payload.bin` to `generate_exploit.py` and `prepare_qemu_repro.sh` exactly like any other payload.


### scripts/ghidra_loader.py

Loads a boot image or extracted module into a Ghidra-ready config. Auto-detects architecture or accepts `--arch`, writes a processor config (processor, variant, size, endian), and can invoke Ghidra headless when `GHIDRA_HOME` is set. Primary target is the Platform/Firmware image or module that contains the parser.

## Tools and Options Reference

This section lists every tool, every option, what the option does, and two or three concrete input/output examples.

### analyze_crash.py

Disassembles a region of a boot image or module with Capstone and writes Markdown + JSON reports.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `input` (positional) | Binary to examine | Entire file is read into memory |
| `--offset OFFSET` | Centre of the disassembly window | Hex (`0x1a4c`) or decimal. Default 0 (exploratory) |
| `--window-before N` | Bytes of context before the offset | Default 16 |
| `--window-after N` | Bytes of context after the offset | Default 64 |
| `--report FILE` | Markdown report path | JSON is written next to it with `.json` suffix |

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

### simple_fuzzer.py

Creates mutated copies of a seed binary for testing parsers.

| Option | Purpose | How it works |
|--------|---------|--------------|
| `seed` (positional) | Input binary | Read once; each mutant is derived from it |
| `-n` / `--count N` | Number of mutants | Default 10 |
| `-o` / `--output DIR` | Destination directory | Created if missing |
| `--intensity F` | Fraction of bytes to flip | 0.0–1.0, default 0.05 |
| `--seed-rng N` | Reproducible random sequence | Same seed + same intensity always yields the same mutants |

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

### rule_scanner.py

Matches a binary against FwHunt-style YAML rules (LogoFAIL, PKfail, custom patterns).

| Option | Purpose | How it works |
|--------|---------|--------------|
| `input` (positional) | Binary to scan | Whole file is searched |
| `--rules PATH` | Rule file or directory | Directory is scanned recursively for `*.yml` |
| `--quiet` | Suppress the summary line | Only matching lines are printed |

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
[*] GDB stub listening on tcp::1234
[*] Serial + monitor output -> qemu_serial.log
[*] If the guest panics, a memory dump will be written to guest_crash.dump

BdsDxe: loading Boot0001 "UEFI QEMU HARDDISK QM00001 "
BdsDxe: starting Boot0001 "UEFI QEMU HARDDISK QM00001 "
...
```

All of that text is also appended to `qemu_serial.log`.  
From a second terminal you can request a memory dump at any moment:

```bash
echo 'dump-guest-memory guest_crash.dump' | nc 127.0.0.1 4444
```

The file `guest_crash.dump` then contains a raw snapshot of guest physical memory.


## Disassembly (Capstone, aarch64)

Real Capstone output for a short ARM64 sequence (mov / add / ret):

```asm
0x00001000:  mov      x0, #1
0x00001004:  mov      x1, #2
0x00001008:  add      x2, x0, x1
0x0000100c:  ret
```

Generate the same style of report for any architecture:

```bash
python3 scripts/analyze_crash.py --arch aarch64 samples/good_ovmf_like.bin --report ./reports/arm.md
python3 scripts/analyze_crash.py --arch riscv64 samples/cve-2026-33243-fit-bypass.bin --report ./reports/riscv.md
```

### Ghidra examples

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
| `fit_image_parser.yml` | FDT magic and FIT-related strings | CVE-2026-33243 (U-Boot / Barebox FIT verification bypass via unsigned `hashed-nodes`). |
| `smm_callout_heuristic.yml` | SMM / SMRAM / Communicate strings and a known volume GUID | Classic SMM callout issues (Binarly BRLY-2021-011 / CVE-2021-33627 and similar). Combined DXE/SMM drivers that call back into DXE from SMM. |
| `dxe_protocol_misuse.yml` | LocateProtocol / HandleProtocol strings and an HII protocol GUID | DXE protocol misuse patterns seen in several Binarly advisories (for example BRLY-2022-001). |
| `option_rom_overflow.yml` | Option ROM signature (55 AA) and PXE strings | Legacy option-ROM and PXE option buffer handling issues, including the long-standing EDK II PXE ICMP overflow class (CVE-2026-97631). |
| `signature_list_truncated.yml` | Truncated EFI_SIGNATURE_LIST markers | Malformed signature list parsing (related to Secure Boot variable handling). |

Run the scanner against any binary:

```bash
python3 scripts/rule_scanner.py --rules rules/ samples/logofail_bmp_crafted.bin
python3 scripts/rule_scanner.py --rules rules/logofail_png_parser.yml samples/logofail_png_ihdr.bin
```


## Samples

The `samples/` directory contains synthetic binaries that exercise the tools. Each can be used as a seed for the fuzzer, as input to the analyzer, or as a payload for the exploit helper.

### good_ovmf_like.bin
Clean MZ-style header (no known issue).

```bash
python3 scripts/analyze_crash.py samples/good_ovmf_like.bin --report ./reports/good.md
```
```
[+] Markdown report written to ./reports/good.md
[+] JSON report written to ./reports/good.json
```

### cve-2026-97631-pxe-overflow.bin / known_issue_pxe_overflow.bin
516-byte buffer that exceeds a typical PXE ICMP error area.

```bash
python3 scripts/simple_fuzzer.py samples/cve-2026-97631-pxe-overflow.bin -n 5 -o ./mutants
python3 scripts/generate_exploit.py samples/cve-2026-97631-pxe-overflow.bin --type pxe -o ./exploit_pxe
```
```
[+] Wrote ./mutants/mutant_0000.bin ...
[+] PXE injector written to ./exploit_pxe/pxe_injector.py
```

### logofail_bmp_crafted.bin / logofail_png_ihdr.bin
LogoFAIL-style image markers.

```bash
python3 scripts/rule_scanner.py --rules rules/ samples/logofail_bmp_crafted.bin
python3 scripts/generate_payload.py --cve logofail-bmp -o ./logo.bin
```
```
BRLY-LOGOFAIL-IMAGE-PARSER: hex_pattern:424d...
[+] Wrote 178-byte logofail-bmp payload to ./logo.bin
```

### cve-2026-33243-fit-bypass.bin / fit_hashed_nodes.bin
FIT / FDT markers for U-Boot style verification bypass testing.

```bash
python3 scripts/analyze_crash.py --arch riscv64 samples/cve-2026-33243-fit-bypass.bin --report ./reports/fit.md
python3 scripts/generate_exploit.py samples/cve-2026-33243-fit-bypass.bin --type fit -o ./exploit_fit
```

### smm_communicate.bin / option_rom_overflow.bin / pkfail_test_key.bin / siglist_truncated.bin / bootloader_grub_fragment.bin
Additional class markers for SMM, option ROM, default keys, truncated signature lists, and bootloader fragments.

```bash
python3 scripts/rule_scanner.py --rules rules/ samples/smm_communicate.bin
python3 scripts/generate_payload.py --cve smm -o ./smm.bin
python3 scripts/generate_exploit.py ./smm.bin --type smm -o ./exploit_smm
```

### Multi-arch QEMU lab

```bash
./scripts/prepare_qemu_repro.sh -a aarch64 -o ./qemu_arm samples/good_ovmf_like.bin samples/logofail_bmp_crafted.bin
./scripts/prepare_qemu_repro.sh -a riscv64 -o ./qemu_riscv samples/cve-2026-33243-fit-bypass.bin samples/fit_hashed_nodes.bin
```
```
[+] Reproduction directory created: ./qemu_arm
[+] Launch with: cd ./qemu_arm && ./run_qemu.sh
```

The generated `run_qemu.sh` selects `qemu-system-aarch64` (virt machine with virtualization) or `qemu-system-riscv64` (virt + OpenSBI) according to the architecture. These virt machines support ARM64 virtualization research, guest isolation testing, and RISC-V early-boot analysis.

### Real LogoFAIL sample: lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd

This is a real historical Lenovo IdeaPad Slim 3 15IAH8 BIOS image (LTCN25WW / Insyde) known to contain BmpDecoderDxe vulnerable to LogoFAIL (CVE-2023-40238 / Binarly research).

```bash
python3 scripts/rule_scanner.py --rules rules/ samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd
python3 scripts/analyze_crash.py samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd --report ./reports/lenovo.md
./scripts/prepare_qemu_repro.sh -o ./qemu_lenovo samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd samples/logofail_bmp_crafted.bin
```

The scanner will flag image-parser patterns. Full reproduction still requires extracting and (if needed) patching the DXE module, then loading under OVMF as described in public LogoFAIL PoCs.

### PKfail test keys (keys/)

The `keys/` directory contains the public AMI test Platform Key certificates distributed by CERT/CC for detection and mitigation of PKfail (CVE-2024-8105 / VU#455367):

- `AmiTestPk00.p7` – `AmiTestPk03.p7` : PKCS#7 files containing the well-known “DO NOT TRUST – AMI Test PK” certificates.
- `Ami-windowspk_content.bin` : content used by the CERT/CC update script.
- `CERTCC_README.md` : original mitigation guidance.

```bash
python3 scripts/verify_pkfail.py keys/AmiTestPk00.p7
python3 scripts/verify_pkfail.py samples/pkfail_test_key.bin
python3 scripts/verify_pkfail.py --online samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd   # optional network
```

```
[!] PKfail indicators found in AmiTestPk00.p7:
    - DO NOT TRUST
    - AMI Test PK
[!] This image likely contains an untrusted AMI test Platform Key.
```

The local checker looks for the subject strings documented by Binarly. The online path is a best-effort call to https://pk.fail/; the authoritative check remains the web service or an offline scan of the PK variable with `efi-readvar`.

### Ready-made QEMU disks (samples/qemu_disks/)

When pre-built disk images are absent, `scripts/check_qemu_disks.sh` detects the gap and calls `scripts/generate_qemu_disks.sh`. The generator creates:

- `fat_payload_x64.img`, `fat_payload_aarch64.img`, `fat_payload_riscv64.img` (16 MiB raw FAT-compatible images)
- `ovmf_vars_x64.fd` (4 MiB placeholder for NVRAM)

```bash
bash scripts/check_qemu_disks.sh
ls -lh samples/qemu_disks/
```

`prepare_qemu_repro.sh` invokes the checker automatically so a lab always has a usable payload volume.

## Toolchain Prerequisites

- Python 3.8+ with the `capstone` and `keystone` packages (installed by `deploy.sh` / `deploy.ps1` if missing)
- Multi-arch QEMU system emulators (installed by the deploy scripts if missing)
- ROP tools: ROPgadget, ropper, pwntools, and optional exrop (installed by the deploy scripts if missing)
- Optional: AFL++ / Qiling for coverage-guided fuzzing of real modules


### QEMU differential exploitation check

`tests/test_qemu_exploit.py` boots real OVMF under QEMU twice:

1. **Baseline** — OVMF alone. Serial reaches `UEFI Interactive Shell` and does not contain `FS0:`.
2. **Exploit** — OVMF plus a FAT volume holding BootFuzz samples. Serial contains `FS0:` and `BdsDxe: failed to load Boot0002 "UEFI Misc Device"`.

Those two markers are the unit-test definition of a successful payload delivery. Full code execution of LogoFAIL or PKfail still requires a vulnerable IBV image; the synthetic samples demonstrate that the payload disk is enumerated and available to the firmware.

Fixtures: `tests/fixtures/qemu_baseline_serial.log` and `tests/fixtures/qemu_exploit_serial.log`.

Additional fixtures tailored for the vulnerable images live in the same directory:

- `qemu_logofail_vulnerable_baseline.log` / `qemu_logofail_vulnerable_crafted.log` – expected serial markers when a crafted BMP (LogoFAIL / CVE-2023-40238) is staged against a vulnerable Insyde image such as the Lenovo IdeaPad Slim 3 LTCN25WW BIOS.
- `qemu_pkfail_keys_on_disk.log` – expected enumeration of the CERT/CC AMI test Platform Key files on the payload volume.

The corresponding test module is `tests/test_vulnerable_images_qemu.py`. It verifies that `prepare_qemu_repro.sh` accepts the real Lenovo `.fd` plus the crafted BMP, that a FAT volume containing the crafted image and the AMI test keys is enumerated under QEMU (`FS0:`), and that `verify_pkfail.py` still detects the known indicators on the staged key material.

## Directory Layout

```
BootFuzz/
├── README.md                      # This document
├── LICENSE                        # MIT License
├── Makefile                       # Test runner (make test)
├── deploy.sh                      # Idempotent Linux environment bootstrap
├── deploy.ps1                     # Idempotent Windows environment bootstrap
├── assets/                        # Architecture and flow diagrams
│   ├── architecture.jpg
│   ├── lab-flow.jpg
│   └── qemu-exploit-env.jpg
├── docs/                          # Additional notes (notable CVEs, etc.)
│   └── notable_cves.md
├── keys/                          # CERT/CC AMI test Platform Keys (PKfail)
│   ├── AmiTestPk00.p7 … AmiTestPk03.p7
│   ├── Ami-windowspk_content.bin
│   └── CERTCC_README.md
├── rules/                         # FwHunt-style YAML vulnerability rules
├── samples/                       # Synthetic payloads + real vulnerable firmware
│   ├── lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd
│   ├── logofail_*.bin / pkfail_test_key.bin / …
│   └── qemu_disks/                # Ready-made FAT volumes and OVMF_VARS
├── scripts/                       # All analysis, fuzz, exploit, and lab tools
│   ├── analyze_crash.py           # Capstone windowed disassembly
│   ├── assemble_payload.py        # Keystone assembler
│   ├── build_rop_payload.py       # Interactive ROP / SetVariable / call / SMM builder
│   ├── byte_reader.py             # Bounds-checked reader used by parsers and tests
│   ├── check_qemu_disks.sh        # Verify ready-made QEMU disks exist
│   ├── generate_exploit.py        # Turn a payload into a delivery helper
│   ├── generate_payload.py        # CVE-class seed generator
│   ├── generate_qemu_disks.sh     # Create FAT volumes and OVMF variable store
│   ├── generate_rop.py            # Gadget search + chain stub
│   ├── ghidra_loader.py           # Ghidra headless / processor config
│   ├── prepare_qemu_repro.sh      # Build interactive QEMU lab
│   ├── rule_scanner.py            # YAML rule matcher
│   ├── simple_fuzzer.py           # Mutational fuzzer + AFL++/libAFL hand-off
│   ├── uefi_key_tool.py           # PK / KEK / db / dbx material builder
│   └── verify_pkfail.py           # Local + optional online PKfail check
└── tests/                         # Unit and effectiveness tests
    ├── fixtures/                  # Expected serial logs and markers
    ├── test_all.py
    ├── test_build_rop_payload.py
    ├── test_effectiveness.py
    ├── test_keys_and_vulns.py
    ├── test_qemu_exploit.py
    ├── test_uefi_key_tool.py
    └── test_vulnerable_images_qemu.py
```

## Sample Boot Images

The package ships with small synthetic binaries that illustrate the shapes of known vulnerability classes.  
They are **not** full Platform/Firmware images extracted from real devices. Real vulnerable Platform/Firmware must be obtained separately (see below).

| File | Represents | Notes |
|------|------------|-------|
| `lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd` | Full Insyde-based UEFI firmware (LogoFAIL / BmpDecoderDxe) | Real IBV image from Lenovo IdeaPad Slim 3 15IAH8, BIOS LTCN25WW (pre-patch). Contains vulnerable BmpDecoderDxe that parses crafted BMP logos. 26 MiB. |
| `cve-2026-97631-pxe-overflow.bin` | PXECUTE-class oversized PXE option | Synthetic buffer for analyzer / rule tests |
| `cve-2026-33243-fit-bypass.bin` | FIT `hashed-nodes` verification bypass pattern | Synthetic |
| `cve-2026-25262-elf-header.bin` | Truncated ELF header (PBL-style) | Synthetic |
| `good_ovmf_like.bin` | Minimal clean PE-like stub | Negative control |

### Real vulnerable IBV firmware

The package includes one full real-world vulnerable firmware image:

- **File**: `samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd`
- **Origin**: Lenovo IdeaPad Slim 3 15IAH8, BIOS version LTCN25WW (Insyde InsydeH2O)
- **Vulnerability**: Contains the vulnerable `BmpDecoderDxe` module (BRLY-LOGOFAIL-2023-002 / CVE-2023-40238). Crafted BMP images with negative/zero height or RLE compression trigger out-of-bounds writes during DXE logo parsing.
- **How obtained**: Public download from Lenovo support (older BIOS packages remain available via predictable URLs such as `https://download.lenovo.com/consumer/mobiles/ltcn25ww.exe`). Extract the `.fd` with 7-Zip.
- **Usage**: Feed the `.fd` to the rule scanner, analyzer, or QEMU preparer. For full LogoFAIL reproduction, extract `BmpDecoderDxe` with UEFITool, patch the infinite-loop check if needed, and load it under OVMF as described in public PoCs.

### Obtaining additional real vulnerable boot images

1. Clone the relevant open-source tree (EDK II, U-Boot, GRUB2, TF-A).
2. Check out a commit or tag **immediately before** the fix for the CVE of interest.
3. Build for a QEMU target (`OvmfPkgX64`, `qemu_arm64`, etc.).
4. Point BootFuzz’s analyzer, rule scanner, or QEMU preparer at the resulting binary.

See `docs/notable_cves.md` for the mapping between CVEs and upstream projects.

## Notable CVEs

A short catalog of boot-stage vulnerabilities suitable for lab reproduction is maintained in `docs/notable_cves.md`. It covers:

- CVE-2026-97631 (PXECUTE – EDK II PXE driver)
- CVE-2026-33243 (U-Boot FIT verification bypass)
- CVE-2026-71972 (U-Boot RLE8 splash screen)
- CVE-2026-25262 (Qualcomm PBL ELF header)
- CVE-2020-10713 (BootHole – GRUB2)

The synthetic samples above exercise the analyzer against patterns associated with several of these classes.

## License

This project is licensed under the [MIT License](https://github.com/mayday5000/BootFuzz/blob/main/LICENSE). Copyright (c) 2026 Damian Andres Ulanowicz.

### Third-party materials

- Files under `keys/` (AmiTestPk*.p7, Ami-windowspk_content.bin, CERTCC_README.md) are taken from the CERT/CC PKfail repository (https://github.com/CERTCC/PKfail). They are provided for detection and research use only. See the original CERT/CC license and README for terms.
- The Lenovo IdeaPad Slim 3 BIOS image in `samples/` is a publicly available historical firmware used solely for LogoFAIL / CVE-2023-40238 research. It remains subject to the original vendor license.
- Binarly pk.fail is an online service; the local `verify_pkfail.py` script implements only string matching against publicly documented indicators. It is not an official Binarly product.
