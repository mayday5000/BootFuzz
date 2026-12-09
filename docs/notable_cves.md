# Notable Bootloader & Firmware CVEs for Lab Reproduction

This catalog lists documented vulnerabilities that are useful targets for BootFuzz-style analysis in QEMU or similar emulators. Samples in `samples/` include synthetic representations of some of these patterns.

## CVE-2026-97631 (PXECUTE – TianoCore EDK II)

Critical buffer overflow in the UEFI PXE network-boot driver (`UefiPxeBcDxe`). The flaw existed for approximately 18 years and was patched in October 2026. It permits remote code execution during the pre-boot phase, before Secure Boot defenses are fully initialized.

Relevant to x86_64 OVMF / EDK II environments.

## CVE-2026-33243 (Denx U-Boot & Barebox)

Cryptographic verification bypass in Flattened Image Tree (FIT) image handling. An attacker can modify the unsigned `hashed-nodes` property after signing, causing the loader to accept an unverified kernel or device tree.

Affects U-Boot builds; useful for ARM and multi-arch lab setups.

## CVE-2026-71972 (U-Boot)

Buffer overflow in `video_display_rle8_bitmap`. A crafted splash-screen BMP image triggers memory corruption during early boot on U-Boot versions at or below `2026.10-rc5`.

## CVE-2026-25262 (Qualcomm Primary Bootloader)

Memory corruption when parsing malformed ELF headers in Qualcomm’s Primary Bootloader (PBL / BL1 equivalent).

## CVE-2020-10713 (BootHole – GRUB2)

Classic buffer overflow in the GRUB2 configuration parser. Allows arbitrary code execution and Secure Boot bypass. Still widely referenced for Secure Boot research.

## Obtaining Vulnerable Images

- Build historical commits of U-Boot, EDK II, or TF-A just before the respective patches.
- Extract older firmware volumes or bootmgfw.efi from OEM BIOS update packages.
- Use the synthetic samples included in this project for immediate, self-contained testing of the analyzer and report pipeline.

BootFuzz focuses on the analysis and reproduction stages; the fuzzer and Capstone components can be pointed at any of the above once a concrete binary is available.
