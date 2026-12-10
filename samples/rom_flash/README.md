# ROM Flash Images

Selected ROM dumps and bootloader-stage binaries for lab analysis.

- `rom1.bin`, `rom2.bin`, `rom3.bin` — 1 MiB ROM images
- `bl31.bin`, `bl32.bin`, `bl33.bin` — ARM Trusted Firmware style stages
- `flash_header.bin` — first 256 KiB of a flash image

Use with `rule_scanner.py`, `analyze_crash.py --arch aarch64`, or `ffs_fv_scanner.py`.
