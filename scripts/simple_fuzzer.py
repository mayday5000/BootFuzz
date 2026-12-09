#!/usr/bin/env python3
"""
Simple mutational fuzzer for BootFuzz.

Generates mutated copies of a seed file. This script does not link against
libAFL or AFL++. When those tools are installed you can hand the same seed
to them with --afl or --libafl (the script prints the command and, if the
binary is present, can invoke a short dry-run). The QEMU lab provides the
execution environment for coverage-guided work.
"""

import argparse
import random
from pathlib import Path


def mutate(data: bytes, intensity: float = 0.05) -> bytes:
    """Apply random byte substitutions."""
    buf = bytearray(data)
    if not buf:
        return bytes(buf)
    num_flips = max(1, int(len(buf) * intensity))
    for _ in range(num_flips):
        idx = random.randrange(len(buf))
        buf[idx] ^= random.randint(1, 255)
    return bytes(buf)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simple_fuzzer.py",
        description="Generate mutated inputs from a seed binary for BootFuzz testing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create 20 mutants of the PXE-style sample
  python3 scripts/simple_fuzzer.py samples/known_issue_pxe_overflow.bin -n 20 -o mutants/

  # Low-intensity mutation of a clean sample
  python3 scripts/simple_fuzzer.py samples/good_ovmf_like.bin -n 5 --intensity 0.02 -o clean_mutants/

Input:
  A seed binary file.

Output:
  Directory containing mutant_0000.bin, mutant_0001.bin, ...
"""
    )
    parser.add_argument("seed", type=Path, help="Seed binary file")
    parser.add_argument("-n", "--count", type=int, default=10, metavar="N", help="Number of mutants to generate (default: 10)")
    parser.add_argument("-o", "--output", type=Path, default=Path("mutants"), help="Output directory (default: mutants)")
    parser.add_argument("--intensity", type=float, default=0.05, metavar="F", help="Fraction of bytes to flip (default: 0.05)")
    parser.add_argument("--afl", action="store_true", help="Print an AFL++ command for this seed (runs only if afl-fuzz is present)")
    parser.add_argument("--libafl", action="store_true", help="Print a libAFL harness note for this seed")
    parser.add_argument("--seed-rng", type=int, default=None, help="Optional RNG seed for reproducible mutants")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if not args.seed.is_file():
        parser.error(f"seed file not found: {args.seed}")

    if args.seed_rng is not None:
        random.seed(args.seed_rng)

    seed = args.seed.read_bytes()
    args.output.mkdir(parents=True, exist_ok=True)

    for i in range(args.count):
        mutant = mutate(seed, args.intensity)
        out = args.output / f"mutant_{i:04d}.bin"
        out.write_bytes(mutant)
        print(f"[+] Wrote {out} ({len(mutant)} bytes)")

    print(f"[+] Generated {args.count} mutants in {args.output}")

    if getattr(args, "afl", False) or getattr(args, "libafl", False):
        import shutil
        if args.afl:
            afl = shutil.which("afl-fuzz")
            cmd = f"afl-fuzz -i {args.output} -o {args.output}/afl_out -- <target> @@"
            print(f"[*] AFL++ command: {cmd}")
            if afl:
                print(f"[*] afl-fuzz found at {afl}; not auto-started (provide a target harness)")
            else:
                print("[*] afl-fuzz not installed; install afl++ to use the command above")
        if args.libafl:
            print("[*] libAFL: feed the mutants in this directory to your libAFL harness")
            print(f"[*] Example: cargo run --release -- -i {args.output}  (adapt to your harness)")


if __name__ == "__main__":
    main()
