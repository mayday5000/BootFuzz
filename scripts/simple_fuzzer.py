#!/usr/bin/env python3
"""
Simple mutational fuzzer for BootFuzz.

Generates mutated copies of a seed file. With --afl it prepares an input
directory and launches afl-fuzz in dumb mode against scripts/afl_harness.py
(the FV/FFS walker). If afl-fuzz is not installed it prints the command.
libAFL has no standard CLI; --libafl launches a binary only if one is on PATH.
"""

import argparse
import os
import random
import shutil
import subprocess
import sys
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
    parser.add_argument("--afl", action="store_true", help="Launch afl-fuzz on this seed (dumb mode)")
    parser.add_argument("--afl-seconds", type=int, default=30, help="How long to run afl-fuzz (default 30)")
    parser.add_argument("--afl-target", default=None, help="Harness command; default is scripts/afl_harness.py")
    parser.add_argument("--libafl", action="store_true", help="Launch a libAFL binary if one is on PATH")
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

    if args.afl:
        _run_afl(args, seed)
    if args.libafl:
        _run_libafl(args)



def _run_afl(args, seed: bytes) -> None:
    """Prepare an AFL input dir and launch afl-fuzz, or print the command."""
    in_dir = args.output / "afl_in"
    out_dir = args.output / "afl_out"
    in_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / "seed.bin").write_bytes(seed)
    harness = args.afl_target or str(Path(__file__).with_name("afl_harness.py"))
    target = [sys.executable, harness, "@@"] if args.afl_target is None else [harness, "@@"]
    afl = shutil.which("afl-fuzz")
    cmd = [
        afl or "afl-fuzz", "-n", "-i", str(in_dir), "-o", str(out_dir),
        "-V", str(args.afl_seconds), "--", *target,
    ]
    print("[*] AFL++:", " ".join(cmd))
    if afl is None:
        print("[*] afl-fuzz is not on PATH. Install AFL++ and re-run --afl.")
        return
    env = os.environ.copy()
    env.setdefault("AFL_SKIP_CPUFREQ", "1")
    env.setdefault("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
    env.setdefault("AFL_NO_UI", "1")
    print(f"[+] Starting {afl} for {args.afl_seconds}s")
    subprocess.run(cmd, env=env, check=False)


def _run_libafl(args) -> None:
    """libAFL is a library. Launch a binary only if the user has one on PATH."""
    binary = shutil.which("libafl-fuzz") or shutil.which("libafl_fuzz")
    if binary is None:
        print("[*] libAFL has no standard fuzzer binary.")
        print("[*] Build a libAFL harness, put it on PATH as libafl-fuzz, and re-run.")
        print(f"[*] Seeds are in {args.output}")
        return
    print(f"[+] Starting {binary}")
    subprocess.run([binary, "-i", str(args.output)], check=False)


if __name__ == "__main__":
    main()
