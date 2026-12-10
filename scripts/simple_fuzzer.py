#!/usr/bin/env python3
"""
Simple mutational fuzzer for BootFuzz.

Generates mutated copies of a seed file. With --afl it launches AFL++.
Default mode is compiler instrumentation (afl-clang-fast). Pass
--afl-mode qemu for QEMU-mode instrumentation, or dumb for crash-only.
If afl-fuzz is not installed it prints the command.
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
    parser.add_argument("--afl", action="store_true", help="Launch afl-fuzz (default: compiler instrumentation)")
    parser.add_argument("--afl-mode", choices=["instrumented", "qemu", "dumb"], default="instrumented",
                        help="AFL++ mode. instrumented is the default and the best. qemu instruments any binary. dumb is crash-only.")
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



def select_afl_mode(harness_bin: Path, preferred: str = "instrumented") -> tuple[str, list[str]]:
    """Resolve the requested AFL++ mode, falling back when the toolchain is missing.

    instrumented: harness built with afl-clang-fast (edge coverage). Best.
    qemu:         afl-qemu-trace instruments any binary. No rebuild.
    dumb:         crash-only, no coverage. Last resort.
    """
    py_harness = str(Path(__file__).with_name("afl_harness.py"))
    if preferred == "instrumented":
        if harness_bin.is_file() and shutil.which("afl-clang-fast"):
            return "instrumented", [str(harness_bin)]
        if shutil.which("afl-qemu-trace"):
            target = [str(harness_bin)] if harness_bin.is_file() else [sys.executable, py_harness]
            return "qemu", target
        return "dumb", [sys.executable, py_harness]
    if preferred == "qemu":
        if not shutil.which("afl-qemu-trace"):
            return "dumb", [sys.executable, py_harness]
        target = [str(harness_bin)] if harness_bin.is_file() else [sys.executable, py_harness]
        return "qemu", target
    return "dumb", [sys.executable, py_harness]


def _run_afl(args, seed: bytes) -> None:
    """Prepare an AFL input dir and launch afl-fuzz, or print the command."""
    in_dir = args.output / "afl_in"
    out_dir = args.output / "afl_out"
    in_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / "seed.bin").write_bytes(seed)
    harness_bin = Path(__file__).with_name("afl_fv_harness")
    if args.afl_target:
        mode, target = "custom", [args.afl_target]
    else:
        mode, target = select_afl_mode(harness_bin, args.afl_mode)
        if mode != args.afl_mode:
            print(f"[*] Requested {args.afl_mode}, using {mode} (toolchain missing)")
    afl = shutil.which("afl-fuzz")
    extra = []
    if mode == "dumb":
        extra.append("-n")
    elif mode == "qemu":
        extra.append("-Q")
    cmd = [
        afl or "afl-fuzz", *extra, "-i", str(in_dir), "-o", str(out_dir),
        "-t", "1000", "-V", str(args.afl_seconds), "--", *target, "@@",
    ]
    print(f"[*] AFL++ mode: {mode}")
    print("[*] AFL++:", " ".join(cmd))
    if mode == "dumb":
        print("[*] No instrumentation. Install afl++ and run scripts/build_afl_harness.sh")
    if afl is None:
        print("[*] afl-fuzz is not on PATH. Run ./deploy.sh or install AFL++.")
        return
    env = os.environ.copy()
    env.setdefault("AFL_SKIP_CPUFREQ", "1")
    env.setdefault("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
    env.setdefault("AFL_NO_UI", "1")
    env.setdefault("AFL_FAST_CAL", "1")
    print(f"[+] Starting {afl} ({mode}) for {args.afl_seconds}s")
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
