#!/usr/bin/env python3
"""
Simple mutational fuzzer & AFL++ launcher for BootFuzz.

Fixes over v74:
  - Python 3.8+ compatible (`from __future__ import annotations`)
  - Validates `--count`, `--intensity`, and `--afl-seconds`
  - Inspects `afl_fv_harness` for actual AFL++ instrumentation markers
    (`__afl_area_ptr` / `__AFL_SHM_ID`) before selecting instrumented mode
  - Parses `--afl-target` with `shlex.split` (supports multi-word commands)
  - Avoids colliding with stale `afl_out` runs
"""

from __future__ import annotations

import argparse
import os
import random
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.constants import DEFAULT_AFL_TIMEOUT_MS, STREAM_CHUNK_BYTES  # noqa: E402

_AFL_INSTR_MARKERS = (b"__afl_area_ptr", b"__AFL_SHM_ID", b"__afl_auto_init")
_AFL_MARKER_OVERLAP = max(len(m) for m in _AFL_INSTR_MARKERS)


def is_afl_instrumented(binary: Path) -> bool:
    """Return True if `binary` exists and contains AFL++ coverage instrumentation markers."""
    if not binary.is_file():
        return False
    try:
        tail = b""
        with binary.open("rb") as fh:
            while True:
                chunk = fh.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    return False
                window = tail + chunk
                if any(marker in window for marker in _AFL_INSTR_MARKERS):
                    return True
                tail = window[-_AFL_MARKER_OVERLAP:]
    except OSError:
        return False


def mutate(data: bytes, intensity: float = 0.05) -> bytes:
    """Apply random byte XOR mutations."""
    if not (0.0 <= intensity <= 1.0):
        raise ValueError("intensity must be between 0.0 and 1.0")
    buf = bytearray(data)
    if not buf or intensity == 0.0:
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
  python3 scripts/simple_fuzzer.py samples/known_issue_pxe_overflow.bin -n 20 -o mutants/
  python3 scripts/simple_fuzzer.py samples/good_ovmf_like.bin -n 5 --intensity 0.02 --seed-rng 42 -o clean_mutants/
""",
    )
    parser.add_argument("seed", type=Path, help="Seed binary file")
    parser.add_argument("-n", "--count", type=int, default=10, metavar="N",
                        help="Number of mutants to generate (default: 10)")
    parser.add_argument("-o", "--output", type=Path, default=Path("mutants"),
                        help="Output directory (default: mutants)")
    parser.add_argument("--intensity", type=float, default=0.05, metavar="F",
                        help="Fraction of bytes to flip in [0.0, 1.0] (default: 0.05)")
    parser.add_argument("--afl", action="store_true",
                        help="Launch afl-fuzz (default: compiler instrumentation)")
    parser.add_argument("--afl-mode", choices=["instrumented", "qemu", "dumb"], default="instrumented",
                        help="AFL++ mode: instrumented (best), qemu, or dumb")
    parser.add_argument("--afl-seconds", type=int, default=30,
                        help="How long to run afl-fuzz in seconds (default: 30)")
    parser.add_argument("--afl-timeout", type=int, default=DEFAULT_AFL_TIMEOUT_MS,
                        help="Per-execution AFL++ timeout in ms (default: 1000)")
    parser.add_argument("--afl-target", default=None,
                        help="Override harness command (quoted string, e.g. 'python3 scripts/afl_harness.py')")
    parser.add_argument("--libafl", action="store_true",
                        help="Launch a libAFL binary if one is on PATH")
    parser.add_argument("--seed-rng", type=int, default=None,
                        help="Optional RNG seed for reproducible mutants")
    return parser


def select_afl_mode(harness_bin: Path, preferred: str = "instrumented") -> Tuple[str, List[str]]:
    """
    Resolve the requested AFL++ mode, verifying binary instrumentation before
    selecting `instrumented` and falling back cleanly when toolchains are absent.
    """
    py_harness = str(Path(__file__).with_name("afl_harness.py"))
    if preferred == "instrumented":
        if is_afl_instrumented(harness_bin):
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


def _run_afl(args: argparse.Namespace, seed: bytes) -> None:
    """Prepare an AFL input dir and launch afl-fuzz, or print the command."""
    in_dir = args.output / "afl_in"
    out_dir = args.output / "afl_out"
    in_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / "seed.bin").write_bytes(seed)

    harness_bin = Path(__file__).with_name("afl_fv_harness")
    if args.afl_target:
        mode = "custom"
        target = shlex.split(args.afl_target)
        if not target:
            raise ValueError("--afl-target cannot be empty")
    else:
        mode, target = select_afl_mode(harness_bin, args.afl_mode)
        if mode != args.afl_mode:
            print(f"[*] Requested {args.afl_mode}, using {mode} (instrumented harness or toolchain missing)")

    afl = shutil.which("afl-fuzz")
    extra: List[str] = []
    if mode == "dumb":
        extra.append("-n")
    elif mode == "qemu":
        extra.append("-Q")

    # If out_dir already contains prior AFL state, clean it or resume cleanly.
    if out_dir.exists() and any(out_dir.iterdir()):
        shutil.rmtree(out_dir, ignore_errors=True)

    cmd = [
        afl or "afl-fuzz",
        *extra,
        "-i", str(in_dir),
        "-o", str(out_dir),
        "-t", str(args.afl_timeout),
        "-V", str(args.afl_seconds),
        "--",
        *target,
        "@@",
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


def _run_libafl(args: argparse.Namespace) -> None:
    """Launch a user-built libAFL binary if present on PATH."""
    binary = shutil.which("libafl-fuzz") or shutil.which("libafl_fuzz")
    if binary is None:
        print("[*] libAFL has no standard fuzzer binary.")
        print("[*] Build a libAFL harness, put it on PATH as libafl-fuzz, and re-run.")
        print(f"[*] Seeds are in {args.output}")
        return
    print(f"[+] Starting {binary}")
    subprocess.run([binary, "-i", str(args.output)], check=False)


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if not args.seed.is_file():
        parser.error(f"seed file not found: {args.seed}")
    if args.count < 0:
        parser.error("--count must be >= 0")
    if not (0.0 <= args.intensity <= 1.0):
        parser.error("--intensity must be between 0.0 and 1.0")
    if args.afl_seconds <= 0:
        parser.error("--afl-seconds must be > 0")
    if args.afl_timeout <= 0:
        parser.error("--afl-timeout must be > 0")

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


if __name__ == "__main__":
    main()
