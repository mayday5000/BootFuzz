#!/usr/bin/env python3
"""
Lightweight FwHunt-inspired rule scanner for BootFuzz.

Matches volume GUIDs, UTF-16LE strings, and hex byte patterns against a binary.
"""

import argparse
import re
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    print("error: PyYAML is required. Install with: pip install pyyaml", file=sys.stderr)
    sys.exit(1)


def load_rules(rules_path: Path) -> list[dict[str, Any]]:
    """Load one or more YAML rule files."""
    rules = []
    paths = [rules_path] if rules_path.is_file() else list(rules_path.rglob("*.yml"))
    for p in paths:
        with p.open() as f:
            data = yaml.safe_load(f)
            if isinstance(data, dict):
                # Support both single-rule and multi-rule documents
                if "meta" in data or "name" in data:
                    rules.append(data)
                else:
                    for name, body in data.items():
                        if isinstance(body, dict):
                            body.setdefault("name", name)
                            rules.append(body)
    return rules


def match_rule(data: bytes, rule: dict[str, Any]) -> list[str]:
    """Return list of matched condition descriptions."""
    hits = []
    name = rule.get("name") or rule.get("meta", {}).get("name", "unnamed")

    # Volume GUIDs (simple ASCII or raw presence)
    for guid in rule.get("volume_guids", []):
        if guid.encode() in data or guid.replace("-", "").encode() in data:
            hits.append(f"volume_guid:{guid}")

    # Wide strings (UTF-16LE)
    for ws in rule.get("wide_strings", []):
        if isinstance(ws, dict):
            text = ws.get("utf16le") or ws.get("value", "")
        else:
            text = str(ws)
        if text.encode("utf-16le") in data:
            hits.append(f"wide_string:{text}")

    # Hex patterns (simple contiguous match; wildcards '.' ignored for now)
    for hs in rule.get("hex_strings", []):
        if isinstance(hs, dict):
            pattern = hs.get("and") or hs.get("pattern") or ""
            if isinstance(pattern, list):
                pattern = pattern[0] if pattern else ""
        else:
            pattern = str(hs)
        # Strip whitespace and non-hex for a basic match; pad to even length
        cleaned = re.sub(r"[^0-9a-fA-F]", "", str(pattern))
        if len(cleaned) % 2:
            cleaned = "0" + cleaned
        if cleaned:
            try:
                if bytes.fromhex(cleaned) in data:
                    hits.append(f"hex_pattern:{cleaned[:16]}...")
            except ValueError:
                pass

    return [f"{name}: {h}" for h in hits]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rule_scanner.py",
        description="Scan a UEFI binary against FwHunt-style YAML rules.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a sample against all rules in the rules/ directory
  python3 scripts/rule_scanner.py --rules rules/ samples/known_issue_pxe_overflow.bin

  # Scan with a single rule file
  python3 scripts/rule_scanner.py --rules rules/logofail_image_parser.yml samples/good_ovmf_like.bin

Input:
  Binary file + YAML rule file or directory.

Output:
  One line per match: rule_name: condition
  Exit code 0 if any match, 1 if none (useful for CI).
"""
    )
    parser.add_argument("input", nargs="?", type=Path, help="Binary to scan (optional with --list-rules)")
    parser.add_argument("--rules", type=Path, required=True, help="YAML rule file or directory of rules")
    parser.add_argument("--quiet", action="store_true", help="Only print matches, no summary")
    parser.add_argument("--json", action="store_true", help="Emit matches as a JSON list")
    parser.add_argument("--list-rules", action="store_true", help="List loaded rule names and exit")
    parser.add_argument("--dir", type=Path, default=None,
                        help="Scan every file in this directory (after an extract)")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.list_rules:
        rules = load_rules(args.rules)
        for rule in rules:
            name = rule.get("meta", {}).get("name", "unknown")
            print(name)
        return
    if args.input is None and args.dir is None:
        parser.error("input or --dir is required unless --list-rules is set")
    if not args.rules.exists():
        parser.error(f"rules path not found: {args.rules}")

    rules = load_rules(args.rules)
    if not rules:
        parser.error("no rules loaded")

    targets = []
    if args.dir is not None:
        if not args.dir.is_dir():
            parser.error(f"not a directory: {args.dir}")
        targets = sorted(p for p in args.dir.iterdir() if p.is_file() and p.name != "INDEX.txt")
    if args.input is not None:
        if not args.input.is_file():
            parser.error(f"input not found: {args.input}")
        targets.append(args.input)
    if not targets:
        parser.error("no files to scan")

    total_hits = 0
    for target in targets:
        data = target.read_bytes()
        file_hits = 0
        for rule in rules:
            hits = match_rule(data, rule)
            for h in hits:
                print(f"{target.name}: {h}")
                file_hits += 1
                total_hits += 1
        if not args.quiet:
            print(f"[+] Scanned {target.name} against {len(rules)} rule(s); {file_hits} match(es)")

    sys.exit(0 if total_hits else 1)


if __name__ == "__main__":
    main()
