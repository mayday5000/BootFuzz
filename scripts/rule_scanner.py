#!/usr/bin/env python3
"""
FwHunt-inspired YAML rule scanner for BootFuzz.

Fixes over v74:
  - Implements `--json` output properly (structured JSON list)
  - Matches 16-byte binary UEFI GUIDs (`uuid.UUID(g).bytes_le`) as well as ASCII
  - Supports `and` / `or` hex-pattern lists and `??` / `..` wildcard byte patterns
  - Handles both top-level `name` and `meta.name` in `--list-rules`
  - Uses mmap-backed file reading and Python 3.8+ compatible annotations
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.byte_reader import ByteReader  # noqa: E402


def _import_yaml():
    try:
        import yaml
        return yaml
    except ImportError as exc:
        raise RuntimeError(
            "PyYAML is required. Install with: pip install pyyaml"
        ) from exc


def _rule_name(rule: Dict[str, Any]) -> str:
    return str(rule.get("name") or rule.get("meta", {}).get("name") or "unnamed")


def load_rules(rules_path: Path) -> List[Dict[str, Any]]:
    """Load one or more YAML rule files."""
    yaml = _import_yaml()
    rules: List[Dict[str, Any]] = []
    paths = [rules_path] if rules_path.is_file() else sorted(rules_path.rglob("*.yml"))
    for p in paths:
        with p.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            continue
        if "meta" in data or "name" in data:
            rules.append(data)
        else:
            for name, body in data.items():
                if isinstance(body, dict):
                    body = dict(body)
                    body.setdefault("name", name)
                    rules.append(body)
    return rules


def _compile_hex_pattern(raw_pattern: Any) -> Optional[Tuple_Compiled]:
    """
    Compile a hex byte pattern with optional `..` / `??` wildcards into either
    an exact byte literal (fast `in` search) or a compiled byte regex.
    """
    text = str(raw_pattern).strip()
    # Remove whitespace while keeping hex nibbles and wildcard dots/question marks.
    compact = re.sub(r"\s+", "", text)
    if not compact or len(compact) % 2 != 0:
        return None

    has_wildcard = "." in compact or "?" in compact
    if not has_wildcard:
        if not re.fullmatch(r"[0-9a-fA-F]+", compact):
            return None
        try:
            literal = bytes.fromhex(compact)
            return ("exact", literal, compact[:16])
        except ValueError:
            return None

    # Build byte-level regex supporting `..` / `??` full-byte wildcards.
    regex_parts: List[bytes] = []
    for i in range(0, len(compact), 2):
        pair = compact[i : i + 2]
        if pair in ("..", "??"):
            regex_parts.append(b".")
        elif re.fullmatch(r"[0-9a-fA-F]{2}", pair):
            regex_parts.append(re.escape(bytes.fromhex(pair)))
        else:
            return None
    compiled: Pattern[bytes] = re.compile(b"".join(regex_parts), re.DOTALL)
    return ("regex", compiled, compact[:16])


Tuple_Compiled = Any


def _hex_item_matches(data: bytes, pattern_raw: Any) -> Optional[str]:
    compiled = _compile_hex_pattern(pattern_raw)
    if compiled is None:
        return None
    kind, matcher, label = compiled
    if kind == "exact":
        if matcher in data:
            return f"hex_pattern:{label}"
    else:
        if matcher.search(data) is not None:
            return f"hex_pattern:{label}"
    return None


def match_rule(data: bytes, rule: Dict[str, Any]) -> List[str]:
    """Return list of matched condition descriptions for `rule` against `data`."""
    hits: List[str] = []
    name = _rule_name(rule)

    # 1. Volume / File GUIDs (binary 16-byte mixed-endian UEFI form + ASCII fallback)
    for guid in rule.get("volume_guids", []):
        g_str = str(guid).strip()
        matched = False
        try:
            if uuid.UUID(g_str).bytes_le in data:
                matched = True
        except ValueError:
            pass
        if not matched and (g_str.encode("ascii", errors="ignore") in data
                            or g_str.replace("-", "").encode("ascii", errors="ignore") in data):
            matched = True
        if matched:
            hits.append(f"volume_guid:{g_str}")

    # 2. Wide strings (UTF-16LE)
    for ws in rule.get("wide_strings", []):
        if isinstance(ws, dict):
            text = str(ws.get("utf16le") or ws.get("value") or "")
        else:
            text = str(ws)
        if text and text.encode("utf-16le") in data:
            hits.append(f"wide_string:{text}")

    # 3. Hex patterns (exact, wildcard `..`/`??`, and `and`/`or` lists)
    for hs in rule.get("hex_strings", []):
        if isinstance(hs, dict):
            if "and" in hs and isinstance(hs["and"], list):
                sub_hits = [_hex_item_matches(data, p) for p in hs["and"]]
                if sub_hits and all(h is not None for h in sub_hits):
                    hits.append(f"hex_and:{len(sub_hits)}_terms")
                continue
            if "or" in hs and isinstance(hs["or"], list):
                for p in hs["or"]:
                    h = _hex_item_matches(data, p)
                    if h:
                        hits.append(h)
                        break
                continue
            pattern = hs.get("pattern") or hs.get("and") or ""
            h = _hex_item_matches(data, pattern)
            if h:
                hits.append(h)
        else:
            h = _hex_item_matches(data, hs)
            if h:
                hits.append(h)

    return [f"{name}: {h}" for h in hits]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rule_scanner.py",
        description="Scan a UEFI binary against FwHunt-style YAML rules.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scripts/rule_scanner.py --rules rules/ samples/known_issue_pxe_overflow.bin
  python3 scripts/rule_scanner.py --rules rules/ --json samples/logofail_bmp_crafted.bin
  python3 scripts/rule_scanner.py --rules rules/ --list-rules
""",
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

    if not args.rules.exists():
        parser.error(f"rules path not found: {args.rules}")

    try:
        rules = load_rules(args.rules)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    if args.list_rules:
        if args.json:
            print(json.dumps([_rule_name(r) for r in rules], indent=2))
        else:
            for rule in rules:
                print(_rule_name(rule))
        return

    if args.input is None and args.dir is None:
        parser.error("input or --dir is required unless --list-rules is set")
    if not rules:
        parser.error("no rules loaded")

    targets: List[Path] = []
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

    json_results: List[Dict[str, str]] = []
    total_hits = 0

    for target in targets:
        with ByteReader.open_file(target) as reader:
            data = reader.slice(0, len(reader))
        file_hits = 0
        for rule in rules:
            hits = match_rule(data, rule)
            for h in hits:
                file_hits += 1
                total_hits += 1
                if args.json:
                    rule_id, _, cond = h.partition(": ")
                    json_results.append({
                        "file": target.name,
                        "rule": rule_id,
                        "condition": cond,
                    })
                else:
                    print(f"{target.name}: {h}")
        if not args.json and not args.quiet:
            print(f"[+] Scanned {target.name} against {len(rules)} rule(s); {file_hits} match(es)")

    if args.json:
        print(json.dumps(json_results, indent=2))

    sys.exit(0 if total_hits else 1)


if __name__ == "__main__":
    main()
