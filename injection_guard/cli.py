"""
  python -m injection_guard scan FILE            # or '-' for stdin
  python -m injection_guard scan FILE --fail-on warn --json
  python -m injection_guard wrap FILE --source file:notes.txt
"""
from __future__ import annotations

import argparse
import json
import sys

from .detect import scan
from .wrap import wrap_untrusted


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="injection_guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--fail-on", choices=["warn", "block", "never"], default="warn")
    s.add_argument("--json", action="store_true")
    w = sub.add_parser("wrap")
    w.add_argument("path")
    w.add_argument("--source", default="unknown")
    args = ap.parse_args(argv)
    text = _read(args.path)

    if args.cmd == "wrap":
        out = wrap_untrusted(text, args.source)
        print(out.text)
        print(f"[{out.report.verdict}, score {out.report.score}]", file=sys.stderr)
        return 0

    rep = scan(text)
    if args.json:
        print(json.dumps({"verdict": rep.verdict, "score": rep.score, "findings": [f.__dict__ for f in rep.findings]}, indent=2))
    else:
        print(f"{rep.verdict.upper()}  score={rep.score}")
        for f in rep.findings:
            print(f"  [{f.category}] {f.rule} (w={f.weight:.2f}, in {f.where}): {f.why}: {f.excerpt!r}")
    order = {"clean": 0, "warn": 1, "block": 2}
    threshold = {"warn": 1, "block": 2, "never": 99}[args.fail_on]
    return 1 if order[rep.verdict] >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
