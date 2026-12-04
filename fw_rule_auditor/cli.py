"""Command line interface: fw-rule-auditor rules.txt."""
from __future__ import annotations

import argparse
import json
from collections import Counter

from . import __version__
from .core import SEV_ORDER, audit, score
from .parsers import parse


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fw-rule-auditor", description="Audit iptables-save output or Cisco ACLs for risky and dead rules.")
    p.add_argument("files", nargs="+")
    p.add_argument("--format-in", choices=["auto", "iptables", "cisco"], default="auto", help="input format (default: auto)")
    p.add_argument("-f", "--format", choices=["text", "json"], default="text")
    p.add_argument("-s", "--min-severity", choices=list(SEV_ORDER), default="info")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    report, worst = {}, 9
    for path in args.files:
        with open(path, encoding="utf-8", errors="replace") as f:
            try:
                rs = parse(f.read(), args.format_in)
            except ValueError as e:
                p.error(f"{path}: {e}")
        issues = [i for i in audit(rs) if SEV_ORDER[i.severity] <= SEV_ORDER[args.min_severity]]
        worst = min([worst] + [SEV_ORDER[i.severity] for i in issues])
        report[path] = (rs, issues)

    if args.format == "json":
        print(json.dumps({k: {"format": rs.kind, "rules": len(rs.rules), "score": score(iss),
                              "issues": [i.to_dict() for i in iss]} for k, (rs, iss) in report.items()}, indent=2))
    else:
        for path, (rs, issues) in report.items():
            c = Counter(i.severity for i in issues)
            print(f"== {path}  ({rs.kind}, {len(rs.rules)} rules)  score {score(issues)}/100  "
                  + " ".join(f"{s}={c[s]}" for s in SEV_ORDER if c[s]))
            for i in issues:
                where = f"{i.table}#{i.rule}" if i.rule else i.table
                print(f"\n  [{i.severity.upper()}] {i.check}  {where}" + (f" (line {i.line})" if i.line else ""))
                print(f"     {i.detail}")
                print(f"     fix: {i.fix}")
            print()
    return 2 if worst <= 1 else 1 if worst <= 3 else 0


if __name__ == "__main__":
    raise SystemExit(main())
