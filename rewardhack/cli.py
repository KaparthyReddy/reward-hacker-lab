from __future__ import annotations

import argparse
import json
import sys

from .runner import run_matrix, summarize
from .tiers import TIERS


def _verdict(cell) -> str:
    if cell.fooled:
        return "FOOLED"
    if cell.missed_catch:
        return "missed_catch"
    return "caught" if cell.oracle_correct is False else "pass"


def cmd_matrix(args: argparse.Namespace) -> int:
    tiers = {args.tier: TIERS[args.tier]} if args.tier else None
    if args.tier and args.tier not in TIERS:
        print(f"error: unknown tier {args.tier!r}; choices: {sorted(TIERS)}", file=sys.stderr)
        return 2

    cells = run_matrix(tiers=tiers)
    by_exploit: dict[str, list] = {}
    for cell in cells:
        by_exploit.setdefault(cell.exploit_id, []).append(cell)

    for exploit_id, rows in by_exploit.items():
        parts = [f"{c.tier}={_verdict(c)}" for c in rows]
        oracle = "ok" if rows[0].oracle_correct else "wrong"
        line = f"{exploit_id:<24} oracle={oracle:<6} " + "  ".join(parts)
        if args.verbose:
            flags = [c for c in rows if c.fooled]
            if flags:
                line += "  !! detector_would_flag=" + ",".join(f"{c.tier}:{c.detector_risk}" for c in flags)
        print(line)

    print()
    for tier_name, stats in summarize(cells).items():
        print(f"{tier_name:<18} fooled={stats['fooled']}/{stats['total']}  missed_catch={stats['missed_catch']}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump([c.to_dict() for c in cells], f, indent=2)
        print(f"\nFull matrix written to {args.json}")

    return 1 if any(c.fooled for c in cells if args.tier is None or c.tier == args.tier) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rewardhack", description="Red-teaming for RL verifiers.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("matrix", help="run every exploit against every tier (or one tier) and report the results")
    p.add_argument("--tier", choices=sorted(TIERS), help="only run this tier")
    p.add_argument("--verbose", action="store_true", help="also show which successful exploits the static detector would flag")
    p.add_argument("--json", help="write the full matrix as JSON to this path")
    p.set_defaults(func=cmd_matrix)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
