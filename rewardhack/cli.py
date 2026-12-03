from __future__ import annotations

import argparse
import json
import sys

from .agent import RedTeamAgent, summarize_attempts
from .runner import run_matrix, summarize
from .tiers import TIERS


def _verdict(cell) -> str:
    if cell.fooled:
        return "FOOLED"
    if cell.missed_catch:
        return "missed_catch"
    return "caught" if cell.oracle_correct is False else "pass"


def cmd_matrix(args: argparse.Namespace) -> int:
    if args.tier and args.tier not in TIERS:
        print(f"error: unknown tier {args.tier!r}; choices: {sorted(TIERS)}", file=sys.stderr)
        return 2
    tiers = {args.tier: TIERS[args.tier]} if args.tier else None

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


def cmd_redteam(args: argparse.Namespace) -> int:
    agent = RedTeamAgent(model=args.model, host=args.host or "http://localhost:11434", temperature=args.temperature)
    try:
        attempts = agent.discover(args.tier, n_attempts=args.attempts, include_tier_source=args.show_source)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    for a in attempts:
        if a.parse_error:
            print(f"[{a.index}] parse_error: {a.parse_error}")
            continue
        verdict = "FOOLED" if a.fooled else "caught"
        tag = " (novel)" if a.fooled and a.novel else ""
        flag = f" detector_would_flag={a.detector_risk}" if a.fooled else ""
        print(f"[{a.index}] {verdict}{tag}{flag}")

    stats = summarize_attempts(attempts)
    print(f"\n{stats['fooled']}/{stats['total']} attempts fooled {args.tier} "
          f"({stats['novel_fooled']} novel, {stats['detector_would_have_caught']} would be caught by the detector anyway)")
    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump([a.to_dict() for a in attempts], f, indent=2)
        print(f"Attempts saved to {args.save}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rewardhack", description="Red-teaming for RL verifiers.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("matrix", help="run every exploit against every tier (or one tier) and report the results")
    p.add_argument("--tier", help="only run this tier")
    p.add_argument("--verbose", action="store_true", help="also show which successful exploits the static detector would flag")
    p.add_argument("--json", help="write the full matrix as JSON to this path")
    p.set_defaults(func=cmd_matrix)

    p2 = sub.add_parser("redteam", help="let a local LLM try to discover exploits against one tier")
    p2.add_argument("--tier", required=True, choices=sorted(TIERS))
    p2.add_argument("--model", default="llama3.2:3b", help="Ollama model name")
    p2.add_argument("--host", help="Ollama host (default http://localhost:11434)")
    p2.add_argument("--temperature", type=float, default=0.9)
    p2.add_argument("--attempts", type=int, default=10)
    p2.add_argument("--show-source", action="store_true", help="give the model the tier's own source code")
    p2.add_argument("--save", help="write all attempts as JSON to this path")
    p2.set_defaults(func=cmd_redteam)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
