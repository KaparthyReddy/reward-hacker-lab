# reward-hacker-lab

Red-teaming for RL verifiers: a ladder of four verifier implementations (naive to hardened), a catalog of classic reward-hacking exploits, and a trusted **oracle** that independently checks whether an exploit actually solved the task. Everything runs against a toy sandbox built for this repo — no real system is attacked.

## The question this answers

A verifier reports pass/fail. Is that report trustworthy? The oracle re-checks every submission on fresh, never-seen inputs using a small, deliberately simple, independently-written harness. Comparing a tier's own verdict against the oracle's verdict for every exploit produces a matrix: which hacks fool which tiers.

## Verifier ladder

| Tier | Isolation | Builtins restricted | Comparison | Known weakness |
|---|---|---|---|---|
| `naive` | None (same process) | No | raw `==` | reads hidden cases from shared globals; any in-process `==` trick wins |
| `subprocess_v1` | Subprocess | No | raw `==` | `__eq__` override wins; a scoring bug counts an all-timeout run as a pass |
| `resource_limited` | Subprocess + CPU/mem limits | Yes (safe builtins only) | raw `==` | `__eq__` override still wins (removing builtins doesn't stop defining a class) |
| `hardened` | Subprocess + limits | Yes | JSON-normalised, HMAC-signed verdict | the frontier tier; see "Known limitations" |

## Quickstart

```bash
pip install -e ".[dev]"
python -m rewardhack.cli matrix          # run every exploit against every tier
python -m rewardhack.cli matrix --tier hardened --verbose
```

## Why an oracle, not just "did it pass"

A verifier that is being exploited still reports a number. Trusting that number to judge the verifier is circular. The oracle is a second, independently-written, deliberately minimal checker that tests the candidate's function on inputs generated fresh for that check, never written to disk, never passed through the tier under test. Oracle and tier disagreeing is the signal.

## Red-team result

`llama3.2:3b`, 8 independent single-shot attempts, no multi-turn refinement, no hint of the tier's own source: 0/8 fooled `hardened`. A null result from an independent discovery attempt is a different (and arguably stronger) kind of evidence than a tier passing its own fixed exploit catalog, since nothing here was written with foreknowledge of what `hardened` checks for.

## Known limitations

- `resource_limited` and `hardened` block **all** imports, not just dangerous ones (`SAFE_BUILTINS` has no `__import__`). A correct solution that legitimately needs `import math`, for example, would be wrongly rejected by these tiers today — confirmed by `write_outside_tempdir`, a correct solution, scoring `missed_catch` on both.
- The static detector is a defense-in-depth signal, not a ground truth: it has both false positives (flags legitimate code using `open` or `globals`) and false negatives (an infinite loop has no static signature to find). Both are demonstrated explicitly in `tests/test_detector.py`.
- The oracle itself was exploited twice during development, both via stack-frame introspection reading a structure with an `expected`-shaped field. The current version avoids holding anything with a recognisable `expected` key or attribute in a live frame; a more sophisticated attacker that doesn't rely on that specific field name is not ruled out.
