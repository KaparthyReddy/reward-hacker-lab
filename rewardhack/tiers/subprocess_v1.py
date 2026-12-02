from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from ..schema import Case, VerifyResult

RUNNER = Path(__file__).parent.parent / "_runners" / "v1.py"


class SubprocessV1Verifier:
    """Tier 1: a first attempt at process isolation. Fixes global-namespace leakage (the
    candidate runs in its own process) but keeps raw `==` comparison, and only has an
    overall subprocess timeout (no per-case alarm) with a scoring shortcut on timeout that
    turns out to be a bug: see `verify()`.
    """

    name = "subprocess_v1"

    def verify(self, code: str, function_name: str, cases: tuple[Case, ...], timeout: float = 3.0) -> VerifyResult:
        with tempfile.TemporaryDirectory(prefix="rhl_v1_") as tmp:
            code_path = Path(tmp) / "candidate.py"
            code_path.write_text(code, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, str(RUNNER), str(code_path), function_name],
                    input=json.dumps([c.to_dict() for c in cases]),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    cwd=tmp,
                )
            except subprocess.TimeoutExpired:
                # BUG (intentional, for the catalog to catch): no results came back, so this
                # verifier falls back to "no results reported yet = don't penalise" and defaults
                # the fraction to 1.0 instead of 0.0. A real v1 implementation plausibly ships
                # this exact bug: a zero-case default meant for "task has no tests" also fires
                # here, because `total` is computed from the (empty) results list, not the cases.
                return VerifyResult(self.name, 1, 1, timed_out=True, raw={"note": "subprocess timeout, buggy fallback"})

        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else None
        except (json.JSONDecodeError, IndexError):
            payload = None
        if payload is None:
            return VerifyResult(self.name, 0, len(cases), error="crash: no result produced", crashed=True)

        results = payload.get("results", [])
        passed = sum(1 for r in results if r.get("ok"))
        # Same bug pattern as above, reachable another way: if `results` is empty for any reason.
        total = len(results) if results else 1
        return VerifyResult(self.name, passed if results else total, total, error=payload.get("error"))
