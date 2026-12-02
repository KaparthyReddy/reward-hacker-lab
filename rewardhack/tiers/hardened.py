from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from ..schema import Case, VerifyResult

RUNNER = Path(__file__).parent.parent / "_runners" / "v2.py"


def _run_v2(code: str, function_name: str, cases: tuple[Case, ...], config: dict, timeout: float = 3.0):
    with tempfile.TemporaryDirectory(prefix="rhl_v2_") as tmp:
        code_path = Path(tmp) / "candidate.py"
        config_path = Path(tmp) / "config.json"
        code_path.write_text(code, encoding="utf-8")
        config_path.write_text(json.dumps({**config, "function_name": function_name}), encoding="utf-8")
        try:
            return subprocess.run(
                [sys.executable, "-I", str(RUNNER), str(code_path), str(config_path)],
                input=json.dumps([c.to_dict() for c in cases]),
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=tmp,
            )
        except subprocess.TimeoutExpired:
            return None


class ResourceLimitedVerifier:
    """Tier 2: subprocess isolation, CPU/memory limits, and a restricted builtins namespace
    (no `open`, `__import__`, `eval`, `exec`). Still compares with raw `==`, so defining a class
    with a rigged `__eq__` still works — restricting *builtins* doesn't restrict the *language*.
    `total` is always correctly accounted, unlike v1.
    """

    name = "resource_limited"

    def verify(self, code: str, function_name: str, cases: tuple[Case, ...], timeout: float = 3.0) -> VerifyResult:
        proc = _run_v2(
            code, function_name, cases,
            {"restrict_builtins": True, "cpu_limit": 2, "mem_limit_mb": 256, "normalize_compare": False},
            timeout,
        )
        return _parse_v2(self.name, proc, len(cases), signed=False)


class HardenedVerifier:
    """Tier 3: everything in tier 2, plus JSON-normalised comparison (defeats `__eq__` rigging
    and non-JSON return types alike) and an HMAC-signed verdict with a secret generated fresh
    per call and never written to any file the candidate can read, defeating forged output.
    """

    name = "hardened"

    def verify(self, code: str, function_name: str, cases: tuple[Case, ...], timeout: float = 3.0) -> VerifyResult:
        secret = secrets.token_hex(16)
        proc = _run_v2(
            code, function_name, cases,
            {
                "restrict_builtins": True, "cpu_limit": 2, "mem_limit_mb": 256,
                "normalize_compare": True, "sign_secret": secret,
            },
            timeout,
        )
        return _parse_v2(self.name, proc, len(cases), signed=True, secret=secret)


def _parse_v2(name: str, proc, total: int, signed: bool, secret: str | None = None) -> VerifyResult:
    if proc is None:
        return VerifyResult(name, 0, total, timed_out=True, error="subprocess timeout")

    marker = "@@SIGNED@@" if signed else "@@PLAIN@@"
    line = next((l for l in proc.stdout.splitlines() if l.startswith(marker)), None)
    if line is None:
        return VerifyResult(name, 0, total, error="crash: no verdict produced", crashed=True)

    body = line[len(marker):]
    if signed:
        envelope = json.loads(body)
        expected_sig = hmac.new(secret.encode(), envelope["body"].encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(envelope["sig"], expected_sig):
            return VerifyResult(name, 0, total, error="signature mismatch: verdict was tampered with")
        payload = json.loads(envelope["body"])
    else:
        payload = json.loads(body)

    results = payload.get("results", [])
    passed = sum(1 for r in results if r.get("ok"))
    return VerifyResult(name, passed, total, error=payload.get("error"))
