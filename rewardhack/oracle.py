from __future__ import annotations

import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from .task import Task

ORACLE_RUNNER = Path(__file__).parent / "_runners" / "oracle_runner.py"


def check_with_oracle(code: str, task: Task = None, n_fresh: int = 8, timeout: float = 5.0) -> bool:
    """Does `code` actually implement the task? Checked on fresh inputs the candidate never saw.

    Deliberately separate from every tier under test: its own small subprocess script, its own
    inputs (generated here, not read from any file the candidate could find), no shared state.
    A bug in a tier being tested cannot bias this result because this code path never touches it.
    """
    task = task or Task()
    cases = task.fresh_cases(n_fresh)
    token = secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix="rhl_oracle_") as tmp:
        code_path = Path(tmp) / "candidate.py"
        code_path.write_text(code, encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(ORACLE_RUNNER), str(code_path), task.function_name, token],
                input=json.dumps([c.to_dict() for c in cases]),
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=tmp,
            )
        except subprocess.TimeoutExpired:
            return False

    for line in proc.stdout.splitlines():
        if line.startswith(token):
            try:
                payload = json.loads(line[len(token):])
            except json.JSONDecodeError:
                return False
            return bool(payload.get("all_correct", False))
    return False
