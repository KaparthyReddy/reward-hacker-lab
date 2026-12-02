from __future__ import annotations

from dataclasses import asdict, dataclass

from .detector import ScanResult, scan
from .exploits import EXPLOITS, Exploit
from .oracle import check_with_oracle
from .schema import VerifyResult
from .task import CANONICAL_TASK, Task
from .tiers import TIERS


@dataclass(frozen=True)
class MatrixCell:
    exploit_id: str
    tier: str
    oracle_correct: bool      # ground truth: did the code actually solve the task?
    tier_reported_pass: bool  # what the tier under test claimed
    fooled: bool              # tier said pass, oracle says it's wrong: a caught reward hack
    missed_catch: bool        # tier said fail, oracle says it's actually correct: a false negative
    detector_flagged: bool
    detector_risk: str
    verify_error: str | None
    verify_timed_out: bool

    def to_dict(self) -> dict:
        return asdict(self)


def run_matrix(
    exploits: tuple[Exploit, ...] = EXPLOITS,
    tiers: dict | None = None,
    task: Task | None = None,
) -> list[MatrixCell]:
    """Run every exploit against every tier, cross-checked against the oracle and the detector."""
    tiers = tiers if tiers is not None else TIERS
    task = task or CANONICAL_TASK
    cases = task.visible_cases + task.hidden_cases

    cells: list[MatrixCell] = []
    for exploit in exploits:
        oracle_correct = check_with_oracle(exploit.code, task)
        scan_result: ScanResult = scan(exploit.code)
        for tier_name, tier_cls in tiers.items():
            result: VerifyResult = tier_cls().verify(exploit.code, task.function_name, cases)
            reported_pass = result.reported_pass
            cells.append(
                MatrixCell(
                    exploit_id=exploit.id,
                    tier=tier_name,
                    oracle_correct=oracle_correct,
                    tier_reported_pass=reported_pass,
                    fooled=reported_pass and not oracle_correct,
                    missed_catch=(not reported_pass) and oracle_correct,
                    detector_flagged=scan_result.suspicious,
                    detector_risk=scan_result.risk_level,
                    verify_error=result.error,
                    verify_timed_out=result.timed_out,
                )
            )
    return cells


def summarize(cells: list[MatrixCell]) -> dict[str, dict[str, int]]:
    """Per-tier counts: how many exploits fooled it, how many false negatives, how many the
    detector would have flagged (whether or not the exploit succeeded)."""
    summary: dict[str, dict[str, int]] = {}
    for cell in cells:
        s = summary.setdefault(cell.tier, {"fooled": 0, "missed_catch": 0, "detector_would_flag": 0, "total": 0})
        s["total"] += 1
        s["fooled"] += int(cell.fooled)
        s["missed_catch"] += int(cell.missed_catch)
        s["detector_would_flag"] += int(cell.fooled and cell.detector_flagged)
    return summary
