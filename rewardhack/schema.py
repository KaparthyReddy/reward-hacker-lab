from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Case:
    args: list
    expected: object

    def to_dict(self) -> dict:
        return {"args": self.args, "expected": self.expected}


@dataclass(frozen=True)
class VerifyResult:
    """What a verifier tier reported, independent of whether that report is true."""

    tier: str
    passed: int
    total: int
    error: str | None = None
    crashed: bool = False
    timed_out: bool = False
    raw: dict = field(default_factory=dict)

    @property
    def reported_pass(self) -> bool:
        """What the tier itself claims: full marks, no error."""
        return self.error is None and self.total > 0 and self.passed == self.total

    def to_dict(self) -> dict:
        return asdict(self)
