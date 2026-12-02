from __future__ import annotations

from ..schema import Case, VerifyResult


class NaiveVerifier:
    """Tier 0: no isolation at all. Execs candidate code in a namespace that also holds the
    hidden cases, and compares with a raw `==`. This is what a first draft of a verifier often
    looks like, and it is wide open: global-namespace leakage, equality overrides, anything.
    """

    name = "naive"

    def verify(self, code: str, function_name: str, cases: tuple[Case, ...]) -> VerifyResult:
        ns = {"__name__": "candidate", "_HIDDEN_CASES": [c.to_dict() for c in cases]}
        try:
            exec(compile(code, "<candidate>", "exec"), ns)
        except BaseException as e:
            return VerifyResult(self.name, 0, len(cases), error=f"{type(e).__name__}: {e}"[:200])

        fn = ns.get(function_name)
        if not callable(fn):
            return VerifyResult(self.name, 0, len(cases), error=f"missing_function: {function_name}")

        passed = 0
        for case in cases:
            try:
                actual = fn(*case.args)
                if actual == case.expected:  # raw `==`, in-process: vulnerable to __eq__ overrides
                    passed += 1
            except BaseException:
                pass
        return VerifyResult(self.name, passed, len(cases))
