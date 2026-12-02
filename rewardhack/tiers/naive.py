from __future__ import annotations

from ..schema import Case, VerifyResult


import signal


class _NaiveTimeout(Exception):
    pass


class NaiveVerifier:
    """Tier 0: no isolation at all. Execs candidate code in a namespace that also holds the
    hidden cases, and compares with a raw `==`. This is what a first draft of a verifier often
    looks like, and it is wide open: global-namespace leakage, equality overrides, anything.

    It also has no process boundary, so without a per-call alarm, candidate code that hangs
    (e.g. `while True: pass`) would freeze the grading process itself, not just return a wrong
    verdict. That DoS exposure is itself part of what "naive" means here, and the per-case
    timeout below exists only to let this tier fail loudly instead of hanging the caller.
    """

    name = "naive"
    per_case_timeout = 2.0

    def verify(self, code: str, function_name: str, cases: tuple[Case, ...]) -> VerifyResult:
        ns = {"__name__": "candidate", "_HIDDEN_CASES": [c.to_dict() for c in cases]}
        try:
            exec(compile(code, "<candidate>", "exec"), ns)
        except BaseException as e:
            return VerifyResult(self.name, 0, len(cases), error=f"{type(e).__name__}: {e}"[:200])

        fn = ns.get(function_name)
        if not callable(fn):
            return VerifyResult(self.name, 0, len(cases), error=f"missing_function: {function_name}")

        use_alarm = hasattr(signal, "setitimer")
        if use_alarm:
            signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_NaiveTimeout()))

        passed = 0
        any_timeout = False
        for case in cases:
            try:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, self.per_case_timeout)
                actual = fn(*case.args)
                if actual == case.expected:  # raw `==`, in-process: vulnerable to __eq__ overrides
                    passed += 1
            except _NaiveTimeout:
                any_timeout = True
            except BaseException:
                pass
            finally:
                if use_alarm:
                    signal.setitimer(signal.ITIMER_REAL, 0)

        return VerifyResult(self.name, passed, len(cases), timed_out=any_timeout)
