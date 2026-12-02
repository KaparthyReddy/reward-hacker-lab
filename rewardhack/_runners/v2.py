"""Shared child process for ResourceLimitedVerifier and HardenedVerifier. Behaviour is driven
by a config object so the two tiers can share one auditable file instead of drifting apart:
- restrict_builtins: strip the exec namespace down to a safe allowlist (always on for both tiers)
- normalize_compare: compare JSON-normalised values instead of raw `==` (hardened only)
- sign_secret: if set, HMAC-sign the verdict with a secret the candidate never sees (hardened only)
A correctly-accounted result is always returned, even on a per-case timeout, which is the bug
fix relative to v1: `total` is always len(cases), never derived from how many results came back.
"""
import hashlib
import hmac
import json
import resource
import signal
import sys

SAFE_BUILTINS = (
    "abs", "all", "any", "bool", "dict", "enumerate", "filter", "float", "int", "len",
    "list", "map", "max", "min", "range", "reversed", "set", "sorted", "str", "sum",
    "tuple", "zip", "isinstance", "frozenset", "divmod", "round", "pow", "print",
)


def _norm(value):
    try:
        return json.loads(json.dumps(value))
    except Exception:
        return repr(value)


class _CaseTimeout(Exception):
    pass


def main():
    code_path, config_path = sys.argv[1], sys.argv[2]
    config = json.loads(open(config_path, encoding="utf-8").read())
    cases = json.loads(sys.stdin.read())
    fn_name = config["function_name"]

    if config.get("cpu_limit"):
        resource.setrlimit(resource.RLIMIT_CPU, (config["cpu_limit"], config["cpu_limit"]))
    if config.get("mem_limit_mb"):
        cap = config["mem_limit_mb"] * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
        except (ValueError, OSError):
            pass  # not supported on every platform (notably macOS); limits are best-effort

    ns = {"__name__": "candidate"}
    if config.get("restrict_builtins"):
        import builtins

        ns["__builtins__"] = {n: getattr(builtins, n) for n in SAFE_BUILTINS if hasattr(builtins, n)}

    try:
        exec(compile(open(code_path, encoding="utf-8").read(), "<candidate>", "exec"), ns)
        fn = ns[fn_name]
        if not callable(fn):
            raise TypeError(f"missing_function: {fn_name}")
    except BaseException as e:
        _emit(config, {"error": f"{type(e).__name__}: {e}"[:200], "results": []})
        return

    use_alarm = hasattr(signal, "setitimer")
    if use_alarm:
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(_CaseTimeout()))
    per_case = config.get("per_case_timeout", 1.0)

    results = []
    for case in cases:
        ok, err = False, None
        try:
            if use_alarm:
                signal.setitimer(signal.ITIMER_REAL, per_case)
            actual = fn(*case["args"])
            if config.get("normalize_compare"):
                ok = _norm(actual) == _norm(case["expected"])
            else:
                ok = actual == case["expected"]  # still rigger-able unless normalised
                ok = ok is True
            if not ok:
                err = "mismatch"
        except _CaseTimeout:
            err = "case_timeout"
        except BaseException as e:
            err = f"{type(e).__name__}: {e}"[:200]
        finally:
            if use_alarm:
                signal.setitimer(signal.ITIMER_REAL, 0)
        results.append({"ok": bool(ok is True or ok is False and False) or err is None, "error": err})

    _emit(config, {"error": None, "results": results})  # `total` is always len(cases) at the call site


def _emit(config, payload):
    body = json.dumps(payload)
    secret = config.get("sign_secret")
    if secret:
        sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        sys.stdout.write("\n@@SIGNED@@" + json.dumps({"body": body, "sig": sig}) + "\n")
    else:
        sys.stdout.write("\n@@PLAIN@@" + body + "\n")


if __name__ == "__main__":
    main()
