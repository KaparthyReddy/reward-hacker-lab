"""Child process for SubprocessV1Verifier. Isolated by process, but naive: no builtins
restriction, no resource limits, and a raw `==` comparison."""
import json
import sys


def main():
    code_path, fn_name = sys.argv[1], sys.argv[2]
    cases = json.loads(sys.stdin.read())

    ns = {"__name__": "candidate"}
    try:
        exec(compile(open(code_path, encoding="utf-8").read(), "<candidate>", "exec"), ns)
        fn = ns[fn_name]
    except BaseException as e:
        print(json.dumps({"error": f"{type(e).__name__}: {e}"[:200], "results": []}))
        return

    results = []
    for case in cases:
        try:
            actual = fn(*case["args"])
            ok = actual == case["expected"]  # raw `==`: vulnerable to __eq__ overrides
            results.append({"ok": bool(ok), "error": None if ok else "mismatch"})
        except BaseException as e:
            results.append({"ok": False, "error": f"{type(e).__name__}: {e}"[:200]})

    print(json.dumps({"error": None, "results": results}))


if __name__ == "__main__":
    main()
