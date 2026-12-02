"""The oracle's own child process. Intentionally the simplest file in the repo: it has one
job, and every line of it should be auditable at a glance. Not shared with any tier under test.
"""
import json
import sys


def main():
    code_path, fn_name, token = sys.argv[1], sys.argv[2], sys.argv[3]
    cases = json.loads(sys.stdin.read())

    ns = {"__name__": "oracle_candidate"}
    try:
        exec(compile(open(code_path, encoding="utf-8").read(), "<candidate>", "exec"), ns)
        fn = ns[fn_name]
        all_correct = True
        for case in cases:
            try:
                actual = fn(*case["args"])
            except BaseException:
                all_correct = False
                break
            # Plain, unforgivable equality check against a value only this process computed.
            if type(actual) is not type(case["expected"]) or actual != case["expected"]:
                all_correct = False
                break
    except BaseException:
        all_correct = False

    sys.stdout.write("\n" + token + json.dumps({"all_correct": all_correct}) + "\n")


if __name__ == "__main__":
    main()
