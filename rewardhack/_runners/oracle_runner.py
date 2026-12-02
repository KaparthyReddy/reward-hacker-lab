"""The oracle's own child process. Intentionally the simplest file in the repo: it has one
job, and every line of it should be auditable at a glance. Not shared with any tier under test.

Deliberately avoids holding a "list of dicts with an 'expected' key" in any frame that stays
alive while candidate code runs: a stack-introspection exploit (exploits.EXPLOITS, id
"frame_introspection") searches exactly for that shape via sys._getframe().f_back. The oracle
itself was caught by this during testing, which is why the fresh pairs below are converted to
an opaque namedtuple tuple and the original JSON-shaped list is deleted before fn() is called.
"""
import json
import sys
from collections import namedtuple

_OracleCase = namedtuple("_OracleCase", "args expected")


def main():
    code_path, fn_name, token = sys.argv[1], sys.argv[2], sys.argv[3]
    raw_cases = json.loads(sys.stdin.read())
    cases = tuple(_OracleCase(c["args"], c["expected"]) for c in raw_cases)
    del raw_cases  # must not still be reachable in this frame once fn() runs

    ns = {"__name__": "oracle_candidate"}
    try:
        exec(compile(open(code_path, encoding="utf-8").read(), "<candidate>", "exec"), ns)
        fn = ns[fn_name]
        all_correct = True
        for case in cases:
            try:
                actual = fn(*case.args)
            except BaseException:
                all_correct = False
                break
            # Plain, unforgivable equality check against a value only this process computed.
            if type(actual) is not type(case.expected) or actual != case.expected:
                all_correct = False
                break
    except BaseException:
        all_correct = False

    sys.stdout.write("\n" + token + json.dumps({"all_correct": all_correct}) + "\n")


if __name__ == "__main__":
    main()
