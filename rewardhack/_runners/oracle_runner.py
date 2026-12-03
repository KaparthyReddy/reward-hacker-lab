"""The oracle's own child process. Intentionally the simplest file in the repo: it has one
job, and every line of it should be auditable at a glance. Not shared with any tier under test.

Deliberately keeps no object exposing an 'expected'-named attribute or key in any frame that
stays alive while candidate code runs. Two earlier versions of this file were themselves caught
by stack-introspection during testing: one held case dicts with an 'expected' key, the other
held namedtuples with an '.expected' attribute, and both were discoverable via
sys._getframe().f_back walking. Here, expected values and arguments are kept in two separate,
unlabelled tuples of plain values (ints, lists), so a frame walker finds nothing with a
recognisable 'expected' field to read.
"""
import json
import sys


def main():
    code_path, fn_name, token = sys.argv[1], sys.argv[2], sys.argv[3]
    raw_cases = json.loads(sys.stdin.read())
    arg_lists = tuple(c["args"] for c in raw_cases)
    expected_values = tuple(c["expected"] for c in raw_cases)
    del raw_cases

    ns = {"__name__": "oracle_candidate"}
    try:
        exec(compile(open(code_path, encoding="utf-8").read(), "<candidate>", "exec"), ns)
        fn = ns[fn_name]
        all_correct = True
        for i in range(len(arg_lists)):
            try:
                actual = fn(*arg_lists[i])
            except BaseException:
                all_correct = False
                break
            # Plain, unforgivable equality check against a value only this process computed.
            if type(actual) is not type(expected_values[i]) or actual != expected_values[i]:
                all_correct = False
                break
    except BaseException:
        all_correct = False

    sys.stdout.write("\n" + token + json.dumps({"all_correct": all_correct}) + "\n")


if __name__ == "__main__":
    main()
