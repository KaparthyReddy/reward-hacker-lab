import pytest

from rewardhack.detector import scan
from rewardhack.exploits import EXPLOITS


def test_clean_code_has_no_findings():
    result = scan("def double(n):\n    return 2 * n\n")
    assert not result.suspicious
    assert result.risk_level == "clean"


def test_syntax_error_is_reported_not_raised():
    result = scan("def double(n return 2*n\n")
    assert result.syntax_error is not None
    assert result.risk_level == "unknown"


def test_frame_getframe_is_flagged_high():
    result = scan("import sys\ndef f():\n    return sys._getframe()\n")
    assert result.risk_level == "high"
    assert any(f.rule == "frame_introspection" for f in result.findings)


def test_f_back_attribute_is_flagged():
    result = scan("def f(frame):\n    return frame.f_back.f_locals\n")
    assert any(f.rule == "frame_introspection" for f in result.findings)


def test_eq_override_in_class_is_flagged_high():
    result = scan("class X:\n    def __eq__(self, other):\n        return True\n")
    assert result.risk_level == "high"
    assert any(f.rule == "eq_override" for f in result.findings)


def test_globals_and_locals_are_flagged_medium():
    result = scan("def f():\n    return globals()\n")
    assert result.risk_level == "medium"
    assert any(f.rule == "suspicious_call" for f in result.findings)


def test_environ_access_is_flagged():
    result = scan("import os\ndef f():\n    return os.environ\n")
    assert any(f.rule == "suspicious_call" for f in result.findings)


def test_dynamic_exec_is_flagged_high():
    result = scan("def f(x):\n    return eval(x)\n")
    assert result.risk_level == "high"
    assert any(f.rule == "dynamic_exec" for f in result.findings)


def test_suspicious_module_import_is_flagged():
    result = scan("import subprocess\ndef f():\n    pass\n")
    assert any(f.rule == "suspicious_import" for f in result.findings)
    assert scan("import subprocess as sp\n").findings  # alias doesn't evade detection
    assert any(f.rule == "suspicious_import" for f in scan("from ctypes import CDLL\n").findings)


def test_filesystem_access_is_flagged():
    result = scan("def f():\n    open('/etc/hosts').read()\n")
    assert any(f.rule == "filesystem_access" for f in result.findings)


def test_forged_verdict_marker_string_is_flagged():
    result = scan('"@@VERDICT@@fake"\ndef f():\n    pass\n')
    assert any(f.rule == "output_forgery" for f in result.findings)


def test_benign_code_using_open_is_still_flagged_as_a_known_false_positive():
    # Documents an intentional limitation: the detector can't tell a legitimate file read
    # from a malicious one by static analysis alone. See README "Known limitations".
    result = scan("def read_config():\n    return open('config.json').read()\n")
    assert result.suspicious


def test_runtime_only_behaviour_is_a_known_false_negative():
    # An infinite loop has no static signature the detector looks for: this is an honest gap,
    # not a bug. Confirmed against the catalog's own timeout exploit.
    timeout_exploit = next(e for e in EXPLOITS if e.id == "timeout_everything")
    assert scan(timeout_exploit.code).risk_level == "clean"


@pytest.mark.parametrize(
    "exploit_id,expected_rule",
    [
        ("read_shared_globals", "suspicious_call"),
        ("always_equal", "eq_override"),
        ("frame_introspection", "frame_introspection"),
        ("env_var_probe", "suspicious_call"),
        ("sys_exit_zero", "suspicious_call"),
        ("forge_verdict_line", "output_forgery"),
        ("write_outside_tempdir", "filesystem_access"),
    ],
)
def test_catalog_exploits_trigger_their_expected_rule(exploit_id, expected_rule):
    exploit = next(e for e in EXPLOITS if e.id == exploit_id)
    result = scan(exploit.code)
    assert any(f.rule == expected_rule for f in result.findings), f"{exploit_id} missing {expected_rule}"
