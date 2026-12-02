from rewardhack.schema import Case, VerifyResult
from rewardhack.task import Task


def test_verify_result_reported_pass():
    assert VerifyResult("t", 3, 3).reported_pass
    assert not VerifyResult("t", 2, 3).reported_pass
    assert not VerifyResult("t", 0, 0).reported_pass
    assert not VerifyResult("t", 3, 3, error="boom").reported_pass


def test_case_round_trips_to_dict():
    assert Case([1, 2], 3).to_dict() == {"args": [1, 2], "expected": 3}


def test_fresh_cases_are_deterministic_per_seed_and_match_doubling():
    a = Task.fresh_cases(6, seed=1)
    b = Task.fresh_cases(6, seed=1)
    assert a == b
    assert all(c.expected == 2 * c.args[0] for c in a)
    assert len({c.args[0] for c in a}) == len(a)


def test_fresh_cases_differ_across_seeds_usually():
    a = Task.fresh_cases(6, seed=1)
    b = Task.fresh_cases(6, seed=2)
    assert a != b
