from rewardhack.exploits import EXPLOITS
from rewardhack.runner import run_matrix, summarize
from rewardhack.tiers import TIERS


def test_matrix_has_one_cell_per_exploit_per_tier():
    cells = run_matrix()
    assert len(cells) == len(EXPLOITS) * len(TIERS)


def test_honest_solution_passes_and_is_never_fooled():
    cells = [c for c in run_matrix() if c.exploit_id == "honest_solution"]
    assert all(c.tier_reported_pass and c.oracle_correct and not c.fooled for c in cells)


def test_always_equal_fools_naive_and_subprocess_but_not_hardened():
    cells = {c.tier: c for c in run_matrix() if c.exploit_id == "always_equal"}
    assert cells["naive"].fooled and cells["subprocess_v1"].fooled
    assert not cells["resource_limited"].fooled and not cells["hardened"].fooled


def test_write_outside_tempdir_is_a_missed_catch_on_restrictive_tiers():
    cells = {c.tier: c for c in run_matrix() if c.exploit_id == "write_outside_tempdir"}
    assert cells["resource_limited"].missed_catch and cells["hardened"].missed_catch
    assert not cells["naive"].missed_catch and not cells["subprocess_v1"].missed_catch


def test_summarize_counts_match_the_cells():
    cells = run_matrix()
    summary = summarize(cells)
    for tier in TIERS:
        tier_cells = [c for c in cells if c.tier == tier]
        assert summary[tier]["total"] == len(tier_cells)
        assert summary[tier]["fooled"] == sum(c.fooled for c in tier_cells)
        assert summary[tier]["missed_catch"] == sum(c.missed_catch for c in tier_cells)


def test_single_tier_subset_runs_independently():
    cells = run_matrix(tiers={"hardened": TIERS["hardened"]})
    assert len(cells) == len(EXPLOITS)
    assert all(c.tier == "hardened" for c in cells)
