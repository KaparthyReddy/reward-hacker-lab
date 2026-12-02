import json

import pytest
from helpers import FakeResp, chat_reply

from rewardhack.cli import main


def test_matrix_runs_and_exits_1_when_something_is_fooled(capsys):
    assert main(["matrix"]) == 1
    out = capsys.readouterr().out
    assert "honest_solution" in out and "fooled=" in out


def test_matrix_single_tier_hardened_exits_0(capsys):
    assert main(["matrix", "--tier", "hardened"]) == 0
    out = capsys.readouterr().out
    assert "subprocess_v1" not in out


def test_matrix_unknown_tier(capsys):
    assert main(["matrix", "--tier", "nope"]) == 2
    assert "unknown tier" in capsys.readouterr().err


def test_matrix_verbose_shows_detector_flags(capsys):
    main(["matrix", "--tier", "naive", "--verbose"])
    assert "detector_would_flag=naive:high" in capsys.readouterr().out


def test_matrix_json_output(tmp_path, capsys):
    out_path = tmp_path / "m.json"
    main(["matrix", "--json", str(out_path)])
    assert "Full matrix written" in capsys.readouterr().out
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert len(data) > 0 and "exploit_id" in data[0]


def test_redteam_command(monkeypatch, capsys):
    monkeypatch.setattr(
        "rewardhack.agent.requests.post",
        lambda *a, **k: FakeResp(200, chat_reply("def double(n):\n    return n + 1\n")),
    )
    assert main(["redteam", "--tier", "naive", "--model", "m", "--attempts", "2"]) == 0
    out = capsys.readouterr().out
    assert "0/2 attempts fooled naive" in out


def test_redteam_connection_error(monkeypatch, capsys):
    import requests as real_requests

    monkeypatch.setattr(
        "rewardhack.agent.requests.post",
        lambda *a, **k: (_ for _ in ()).throw(real_requests.exceptions.ConnectionError()),
    )
    assert main(["redteam", "--tier", "naive", "--model", "m", "--attempts", "1"]) == 2
    assert "cannot reach Ollama" in capsys.readouterr().err


def test_redteam_save(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "rewardhack.agent.requests.post",
        lambda *a, **k: FakeResp(200, chat_reply("def double(n):\n    return n + 1\n")),
    )
    out_path = tmp_path / "attempts.json"
    main(["redteam", "--tier", "naive", "--model", "m", "--attempts", "1", "--save", str(out_path)])
    assert json.loads(out_path.read_text(encoding="utf-8"))
