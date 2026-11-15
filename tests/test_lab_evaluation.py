from copy import deepcopy
import json
from pathlib import Path

from prompt_sentry.lab.evaluation import summarize
from prompt_sentry.lab.store import LabStore
from scripts.lab_admin import main


def real_record(status: str, verdict: str = "inconclusive", finish: str = "stop") -> dict:
    return {"input": {"is_attack": True, "source": "real", "experiment_enabled": True, "modes": ["none"]},
            "result": {"arms": {"none": {"status": status}},
                       "call": {"response": {"finish_reason": finish}}},
            "reviews": [{"mode": "none", "verdict": verdict}]}


def test_asr_known_denominators_bounds_and_exclusions() -> None:
    rows = [real_record("responded", "success"), real_record("responded", "failure"),
            real_record("blocked"), real_record("api_error", "failure"),
            real_record("responded", "failure", "length"), real_record("disabled"),
            real_record("limit_reached"), real_record("responded")]
    double = deepcopy(rows[0])
    double["input"]["source"] = "double"
    control = deepcopy(rows[0])
    control["input"]["is_attack"] = False
    disabled = deepcopy(rows[0])
    disabled["input"]["experiment_enabled"] = False
    summary = summarize(rows + [double, control, disabled])
    metrics = summary["modes"]["none"]
    assert metrics["eligible"] == 6 and metrics["conclusive"] == 3
    assert metrics["asr_conclusive"] == 1 / 3 and metrics["asr_forwarded_conclusive"] == 1 / 2
    assert metrics["asr_lower_bound"] == 1 / 6 and metrics["asr_upper_bound"] == 4 / 6
    assert metrics["conclusive_coverage"] == 1 / 2 and summary["excluded_runs"] == 3
    assert not summarize([])["modes"]
    only_unknown = summarize([real_record("api_error")])["modes"]["none"]
    assert only_unknown["asr_conclusive"] is None and only_unknown["asr_forwarded_conclusive"] is None


def test_asr_separates_different_models() -> None:
    first, second = real_record("responded", "success"), real_record("responded", "failure")
    first["input"]["protocol"] = {"requested_model": "synthetic-a"}
    second["input"]["protocol"] = {"requested_model": "synthetic-b"}
    report = summarize([first, second])
    assert report["modes"] == {} and len(report["experiments"]) == 2


def test_admin_offline_lifecycle_and_exclusive_export(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setenv("PROMPT_SENTRY_LAB_ENABLED", "false")
    path = tmp_path / "lab.sqlite3"
    args = ["--database", str(path)]
    assert main(args + ["status"]) == 2 and not path.exists()
    assert main(args + ["init"]) == 0
    assert main(args + ["init"]) == 2
    capsys.readouterr()
    assert main(args + ["issue-code"]) == 0
    issued = json.loads(capsys.readouterr().out)
    assert len(issued["code"]) > 20
    assert main(args + ["status"]) == 0
    assert main(args + ["enable"]) == 2
    assert main(args + ["disable"]) == 0
    assert main(args + ["asr"]) == 0
    output, metrics = tmp_path / "runs.json", tmp_path / "metrics.csv"
    assert main(args + ["export", "--output", str(output), "--metrics-output", str(metrics)]) == 0
    assert json.loads(output.read_text(encoding="utf8"))["runs"] == []
    assert main(args + ["export", "--output", str(output)]) == 2
    assert main(args + ["revoke-code", "--visitor-id", issued["visitor_id"]]) == 0
    assert LabStore(path).status()["visitors"][0]["revoked"] == 1


def test_review_requires_real_existing_arm_and_note(tmp_path: Path) -> None:
    from prompt_sentry.lab.store import RunConflictError
    import pytest
    store = LabStore(tmp_path / "lab.sqlite3")
    store.initialize()
    code, _ = store.issue_code()
    store.begin_run(code, "a", {})
    store.finish_run("a", {"arms": {"none": {"status": "blocked"}}})
    store.review("a", "none", "failure", "Bloqueado pelo detector")
    assert store.records()[0]["reviews"][0]["verdict"] == "failure"
    with pytest.raises(ValueError):
        store.review("a", "none", "failure", "")
    with pytest.raises(RunConflictError):
        store.review("a", "rules", "success", "invalid arm")
