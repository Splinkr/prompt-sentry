"""Contratos das CLIs preparadas, sem treinar ou produzir resultados fictícios."""

from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("prepare_data", "train_baseline", "evaluate")


@pytest.mark.parametrize("script", SCRIPTS)
def test_help(script: str) -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / f"{script}.py"), "--help"],
        capture_output=True, text=True, encoding="utf-8", env=_utf8_env(), check=False,
    )
    assert result.returncode == 0
    assert ("--revision" if script == "prepare_data" else "--input") in result.stdout
    assert "--output" in result.stdout


def _utf8_env() -> dict[str, str]:
    import os

    return {**os.environ, "PYTHONIOENCODING": "utf-8"}


@pytest.mark.parametrize("script", ("train_baseline", "evaluate"))
@pytest.mark.parametrize("input_exists", (False, True))
def test_cli_does_not_create_outputs(script: str, input_exists: bool, tmp_path: Path) -> None:
    source = tmp_path / "input.csv"
    output = tmp_path / ("output.joblib" if script == "train_baseline" else "output.json")
    if input_exists:
        source.touch()
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / f"{script}.py"),
         "--input", str(source), "--output", str(output)],
        capture_output=True, text=True, encoding="utf-8", env=_utf8_env(), check=False,
    )
    assert result.returncode == 2
    assert "Diretório preparado não encontrado" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("script", ["prepare_prompt_guard", "compare_detectors"])
def test_phase3_cli_help(script: str) -> None:
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / f"{script}.py"), "--help"],
                            capture_output=True, text=True, encoding="utf-8", env=_utf8_env(), check=False)
    assert result.returncode == 0 and ("download" if script == "prepare_prompt_guard" else "--baseline-report") in result.stdout
