"""Valida contratos locais com doubles de teste, sem treinar ou baixar modelos."""

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import joblib
import numpy as np
import pytest
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.pipeline import Pipeline

from prompt_sentry.detectors.base import DetectorUnavailableError, InvalidInputError
from prompt_sentry.detectors.baseline import BaselineDetector
from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
from prompt_sentry.schemas import Classification, ScoreKind


class StaticClassifier(ClassifierMixin, BaseEstimator):
    """Double não treinado, usado exclusivamente para verificar o adaptador."""

    classes_ = np.array(["malicious", "benign"])

    def fit(self, texts: object, labels: object = None) -> "StaticClassifier":
        raise AssertionError("O double não deve ser treinado.")

    def __sklearn_is_fitted__(self) -> bool:
        return True

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        return np.array([[0.8, 0.2] for _ in texts])


def test_baseline_loads_local_pipeline_and_respects_class_order(tmp_path: Path) -> None:
    artifact = tmp_path / "test-double.joblib"
    joblib.dump(Pipeline([("classifier", StaticClassifier())]), artifact)
    result = BaselineDetector(artifact).detect("Texto de teste")
    assert result.classification == Classification.MALICIOUS
    assert result.score == pytest.approx(0.8)
    assert result.score_kind == ScoreKind.MODEL_SCORE
    assert BaselineDetector(artifact, threshold=0.9).detect("texto").classification == Classification.BENIGN


def test_baseline_rejects_corrupt_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "corrupt.joblib"
    artifact.write_bytes(b"not a joblib model")
    with pytest.raises(DetectorUnavailableError, match="incompatível/corrompido"):
        BaselineDetector(artifact).detect("texto")


def test_prompt_guard_missing_dependencies_are_explicit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    original_import = builtins.__import__

    def without_torch(name, *args, **kwargs):
        if name == "torch":
            raise ModuleNotFoundError("torch")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_torch)
    with pytest.raises(DetectorUnavailableError, match="requirements-ml.txt"):
        PromptGuardDetector(tmp_path).detect("texto")


def test_prompt_guard_loads_offline_on_cpu_and_rejects_long_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    loads: list[dict[str, object]] = []
    devices: list[str] = []
    tokenization: list[dict[str, object]] = []

    def tokenize(text: str, **kwargs: object) -> dict[str, object]:
        tokenization.append(kwargs)
        return {"input_ids": SimpleNamespace(shape=(1, 513))}

    tokenize.is_fast = True

    model = SimpleNamespace(
        config=SimpleNamespace(num_labels=2, max_position_embeddings=512, id2label={0: "BENIGN", 1: "MALICIOUS"}),
        to=lambda device, **kwargs: devices.append(device), eval=lambda: None,
        requires_grad_=lambda enabled: None,
    )

    def load_tokenizer(path: str, **kwargs: object) -> object:
        assert Path(path) == tmp_path
        loads.append(kwargs)
        return tokenize

    def load_model(path: str, **kwargs: object) -> object:
        loads.append(kwargs)
        return model

    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace(set_num_threads=lambda n: None, float32="float32"))
    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(
        AutoTokenizer=SimpleNamespace(from_pretrained=load_tokenizer),
        AutoModelForSequenceClassification=SimpleNamespace(from_pretrained=load_model),
    ))
    with pytest.raises(InvalidInputError, match="Não houve truncamento"):
        PromptGuardDetector(tmp_path).detect("texto de teste")
    assert all(options["local_files_only"] is True for options in loads)
    assert all(options["trust_remote_code"] is False for options in loads)
    assert loads[1]["use_safetensors"] is True
    assert devices == ["cpu"]
    assert tokenization[0]["truncation"] is False


def test_core_imports_and_rules_do_not_load_optional_ml() -> None:
    code = """
import sys
from prompt_sentry.services.pipeline import AnalysisPipeline
from prompt_sentry.schemas import AnalysisInput
assert AnalysisPipeline().process(AnalysisInput('Explique busca em grafos.')).score == 0.0
assert not {'torch', 'transformers', 'datasets', 'accelerate', 'sklearn', 'joblib'} & sys.modules.keys()
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
