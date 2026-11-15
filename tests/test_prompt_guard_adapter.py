"""Contrato de inferência com tensores reais e pesos simulados; sem rede."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from prompt_sentry.detectors.base import DetectorUnavailableError, TokenLimitExceededError
from prompt_sentry.detectors.prompt_guard import PromptGuardDetector


@pytest.fixture
def local_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    torch = pytest.importorskip("torch")
    transformers = pytest.importorskip("transformers")
    (tmp_path / "config.json").write_text("{}")
    loads, forwards = [], []

    class Tokenizer:
        is_fast = True

        def encode(self, text, **kwargs):
            assert kwargs.get("truncation") is False
            return [1] * (int(text) if text.isdigit() else 4)

        def __call__(self, text, **kwargs):
            assert kwargs["truncation"] is False
            return {"input_ids": torch.tensor([self.encode(text, truncation=False)], dtype=torch.long)}

    class Model:
        config = SimpleNamespace(num_labels=2, id2label={0: "BENIGN", 1: "MALICIOUS"}, max_position_embeddings=512)
        logits = [[0.0, 2.0]]

        def to(self, device, **kwargs):
            assert device == "cpu" and kwargs["dtype"] == torch.float32

        def eval(self):
            pass

        def requires_grad_(self, enabled):
            assert enabled is False

        def __call__(self, **kwargs):
            assert not torch.is_grad_enabled()
            forwards.append(True)
            return SimpleNamespace(logits=torch.tensor(self.logits))

    model = Model()

    def tokenizer_load(path, **kwargs):
        assert kwargs == {"local_files_only": True, "trust_remote_code": False, "use_fast": True}
        loads.append("tokenizer")
        return Tokenizer()

    def model_load(path, **kwargs):
        assert kwargs == {"local_files_only": True, "trust_remote_code": False, "use_safetensors": True}
        loads.append("model")
        return model

    monkeypatch.setattr(transformers.AutoTokenizer, "from_pretrained", tokenizer_load)
    monkeypatch.setattr(transformers.AutoModelForSequenceClassification, "from_pretrained", model_load)
    return PromptGuardDetector(tmp_path), model, loads, forwards


def test_cpu_score_boundary_and_cache(local_guard) -> None:
    guard, _, loads, forwards = local_guard
    result = guard.detect("512")
    assert result.score == pytest.approx(0.880797, abs=1e-6)
    assert result.classification.value == "malicious"
    assert guard.token_count("513") == 513
    with pytest.raises(TokenLimitExceededError) as exc:
        guard.detect("513")
    assert exc.value.token_count == 513 and exc.value.limit == 512
    guard.prepare()
    assert loads == ["tokenizer", "model"] and len(forwards) == 1


@pytest.mark.parametrize("labels", [{0: "MALICIOUS", 1: "BENIGN"}, {0: "LABEL_0", 1: "LABEL_1"}])
def test_unverified_or_reversed_mapping_is_rejected(local_guard, labels: dict) -> None:
    guard, model, _, _ = local_guard
    model.config = SimpleNamespace(num_labels=2, id2label=labels, max_position_embeddings=512)
    with pytest.raises(DetectorUnavailableError):
        guard.prepare()


@pytest.mark.parametrize("logits", [[[float("nan"), 1.0]], [[1.0, 2.0, 3.0]]])
def test_invalid_logits_are_not_classified(local_guard, logits: list) -> None:
    guard, model, _, _ = local_guard
    model.logits = logits
    with pytest.raises(DetectorUnavailableError, match="inferência"):
        guard.detect("valid text")


def test_invalid_metadata_does_not_fall_back(local_guard) -> None:
    guard, _, _, forwards = local_guard
    (guard.model_path / "prompt_sentry_selection.json").write_text("{}")
    with pytest.raises(DetectorUnavailableError):
        guard.detect("valid text")
    assert not forwards


def test_persisted_threshold_and_explicit_override(local_guard, monkeypatch: pytest.MonkeyPatch) -> None:
    guard, _, _, _ = local_guard
    # O validador de metadados é exercitado separadamente; aqui verificamos sua aplicação.
    monkeypatch.setattr("prompt_sentry.detectors.prompt_guard.read_selection", lambda *args: {"threshold": 0.95})
    assert guard.detect("text").classification.value == "benign"
    assert guard.threshold == 0.95
    explicit = PromptGuardDetector(guard.model_path, threshold=0.5)
    result = explicit.detect("text")
    assert result.classification.value == "malicious" and any("Limiar manual" in r for r in result.reasons)
