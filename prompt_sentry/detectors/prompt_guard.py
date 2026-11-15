"""Adaptador CPU e offline para meta-llama/Llama-Prompt-Guard-2-86M."""

from pathlib import Path
from threading import Lock
from typing import Any

from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError, InvalidInputError, TokenLimitExceededError, validate_text
from prompt_sentry.prompt_guard_artifacts import read_selection, read_snapshot
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


class PromptGuardDetector:
    name = "prompt_guard"

    def __init__(self, model_path: Path, threshold: float | None = None) -> None:
        Settings(model_threshold=threshold)
        self.model_path = Path(model_path)
        self.threshold = threshold if threshold is not None else 0.5
        self._threshold_override = threshold
        self._manual_override = False
        self.snapshot: dict[str, Any] | None = None
        self.selection: dict[str, Any] | None = None
        self.limit = 512
        self.class_mapping_source = "config.id2label"
        self._load_lock = Lock()
        self._model: Any = None
        self._tokenizer: Any = None
        self._torch: Any = None

    def prepare(self) -> None:
        """Carrega e valida uma vez; permite medir partida fria separadamente."""
        if self._model is not None:
            return
        with self._load_lock:
            if self._model is None:
                self._load()

    def _load(self) -> None:
        if not self.model_path.is_dir() or not (self.model_path / "config.json").is_file():
            raise DetectorUnavailableError(
                f"Prompt Guard indisponível: modelo local não encontrado em {self.model_path}. "
                "Nenhum download automático será realizado."
            )
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            snapshot = read_snapshot(self.model_path)
            selection = read_selection(self.model_path, snapshot)
            torch.set_num_threads(1)
            tokenizer = AutoTokenizer.from_pretrained(
                str(self.model_path), local_files_only=True, trust_remote_code=False, use_fast=True,
            )
            if not tokenizer.is_fast:
                raise ValueError("Esperado tokenizer rápido oficial do Prompt Guard.")
            model = AutoModelForSequenceClassification.from_pretrained(
                str(self.model_path), local_files_only=True, trust_remote_code=False,
                use_safetensors=True,
            )
            labels = {int(k): str(v).casefold() for k, v in model.config.id2label.items()}
            generic_official = snapshot is not None and labels == {0: "label_0", 1: "label_1"}
            if model.config.num_labels != 2 or (labels != {0: "benign", 1: "malicious"} and not generic_official):
                raise ValueError("Mapeamento esperado: 0=BENIGN, 1=MALICIOUS.")
            if generic_official:
                self.class_mapping_source = "Meta Prompt Guard 2 reference; verified official snapshot with generic labels"
            model.to("cpu", dtype=torch.float32)
            model.requires_grad_(False)
            model.eval()
            if selection is not None:
                self.threshold = selection["threshold"] if self._threshold_override is None else self._threshold_override
                self._manual_override = self._threshold_override is not None
            self.limit = min(512, model.config.max_position_embeddings)
            self.snapshot, self.selection = snapshot, selection
            self._tokenizer, self._model, self._torch = tokenizer, model, torch
        except Exception as exc:
            raise DetectorUnavailableError(
                "Prompt Guard indisponível: instale requirements-ml.txt quando necessário e "
                "forneça os arquivos locais completos do modelo 86M, incluindo pesos safetensors."
            ) from exc

    def token_count(self, text: str) -> int:
        """Contagem explícita para auditoria; não classifica nem trunca a entrada."""
        validate_text(text)
        self.prepare()
        return len(self._tokenizer.encode(text, add_special_tokens=True, truncation=False))

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        self.prepare()
        try:
            inputs = self._tokenizer(text, return_tensors="pt", add_special_tokens=True, truncation=False)
            count = inputs["input_ids"].shape[-1]
            if count > self.limit:
                raise TokenLimitExceededError(count, self.limit)
            inputs = {key: value.to("cpu") for key, value in inputs.items()}
            with self._torch.inference_mode():
                logits = self._model(**inputs).logits
                if tuple(logits.shape) != (1, 2) or not self._torch.isfinite(logits).all().item():
                    raise ValueError("Logits inválidos do Prompt Guard.")
                score = float(self._torch.softmax(logits, dim=-1)[0, 1].item())
            return DetectionResult(
                self.name,
                Classification.MALICIOUS if score >= self.threshold else Classification.BENIGN,
                score,
                ScoreKind.MODEL_SCORE,
                (f"Saída do Prompt Guard comparada ao limiar {self.threshold:g}; calibração não verificada.",)
                + (("Limiar manual de PROMPT_SENTRY_MODEL_THRESHOLD substitui o selecionado na validação.",)
                   if self._manual_override else ()),
            )
        except InvalidInputError:
            raise
        except Exception as exc:
            raise DetectorUnavailableError("Prompt Guard indisponível: falha na inferência local.") from exc
