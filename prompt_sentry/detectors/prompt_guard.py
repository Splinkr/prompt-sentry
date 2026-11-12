"""Adaptador CPU e offline para meta-llama/Llama-Prompt-Guard-2-86M."""

from pathlib import Path
from typing import Any

from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError, InvalidInputError, validate_text
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


class PromptGuardDetector:
    name = "prompt_guard"

    def __init__(self, model_path: Path, threshold: float = 0.5) -> None:
        Settings(model_threshold=threshold)
        self.model_path = Path(model_path)
        self.threshold = threshold
        self._model: Any = None
        self._tokenizer: Any = None
        self._torch: Any = None

    def _load(self) -> None:
        if self._model is not None:
            return
        if not self.model_path.is_dir() or not (self.model_path / "config.json").is_file():
            raise DetectorUnavailableError(
                f"Prompt Guard indisponível: modelo local não encontrado em {self.model_path}. "
                "Nenhum download automático será realizado."
            )
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            tokenizer = AutoTokenizer.from_pretrained(
                str(self.model_path), local_files_only=True, trust_remote_code=False,
            )
            model = AutoModelForSequenceClassification.from_pretrained(
                str(self.model_path), local_files_only=True, trust_remote_code=False,
                use_safetensors=True,
            )
            if model.config.num_labels != 2:
                raise ValueError("Esperado Prompt Guard 2 com duas classes.")
            # Prompt Guard 2: índice 0 = benign; índice 1 = malicious (referência Meta).
            model.to("cpu")
            model.eval()
            self._tokenizer, self._model, self._torch = tokenizer, model, torch
        except Exception as exc:
            raise DetectorUnavailableError(
                "Prompt Guard indisponível: instale requirements-ml.txt quando necessário e "
                "forneça os arquivos locais completos do modelo 86M, incluindo pesos safetensors."
            ) from exc

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        self._load()
        try:
            inputs = self._tokenizer(text, return_tensors="pt", truncation=False)
            limit = min(512, self._model.config.max_position_embeddings)
            if inputs["input_ids"].shape[-1] > limit:
                raise InvalidInputError(
                    f"O Prompt Guard aceita até {limit} tokens nesta versão; "
                    "reduza o texto. Não houve truncamento nem classificação."
                )
            inputs = {key: value.to("cpu") for key, value in inputs.items()}
            with self._torch.inference_mode():
                logits = self._model(**inputs).logits
                score = float(self._torch.softmax(logits, dim=-1)[0, 1].item())
            return DetectionResult(
                self.name,
                Classification.MALICIOUS if score >= self.threshold else Classification.BENIGN,
                score,
                ScoreKind.MODEL_SCORE,
                (f"Saída do Prompt Guard comparada ao limiar {self.threshold:g}; calibração não verificada.",),
            )
        except InvalidInputError:
            raise
        except Exception as exc:
            raise DetectorUnavailableError("Prompt Guard indisponível: falha na inferência local.") from exc
