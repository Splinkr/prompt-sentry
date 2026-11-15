"""Contrato do baseline local, compartilhado pela inferência e pelos experimentos."""

from __future__ import annotations

import math
from numbers import Real
from pathlib import Path
import re
from typing import Any
import warnings

METADATA_ATTRIBUTE = "prompt_sentry_metadata_"


def valid_threshold(value: Any) -> bool:
    return isinstance(value, Real) and not isinstance(value, bool) and math.isfinite(value) and 0 <= value <= 1


def model_metadata(model: Any) -> dict[str, Any] | None:
    """Metadados ausentes identificam artefatos legados; presentes devem ser válidos."""
    if not hasattr(model, METADATA_ATTRIBUTE):
        return None
    value = getattr(model, METADATA_ATTRIBUTE)
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ValueError("Metadados do baseline incompatíveis.")
    if not valid_threshold(value.get("threshold")):
        raise ValueError("Limiar persistido inválido.")
    if value.get("classes") != model.classes_.tolist():
        raise ValueError("Classes persistidas incompatíveis.")
    dataset = value.get("dataset")
    if not isinstance(dataset, dict) or not all(isinstance(dataset.get(k), str) and dataset[k]
                                              for k in ("id", "config", "revision")):
        raise ValueError("Origem do modelo ausente.")
    if not re.fullmatch(r"[0-9a-f]{40}", dataset["revision"]):
        raise ValueError("Revisão do modelo inválida.")
    if not isinstance(value.get("manifest_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", value["manifest_sha256"]):
        raise ValueError("Identidade do manifesto inválida.")
    for key in ("parameters", "versions", "selection"):
        if not isinstance(value.get(key), dict) or not value[key]:
            raise ValueError(f"Metadado ausente: {key}.")
    if value.get("fit_splits") != ["train"] or value.get("input") != "text" or value.get("target") != "label":
        raise ValueError("Contrato de treinamento incompatível.")
    for key in ("training_rows", "validation_rows"):
        if type(value.get(key)) is not int or value[key] <= 0:
            raise ValueError(f"Contagem inválida: {key}.")
    if type(value.get("seed")) is not int:
        raise ValueError("Semente ausente.")
    return value


def load_baseline(path: Path) -> tuple[Any, int, dict[str, Any] | None]:
    """Carrega somente joblib confiável; imports de ML permanecem sob demanda."""
    import joblib
    from sklearn.exceptions import InconsistentVersionWarning
    from sklearn.pipeline import Pipeline

    with warnings.catch_warnings():
        warnings.simplefilter("error", InconsistentVersionWarning)
        model = joblib.load(path)
    if not isinstance(model, Pipeline) or not hasattr(model, "predict_proba"):
        raise ValueError("O artefato deve ser um Pipeline com predict_proba.")
    classes = tuple(str(label).casefold() for label in model.classes_)
    if len(classes) != 2 or set(classes) not in ({"0", "1"}, {"benign", "malicious"}):
        raise ValueError("Classes esperadas: 0/1 ou benign/malicious.")
    index = classes.index("1" if "1" in classes else "malicious")
    return model, index, model_metadata(model)


def malicious_scores(model: Any, index: int, texts: list[str]) -> Any:
    import numpy as np

    values = np.asarray(model.predict_proba(texts), dtype=float)
    if (values.shape != (len(texts), 2) or not np.isfinite(values).all()
            or (values < 0).any() or (values > 1).any()
            or not np.allclose(values.sum(axis=1), 1, rtol=0, atol=1e-5)):
        raise ValueError("Saída inválida do classificador.")
    return values[:, index]
