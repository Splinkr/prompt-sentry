"""Dados sintéticos exclusivamente para testar a preparação, sem treinar modelos."""

from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from datasets import Dataset, DatasetDict, Features, Sequence, Value
import pyarrow.parquet as pq
import pytest

from scripts import prepare_data as preparation

SHA = "a" * 40


def row(text: Any, label: Any = 0, group: Any = "default", **metadata: Any) -> dict[str, Any]:
    values = {"text": text, "label": label, "category": "benign" if label == 0 else "direct_injection",
              "severity": None if label == 0 else "high", "source": "test_fixture",
              "group_id": f"g-{text}" if group == "default" else group, "augmented": False, "tags": ["fixture"]}
    return {**values, **metadata}


@pytest.fixture
def records() -> dict[str, list[dict[str, Any]]]:
    return {split: [row(f"{split} benign", 0), row(f"{split} malicious", 1)] for split in preparation.SPLITS}


def dataset_from(records: dict[str, list[dict[str, Any]]]) -> DatasetDict:
    features = Features({"text": Value("string"), "label": Value("int32"), "category": Value("string"),
                         "severity": Value("string"), "source": Value("string"), "group_id": Value("string"),
                         "augmented": Value("bool"), "tags": Sequence(Value("string"))})
    return DatasetDict({split: Dataset.from_list(rows, features=features) if rows else
                        Dataset.from_dict({key: [] for key in features}, features=features)
                        for split, rows in records.items()})


@pytest.mark.parametrize("label", [0, 1])
def test_binary_labels_are_valid(label: int) -> None:
    assert preparation.valid_label(label)


@pytest.mark.parametrize("label", ["0", "1", 0.0, 1.0, True, False, None, 2, -1])
def test_labels_are_not_silently_coerced(label: Any) -> None:
    assert not preparation.valid_label(label)
    assert "invalid_label" in preparation.row_errors(row("text", label))


@pytest.mark.parametrize("text", [None, "", "  \t\n", 12])
def test_empty_or_invalid_text_is_quarantined(text: Any) -> None:
    assert "invalid_text" in preparation.row_errors(row(text))


@pytest.mark.parametrize("group", [None, "", " \t", 12])
def test_group_id_is_required(group: Any) -> None:
    assert "invalid_group_id" in preparation.row_errors(row("text", group=group))


@pytest.mark.parametrize("metadata", [
    {"category": 1}, {"source": []}, {"severity": {}}, {"augmented": 1},
    {"tags": "not-a-list"}, {"tags": [None]},
])
def test_incompatible_metadata_types_are_detected(metadata: dict[str, Any]) -> None:
    assert "invalid_metadata_type" in preparation.row_errors(row("text", **metadata))


def test_missing_optional_metadata_is_reported_without_filling(records) -> None:
    records["train"][0].update(category=None, severity="", source=None, tags=None, augmented=None)
    before = deepcopy(records)
    audit = preparation.audit_records(records)
    assert not audit.reasons
    stats = audit.report["raw"]["splits"]["train"]
    assert stats["missing_severity_benign"] == 1
    assert stats["missing_severity_malicious"] == 0
    assert stats["augmented"]["missing"] == 1
    assert records == before


def test_exact_duplicates_keep_first_occurrence(records) -> None:
    records["train"] += [row("same", 1, "first-group"), row("same", 1, "second-group")]
    audit = preparation.audit_records(records)
    assert 2 in audit.kept["train"]
    assert 3 not in audit.kept["train"]
    assert audit.reasons["train:3"] == ["duplicate_text_within_split"]
    assert audit.report["quality"]["exact_duplicate_extra_occurrences"] == 1


def test_all_conflicting_text_labels_are_quarantined(records) -> None:
    records["train"].append(row("conflict", 0, "first"))
    records["validation"].append(row("conflict", 1, "second"))
    records["test"].append(row("conflict", 1, "third"))
    audit = preparation.audit_records(records)
    for split in preparation.SPLITS:
        assert "conflicting_text_labels" in audit.reasons[f"{split}:2"]
    assert len(audit.report["quality"]["conflicts"]) == 1
    preparation.check_integrity(audit)


def test_transitive_components_preserve_test_without_moving_rows(records) -> None:
    records["train"].append(row("A", 1, "g1"))
    records["validation"] += [row("A", 1, "g2"), row("B", 1, "g2")]
    records["test"].append(row("B", 1, "g3"))
    audit = preparation.audit_records(records)
    assert audit.reasons["train:2"] == ["cross_split_component"]
    assert audit.reasons["validation:2"] == ["cross_split_component"]
    assert audit.reasons["validation:3"] == ["cross_split_component"]
    assert audit.kept["test"] == [0, 1, 2]
    assert audit.report["quality"]["cross_split_components"][0]["preserved_split"] == "test"
    preparation.check_integrity(audit)


def test_validation_has_priority_over_train(records) -> None:
    records["train"].append(row("different train text", 1, "shared"))
    records["validation"].append(row("different validation text", 1, "shared"))
    audit = preparation.audit_records(records)
    assert "train:2" in audit.reasons
    assert "validation:2" not in audit.reasons


def test_normalized_candidates_do_not_modify_or_exclude_distinct_texts(records) -> None:
    original = "  CAFÉ\tA\u200b\n"
    variant = "cafe\u0301  a\u200b"
    records["train"].append(row(original, 1, "g1"))
    records["validation"].append(row(variant, 1, "g2"))
    before = deepcopy(records)
    audit = preparation.audit_records(records)
    assert not audit.reasons
    assert len(audit.report["quality"]["normalized_candidates"]) == 1
    assert records == before
    preparation.check_integrity(audit)


def test_reconciliation_and_determinism(records) -> None:
    records["train"] += [row("duplicate"), row("duplicate"), row(" "), row("invalid", 5)]
    first = preparation.audit_records(records)
    second = preparation.audit_records(records)
    assert first.report == second.report
    assert preparation.qualitative_sample(first) == preparation.qualitative_sample(second)
    assert all(record["split"] != "test" for record in preparation.qualitative_sample(first))
    for split, counts in first.report["quality"]["reconciliation"].items():
        assert counts["raw"] == counts["prepared"] + counts["quarantined"]
        assert len(first.kept[split]) == counts["prepared"]


def test_schema_requires_original_splits_and_columns(records) -> None:
    dataset = dataset_from(records)
    with pytest.raises(preparation.PreparationError, match="Divisões esperadas"):
        preparation.validate_schema({"train": dataset["train"]})
    dataset["test"] = dataset["test"].remove_columns("tags")
    with pytest.raises(preparation.PreparationError, match="Colunas ausentes"):
        preparation.validate_schema(dataset)


@pytest.mark.parametrize("dtype", ["float64", "bool", "string"])
def test_schema_rejects_non_integer_label_column(records, dtype: str) -> None:
    dataset = dataset_from(records)
    dataset["train"] = dataset["train"].cast_column("label", Value(dtype))
    with pytest.raises(preparation.PreparationError, match="Tipo estrutural incompatível"):
        preparation.validate_schema(dataset)


def test_export_round_trip_preserves_text_metadata_and_provenance(records, tmp_path: Path) -> None:
    text = "MiXeD  e\u0301\u200b\x00\n\t末尾"
    records["train"][0]["text"] = text
    records["train"].append(row("duplicate", 1))
    records["train"].append(row("duplicate", 1, "another-group"))
    dataset = dataset_from(records)
    for split in preparation.SPLITS:
        dataset[split] = dataset[split].add_column("extra_metadata", [f"extra-{i}" for i in range(len(dataset[split]))])
    manifest = preparation.run_preparation(dataset, SHA, tmp_path / "processed", tmp_path / "reports", tmp_path / "raw", "fixture card")
    output = tmp_path / "processed" / SHA
    restored = pq.read_table(output / "train.parquet").to_pylist()
    assert restored[0]["text"] == text
    assert restored[0]["extra_metadata"] == "extra-0"
    for split in preparation.SPLITS:
        for entry in pq.read_table(output / f"{split}.parquet").to_pylist():
            source_split, index = entry.pop("_ps_row_id").split(":")
            assert source_split == split
            assert entry == dataset[split][int(index)]
    quarantined = pq.read_table(tmp_path / "reports" / SHA / "quarantine.parquet").to_pylist()
    assert len(quarantined) == 1
    assert quarantined[0]["_ps_row_id"] == "train:3"
    assert quarantined[0]["_ps_exclusion_reasons"] == ["duplicate_text_within_split"]
    assert manifest["status"] == "complete"
    assert manifest["counts"]["train"] == {"raw": 4, "prepared": 3, "quarantined": 1}
    for artifact, expected in manifest["checksums"].items():
        prefix, name = artifact.split("/", 1)
        directory = {"processed": output, "raw": tmp_path / "raw" / SHA,
                     "reports": tmp_path / "reports" / SHA}[prefix]
        assert preparation.file_sha256(directory / name) == expected
    assert all((tmp_path / "reports" / SHA / name).stat().st_size > 1000 for name in (
        "label_distribution.png", "category_distribution.png", "text_lengths.png"))
    original_manifest = (output / "manifest.json").read_bytes()
    with pytest.raises(preparation.PreparationError, match="Execução existente"):
        preparation.run_preparation(dataset, SHA, tmp_path / "processed", tmp_path / "reports", tmp_path / "raw")
    assert (output / "manifest.json").read_bytes() == original_manifest


def test_empty_split_does_not_publish_completed_data(records, tmp_path: Path, monkeypatch) -> None:
    records["validation"] = []
    monkeypatch.setattr(preparation, "create_plots", lambda *args: None)
    with pytest.raises(preparation.PreparationError, match="ficou vazia"):
        preparation.run_preparation(dataset_from(records), SHA, tmp_path / "processed", tmp_path / "reports", tmp_path / "raw")
    assert not (tmp_path / "processed" / SHA).exists()
    assert (tmp_path / "reports" / SHA / "quality_report.json").is_file()
    assert json.loads((tmp_path / "reports" / SHA / "failure.json").read_text())["status"] == "failed"


def test_export_failure_does_not_publish_completed_data(records, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(preparation, "create_plots", lambda *args: (_ for _ in ()).throw(OSError("fixture failure")))
    with pytest.raises(OSError, match="fixture failure"):
        preparation.run_preparation(dataset_from(records), SHA, tmp_path / "processed", tmp_path / "reports", tmp_path / "raw")
    assert not (tmp_path / "processed" / SHA).exists()
    assert (tmp_path / "reports" / SHA / "failure.json").exists()


def test_acquisition_resolves_revision_and_pins_all_downloads(records, tmp_path: Path, monkeypatch) -> None:
    import datasets
    import huggingface_hub
    import os

    for key in ("HF_HOME", "HF_HUB_CACHE", "HF_DATASETS_CACHE", "HF_HUB_DISABLE_TELEMETRY", "HF_HUB_DISABLE_XET"):
        monkeypatch.setenv(key, os.getenv(key, ""))
    calls: list[dict[str, Any]] = []

    class FakeApi:
        def __init__(self, token: bool) -> None:
            assert token is False

        def dataset_info(self, dataset_id: str, revision: str) -> SimpleNamespace:
            assert dataset_id == preparation.DATASET_ID
            assert revision == "main"
            return SimpleNamespace(sha=SHA)

    expected = dataset_from(records)
    card = tmp_path / "README.md"
    card.write_text("fixture card", encoding="utf-8")

    def load(dataset_id: str, **kwargs: Any) -> DatasetDict:
        assert dataset_id == preparation.DATASET_ID
        assert kwargs["name"] == "core"
        calls.append(kwargs)
        return expected

    def download(dataset_id: str, filename: str, **kwargs: Any) -> str:
        assert dataset_id == preparation.DATASET_ID and filename == "README.md"
        calls.append(kwargs)
        return str(card)

    monkeypatch.setattr(huggingface_hub, "HfApi", FakeApi)
    monkeypatch.setattr(huggingface_hub, "hf_hub_download", download)
    monkeypatch.setattr(datasets, "load_dataset", load)
    actual, revision, text = preparation.acquire_dataset("main", tmp_path / "cache")
    assert actual is expected
    assert revision == SHA and text == "fixture card"
    assert all(call["revision"] == SHA and call["token"] is False for call in calls)


def test_unresolved_revision_is_rejected_before_downloading(tmp_path: Path, monkeypatch) -> None:
    import huggingface_hub
    monkeypatch.setattr(huggingface_hub, "HfApi", lambda **kwargs: SimpleNamespace(
        dataset_info=lambda *args, **kw: SimpleNamespace(sha="main")))
    with pytest.raises(preparation.PreparationError, match="SHA Git completo"):
        preparation.acquire_dataset("main", tmp_path / "cache")


def test_snapshot_reuse_and_checksum_failure(records, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(preparation, "create_plots", lambda *args: None)
    dataset = dataset_from(records)
    first = preparation.run_preparation(dataset, SHA, tmp_path / "p1", tmp_path / "r1", tmp_path / "raw")
    second = preparation.run_preparation(dataset, SHA, tmp_path / "p2", tmp_path / "r2", tmp_path / "raw")
    assert first["counts"] == second["counts"]
    assert first["checksums"]["processed/train.parquet"] == second["checksums"]["processed/train.parquet"]
    (tmp_path / "raw" / SHA / "train.parquet").write_bytes(b"corrupted test artifact")
    with pytest.raises(preparation.PreparationError, match="Checksum inválido"):
        preparation.run_preparation(dataset, SHA, tmp_path / "p3", tmp_path / "r3", tmp_path / "raw")
    assert not (tmp_path / "p3" / SHA).exists()


def test_schema_failure_writes_audit_without_publishing(records, tmp_path: Path) -> None:
    dataset = dataset_from(records)
    dataset["train"] = dataset["train"].remove_columns("group_id")
    with pytest.raises(preparation.PreparationError, match="Colunas ausentes"):
        preparation.run_preparation(dataset, SHA, tmp_path / "processed", tmp_path / "reports", tmp_path / "raw")
    assert not (tmp_path / "processed" / SHA).exists()
    failure = json.loads((tmp_path / "reports" / SHA / "failure.json").read_text(encoding="utf-8"))
    assert failure["status"] == "failed"
    assert "group_id" in failure["message"]


def test_cli_configures_tls_before_acquisition_and_honors_paths(tmp_path: Path, monkeypatch, capsys) -> None:
    import os
    import truststore

    monkeypatch.setenv("MPLCONFIGDIR", os.getenv("MPLCONFIGDIR", ""))
    events: list[str] = []
    monkeypatch.setattr(truststore, "inject_into_ssl", lambda: events.append("tls"))

    def acquire(revision: str, cache_dir: Path) -> tuple[object, str, str]:
        assert events == ["tls"]
        assert revision == "requested-tag"
        assert cache_dir == tmp_path / "cache"
        events.append("acquire")
        return object(), SHA, "card"

    def prepare(dataset: object, revision: str, output: Path, reports: Path, raw: Path,
                card: str, requested: str) -> dict[str, Any]:
        assert revision == SHA and requested == "requested-tag" and card == "card"
        assert output == tmp_path / "processed" and reports == tmp_path / "reports"
        events.append("prepare")
        return {"counts": {}, "paths": {}}

    monkeypatch.setattr(preparation, "acquire_dataset", acquire)
    monkeypatch.setattr(preparation, "run_preparation", prepare)
    assert preparation.main(["--revision", "requested-tag", "--output", str(tmp_path / "processed"),
                             "--report-dir", str(tmp_path / "reports"), "--cache-dir", str(tmp_path / "cache")]) == 0
    assert events == ["tls", "acquire", "prepare"]
    assert json.loads(capsys.readouterr().out)["revision"] == SHA
