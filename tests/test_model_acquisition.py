"""Aquisição simulada; nenhum token ou peso real é usado nesses testes."""

from pathlib import Path
from types import SimpleNamespace
import json

import huggingface_hub
import pytest

from prompt_sentry.experiments.model_acquisition import AuthenticationRequiredError, download_prompt_guard
from prompt_sentry.prompt_guard_artifacts import MODEL_FILES, MODEL_ID, MODEL_REVISION, SNAPSHOT_NAME, read_snapshot


@pytest.fixture
def fake_hub(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    calls = []
    monkeypatch.setattr(huggingface_hub, "get_token", lambda: "synthetic-not-a-credential")

    class API:
        def __init__(self, **kwargs):
            assert kwargs == {"token": True}

        def auth_check(self, repo_id, **kwargs):
            assert repo_id == MODEL_ID and kwargs == {"repo_type": "model", "token": True}

        def model_info(self, repo_id, **kwargs):
            assert kwargs["revision"] == MODEL_REVISION
            return SimpleNamespace(sha=MODEL_REVISION, siblings=[SimpleNamespace(rfilename=n, size=len(n.encode()), lfs=None) for n in MODEL_FILES])

    def download(repo_id, name, **kwargs):
        assert repo_id == MODEL_ID and kwargs["revision"] == MODEL_REVISION and kwargs["token"] is True
        calls.append({"name": name, "revision": kwargs["revision"]})
        path = kwargs["local_dir"] / name
        path.write_bytes(name.encode())
        return str(path)

    monkeypatch.setattr(huggingface_hub, "HfApi", API)
    monkeypatch.setattr(huggingface_hub, "hf_hub_download", download)
    return calls


def test_acquisition_pins_and_verifies_snapshot(tmp_path: Path, fake_hub: list[dict]) -> None:
    output = tmp_path / "model"
    report = download_prompt_guard(output)
    assert len(fake_hub) == len(MODEL_FILES)
    assert report["total_bytes"] == sum(len(n.encode()) for n in MODEL_FILES)
    assert read_snapshot(output, required=True) == report
    assert download_prompt_guard(output)["reused"] is True and len(fake_hub) == len(MODEL_FILES)
    assert "synthetic-not-a-credential" not in (output / SNAPSHOT_NAME).read_text()
    (output / "config.json").write_text("tampered")
    with pytest.raises(ValueError, match="alterado/incompleto"):
        download_prompt_guard(output)


def test_authentication_required_before_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(huggingface_hub, "get_token", lambda: None)
    with pytest.raises(AuthenticationRequiredError, match="auth login"):
        download_prompt_guard(tmp_path / "model")
    assert not list(tmp_path.iterdir())


def test_acquisition_refuses_wrong_revision_or_existing_data(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="revisão"):
        download_prompt_guard(tmp_path / "model", "a" * 40)
    existing = tmp_path / "model"
    existing.mkdir()
    with pytest.raises(OSError):
        download_prompt_guard(existing)


def test_failed_acquisition_keeps_partial_for_retry(tmp_path: Path, fake_hub: list[dict], monkeypatch: pytest.MonkeyPatch) -> None:
    original = huggingface_hub.hf_hub_download

    def fail(repo_id, name, **kwargs):
        if name == "model.safetensors":
            raise RuntimeError("external message must not be reproduced")
        return original(repo_id, name, **kwargs)

    monkeypatch.setattr(huggingface_hub, "hf_hub_download", fail)
    with pytest.raises(ValueError, match="parciais preservados") as exc:
        download_prompt_guard(tmp_path / "model")
    assert "external message" not in str(exc.value)
    assert not (tmp_path / "model").exists()
    assert len(list(tmp_path.glob(".model.download-*/config.json"))) == 1
    monkeypatch.setattr(huggingface_hub, "hf_hub_download", original)
    assert download_prompt_guard(tmp_path / "model")["status"] == "complete"
