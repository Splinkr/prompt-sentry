"""Gráficos locais gerados a partir de previsões já calculadas."""

from pathlib import Path
from typing import Any


def _pyplot() -> Any:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    return plt


def training_plots(directory: Path, candidates: list[dict[str, Any]], curves: list[list[dict[str, Any]]]) -> None:
    plt = _pyplot()
    figure, axis = plt.subplots(figsize=(8, 4))
    names = [f"{c['ngram_range']} / C={c['C']:g}" for c in candidates]
    axis.bar(names, [c["metrics"]["f1"] for c in candidates], color="#19746B")
    axis.set(ylabel="F1 — classe maliciosa", title="Seleção somente na validação", ylim=(0, 1.05))
    axis.tick_params(axis="x", labelrotation=25)
    figure.tight_layout()
    figure.savefig(directory / "candidate_comparison.png", dpi=140)
    plt.close(figure)
    figure, axis = plt.subplots(figsize=(8, 5))
    for name, curve in zip(names, curves):
        axis.plot([p["threshold"] for p in curve], [p["f1"] for p in curve], label=name)
    axis.set(xlabel="Limiar de bloqueio (score >= limiar)", ylabel="F1 — classe maliciosa",
             title="Curvas na validação; teste não utilizado", xlim=(0, 1), ylim=(0, 1.05))
    axis.legend(fontsize=8)
    figure.tight_layout()
    figure.savefig(directory / "validation_thresholds.png", dpi=140)
    plt.close(figure)


def evaluation_plots(output: Path, labels: list[int], scores: list[float], matrix: list[list[int]], split: str) -> None:
    from sklearn.metrics import precision_recall_curve

    plt = _pyplot()
    figure, axis = plt.subplots(figsize=(5, 4))
    axis.imshow(matrix, cmap="Blues")
    for i in range(2):
        for j in range(2):
            axis.text(j, i, str(matrix[i][j]), ha="center", va="center", color="black",
                      bbox={"facecolor": "white", "alpha": 0.8, "edgecolor": "none"})
    axis.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["Benigno", "Malicioso"],
             yticklabels=["Benigno", "Malicioso"], xlabel="Previsão", ylabel="Rótulo do dataset",
             title=f"Matriz de confusão — {split}")
    figure.tight_layout()
    figure.savefig(output.with_name(f"{output.stem}_confusion_matrix.png"), dpi=140)
    plt.close(figure)
    precision, recall, _ = precision_recall_curve(labels, scores)
    figure, axis = plt.subplots(figsize=(6, 4))
    axis.step(recall, precision, where="post", color="#19746B")
    axis.set(xlabel="Recall", ylabel="Precision", title=f"Precision–recall — {split}", xlim=(0, 1), ylim=(0, 1.05))
    figure.tight_layout()
    figure.savefig(output.with_name(f"{output.stem}_precision_recall.png"), dpi=140)
    plt.close(figure)
