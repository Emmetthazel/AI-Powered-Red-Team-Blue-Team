"""E4 - Evaluation avant/apres attaque adversariale.

Compare les performances du detecteur sur :
  - le jeu de test PROPRE (clean) ;
  - le jeu de test ADVERSARIAL (exemples d'attaque perturbes, E2/E3).

Metriques centrees sur ce qui compte en detection d'intrusion : rappel sur la
classe attaque, taux de faux negatifs (FN), precision et F1. Le binome Red
produit ces mesures ; la comparaison avant/apres defense se fait avec le binome
Blue (module E5/E6).
"""
from __future__ import annotations

import pickle

import numpy as np
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score)

from common.utils import FIGURES, OUTPUTS, banner, set_seed, write_json
from robustness.adversarial import ADV_PKL, TARGET
from robustness.train_detector import MODELS_PKL


def _metrics(model, X, y) -> dict:
    pred = model.predict(X)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return dict(
        recall_attack=round(float(recall_score(y, pred, zero_division=0)), 4),
        precision_attack=round(float(precision_score(y, pred, zero_division=0)), 4),
        f1=round(float(f1_score(y, pred, zero_division=0)), 4),
        fn_rate=round(float(fn / max(1, (fn + tp))), 4),
        accuracy=round(float((pred == y).mean()), 4),
        tp=int(tp), fn=int(fn), fp=int(fp), tn=int(tn),
    )


def _plot_before_after(before: dict, after: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    keys = ["recall_attack", "precision_attack", "f1", "fn_rate"]
    labels = ["Rappel\n(attaque)", "Precision", "F1", "Taux FN"]
    b = [before[k] for k in keys]
    a = [after[k] for k in keys]
    x = np.arange(len(keys)); w = 0.38
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(x - w / 2, b, w, label="Avant (clean)", color="#2b6cb0")
    ax.bar(x + w / 2, a, w, label="Apres (adversarial)", color="#c53030")
    ax.set_xticks(x); ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.05); ax.set_ylabel("Score")
    ax.set_title(f"Detecteur '{TARGET}' - avant / apres attaque adversariale")
    for xi, (bv, av) in enumerate(zip(b, a)):
        ax.text(xi - w / 2, bv + 0.01, f"{bv:.2f}", ha="center", fontsize=8)
        ax.text(xi + w / 2, av + 0.01, f"{av:.2f}", ha="center", fontsize=8)
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIGURES / "moduleE4_before_after.png", dpi=120)
    plt.close(fig)


def run() -> dict:
    set_seed()
    banner("Module E4 - Evaluation avant/apres (robustesse)")

    with open(MODELS_PKL, "rb") as fh:
        model = pickle.load(fh)[TARGET]
    with open(ADV_PKL, "rb") as fh:
        adv = pickle.load(fh)
    X_clean, X_adv, y = adv["X_te"], adv["X_adv"], adv["y_te"]

    before = _metrics(model, X_clean, y)
    after = _metrics(model, X_adv, y)

    # Evaluation restreinte aux SEULS echantillons attaques (effet net de l'attaque)
    idx = adv["attacked_idx"]
    sub_before = _metrics(model, X_clean.loc[idx], y[idx])
    sub_after = _metrics(model, X_adv.loc[idx], y[idx])

    delta = {k: round(after[k] - before[k], 4)
             for k in ["recall_attack", "precision_attack", "f1", "fn_rate", "accuracy"]}
    out = dict(target=TARGET, before_full=before, after_full=after,
               delta_full=delta,
               before_on_attacked=sub_before, after_on_attacked=sub_after)
    write_json(out, OUTPUTS / "moduleE4_before_after.json")
    _plot_before_after(before, after)

    print(f"  Jeu complet  | rappel {before['recall_attack']:.3f} -> "
          f"{after['recall_attack']:.3f}  | FN {before['fn_rate']:.3f} -> "
          f"{after['fn_rate']:.3f}  | F1 {before['f1']:.3f} -> {after['f1']:.3f}")
    print(f"  Sur attaquees| rappel {sub_before['recall_attack']:.3f} -> "
          f"{sub_after['recall_attack']:.3f}")
    print(f"[ok] metriques avant/apres -> {OUTPUTS / 'moduleE4_before_after.json'}")
    return out


if __name__ == "__main__":
    run()
