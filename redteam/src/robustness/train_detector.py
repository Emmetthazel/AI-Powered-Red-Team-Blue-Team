"""E1 - Entrainement des modeles de detection (cibles de l'attaque adversariale).

Entraine trois detecteurs binaires (normal=0 / attaque=1) sur flows.csv :
  - LogisticRegression (reference lineaire),
  - RandomForest,
  - MLPClassifier (reseau de neurones, cible principale de l'attaque E2).

Sauvegarde les modeles entraines et le split train/test (reutilise tel quel par
l'attaque et l'evaluation, pour une comparaison avant/apres coherente).
"""
from __future__ import annotations

import pickle

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline

from common.utils import OUTPUTS, TRACES, banner, dump_pickle, set_seed, write_json
from robustness.features import build_preprocessor, split_Xy

MODELS_PKL = OUTPUTS / "detectors.pkl"
SPLIT_PKL = OUTPUTS / "split.pkl"


def _models(seed: int) -> dict[str, Pipeline]:
    return {
        "logreg": Pipeline([("pre", build_preprocessor()),
                            ("clf", LogisticRegression(max_iter=1000,
                                                       class_weight="balanced"))]),
        "rf": Pipeline([("pre", build_preprocessor()),
                        ("clf", RandomForestClassifier(n_estimators=200,
                                                       random_state=seed,
                                                       class_weight="balanced"))]),
        "mlp": Pipeline([("pre", build_preprocessor()),
                         ("clf", MLPClassifier(hidden_layer_sizes=(64, 32),
                                               max_iter=400, random_state=seed,
                                               early_stopping=True))]),
    }


def run() -> dict:
    seed = set_seed()
    banner("Module E1 - Entrainement des detecteurs")

    df = pd.read_csv(TRACES / "flows.csv")
    X, y = split_Xy(df)
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.3, random_state=seed, stratify=y)

    trained, metrics = {}, {}
    for name, model in _models(seed).items():
        model.fit(X_tr, y_tr)
        p = model.predict(X_te)
        metrics[name] = dict(
            precision=round(float(precision_score(y_te, p, zero_division=0)), 4),
            recall=round(float(recall_score(y_te, p, zero_division=0)), 4),
            f1=round(float(f1_score(y_te, p, zero_division=0)), 4),
            accuracy=round(float((p == y_te).mean()), 4),
        )
        trained[name] = model
        print(f"  {name:7s} P={metrics[name]['precision']:.3f} "
              f"R={metrics[name]['recall']:.3f} F1={metrics[name]['f1']:.3f}")

    dump_pickle(trained, MODELS_PKL)
    dump_pickle(dict(X_tr=X_tr, X_te=X_te, y_tr=y_tr, y_te=y_te), SPLIT_PKL)
    write_json(dict(seed=seed, clean_metrics=metrics,
                    n_train=int(len(X_tr)), n_test=int(len(X_te))),
               OUTPUTS / "moduleE1_detectors.json")
    print(f"[ok] detecteurs -> {MODELS_PKL}")
    return metrics


if __name__ == "__main__":
    run()
