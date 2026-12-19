"""Module C - Detection supervisee : Regression logistique (baseline) + Random Forest.

Idee : on donne aux modeles des flux dont on connait la reponse (normal / attaque),
ils apprennent, puis on mesure leurs erreurs sur des donnees qu'ils n'ont jamais vues.
"""
from __future__ import annotations

import json
import pickle

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.pipeline import Pipeline

from common.paths import OUTPUTS, get_unseen_flows
from data.prepare import FEATURES, TARGET, clean, load_flows, make_preprocessor, split

SEED = 1337


def metrics(y_true, y_pred) -> dict:
    """Les 4 chiffres a rapporter + la matrice de confusion [[VN, FP], [FN, VP]]."""
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "confusion": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def train_and_eval(seed: int = SEED) -> dict:
    """Entraine les 2 modeles et les evalue sur le test ET sur le jeu 'unseen'."""
    data = split(clean(load_flows()), seed=seed)

    unseen = get_unseen_flows(seed=2024)           # jeu jamais vu (R2)
    X_unseen, y_unseen = unseen[FEATURES], unseen[TARGET]

    # class_weight="balanced" : les attaques (26 %) comptent plus pour compenser
    models = {
        "LogisticRegression": LogisticRegression(max_iter=1000, class_weight="balanced"),
        "RandomForest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced", random_state=seed),
    }

    results, pipelines = {}, {}
    for name, clf in models.items():
        # Pipeline = pretraitement + modele ; le fit ne voit que le TRAIN
        pipe = Pipeline([("prep", make_preprocessor()), ("clf", clf)])
        pipe.fit(data["X_train"], data["y_train"])
        results[name] = {
            "validation": metrics(data["y_val"], pipe.predict(data["X_val"])),
            "test": metrics(data["y_test"], pipe.predict(data["X_test"])),
            "unseen": metrics(y_unseen, pipe.predict(X_unseen)),
        }
        pipelines[name] = pipe
    return {"results": results, "pipelines": pipelines}


def run() -> None:
    out = train_and_eval()
    results, pipelines = out["results"], out["pipelines"]

    print(f"{'modele':20s} {'jeu':10s} {'precision':>9s} {'rappel':>7s} {'F1':>6s} {'accuracy':>9s}")
    for name, res in results.items():
        for jeu in ("test", "unseen"):
            m = res[jeu]
            print(f"{name:20s} {jeu:10s} {m['precision']:9.3f} {m['recall']:7.3f} "
                  f"{m['f1']:6.3f} {m['accuracy']:9.3f}")
        vn, fp, fn, vp = sum(res["unseen"]["confusion"], [])
        print(f"   (unseen) vrais negatifs={vn}  fausses alertes={fp}  "
              f"attaques ratees={fn}  attaques detectees={vp}")

    # Le meilleur modele = meilleur F1 sur le jeu jamais vu
    best = max(results, key=lambda n: results[n]["unseen"]["f1"])
    print(f"[C] meilleur modele (F1 unseen) : {best}")

    (OUTPUTS / "detection_supervised.json").write_text(
        json.dumps({"meilleur": best, **results}, indent=2, ensure_ascii=False),
        encoding="utf-8")
    with open(OUTPUTS / "best_detector.pkl", "wb") as fh:
        pickle.dump(pipelines[best], fh)
    print("[C] fichiers : outputs/detection_supervised.json, outputs/best_detector.pkl")


if __name__ == "__main__":
    run()
