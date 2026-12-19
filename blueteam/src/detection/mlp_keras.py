"""Module C - MLP principal (reseau de neurones) avec TensorFlow / Keras.

Un MLP = plusieurs couches de "neurones" qui apprennent des combinaisons des
variables. Architecture : 64 neurones -> Dropout -> 32 neurones -> 1 sortie
(probabilite que le flux soit une attaque).
"""
from __future__ import annotations

import json
import os

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")   # moins de messages TensorFlow

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.utils.class_weight import compute_class_weight

from common.paths import OUTPUTS, get_unseen_flows
from data.prepare import FEATURES, TARGET, clean, load_flows, make_preprocessor, split

SEED = 1337


def build_model(input_dim: int):
    """MLP : Dense(64) -> Dropout(0.2) -> Dense(32) -> Dense(1, sigmoide)."""
    from tensorflow import keras
    model = keras.Sequential([
        keras.layers.Input(shape=(input_dim,)),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dropout(0.2),          # evite que le reseau "apprenne par coeur"
        keras.layers.Dense(32, activation="relu"),
        keras.layers.Dense(1, activation="sigmoid"),
    ])
    model.compile(
        loss="binary_crossentropy",
        optimizer="adam",
        metrics=["accuracy", keras.metrics.Precision(name="precision"),
                 keras.metrics.Recall(name="recall")],
    )
    return model


def _metrics(y_true, y_pred) -> dict:
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "confusion": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }


def _dense(m):
    return (m.toarray() if hasattr(m, "toarray") else np.asarray(m)).astype("float32")


def _load_or_run(name: str, module: str) -> dict:
    """Relit les resultats des etapes 2a/2b ; les recalcule s'ils n'existent pas."""
    path = OUTPUTS / name
    if not path.exists():
        import importlib
        importlib.import_module(module).run()
    return json.loads(path.read_text(encoding="utf-8"))


def run() -> None:
    from tensorflow import keras
    keras.utils.set_random_seed(SEED)

    data = split(clean(load_flows()), seed=SEED)
    unseen = get_unseen_flows(seed=2024)

    # Pretraitement ajuste sur le TRAIN seulement (pas de fuite)
    prep = make_preprocessor().fit(data["X_train"])
    Xtr, Xva, Xte = (_dense(prep.transform(data[f"X_{k}"])) for k in ("train", "val", "test"))
    Xun = _dense(prep.transform(unseen[FEATURES]))
    ytr, yva, yte, yun = (data["y_train"].values, data["y_val"].values,
                          data["y_test"].values, unseen[TARGET].values)

    # Desequilibre : les attaques (26 %) pesent plus pendant l'apprentissage
    w = compute_class_weight("balanced", classes=np.array([0, 1]), y=ytr)
    model = build_model(Xtr.shape[1])
    hist = model.fit(
        Xtr, ytr, validation_data=(Xva, yva), epochs=100, batch_size=64,
        class_weight={0: float(w[0]), 1: float(w[1])}, verbose=0,
        callbacks=[keras.callbacks.EarlyStopping(          # s'arrete quand ca ne progresse plus
            patience=5, restore_best_weights=True)])
    print(f"[C-MLP] entraine pendant {len(hist.history['loss'])} epoques")

    pred = lambda X: (model.predict(X, verbose=0).ravel() >= 0.5).astype(int)
    res = {"test": _metrics(yte, pred(Xte)), "unseen": _metrics(yun, pred(Xun))}
    for jeu, m in res.items():
        print(f"[C-MLP] {jeu:6s}: precision={m['precision']:.3f} rappel={m['recall']:.3f} "
              f"F1={m['f1']:.3f} accuracy={m['accuracy']:.3f}")
    (OUTPUTS / "detection_mlp.json").write_text(
        json.dumps({"epoques": len(hist.history["loss"]), **res}, indent=2),
        encoding="utf-8")

    # Tableau comparatif des 4 modeles (F1 sur le jeu jamais vu)
    sup = _load_or_run("detection_supervised.json", "detection.supervised")
    uns = _load_or_run("detection_unsupervised.json", "detection.unsupervised")
    table = pd.DataFrame([
        {"modele": "LogisticRegression", "type": "supervise",
         "f1_unseen": sup["LogisticRegression"]["unseen"]["f1"],
         "rappel_unseen": sup["LogisticRegression"]["unseen"]["recall"]},
        {"modele": "RandomForest", "type": "supervise",
         "f1_unseen": sup["RandomForest"]["unseen"]["f1"],
         "rappel_unseen": sup["RandomForest"]["unseen"]["recall"]},
        {"modele": "IsolationForest", "type": "non supervise",
         "f1_unseen": uns["metriques"]["unseen"]["f1"],
         "rappel_unseen": uns["metriques"]["unseen"]["rappel_attaques"]},
        {"modele": "MLP (Keras)", "type": "reseau de neurones",
         "f1_unseen": res["unseen"]["f1"], "rappel_unseen": res["unseen"]["recall"]},
    ])
    table.to_csv(OUTPUTS / "model_comparison.csv", index=False)
    print("[C-MLP] comparaison (jeu jamais vu) :")
    print(table.to_string(index=False))
    print("[C-MLP] fichiers : outputs/detection_mlp.json, outputs/model_comparison.csv")


if __name__ == "__main__":
    run()
