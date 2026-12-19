"""Module C - Detection NON supervisee : Isolation Forest.

Idee : on n'apprend PAS ce qu'est une attaque. On apprend seulement a quoi
ressemble le trafic NORMAL ; tout ce qui s'en eloigne est signale comme "anomalie".

C3 (important) : un score d'anomalie n'est JAMAIS une preuve d'attaque a lui seul.
Un flux rare mais legitime (gros transfert, pic de requetes DNS...) peut etre
signale a tort ; il faut qu'un analyste (ou un autre indice) confirme.
"""
from __future__ import annotations

import json

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from common.paths import OUTPUTS, get_unseen_flows
from data.prepare import FEATURES, TARGET, clean, load_flows, make_preprocessor, split

SEED = 1337


def _evaluate(model, prep, X, y) -> dict:
    """Compare les anomalies trouvees (1) aux vraies attaques (label = 1)."""
    pred = (model.predict(prep.transform(X)) == -1).astype(int)   # -1 = anomalie
    vn, fp, fn, vp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "rappel_attaques": round(float(recall_score(y, pred)), 4),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "taux_fausses_alertes": round(float(fp / (fp + vn)), 4),
        "confusion": [[int(vn), int(fp)], [int(fn), int(vp)]],
    }


def run() -> None:
    data = split(clean(load_flows()), seed=SEED)
    unseen = get_unseen_flows(seed=2024)

    # 1) Le pretraitement et le modele n'apprennent QUE sur les flux NORMAUX du train
    normal_train = data["X_train"][data["y_train"] == 0]
    prep = make_preprocessor().fit(normal_train)
    model = IsolationForest(contamination="auto", random_state=SEED)
    model.fit(prep.transform(normal_train))

    # 2) Evaluation : on compare "anomalie" a "vraie attaque"
    res = {
        "test": _evaluate(model, prep, data["X_test"], data["y_test"]),
        "unseen": _evaluate(model, prep, unseen[FEATURES], unseen[TARGET]),
    }
    for jeu, m in res.items():
        print(f"[C-non-supervise] {jeu:6s}: rappel attaques={m['rappel_attaques']:.3f}  "
              f"precision={m['precision']:.3f}  fausses alertes={m['taux_fausses_alertes']:.1%}")

    # 3) Les 5 flux les plus anormaux du test (score le plus bas = le plus bizarre)
    scores = model.score_samples(prep.transform(data["X_test"]))
    worst = np.argsort(scores)[:5]
    exemples = []
    for i in worst:
        ligne = data["X_test"].iloc[i]
        exemples.append({
            "score_anomalie": round(float(scores[i]), 4),
            "vrai_type": str(data["type_test"].iloc[i]),
            "service": str(ligne["service"]),
            "src_bytes": float(ligne["src_bytes"]),
            "iat_cv": float(ligne["iat_cv"]),
            "dns_entropy": float(ligne["dns_entropy"]),
        })
    print("[C-non-supervise] 5 flux les plus anormaux :")
    for e in exemples:
        print("   ", e)

    (OUTPUTS / "detection_unsupervised.json").write_text(
        json.dumps({"metriques": res, "exemples_anomalies": exemples,
                    "note_C3": "Un score d'anomalie n'est pas une preuve d'attaque."},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    print("[C-non-supervise] fichier : outputs/detection_unsupervised.json")


if __name__ == "__main__":
    run()
