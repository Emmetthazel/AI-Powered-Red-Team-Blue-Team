"""Assistant IA Red Team : detection & priorisation de domaines (A2 / A4).

Module A, scenario S2 (tunneling DNS / DGA). A partir des caracteristiques
caractere d'un nom de domaine, un petit modele :
  - CLASSE le domaine : benign / dga / dns_tunnel (A2) ;
  - en deduit une PRIORITE d'investigation ;
  - produit un plan priorise des domaines reellement observes au labo
    (domains_lab.csv).

A4 : les recommandations de l'IA sont comparees a une REGLE SIMPLE (seuil
d'entropie/longueur) et a une SELECTION MANUELLE naive, sur un jeu de test non
vu. La detection de DGA / tunneling est un cas ou l'IA apporte une vraie valeur
par rapport aux signatures (domaines jamais vus, familles multiples).

Modele : RandomForest (robuste, importance des variables interpretable) ;
LogisticRegression comme reference lineaire.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from assistant import baseline_rule
from common.utils import FIGURES, OUTPUTS, TRACES, banner, set_seed, write_json

FEATURES = ["length", "entropy", "digit_ratio", "vowel_ratio",
            "max_consonant_run", "unique_char_ratio", "num_labels",
            "longest_label_len"]
CLASSES = ["benign", "dga", "dns_tunnel"]


def _make_model(kind: str) -> Pipeline:
    clf = (RandomForestClassifier(n_estimators=300, random_state=0,
                                  class_weight="balanced")
           if kind == "rf" else
           LogisticRegression(max_iter=2000, class_weight="balanced"))
    return Pipeline([("sc", StandardScaler()), ("clf", clf)])


def _to_binary(labels) -> np.ndarray:
    return np.where(np.asarray(labels) == "benign", "benign", "malicious")


def manual_selection(df: pd.DataFrame) -> np.ndarray:
    """Selection manuelle naive : 'tout domaine de longueur > 20 est suspect'."""
    return np.where(df["length"].values > 20, "malicious", "benign")


def _plot_confusion(cm, title, fname):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_title(title); ax.set_xlabel("Predit"); ax.set_ylabel("Reel")
    ax.set_xticks(range(len(CLASSES))); ax.set_xticklabels(CLASSES, rotation=20)
    ax.set_yticks(range(len(CLASSES))); ax.set_yticklabels(CLASSES)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    fig.colorbar(im, ax=ax, fraction=0.046); fig.tight_layout()
    fig.savefig(FIGURES / fname, dpi=120); plt.close(fig)


def run() -> dict:
    seed = set_seed()
    banner("Module A - Assistant IA : detection de domaines DGA / tunnel (A2/A4)")

    df = pd.read_csv(TRACES / "domains.csv")
    X, y = df[FEATURES], df["domain_class"].astype(str)
    X_tr, X_te, y_tr, y_te, _, idx_te = train_test_split(
        X, y, df.index, test_size=0.3, random_state=seed, stratify=y)
    df_te = df.loc[idx_te].reset_index(drop=True)

    results, preds, best_model = {}, {}, None
    for kind, name in [("rf", "RandomForest (assistant IA)"),
                       ("lr", "LogisticRegression (reference IA)")]:
        model = _make_model(kind)
        model.fit(X_tr, y_tr)
        p = model.predict(X_te)
        preds[kind] = p
        results[kind] = dict(name=name,
                             accuracy=round(float((p == y_te.values).mean()), 4),
                             macro_f1=round(float(f1_score(y_te, p, average="macro")), 4))
        if kind == "rf":
            best_model = model
            _plot_confusion(confusion_matrix(y_te, p, labels=CLASSES),
                            "Assistant IA (RF) - classe de domaine",
                            "assistantA_confusion_rf.png")
            print(classification_report(y_te, p, digits=3, zero_division=0))

    # --- A4 : comparaison en detection BINAIRE (benign vs malicious) ---
    yb = _to_binary(y_te)
    rule_pred = baseline_rule.predict(df_te)["pred_binary"].values
    manual_pred = manual_selection(df_te)
    ia_bin = _to_binary(preds["rf"])
    lr_bin = _to_binary(preds["lr"])

    def _bin(pred):
        return dict(accuracy=round(float((pred == yb).mean()), 4),
                    macro_f1=round(float(f1_score(yb, pred, average="macro")), 4))

    comparison = {
        "RandomForest (IA)": _bin(ia_bin),
        "LogisticRegression (IA)": _bin(lr_bin),
        "Regle simple (entropie/longueur)": _bin(rule_pred),
        "Selection manuelle naive": _bin(manual_pred),
    }

    # --- Plan priorise des domaines OBSERVES au labo ---
    plan = []
    lab_path = TRACES / "domains_lab.csv"
    if lab_path.exists():
        lab = pd.read_csv(lab_path)
        lab_cls = best_model.predict(lab[FEATURES])
        lab_proba = best_model.predict_proba(lab[FEATURES]).max(axis=1)
        prio_map = {"benign": 0, "dga": 3, "dns_tunnel": 4}
        lab = lab.assign(ai_class=lab_cls,
                         ai_confidence=lab_proba.round(3),
                         ai_priority=[prio_map[c] for c in lab_cls])
        lab = lab[lab.ai_class != "benign"].sort_values(
            ["ai_priority", "ai_confidence"], ascending=False)
        for _, r in lab.head(15).iterrows():
            plan.append(dict(domain=r["domain"], ai_class=r["ai_class"],
                             confidence=float(r["ai_confidence"]),
                             ai_priority=int(r["ai_priority"])))

    out = dict(models=results, comparison_A4=comparison, action_plan=plan,
               n_lab_domains_flagged=len(plan))
    write_json(out, OUTPUTS / "moduleA_assistant.json")

    print("\n--- A4 : detection binaire (benign vs malicious), macro-F1 ---")
    for k, v in comparison.items():
        print(f"  {k:35s} acc={v['accuracy']:.3f}  macroF1={v['macro_f1']:.3f}")
    print(f"\n[ok] {len(plan)} domaines prioritaires + metriques -> "
          f"{OUTPUTS / 'moduleA_assistant.json'}")
    return out


if __name__ == "__main__":
    run()
