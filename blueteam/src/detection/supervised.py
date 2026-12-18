"""Module C - Detection supervisee (LogReg baseline + Random Forest).

A IMPLEMENTER. Exigences : C (LogReg + RF), C1 (cout FN/FP), C2 (pas l'accuracy
seule), evaluation par precision / rappel / F1 / matrice de confusion.
"""
from __future__ import annotations

from common.paths import OUTPUTS, get_unseen_flows, load_flows

SEED = 1337


def metrics(y_true, y_pred) -> dict:
    """Retourne {precision, recall, f1, accuracy, confusion}.

    TODO : utiliser sklearn.metrics (precision_score, recall_score, f1_score,
    confusion_matrix). Ne PAS se limiter a l'accuracy (C2).
    """
    raise NotImplementedError("TODO C : fonction metrics")


def train_and_eval(seed: int = SEED) -> dict:
    """TODO :
      1. charger + preparer les donnees (module data.prepare) ;
      2. entrainer LogisticRegression (baseline) et RandomForest
         (class_weight='balanced') ;
      3. evaluer : precision, rappel, F1, matrice de confusion (PAS l'accuracy
         seule -> C2) ;
      4. EVALUATION FINALE sur get_unseen_flows(seed=2024) (R2, pas de fuite) ;
      5. sauver les metriques dans OUTPUTS/detection_supervised.json et le
         meilleur modele (pour les modules D et defense).
    C1 : commentez le cout des faux negatifs (attaque manquee) vs faux positifs.
    """
    raise NotImplementedError("TODO C : LogReg + RandomForest + metriques")


def run():
    df = load_flows()
    print(f"[C-supervise] donnees : {df.shape}")
    train_and_eval()


if __name__ == "__main__":
    run()
