"""Baseline par REGLE SIMPLE pour la detection de domaines malveillants (A4).

Point de comparaison "regle simple" face a l'assistant IA (A2) : un analyste
qui ne disposerait pas de ML ecrirait typiquement un seuil sur l'entropie et la
longueur du nom de domaine. Cette regle est volontairement naive : elle ne
distingue pas DGA et tunnel DNS, et se fait piéger par les domaines benins
"techniques" (CDN/hash) a forte entropie.
"""
from __future__ import annotations

import pandas as pd

ENTROPY_THRESHOLD = 3.3
LENGTH_THRESHOLD = 30


def predict_class(row: pd.Series) -> str:
    """benign / malicious (la regle ne separe pas DGA de tunnel)."""
    if row["entropy"] >= ENTROPY_THRESHOLD or row["length"] >= LENGTH_THRESHOLD:
        return "malicious"
    return "benign"


def predict(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out["pred_binary"] = out.apply(predict_class, axis=1)
    return out
