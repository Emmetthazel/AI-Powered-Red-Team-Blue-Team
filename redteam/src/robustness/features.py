"""Preparation partagee des caracteristiques pour les modeles de detection.

Utilise par l'entrainement (E1), l'attaque adversariale (E2/E3) et l'evaluation
(E4) pour garantir un pretraitement IDENTIQUE partout.

- Variables categorielles (proto, service) : one-hot, considerees IMMUABLES par
  l'attaquant (changer le service changerait la nature de l'attaque).
- Variables numeriques : standardisees ; ce sont les seules que l'attaquant peut
  perturber, dans le respect des contraintes metier (voir constraints.py).
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from lab.synth import CATEGORICAL_FEATURES, NUMERIC_FEATURES


def build_preprocessor() -> ColumnTransformer:
    return ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_FEATURES),
            ("num", StandardScaler(), NUMERIC_FEATURES),
        ],
        remainder="drop",
    )


def split_Xy(df: pd.DataFrame):
    X = df[CATEGORICAL_FEATURES + NUMERIC_FEATURES].copy()
    y = df["label"].astype(int).values
    return X, y
