"""Module B - Collecte, preparation et qualite des donnees.

A IMPLEMENTER (binome Blue). Le chargement des donnees Red est deja cable.

Exigences : B1 (jeu de donnees), B2 (dictionnaire), B3 (nettoyage), B4 (split
train/val/test), B5 (pas de fuite).
"""
from __future__ import annotations

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from common.paths import OUTPUTS, load_flows
from lab.synth import CATEGORICAL_FEATURES, NUMERIC_FEATURES  # schema Red

SEED = 1337


def build_data_dictionary(df: pd.DataFrame) -> pd.DataFrame:
    """B2 - Retourne un tableau : variable, type, plage, description.

    TODO : documenter chaque colonne de flows.csv. Variables cles a expliquer :
      iat_cv (regularite -> balise C2), dns_entropy / dns_qlen_mean (tunnel DNS),
      src_bytes vs dst_bytes (exfiltration = fort uplink).
    """
    raise NotImplementedError("TODO B2 : construire le dictionnaire des variables")


def make_preprocessor() -> ColumnTransformer:
    """B3/B4 - Pretraitement sans fuite (a `fit` sur le train uniquement).

    TODO : ColumnTransformer([
        OneHotEncoder(handle_unknown='ignore') sur CATEGORICAL_FEATURES,
        StandardScaler() sur NUMERIC_FEATURES ]).
    """
    raise NotImplementedError("TODO B3 : ColumnTransformer (one-hot + scaler)")


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """B3 - Nettoyage : doublons, manquants, encodage, normalisation.

    TODO :
      1. supprimer les doublons, traiter les valeurs manquantes ;
      2. encoder les categorielles (proto, service) en one-hot ;
      3. prevoir la normalisation des numeriques (fit SUR LE TRAIN uniquement, B4) ;
      4. gerer le desequilibre (class_weight='balanced' ou SMOTE) cote modele.
    """
    raise NotImplementedError("TODO B3 : nettoyage et encodage")


def split(df: pd.DataFrame, seed: int = SEED):
    """B4/B5 - Split train/val/test SANS fuite.

    TODO :
      - separer X / y (y = colonne 'label') ;
      - train/val/test stratifies ;
      - n'ajuster scaler/encodeur que sur le train.
    Astuce : pour le test FINAL non vu (R2), utilisez
    common.paths.get_unseen_flows(seed=2024) au lieu d'un simple split.
    """
    raise NotImplementedError("TODO B4 : split stratifie sans fuite")


def run():
    df = load_flows()
    print(f"[B] flows charges : {df.shape}, attaques={int(df['label'].sum())}")
    print(df["attack_type"].value_counts())
    # TODO : enchainer build_data_dictionary -> clean -> split et sauvegarder
    #        les jeux prepares dans OUTPUTS pour les modules C/D.
    raise NotImplementedError("TODO B : dictionnaire + nettoyage + split sans fuite")


if __name__ == "__main__":
    run()
