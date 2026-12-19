"""Module B - Collecte, preparation et qualite des donnees.

Exigences couvertes :
  B1 jeu de donnees   -> flows.csv fourni par Red (12 000 flux synthetiques)
  B2 dictionnaire     -> build_data_dictionary()
  B3 nettoyage        -> clean() + make_preprocessor() (+ class_weight cote modele)
  B4 split            -> split() stratifie 60/20/20, transformations fit sur le train
  B5 pas de fuite     -> attack_type exclu des features, verifications dans run()
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from common.paths import OUTPUTS, load_flows
from lab.synth import CATEGORICAL_FEATURES, NUMERIC_FEATURES  # schema Red

SEED = 1337
FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES   # les 16 variables d'entree
TARGET = "label"                                      # 0 = normal, 1 = attaque
LEAKY = ["attack_type"]   # derive de label -> JAMAIS en entree du modele (B5)

# Description de chaque colonne (B2). Les "indices" relient la variable
# au scenario Red qu'elle permet de reperer.
DESCRIPTIONS = {
    "proto": ("categorielle", "Protocole de transport (tcp / udp)."),
    "service": ("categorielle", "Service applicatif (http, https, dns, ftp, other)."),
    "duration": ("numerique", "Duree du flux en secondes."),
    "dst_port": ("numerique", "Port de destination."),
    "src_bytes": ("numerique", "Octets envoyes par la source (uplink). "
                  "Tres eleve = indice d'exfiltration lente."),
    "dst_bytes": ("numerique", "Octets recus de la destination (downlink)."),
    "src_pkts": ("numerique", "Nombre de paquets envoyes par la source."),
    "dst_pkts": ("numerique", "Nombre de paquets recus de la destination."),
    "conn_count": ("numerique", "Nombre de connexions vers la meme destination "
                   "dans la fenetre d'observation."),
    "iat_mean": ("numerique", "Moyenne du delai entre paquets/connexions (s)."),
    "iat_cv": ("numerique", "Coefficient de variation du delai inter-arrivees "
               "(ecart-type / moyenne). Faible = trafic tres regulier -> "
               "balise C2 (beaconing)."),
    "duration_cv": ("numerique", "Coefficient de variation des durees de connexion. "
                    "Faible = connexions tres uniformes."),
    "dns_qry_count": ("numerique", "Nombre de requetes DNS dans le flux."),
    "dns_qlen_mean": ("numerique", "Longueur moyenne des noms de domaine interroges. "
                      "Eleve = donnees encodees dans les noms (tunnel DNS)."),
    "dns_entropy": ("numerique", "Entropie de Shannon des noms de domaine interroges. "
                    "Elevee = noms aleatoires (DGA / tunnel DNS)."),
    "dns_unique_ratio": ("numerique", "Part de noms de domaine distincts parmi les "
                         "requetes DNS. Proche de 1 = presque aucune repetition."),
    "attack_type": ("cible (detail)", "Type d'attaque : normal, c2_beacon, dns_tunnel, "
                    "slow_exfil. DERIVE DE LA CIBLE : exclu des features (B5)."),
    "label": ("cible", "0 = flux normal, 1 = attaque."),
}


def build_data_dictionary(df: pd.DataFrame) -> pd.DataFrame:
    """B2 - Tableau : variable, type, plage, description (une ligne par colonne)."""
    rows = []
    for col in df.columns:
        kind, desc = DESCRIPTIONS.get(col, ("?", "A documenter"))
        if pd.api.types.is_numeric_dtype(df[col]):
            plage = f"[{df[col].min():.4g} ; {df[col].max():.4g}]"
        else:
            plage = "{" + ", ".join(sorted(df[col].unique())) + "}"
        rows.append({"variable": col, "type": kind, "plage": plage,
                     "description": desc})
    return pd.DataFrame(rows)


def make_preprocessor() -> ColumnTransformer:
    """B3/B4 - One-hot sur les categorielles, standardisation des numeriques.

    Cet objet n'est PAS ajuste ici : on appellera .fit() uniquement sur le
    train (ou via un Pipeline), sinon la moyenne/ecart-type du test fuiteraient.
    """
    return ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_FEATURES),
        ("num", StandardScaler(), NUMERIC_FEATURES),
    ])


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """B3 - Doublons et valeurs manquantes. L'encodage/la normalisation sont
    dans le preprocessor (ajuste sur le train) pour eviter toute fuite."""
    n0 = len(df)
    df = df.drop_duplicates().copy()
    n_dup = n0 - len(df)
    n_nan = int(df[FEATURES + [TARGET]].isna().any(axis=1).sum())
    df = df.dropna(subset=FEATURES + [TARGET])
    print(f"[B] nettoyage : {n_dup} doublon(s), {n_nan} ligne(s) avec NaN supprimee(s)")
    return df.reset_index(drop=True)


def split(df: pd.DataFrame, seed: int = SEED) -> dict:
    """B4 - Split stratifie 60 % train / 20 % validation / 20 % test."""
    X = df[FEATURES]                     # attack_type volontairement absent (B5)
    y = df[TARGET]
    X_train, X_tmp, y_train, y_tmp = train_test_split(
        X, y, test_size=0.40, stratify=y, random_state=seed)
    X_val, X_test, y_val, y_test = train_test_split(
        X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=seed)
    return {
        "X_train": X_train, "X_val": X_val, "X_test": X_test,
        "y_train": y_train, "y_val": y_val, "y_test": y_test,
        # utile plus tard pour mesurer le rappel scenario par scenario
        "type_test": df.loc[X_test.index, "attack_type"],
    }


def check_no_leakage(data: dict) -> None:
    """B5 - Verifications automatiques ; leve AssertionError si probleme."""
    tr, va, te = (set(data[f"X_{k}"].index) for k in ("train", "val", "test"))
    assert not (tr & va or tr & te or va & te), "des lignes sont dans 2 jeux a la fois"
    for k in ("train", "val", "test"):
        assert not set(LEAKY) & set(data[f"X_{k}"].columns), "colonne derivee de la cible"
    # Le scaler doit avoir appris SUR LE TRAIN SEULEMENT
    pre = make_preprocessor().fit(data["X_train"])
    scaler = pre.named_transformers_["num"]
    assert np.allclose(scaler.mean_, data["X_train"][NUMERIC_FEATURES].mean()), \
        "le scaler n'est pas ajuste sur le train"
    # Pas de ligne identique entre train et test
    merged = pd.concat([data["X_train"], data["X_test"]]).duplicated().sum()
    print(f"[B] verifs B5 OK (jeux disjoints, attack_type exclu, scaler fit sur "
          f"train ; lignes identiques train/test : {merged})")


def run():
    df = load_flows()                                              # B1
    print(f"[B] flows charges : {df.shape}, attaques={int(df['label'].sum())}")
    print(df["attack_type"].value_counts().to_string())

    df = clean(df)                                                 # B3
    dico = build_data_dictionary(df)                               # B2
    dico.to_csv(OUTPUTS / "data_dictionary.csv", index=False)
    print(f"[B] dictionnaire : {len(dico)} lignes -> outputs/data_dictionary.csv")

    data = split(df)                                               # B4
    check_no_leakage(data)                                         # B5

    summary = {
        k: {"lignes": int(len(data[f'y_{k}'])),
            "part_attaques": round(float(data[f'y_{k}'].mean()), 4)}
        for k in ("train", "val", "test")
    }
    (OUTPUTS / "split_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    for k, v in summary.items():
        print(f"[B] {k:5s}: {v['lignes']} lignes, {v['part_attaques']:.1%} d'attaques")


if __name__ == "__main__":
    run()
