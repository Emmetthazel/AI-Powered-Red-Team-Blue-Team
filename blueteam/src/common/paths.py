"""Acces aux artefacts livres par le binome Red (DEJA CABLE - ne rien a faire).

Importez simplement ces fonctions dans vos modules :

    from common.paths import load_flows, load_domains, load_adversarial

Elles localisent automatiquement le dossier `redteam/` (frere de `blueteam/`
dans le depot) et chargent les fichiers. Si un artefact manque, un message
clair vous dit quoi lancer.
"""
from __future__ import annotations

import pickle
import sys
from pathlib import Path

import pandas as pd

# --- Localisation du depot --------------------------------------------------
BLUETEAM = Path(__file__).resolve().parents[2]       # .../blueteam
REPO = BLUETEAM.parent                               # racine du depot
REDTEAM = REPO / "redteam"
RED_TRACES = REDTEAM / "data" / "traces"
RED_OUTPUTS = REDTEAM / "outputs"

# Chemins de VOS sorties
OUTPUTS = BLUETEAM / "outputs"
REPORTS = BLUETEAM / "reports"
for _d in (OUTPUTS, REPORTS):
    _d.mkdir(parents=True, exist_ok=True)

# Rend le code Red importable (ex. pour regenerer un jeu "non vu")
if str(REDTEAM / "src") not in sys.path:
    sys.path.insert(0, str(REDTEAM / "src"))


def _require(path: Path, how: str) -> Path:
    if not path.exists():
        raise FileNotFoundError(
            f"Artefact Red introuvable : {path}\n"
            f"  -> Generez-le : {how}")
    return path


# --- Chargeurs (prets a l'emploi) -------------------------------------------
def load_flows() -> pd.DataFrame:
    """Flux etiquetes (normal / c2_beacon / dns_tunnel / slow_exfil)."""
    return pd.read_csv(_require(RED_TRACES / "flows.csv",
                                "cd redteam && PYTHONPATH=src python run_all.py"))


def load_domains() -> pd.DataFrame:
    """Domaines etiquetes (benign / dga / dns_tunnel) + features caractere."""
    return pd.read_csv(_require(RED_TRACES / "domains.csv",
                               "cd redteam && PYTHONPATH=src python run_all.py"))


def load_adversarial() -> dict:
    """Exemples adversariaux pour la defense (E5/E6).

    Retourne un dict : X_te (propre), X_adv (perturbe), y_te, attacked_idx.
    """
    p = _require(RED_OUTPUTS / "adversarial.pkl",
                 "cd redteam && PYTHONPATH=src python run_all.py")
    with open(p, "rb") as fh:
        return pickle.load(fh)


def load_red_detectors() -> dict:
    """Modeles cibles de Red (logreg / rf / mlp) - pour reference."""
    p = _require(RED_OUTPUTS / "detectors.pkl",
                 "cd redteam && PYTHONPATH=src python run_all.py")
    with open(p, "rb") as fh:
        return pickle.load(fh)


def get_unseen_flows(seed: int = 2024) -> pd.DataFrame:
    """Jeu de flux 'non vu' (memes scenarios Red, graine DIFFERENTE).

    Sert au test final sans fuite de donnees (B5 / R2) : evaluez vos detecteurs
    sur ce jeu, jamais utilise a l'entrainement.
    """
    from lab.synth import generate_flows   # importe depuis redteam/src
    return generate_flows(seed=seed)
