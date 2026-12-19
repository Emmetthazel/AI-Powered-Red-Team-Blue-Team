"""Chargement des resultats produits par les etapes 1 a 5 (utilise par le dashboard).

Si un fichier manque, la valeur est None : le dashboard affiche un message
"a generer" au lieu de planter.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from common.paths import OUTPUTS, RED_TRACES, REPORTS


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _csv(path: Path):
    return pd.read_csv(path) if path.exists() else None


def _jsonl(path: Path):
    if not path.exists():
        return None
    return [json.loads(ligne) for ligne in path.read_text(encoding="utf-8").splitlines() if ligne]


def charger() -> dict:
    audit = _jsonl(OUTPUTS / "audit_log.jsonl")
    return {
        "flows": _csv(RED_TRACES / "flows.csv"),
        "manifest": _json(RED_TRACES / "handoff_manifest.json"),
        "dictionnaire": _csv(OUTPUTS / "data_dictionary.csv"),
        "split": _json(OUTPUTS / "split_summary.json"),
        "comparaison": _csv(OUTPUTS / "model_comparison.csv"),
        "supervise": _json(OUTPUTS / "detection_supervised.json"),
        "audit": audit,
        "alertes": (pd.DataFrame([{
            "alerte": e["alert_id"], "prediction": e["prediction"],
            "priorite": e["priority"], "playbook": e["playbook"], "heure (UTC)": e["ts"],
        } for e in audit]) if audit else None),
        "rl": _json(OUTPUTS / "rl_results.json"),
        "defense": _json(OUTPUTS / "defense_before_after.json"),
        "rapport_defense": ((REPORTS / "defense_report.md").read_text(encoding="utf-8")
                            if (REPORTS / "defense_report.md").exists() else None),
    }


def resume_flux(flows: pd.DataFrame) -> pd.DataFrame:
    """Moyenne de quelques variables cles par type de trafic."""
    cols = ["iat_cv", "dns_entropy", "src_bytes", "dst_bytes", "conn_count"]
    return flows.groupby("attack_type")[cols].mean().round(2).reset_index()


def tableau_defense(defense: dict) -> pd.DataFrame:
    lignes = [("Base, donnees propres", "avant"), ("Base, apres attaque", "apres"),
              ("Modele DURCI, apres attaque", "defense"),
              ("Modele durci, donnees propres", "defense_donnees_propres")]
    return pd.DataFrame([{"situation": nom, "rappel": defense[k]["recall"],
                          "faux negatifs": defense[k]["fn_rate"], "F1": defense[k]["f1"]}
                         for nom, k in lignes])


def matrice(conf: list) -> pd.DataFrame:
    (vn, fp), (fn, vp) = conf
    return pd.DataFrame([[vn, fp], [fn, vp]],
                        index=["vrai : normal", "vrai : attaque"],
                        columns=["predit : normal", "predit : attaque"])
