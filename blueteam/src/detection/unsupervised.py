"""Module C - Detection non supervisee (Isolation Forest ou K-Means).

A IMPLEMENTER. Exigences : C (IsolationForest/KMeans), C3 (un score d'anomalie
seul n'est PAS une preuve d'attaque -> a croiser avec le superviseur).
"""
from __future__ import annotations

from common.paths import OUTPUTS, load_flows


def run():
    """TODO :
      1. entrainer IsolationForest (ou KMeans) principalement sur le trafic
         NORMAL ;
      2. scorer le jeu de test, inspecter les anomalies detectees (exemples) ;
      3. mesurer l'accord avec les etiquettes reelles (sans sur-interpreter) ;
      4. C3 : croiser le score d'anomalie avec la prediction supervisee avant de
         conclure a une attaque.
    """
    df = load_flows()
    print(f"[C-non supervise] donnees : {df.shape}")
    raise NotImplementedError("TODO C : IsolationForest / KMeans + inspection")


if __name__ == "__main__":
    run()
