"""Dashboard (integration, responsabilite commune Red+Blue).

A IMPLEMENTER avec Streamlit. Lancement : streamlit run src/dashboard/app.py

Doit montrer la chaine : flux -> prediction -> alerte priorisee -> playbook
SOAR declenche -> journal d'audit ; + un onglet avant / apres defense.
"""
from __future__ import annotations

# import streamlit as st   # pip install streamlit
from common.paths import load_flows  # noqa: F401


def main():
    """TODO :
      - onglet 1 : apercu des donnees (flows) et des 2 scenarios Red ;
      - onglet 2 : predictions du detecteur + alertes priorisees ;
      - onglet 3 : playbook SOAR declenche + journal d'audit ;
      - onglet 4 : comparaison avant / apres defense adversariale.
    """
    raise NotImplementedError("TODO : construire le dashboard Streamlit")


if __name__ == "__main__":
    main()
