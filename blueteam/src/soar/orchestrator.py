"""Module D - Orchestrateur SOAR : alerte -> priorite -> playbook -> audit.

A IMPLEMENTER. Exigences : D1 (recevoir alertes), D2 (priorite documentee),
D4 (actions simulees), D5 (journal d'audit horodate).
"""
from __future__ import annotations

import datetime as dt

from common.paths import OUTPUTS
from soar.playbooks import PLAYBOOKS


def prioritize(alert: dict) -> int:
    """D2 - Priorite documentee (0..4) a partir de l'alerte.

    TODO : combiner la confiance du detecteur et la gravite du type d'attaque,
    p. ex. priorite = f(proba_attaque, type). Documentez la regle choisie.
    """
    raise NotImplementedError("TODO D2 : regle de priorisation")


def handle_alert(alert: dict) -> dict:
    """D1/D4/D5 - Traite une alerte et retourne une entree d'audit.

    TODO :
      1. calculer la priorite (prioritize) ;
      2. selectionner le playbook (PLAYBOOKS[type]) et executer les actions
         SIMULEES ;
      3. construire l'entree de journal : ts, evenement, prediction,
         justification, decision_humaine (simulee), resultat_simule.
    """
    raise NotImplementedError("TODO D : traitement d'alerte + audit")


def run(alerts: list[dict] | None = None):
    """TODO : boucler sur les alertes produites par la detection (module C),
    appeler handle_alert, et ecrire le journal d'audit horodate dans
    OUTPUTS/audit_log.jsonl (D5)."""
    print("[SOAR] orchestrateur - a implementer")
    raise NotImplementedError("TODO D : boucle d'orchestration + journal d'audit")


if __name__ == "__main__":
    run()
