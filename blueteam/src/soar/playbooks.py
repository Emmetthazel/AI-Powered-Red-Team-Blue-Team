"""Module D - Playbooks SOAR (>= 2, actions SIMULEES uniquement).

A IMPLEMENTER. Exigences : D3 (>=2 playbooks), D4 (actions simulees : ticket,
analyse, blocage fictif, escalade). Aucune action reelle.
"""
from __future__ import annotations


def playbook_c2_beacon(alert: dict) -> list[dict]:
    """Playbook 'balise C2 suspecte'.

    TODO - retourner une liste d'actions SIMULEES, p. ex. :
      enrichir la destination -> ouvrir un ticket -> proposer un blocage FICTIF
      -> escalader a un analyste. Chaque action = dict(action, details, simule=True).
    """
    raise NotImplementedError("TODO D3 : playbook balise C2")


def playbook_dns_tunnel(alert: dict) -> list[dict]:
    """Playbook 'tunnel DNS / domaine DGA'.

    TODO - verifier le domaine (entropie/longueur), demander une analyse,
    escalader. Actions SIMULEES uniquement.
    """
    raise NotImplementedError("TODO D3 : playbook tunnel DNS")


# Table de routage alerte -> playbook (a completer)
PLAYBOOKS = {
    "c2_beacon": playbook_c2_beacon,
    "dns_tunnel": playbook_dns_tunnel,
}
