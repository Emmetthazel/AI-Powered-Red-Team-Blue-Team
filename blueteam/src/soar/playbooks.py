"""Module D - Playbooks SOAR (2 playbooks, actions SIMULEES uniquement).

Un playbook = une "recette" de reponse a un type d'incident : une liste d'actions
a enchainer. Ici AUCUNE action n'est reelle : chaque action est un dictionnaire
{"action", "details", "simule": True}. Rien n'est bloque, rien n'est envoye.
"""
from __future__ import annotations


def _action(nom: str, details: str) -> dict:
    return {"action": nom, "details": details, "simule": True}


def playbook_c2_beacon(alert: dict) -> list[dict]:
    """Playbook 'balise C2 suspecte' (un implant qui rappelle son serveur)."""
    ev = alert["event"]
    port = int(ev["dst_port"])
    regularite = "tres elevee" if ev["iat_cv"] < 0.5 else "moderee"
    return [
        _action("enrich_destination",
                f"Recherche de contexte sur la destination (port {port}, "
                f"service {ev['service']}) : reputation, premiere apparition. [SIMULE]"),
        _action("open_ticket",
                f"Ticket {alert['id']} ouvert : regularite du trafic = {regularite} "
                f"(iat_cv={ev['iat_cv']:.2f}), {ev['conn_count']:.0f} connexions. [SIMULE]"),
        _action("propose_block",
                f"Blocage FICTIF de la destination (port {port}) propose. "
                f"Non applique : attend la validation d'un analyste. [SIMULE]"),
        _action("escalate", "Escalade a un analyste niveau 2 pour decision. [SIMULE]"),
    ]


def playbook_dns_tunnel(alert: dict) -> list[dict]:
    """Playbook 'tunnel DNS / domaine DGA' (donnees cachees dans des requetes DNS)."""
    ev = alert["event"]
    verdict = "elevee, noms quasi aleatoires" if ev["dns_entropy"] > 3 else "moderee"
    return [
        _action("check_domain_entropy",
                f"Entropie DNS = {ev['dns_entropy']:.2f} ({verdict}) ; longueur moyenne "
                f"des noms = {ev['dns_qlen_mean']:.1f}. [SIMULE]"),
        _action("request_analysis",
                "Demande d'analyse DNS approfondie a l'equipe (domaines concernes, "
                "volume de requetes). [SIMULE]"),
        _action("escalate", "Escalade a un analyste niveau 2 pour decision. [SIMULE]"),
    ]


def playbook_defaut(alert: dict) -> list[dict]:
    """Repli pour un type sans playbook dedie (ex. slow_exfil) : escalade simple."""
    ev = alert["event"]
    return [
        _action("open_ticket",
                f"Ticket {alert['id']} : flux suspect, uplink eleve "
                f"({ev['src_bytes']:.0f} octets envoyes). [SIMULE]"),
        _action("escalate", "Aucun playbook dedie : escalade directe a un analyste. [SIMULE]"),
    ]


# Table de routage type d'alerte -> playbook
PLAYBOOKS = {
    "c2_beacon": playbook_c2_beacon,
    "dns_tunnel": playbook_dns_tunnel,
}
