"""Module D - Orchestrateur SOAR : alerte -> priorite -> playbook -> journal d'audit.

Chaine : le detecteur (module C) signale des flux -> chaque alerte recoit une
priorite -> un playbook choisit des actions SIMULEES -> tout est note dans un
journal horodate (audit_log.jsonl).
"""
from __future__ import annotations

import datetime as dt
import json
import pickle

import pandas as pd

from common.paths import OUTPUTS, get_unseen_flows
from data.prepare import FEATURES
from soar.playbooks import PLAYBOOKS, playbook_defaut

# Types plus graves : discrets et difficiles a voir -> +1 de priorite (D2)
TYPES_GRAVES = {"dns_tunnel", "slow_exfil"}
# Champs gardes dans l'evenement affiche a l'analyste
CHAMPS_EVENT = ["proto", "service", "dst_port", "src_bytes", "dst_bytes", "conn_count",
                "iat_cv", "dns_entropy", "dns_qlen_mean"]


def prioritize(alert: dict) -> int:
    """D2 - Priorite de 0 (faible) a 4 (critique).

    Regle : priorite = arrondi(4 x confiance du detecteur)
            + 1 si le type est grave (dns_tunnel, slow_exfil), plafonnee a 4.
    Exemple : confiance 0.60 -> 2 ; confiance 0.60 + type grave -> 3.
    """
    base = round(4 * alert["confidence"])
    bonus = 1 if alert["attack_type"] in TYPES_GRAVES else 0
    return int(min(4, base + bonus))


def handle_alert(alert: dict) -> dict:
    """D1/D4/D5 - Traite une alerte et retourne une entree du journal d'audit."""
    priorite = prioritize(alert)
    nom_playbook = alert["attack_type"] if alert["attack_type"] in PLAYBOOKS else "defaut"
    playbook = PLAYBOOKS.get(alert["attack_type"], playbook_defaut)
    actions = playbook(alert)
    return {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "event": alert["event"],
        "alert_id": alert["id"],
        "prediction": f"attaque (type {alert['attack_type']}, "
                      f"confiance {alert['confidence']:.2f})",
        "priority": priorite,
        "justification": (f"confiance {alert['confidence']:.2f} -> base "
                          f"{round(4 * alert['confidence'])}"
                          + (" +1 (type grave)" if alert["attack_type"] in TYPES_GRAVES
                             else "")
                          + f" ; playbook : {nom_playbook}"),
        "playbook": nom_playbook,
        "human_decision": "simulee",     # aucune decision humaine reelle dans le labo
        "actions": actions,
        "result": "simule",
    }


def build_alerts(n_par_type: int = 12, seed: int = 7) -> list[dict]:
    """D1 - Alertes produites par le meilleur detecteur (module C) sur le jeu
    jamais vu. On garde les flux que le detecteur classe 'attaque'."""
    with open(OUTPUTS / "best_detector.pkl", "rb") as fh:
        detecteur = pickle.load(fh)
    flux = get_unseen_flows(seed=2024).reset_index(drop=True)
    flux["confidence"] = detecteur.predict_proba(flux[FEATURES])[:, 1]
    signales = flux[flux["confidence"] >= 0.5]          # = alertes du detecteur

    morceaux = []
    for _, groupe in signales.groupby("attack_type"):      # quelques alertes par type
        morceaux.append(groupe.sample(min(len(groupe), n_par_type), random_state=seed))
    echantillon = pd.concat(morceaux).sort_index()
    alertes = []
    for i, (_, ligne) in enumerate(echantillon.iterrows(), start=1):
        alertes.append({
            "id": f"ALR-{i:04d}",
            # NB : dans le labo, le type vient du scenario Red (connu). En vrai, il
            # viendrait d'un second modele ou de regles de typage.
            "attack_type": str(ligne["attack_type"]),
            "confidence": float(ligne["confidence"]),
            "event": {c: (ligne[c] if isinstance(ligne[c], str) else float(ligne[c]))
                      for c in CHAMPS_EVENT},
        })
    return alertes


def run(alerts: list[dict] | None = None) -> None:
    """D5 - Traite toutes les alertes et ecrit outputs/audit_log.jsonl."""
    if alerts is None:
        alerts = build_alerts()
    journal = [handle_alert(a) for a in alerts]

    with open(OUTPUTS / "audit_log.jsonl", "w", encoding="utf-8") as fh:
        for entree in journal:
            fh.write(json.dumps(entree, ensure_ascii=False) + "\n")

    df = pd.DataFrame([{"playbook": e["playbook"], "priority": e["priority"]}
                       for e in journal])
    print(f"[SOAR] {len(journal)} alertes traitees -> outputs/audit_log.jsonl")
    print("[SOAR] alertes par playbook :", df["playbook"].value_counts().to_dict())
    print("[SOAR] alertes par priorite :", df["priority"].value_counts().sort_index().to_dict())
    ex = journal[0]
    print(f"[SOAR] exemple : {ex['alert_id']} | {ex['prediction']} | "
          f"priorite {ex['priority']} | {ex['justification']}")
    for a in ex["actions"]:
        print(f"         - {a['action']}: {a['details']}")


if __name__ == "__main__":
    run()
