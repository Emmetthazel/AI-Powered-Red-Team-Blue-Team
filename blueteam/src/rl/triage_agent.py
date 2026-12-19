"""Section 7.6 - Mini-experience d'apprentissage par RENFORCEMENT (Q-learning).

Idee : un agent recoit des alertes et doit choisir une action : ignorer, analyser
ou escalader. Il ne connait pas la bonne reponse ; il essaie, recoit une
RECOMPENSE (bonne ou mauvaise) et apprend peu a peu quelle action choisir.

Simulation uniquement : aucune action sur une infrastructure reelle.
"""
from __future__ import annotations

import json
import random

import numpy as np

from common.paths import OUTPUTS

ACTIONS = ["ignorer", "analyser", "escalader"]      # 0, 1, 2
# Etat = (gravite, confiance), chacun dans {0 = faible, 1 = moyen, 2 = eleve}

# Probabilite que l'alerte soit une VRAIE attaque, selon son etat (hypothese du
# simulateur, documentee ici) : plus la confiance du detecteur est haute, plus
# c'est probablement une vraie attaque ; la gravite l'augmente legerement.
P_ATTAQUE = {
    0: [0.03, 0.05, 0.08],     # confiance faible   (gravite 0, 1, 2)
    1: [0.35, 0.45, 0.55],     # confiance moyenne
    2: [0.85, 0.90, 0.95],     # confiance elevee
}


def p_attaque(etat: tuple[int, int]) -> float:
    gravite, confiance = etat
    return P_ATTAQUE[confiance][gravite]


def reward(true_label: int, action: int, confidence_level: int) -> float:
    """Recompense de l'enonce (true_label : 1 = vraie attaque, 0 = normal).

    escalader une vraie attaque +10 | ignorer une vraie attaque -10
    ignorer un flux normal +1       | analyser -1 (cout de l'enquete)
    escalader un flux normal -2
    (confidence_level est garde dans la signature pour de futures variantes ;
     dans cette version de base la recompense n'en depend pas.)
    """
    if action == 1:                      # analyser
        return -1.0
    if action == 2:                      # escalader
        return 10.0 if true_label == 1 else -2.0
    return -10.0 if true_label == 1 else 1.0     # ignorer


def _tirer_alerte(rng: random.Random) -> tuple[tuple[int, int], int]:
    etat = (rng.randint(0, 2), rng.randint(0, 2))
    return etat, int(rng.random() < p_attaque(etat))


def train_q_learning(episodes: int = 5000, seed: int = 0,
                     alpha: float = 0.1, gamma: float = 0.9, epsilon: float = 0.1):
    """Q-learning tabulaire. Q[etat][action] = "valeur" estimee de l'action."""
    rng = random.Random(seed)
    Q = {(g, c): np.zeros(3) for g in range(3) for c in range(3)}
    rewards = []
    etat, vrai = _tirer_alerte(rng)
    for _ in range(episodes):
        # epsilon-greedy : 10 % du temps on explore, sinon on prend la meilleure action
        if rng.random() < epsilon:
            action = rng.randint(0, 2)
        else:
            action = int(np.argmax(Q[etat]))
        r = reward(vrai, action, etat[1])
        etat_suiv, vrai_suiv = _tirer_alerte(rng)
        # mise a jour de Q : on rapproche Q de (recompense + valeur future)
        Q[etat][action] += alpha * (r + gamma * Q[etat_suiv].max() - Q[etat][action])
        rewards.append(r)
        etat, vrai = etat_suiv, vrai_suiv
    return Q, rewards


def _recompense_moyenne(politique, n: int, seed: int) -> float:
    rng = random.Random(seed)
    total = 0.0
    for _ in range(n):
        etat, vrai = _tirer_alerte(rng)
        total += reward(vrai, politique(etat), etat[1])
    return total / n


def evaluate_policy(Q, n: int = 20000, seed: int = 123) -> dict:
    """Compare la politique apprise a des politiques de reference (memes alertes)."""
    apprise = _recompense_moyenne(lambda e: int(np.argmax(Q[e])), n, seed)
    toujours_escalader = _recompense_moyenne(lambda e: 2, n, seed)
    toujours_ignorer = _recompense_moyenne(lambda e: 0, n, seed)

    # Politique optimale theorique (calculee a la main avec les probabilites)
    def esperance(etat, action):
        p = p_attaque(etat)
        return p * reward(1, action, etat[1]) + (1 - p) * reward(0, action, etat[1])
    optimale = {e: int(np.argmax([esperance(e, a) for a in range(3)])) for e in Q}
    accord = sum(int(np.argmax(Q[e])) == optimale[e] for e in Q)

    return {
        "recompense_apprise": round(apprise, 3),
        "recompense_reference": round(toujours_escalader, 3),   # reference demandee
        "recompense_toujours_ignorer": round(toujours_ignorer, 3),
        "politique_apprise": {f"gravite={e[0]},confiance={e[1]}": ACTIONS[int(np.argmax(Q[e]))]
                              for e in sorted(Q)},
        "etats_ou_politique_egale_optimum": f"{accord}/9",
    }


def run() -> None:
    EPISODES = 20000          # 5000 donne des resultats trop bruites (voir rapport)
    Q, rewards = train_q_learning(episodes=EPISODES, seed=0)
    res = evaluate_policy(Q)
    res["episodes"] = EPISODES

    # Robustesse : l'apprentissage est aleatoire, on le refait avec 10 graines
    scores = [evaluate_policy(train_q_learning(episodes=EPISODES, seed=s)[0])
              ["recompense_apprise"] for s in range(10)]
    res["robustesse_10_graines"] = {
        "recompense_moyenne": round(float(np.mean(scores)), 3),
        "min": round(float(np.min(scores)), 3),
        "max": round(float(np.max(scores)), 3),
        "graines_au_dessus_de_la_reference":
            f"{sum(x >= res['recompense_reference'] for x in scores)}/10",
    }
    res["recompense_moyenne_debut_entrainement"] = round(float(np.mean(rewards[:500])), 3)
    res["recompense_moyenne_fin_entrainement"] = round(float(np.mean(rewards[-500:])), 3)
    res["Q_table"] = {f"gravite={e[0]},confiance={e[1]}": [round(float(x), 2) for x in Q[e]]
                      for e in sorted(Q)}

    print("[RL] politique apprise (etat -> action) :")
    for etat, act in res["politique_apprise"].items():
        print(f"      {etat:24s} -> {act}")
    print(f"[RL] accord avec la politique optimale theorique : "
          f"{res['etats_ou_politique_egale_optimum']} etats")
    print(f"[RL] recompense moyenne par alerte : apprise = {res['recompense_apprise']}  | "
          f"toujours escalader = {res['recompense_reference']}  | "
          f"toujours ignorer = {res['recompense_toujours_ignorer']}")
    rb = res["robustesse_10_graines"]
    print(f"[RL] sur 10 graines : recompense moyenne = {rb['recompense_moyenne']} "
          f"(min {rb['min']}, max {rb['max']}) ; "
          f"au-dessus de la reference : {rb['graines_au_dessus_de_la_reference']}")
    (OUTPUTS / "rl_results.json").write_text(
        json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print("[RL] fichier : outputs/rl_results.json")


if __name__ == "__main__":
    run()
