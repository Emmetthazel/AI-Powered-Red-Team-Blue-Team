"""Mini-experience 7.6 - Agent de triage par renforcement (Q-learning tabulaire).

A IMPLEMENTER. Environnement simule : l'agent choisit entre 'ignorer',
'analyser', 'escalader'. Aucune action sur une infrastructure reelle.
"""
from __future__ import annotations

import numpy as np

ACTIONS = ["ignorer", "analyser", "escalader"]


def reward(true_label: int, action: str, confidence_level: int) -> float:
    """TODO - Recompenses, p. ex. :
      +10 si on escalade une VRAIE attaque, -10 si on l'ignore ;
      -1 cout pour 'analyser', -2 pour 'escalader' a tort ;
      +1 si on ignore correctement du trafic normal.
    """
    raise NotImplementedError("TODO 7.6 : fonction de recompense")


def train_q_learning(episodes: int = 5000, seed: int = 0):
    """TODO - Q-learning tabulaire :
      - etats discrets = (gravite, confiance, cout) sur quelques niveaux ;
      - mise a jour : Q[s,a] += alpha*(r + gamma*max_a' Q[s',a'] - Q[s,a]) ;
      - politique epsilon-greedy ;
      - comparer a une politique de reference (ex. 'toujours escalader').
    Retourner la table Q et les recompenses cumulees par episode.
    """
    raise NotImplementedError("TODO 7.6 : boucle Q-learning")


def run():
    print("[RL] agent de triage - a implementer")
    raise NotImplementedError("TODO 7.6 : entrainer et comparer a la reference")


if __name__ == "__main__":
    run()
