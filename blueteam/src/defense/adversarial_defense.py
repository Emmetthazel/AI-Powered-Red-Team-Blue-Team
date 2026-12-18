"""Module E5/E6 - Defense adversariale (boucle d'amelioration R3 AVEC Red).

Le chargement des exemples adversariaux de Red est DEJA CABLE. A vous la defense.

Exigences : E5 (>=1 defense + mesure de son effet), E6 (ART/CleverHans si
compatible, sinon experience reproductible equivalente).
"""
from __future__ import annotations

from common.paths import OUTPUTS, load_adversarial, load_red_detectors


def measure(model, X, y) -> dict:
    """TODO - rappel (attaque), taux de faux negatifs, F1, accuracy.
    Reutilisez la meme logique que redteam/src/robustness/evaluate.py pour que
    la comparaison avant/apres/defense soit coherente.
    """
    raise NotImplementedError("TODO E5 : fonction de mesure")


def defend_adversarial_training():
    """E5 - Entrainement adversarial.

    TODO :
      1. adv = load_adversarial()  # X_te (propre), X_adv (perturbe), y_te, attacked_idx
      2. reentrainer VOTRE detecteur en AJOUTANT X_adv (etiquetes = attaque) au
         jeu d'entrainement ;
      3. mesurer AVANT / APRES / DEFENSE sur le MEME X_adv :
            - avant   : detecteur initial sur X_te
            - apres   : detecteur initial sur X_adv (degradation = travail de Red)
            - defense : detecteur durci sur X_adv (remontee du rappel)
      4. sauver le tableau comparatif dans OUTPUTS/defense_before_after.json.
    """
    adv = load_adversarial()
    print(f"[E5] exemples adversariaux charges : X_adv={adv['X_adv'].shape}, "
          f"{len(adv['attacked_idx'])} flux attaques")
    raise NotImplementedError("TODO E5 : entrainement adversarial + mesure")


def defend_input_validation():
    """E5 (variante/complement) - Validation d'entree / contraintes.

    TODO : rejeter les flux incoherents avant la detection. Vous pouvez
    reutiliser redteam/src/robustness/constraints.py (domaines admissibles).
    """
    raise NotImplementedError("TODO E5 : validation d'entree")


def run():
    """TODO : executer la/les defense(s) et produire la comparaison
    avant/apres/defense. Puis (R3) redonner le detecteur durci a Red pour qu'il
    relance l'attaque -> nouvelle mesure conjointe."""
    defend_adversarial_training()


if __name__ == "__main__":
    run()
