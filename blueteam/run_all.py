"""Orchestrateur Blue Team. Enchaine les etapes ; signale celles a implementer.

Tant qu'un module n'est pas implemente, il leve NotImplementedError : le
pipeline l'affiche comme [A FAIRE] et continue, afin de visualiser la
progression. Lancement : PYTHONPATH=src python run_all.py
"""
from __future__ import annotations

STEPS = [
    ("B  - Preparation des donnees", "data.prepare"),
    ("C  - Detection supervisee", "detection.supervised"),
    ("C  - Detection non supervisee", "detection.unsupervised"),
    ("C  - MLP principal (Keras)", "detection.mlp_keras"),
    ("D  - Orchestration SOAR", "soar.orchestrator"),
    ("7.6- Agent RL de triage", "rl.triage_agent"),
    ("E5 - Defense adversariale", "defense.adversarial_defense"),
]


def main():
    import importlib
    done, todo = 0, 0
    for label, mod_name in STEPS:
        print("\n" + "=" * 64 + f"\n  {label}\n" + "=" * 64)
        try:
            importlib.import_module(mod_name).run()
            print(f"[OK] {label}")
            done += 1
        except NotImplementedError as exc:
            print(f"[A FAIRE] {label} : {exc}")
            todo += 1
        except Exception as exc:  # erreur reelle a corriger
            print(f"[ERREUR] {label} : {type(exc).__name__}: {exc}")
            todo += 1
    print(f"\n>>> Avancement : {done}/{len(STEPS)} etapes implementees "
          f"({todo} restantes).")


if __name__ == "__main__":
    main()
