"""Orchestrateur bout-en-bout du binome Red Team.

Enchaine, dans l'ordre, toutes les etapes reproductibles :

  1. Collecte des traces du laboratoire (2 scenarios)        -> lab/generate_traces
  2. Module A : assistant IA de priorisation (A2, A4)        -> assistant/ai_assistant
  3. Module E1 : entrainement des detecteurs                 -> robustness/train_detector
  4. Module E2/E3 : attaque adversariale contrainte          -> robustness/adversarial
  5. Module E4 : evaluation avant/apres                      -> robustness/evaluate
  6. 7.7 : mini-exemple second framework (PyTorch)           -> frameworks/mini_example_pytorch
  7. Generation des rapports (resultats + robustesse)        -> report/generate

Usage :
  python run_all.py                 # mode replay (defaut, reproductible)
  python run_all.py --mode live     # recon nmap reelle sur cible autorisee
  python run_all.py --skip-attack   # saute l'etape couteuse (E2) si deja faite
"""
from __future__ import annotations

import argparse
import sys
import time

from common.utils import banner


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["replay", "live"], default="replay")
    ap.add_argument("--target", default=None)
    ap.add_argument("--skip-attack", action="store_true")
    args = ap.parse_args()

    t0 = time.time()

    from lab import generate_traces
    sys.argv = ["generate_traces", "--mode", args.mode]
    if args.target:
        sys.argv += ["--target", args.target]
    generate_traces.main()

    from assistant import ai_assistant
    ai_assistant.run()

    from robustness import train_detector
    train_detector.run()

    if not args.skip_attack:
        from robustness import adversarial
        adversarial.run()
    else:
        print("[skip] attaque adversariale (--skip-attack)")

    from robustness import evaluate
    evaluate.run()

    from frameworks import mini_example_pytorch
    mini_example_pytorch.run()

    from report import generate
    generate.run()

    banner(f"PIPELINE RED TEAM TERMINE en {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
