"""Boucle R3 - Red relance son attaque d'evasion contre le detecteur DURCI du Blue.

Charge le modele durci livre par le binome Blue
(`blueteam/outputs/hardened_detector.pkl`, issu de l'entrainement adversarial)
et relance EXACTEMENT la meme attaque d'evasion sans gradient (constrained_evasion)
que celle menee contre le MLP initial. Compare le taux d'evasion obtenu a celui
contre le modele non durci.

Resultat destine a la section 6.5 du rapport (boucle Red -> Blue -> Red).
"""
from __future__ import annotations

import pickle
from pathlib import Path

import numpy as np

from common.utils import OUTPUTS, banner, set_seed, write_json
from lab.synth import NUMERIC_FEATURES
from robustness import constraints
from robustness.adversarial import MAX_SAMPLES, constrained_evasion
from robustness.train_detector import SPLIT_PKL

HARDENED = Path(__file__).resolve().parents[3] / "blueteam" / "outputs" / "hardened_detector.pkl"


def run() -> dict:
    seed = set_seed()
    banner("Boucle R3 - Attaque Red contre le detecteur DURCI (Blue)")
    rng = np.random.default_rng(seed)

    if not HARDENED.exists():
        raise SystemExit(f"[ABANDON] Modele durci introuvable : {HARDENED}\n"
                         "  Lancez d'abord la defense Blue : "
                         "cd blueteam && PYTHONPATH=src python3 -m defense.adversarial_defense")
    with open(HARDENED, "rb") as fh:
        model = pickle.load(fh)
    with open(SPLIT_PKL, "rb") as fh:
        split = pickle.load(fh)
    X_te = split["X_te"].reset_index(drop=True)
    y_te = np.asarray(split["y_te"])

    # Cibles : flux d'attaque que le modele DURCI detecte encore (pred=1)
    pred = model.predict(X_te)
    attackable = np.where((y_te == 1) & (pred == 1))[0]
    if len(attackable) > MAX_SAMPLES:
        attackable = rng.choice(attackable, size=MAX_SAMPLES, replace=False)
    attackable = np.sort(attackable)
    print(f"  Flux d'attaque detectes par le modele durci a evader : {len(attackable)}")

    flips, n_valid, linf = 0, 0, []
    for i in attackable:
        adv_row, ok, _ = constrained_evasion(model, X_te.loc[i], rng)
        x0 = X_te.loc[i, NUMERIC_FEATURES].to_numpy(float)
        xa = adv_row[NUMERIC_FEATURES].to_numpy(float)
        if constraints.is_valid(xa, x0, NUMERIC_FEATURES):
            n_valid += 1
        mask = np.abs(x0) > 1e-3
        linf.append(float(np.max(np.abs(xa[mask] - x0[mask]) / np.abs(x0[mask]))) if mask.any() else 0.0)
        flips += int(ok)

    evasion = flips / max(1, len(attackable))
    # Rappel pour comparaison : evasion contre le MLP NON durci (module E2)
    prev = None
    prev_path = OUTPUTS / "moduleE2_adversarial.json"
    if prev_path.exists():
        import json
        prev = json.loads(prev_path.read_text()).get("evasion_rate")

    summary = dict(
        target="hardened_detector (Blue, entrainement adversarial)",
        n_attacked=int(len(attackable)), n_evaded=int(flips),
        evasion_rate=round(float(evasion), 4),
        pct_valid=round(float(n_valid / max(1, len(attackable))), 4),
        mean_linf_rel=round(float(np.mean(linf)), 4),
        evasion_rate_vs_undefended_mlp=prev,
        rel_budget=constraints.REL_BUDGET,
    )
    write_json(summary, OUTPUTS / "moduleE_r3_hardened.json")

    print(f"  Taux d'evasion contre le modele DURCI : {evasion*100:.1f}% "
          f"({flips}/{len(attackable)})")
    if prev is not None:
        print(f"  (rappel) contre le MLP non durci : {prev*100:.1f}%")
    print(f"  Exemples valides : {summary['pct_valid']*100:.1f}%")
    print(f"[ok] -> {OUTPUTS / 'moduleE_r3_hardened.json'}")
    return summary


if __name__ == "__main__":
    run()
