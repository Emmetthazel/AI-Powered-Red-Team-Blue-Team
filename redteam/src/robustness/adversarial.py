"""E2/E3 - Generation d'exemples adversariaux VALIDES contre un detecteur.

Menace (E1) : un attaquant en situation d'EVASION cherche a faire passer des
flux malveillants pour du trafic normal (augmenter les faux negatifs du
detecteur), tout en restant plausible. Il ne modifie que des caracteristiques
qu'il controle, dans leurs domaines admissibles (contraintes metier, E3).

Methode : attaque SANS gradient (zeroth-order), adaptee aux modeles non
differentiables (RandomForest) comme aux reseaux (MLP). Recherche gloutonne a
redemarrages : a chaque iteration on tire des perturbations aleatoires des
variables mutables, on les PROJETTE dans le domaine admissible, et on garde
celle qui reduit le plus la probabilite predite d'"attaque". On s'arrete des
que la prediction bascule en "normal" (proba < 0.5).

Attaque de boite noire : seule la sortie predict_proba du modele est utilisee.
Aucune action sur un systeme reel : tout se passe sur le jeu de test local.
"""
from __future__ import annotations

import pickle

import numpy as np
import pandas as pd

from common.utils import OUTPUTS, banner, dump_pickle, set_seed, write_json
from lab.synth import CATEGORICAL_FEATURES, NUMERIC_FEATURES
from robustness import constraints
from robustness.train_detector import MODELS_PKL, SPLIT_PKL

ADV_PKL = OUTPUTS / "adversarial.pkl"
TARGET = "mlp"            # detecteur cible de l'attaque
MAX_ITERS = 60           # iterations de recherche par echantillon
CANDIDATES = 24          # perturbations tirees par iteration
MAX_SAMPLES = 800        # nb max d'echantillons attaques (budget de calcul)


def _proba_attack(model, X: pd.DataFrame) -> np.ndarray:
    """Probabilite predite de la classe 'attaque' (label 1)."""
    classes = list(model.classes_) if hasattr(model, "classes_") else [0, 1]
    idx = classes.index(1)
    return model.predict_proba(X)[:, idx]


def constrained_evasion(model, row: pd.Series, rng) -> tuple[pd.Series, bool, int]:
    """Attaque un echantillon. Retourne (ligne_adv, succes, iterations_utilisees)."""
    num_names = NUMERIC_FEATURES
    x0 = row[num_names].to_numpy(dtype=float)
    best_x = x0.copy()
    cat = row[CATEGORICAL_FEATURES]

    def make_frame(mat: np.ndarray) -> pd.DataFrame:
        # mat : (k, n_num) -> DataFrame avec categorielles figees
        df = pd.DataFrame(mat, columns=num_names)
        for c in CATEGORICAL_FEATURES:
            df[c] = cat[c]
        return df[CATEGORICAL_FEATURES + NUMERIC_FEATURES]

    best_p = float(_proba_attack(model, make_frame(best_x[None, :]))[0])
    mutable_mask = np.array([constraints.SPEC[f][0] for f in num_names])

    for it in range(1, MAX_ITERS + 1):
        if best_p < 0.5:
            return _finalize(row, best_x, num_names), True, it
        # genere CANDIDATES perturbations autour de best_x
        scale = constraints.REL_BUDGET * (np.abs(x0) + 1.0)
        steps = rng.normal(0, 0.5, size=(CANDIDATES, len(num_names))) * scale
        steps[:, ~mutable_mask] = 0.0
        cand = best_x[None, :] + steps
        cand = np.vstack([constraints.project(c, x0, num_names) for c in cand])
        probs = _proba_attack(model, make_frame(cand))
        j = int(np.argmin(probs))
        if probs[j] < best_p:
            best_p, best_x = float(probs[j]), cand[j]
    return _finalize(row, best_x, num_names), best_p < 0.5, MAX_ITERS


def _finalize(row: pd.Series, x_adv: np.ndarray, num_names: list[str]) -> pd.Series:
    out = row.copy()
    for j, name in enumerate(num_names):
        out[name] = x_adv[j]
    return out


def run() -> dict:
    seed = set_seed()
    banner(f"Module E2/E3 - Attaque adversariale (cible={TARGET})")
    rng = np.random.default_rng(seed)

    with open(MODELS_PKL, "rb") as fh:
        models = pickle.load(fh)
    with open(SPLIT_PKL, "rb") as fh:
        split = pickle.load(fh)
    model = models[TARGET]
    X_te, y_te = split["X_te"].reset_index(drop=True), np.asarray(split["y_te"])

    # Cibles de l'attaque : flux d'attaque actuellement DETECTES (pred=1).
    pred = model.predict(X_te)
    attackable = np.where((y_te == 1) & (pred == 1))[0]
    if len(attackable) > MAX_SAMPLES:
        attackable = rng.choice(attackable, size=MAX_SAMPLES, replace=False)
    attackable = np.sort(attackable)
    print(f"  Echantillons d'attaque detectes a evader : {len(attackable)}")

    adv_rows, flips, iters, linf_rel, n_valid = {}, 0, [], [], 0
    for i in attackable:
        adv_row, ok, used = constrained_evasion(model, X_te.loc[i], rng)
        adv_rows[i] = adv_row
        iters.append(used)
        x0 = X_te.loc[i, NUMERIC_FEATURES].to_numpy(float)
        xa = adv_row[NUMERIC_FEATURES].to_numpy(float)
        if constraints.is_valid(xa, x0, NUMERIC_FEATURES):
            n_valid += 1
        # Perturbation L-inf relative : calculee sur les variables non quasi-nulles
        # (diviser par un x0 ~ 0 gonflerait artificiellement la mesure).
        mask = np.abs(x0) > 1e-3
        rel = float(np.max(np.abs(xa[mask] - x0[mask]) / np.abs(x0[mask]))) if mask.any() else 0.0
        linf_rel.append(rel)
        flips += int(ok)

    # Jeu de test adversarial complet : lignes d'attaque attaquees remplacees.
    X_adv = X_te.copy()
    for i, r in adv_rows.items():
        X_adv.loc[i] = r

    summary = dict(
        target=TARGET, n_attacked=int(len(attackable)),
        n_evaded=int(flips),
        evasion_rate=round(float(flips / max(1, len(attackable))), 4),
        pct_valid=round(float(n_valid / max(1, len(attackable))), 4),
        mean_iters=round(float(np.mean(iters)), 2),
        mean_linf_rel=round(float(np.mean(linf_rel)), 4),
        rel_budget=constraints.REL_BUDGET,
        mutable_features=constraints.mutable_features(),
        immutable_features=sorted(constraints.IMMUTABLE),
    )
    dump_pickle(dict(X_adv=X_adv, y_te=y_te, attacked_idx=attackable, X_te=X_te),
                ADV_PKL)
    write_json(summary, OUTPUTS / "moduleE2_adversarial.json")

    print(f"  Taux d'evasion : {summary['evasion_rate']*100:.1f}% "
          f"({flips}/{len(attackable)})")
    print(f"  Exemples valides (contraintes E3) : {summary['pct_valid']*100:.1f}%")
    print(f"  Perturbation L-inf relative moyenne : {summary['mean_linf_rel']:.3f}")
    print(f"[ok] exemples adversariaux -> {ADV_PKL}")
    return summary


if __name__ == "__main__":
    run()
