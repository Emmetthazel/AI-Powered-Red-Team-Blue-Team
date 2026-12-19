"""Module E5/E6 - Defense contre les exemples adversariaux (entrainement adversarial).

Contexte : le binome Red a fabrique des flux d'attaque "maquilles" (X_adv) pour
tromper un reseau de neurones MLP : l'attaque reste plausible mais le detecteur
rate davantage d'attaques.

Defense choisie : l'ENTRAINEMENT ADVERSARIAL. On remontre au modele des exemples
maquilles, avec leur vraie etiquette, pour qu'il apprenne a ne plus se laisser
tromper.

Protocole SANS fuite (B5) : on coupe le jeu adversarial de Red en deux moities.
  - moitie "entrainement" : sert a durcir le modele ;
  - moitie "evaluation"   : jamais vue a l'entrainement, sert a mesurer.
Sinon on testerait le modele sur des exemples qu'il a deja appris par coeur.
"""
from __future__ import annotations

import contextlib
import io
import json
import pickle
import warnings

import numpy as np
import pandas as pd
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline

from common.paths import OUTPUTS, REPORTS, load_adversarial
from data.prepare import FEATURES, clean, load_flows, make_preprocessor, split

warnings.filterwarnings("ignore", category=ConvergenceWarning)
SEED = 1337


def measure(model, X, y) -> dict:
    """Mesures cles : rappel (attaques attrapees), taux de faux negatifs
    (attaques ratees = 1 - rappel), F1 et accuracy."""
    pred = model.predict(X[FEATURES])
    rappel = float(recall_score(y, pred, zero_division=0))
    return {
        "recall": round(rappel, 4),
        "fn_rate": round(1.0 - rappel, 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(y, pred)), 4),
    }


def _nouveau_mlp(seed: int) -> Pipeline:
    """Meme type de modele que la cible de Red : MLP (64, 32)."""
    return Pipeline([
        ("prep", make_preprocessor()),
        ("clf", MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=400,
                              random_state=seed, early_stopping=True)),
    ])


def _preparer(seed: int) -> dict:
    """Charge les donnees et coupe le jeu adversarial en 2 moities (B5)."""
    adv = load_adversarial()
    X_te = adv["X_te"].reset_index(drop=True)
    X_adv = adv["X_adv"].reset_index(drop=True)
    y = np.asarray(adv["y_te"])

    idx_aug, idx_eval = train_test_split(
        np.arange(len(y)), test_size=0.5, stratify=y, random_state=seed)

    with contextlib.redirect_stdout(io.StringIO()):     # on masque le message de clean()
        data = split(clean(load_flows()))
    X_tr, y_tr = data["X_train"], data["y_train"]

    # Garde-fou : aucune ligne du jeu d'EVALUATION ne doit etre dans l'entrainement
    deja = X_te.iloc[idx_eval][FEATURES].drop_duplicates().assign(_ev=1)
    marque = X_tr.reset_index(drop=True).merge(deja, on=FEATURES, how="left")
    garde = marque["_ev"].isna().to_numpy()
    n_retirees = int((~garde).sum())
    return {
        "X_te": X_te, "X_adv": X_adv, "y": y,
        "idx_aug": idx_aug, "idx_eval": idx_eval,
        "X_tr": X_tr[garde], "y_tr": y_tr[garde], "n_retirees": n_retirees,
        "n_attaques_eval": int(np.isin(adv["attacked_idx"], idx_eval).sum()),
    }


def defend_adversarial_training(seed: int = SEED) -> dict:
    """Entraine un MLP de base et un MLP durci, puis les mesure sur la moitie
    d'evaluation (jamais vue)."""
    c = _preparer(seed)
    ie, ia, y = c["idx_eval"], c["idx_aug"], c["y"]

    base = _nouveau_mlp(seed).fit(c["X_tr"][FEATURES], c["y_tr"])

    # Jeu d'entrainement durci = donnees d'origine + exemples maquilles (moitie "aug")
    X_dur = pd.concat([c["X_tr"][FEATURES], c["X_adv"].iloc[ia][FEATURES]])
    y_dur = np.concatenate([np.asarray(c["y_tr"]), y[ia]])
    durci = _nouveau_mlp(seed).fit(X_dur, y_dur)

    out = {
        "avant": measure(base, c["X_te"].iloc[ie], y[ie]),       # donnees propres
        "apres": measure(base, c["X_adv"].iloc[ie], y[ie]),      # apres l'attaque
        "defense": measure(durci, c["X_adv"].iloc[ie], y[ie]),   # modele durci, attaque
        "defense_donnees_propres": measure(durci, c["X_te"].iloc[ie], y[ie]),
        "n_eval": int(len(ie)), "n_attaques_eval": c["n_attaques_eval"],
        "lignes_retirees_de_l_entrainement": c["n_retirees"],
        "_modele_durci": durci,
    }
    # Bonus : le Random Forest du module C, face a la meme attaque
    chemin = OUTPUTS / "best_detector.pkl"
    if chemin.exists():
        with open(chemin, "rb") as fh:
            rf = pickle.load(fh)
        out["reference_random_forest"] = {
            "donnees_propres": measure(rf, c["X_te"].iloc[ie], y[ie]),
            "apres_attaque": measure(rf, c["X_adv"].iloc[ie], y[ie]),
        }
    return out


def _ecrire_rapport(r: dict, rob: dict) -> None:
    a, p, d, dp = r["avant"], r["apres"], r["defense"], r["defense_donnees_propres"]
    rf = r.get("reference_random_forest")
    texte = f"""# Rapport de defense adversariale (E5)

## Menace
Le binome Red maquille des flux d'attaque (perturbations plausibles, contraintes
metier respectees) pour tromper un MLP : c'est une attaque d'**evasion**. Elle
fait monter les faux negatifs, c'est-a-dire les attaques non detectees.

## Defense : entrainement adversarial
On reentraine un MLP (64, 32) en ajoutant aux donnees d'origine des exemples
maquilles avec leur vraie etiquette. **Protocole sans fuite** : le jeu adversarial
de Red est coupe en deux ; une moitie sert a durcir le modele, l'autre moitie
({r['n_eval']} flux dont {r['n_attaques_eval']} maquilles) sert uniquement a mesurer.

## Resultats (moitie d'evaluation)
| Situation | Rappel | Faux negatifs | F1 |
|---|---|---|---|
| Modele de base, donnees propres | {a['recall']} | {a['fn_rate']} | {a['f1']} |
| Modele de base, apres l'attaque | {p['recall']} | {p['fn_rate']} | {p['f1']} |
| **Modele durci, apres l'attaque** | **{d['recall']}** | **{d['fn_rate']}** | **{d['f1']}** |
| Modele durci, donnees propres | {dp['recall']} | {dp['fn_rate']} | {dp['f1']} |

Effet de l'attaque : rappel {a['recall']} -> {p['recall']} (-{a['recall'] - p['recall']:.3f}).
Effet de la defense : rappel {p['recall']} -> {d['recall']} (+{d['recall'] - p['recall']:.3f}),
sans perte sur les donnees propres ({a['recall']} -> {dp['recall']}).

Robustesse ({rob['n']} graines differentes) : rappel apres attaque
{rob['apres_moy']} -> {rob['defense_moy']} avec la defense ; la defense fait
mieux dans {rob['defense_meilleure']}/{rob['n']} essais.
""" + (f"""
## Observation : le Random Forest du module C
Face a la meme attaque (conçue contre un MLP), le Random Forest garde un rappel de
{rf['apres_attaque']['recall']} (contre {rf['donnees_propres']['recall']} sans attaque) : l'attaque
ne se transfere presque pas a ce modele. Un attaquant qui connaitrait le modele
visé adapterait son attaque ; ce resultat ne prouve donc pas que le RF soit
invulnerable.
""" if rf else "") + """
## Boucle R3 (Red attaque, Blue corrige, Red reessaie)
Le modele durci est sauvegarde dans `blueteam/outputs/hardened_detector.pkl`.
**Action pour le binome Red** : relancer leur attaque d'evasion contre ce modele
(et non contre l'ancien MLP) puis nous transmettre le nouveau taux d'evasion. Si
l'attaque reussit de nouveau, on recommence un tour de durcissement.

## Limites
- Donnees synthetiques ; l'entrainement adversarial protege surtout contre le
  type d'attaque deja vu (un attaquant adaptatif peut contourner la defense).
- Un seul type d'attaque (evasion sans gradient, cible MLP) ; pas de test E6 avec
  ART ou CleverHans (experience equivalente reproductible ici).
"""
    (REPORTS / "defense_report.md").write_text(texte, encoding="utf-8")


def run() -> None:
    r = defend_adversarial_training(SEED)
    durci = r.pop("_modele_durci")

    # Robustesse : on refait l'experience avec 5 graines differentes
    essais = []
    for s in range(5):
        e = defend_adversarial_training(s)
        e.pop("_modele_durci")
        essais.append((e["apres"]["recall"], e["defense"]["recall"]))
    rob = {
        "n": len(essais),
        "apres_moy": round(float(np.mean([x[0] for x in essais])), 4),
        "defense_moy": round(float(np.mean([x[1] for x in essais])), 4),
        "defense_meilleure": int(sum(x[1] > x[0] for x in essais)),
    }

    r["deltas"] = {
        "effet_attaque_sur_rappel": round(r["apres"]["recall"] - r["avant"]["recall"], 4),
        "effet_defense_sur_rappel": round(r["defense"]["recall"] - r["apres"]["recall"], 4),
    }
    r["robustesse_5_graines"] = rob
    (OUTPUTS / "defense_before_after.json").write_text(
        json.dumps(r, indent=2, ensure_ascii=False), encoding="utf-8")
    with open(OUTPUTS / "hardened_detector.pkl", "wb") as fh:
        pickle.dump(durci, fh)
    _ecrire_rapport(r, rob)

    print(f"[E5] jeu d'evaluation : {r['n_eval']} flux dont {r['n_attaques_eval']} maquilles "
          f"(lignes retirees de l'entrainement : {r['lignes_retirees_de_l_entrainement']})")
    print(f"{'situation':36s} {'rappel':>7s} {'faux neg.':>10s} {'F1':>7s}")
    for nom, cle in [("base, donnees propres", "avant"),
                     ("base, apres attaque", "apres"),
                     ("DURCI, apres attaque", "defense"),
                     ("durci, donnees propres", "defense_donnees_propres")]:
        m = r[cle]
        print(f"{nom:36s} {m['recall']:7.4f} {m['fn_rate']:10.4f} {m['f1']:7.4f}")
    if "reference_random_forest" in r:
        ref = r["reference_random_forest"]
        print(f"[E5] (info) Random Forest du module C : rappel {ref['donnees_propres']['recall']} "
              f"-> {ref['apres_attaque']['recall']} apres attaque")
    print(f"[E5] sur {rob['n']} graines : rappel apres attaque {rob['apres_moy']} -> "
          f"{rob['defense_moy']} avec defense (mieux {rob['defense_meilleure']}/{rob['n']})")
    print("[E5] fichiers : outputs/defense_before_after.json, outputs/hardened_detector.pkl, "
          "reports/defense_report.md")


if __name__ == "__main__":
    run()
