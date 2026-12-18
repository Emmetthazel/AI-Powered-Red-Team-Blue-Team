"""Contraintes metier des exemples adversariaux (E3).

Les perturbations doivent rester VALIDES et PLAUSIBLES : une attaque qui
produirait un flux reseau impossible (octets negatifs, taux > 1, service modifie)
ne correspondrait a aucun trafic reel et ne prouverait rien.

On definit donc, pour chaque variable :
  - si l'attaquant peut la modifier (mutable) ;
  - son domaine admissible [min, max] ;
  - si elle doit rester entiere ;
  - un budget de perturbation relatif maximal (plausibilite).

La fonction `project` ramene tout vecteur perturbe dans le domaine admissible.
"""
from __future__ import annotations

import numpy as np

from lab.synth import NUMERIC_FEATURES

# Variables categorielles (proto, service, dst_port) = IMMUABLES :
# changer le service/port reviendrait a mener une autre attaque.
IMMUTABLE = {"proto", "service", "dst_port"}

# Specification par variable numerique : (mutable, lo, hi, integer)
# hi=None -> borne haute laissee a +inf (projetee par le budget relatif).
#
# Les variables mutables correspondent a des leviers d'EVASION realistes :
#   - iat_cv / duration_cv : l'attaquant ajoute du JITTER pour casser la
#     regularite d'une balise C2.
#   - src_bytes/dst_bytes/pkts : PADDING des tailles pour brouiller le profil.
#   - dns_qlen_mean / dns_entropy : l'attaquant REDUIT l'entropie / raccourcit
#     les noms (padding par mots du dictionnaire) pour masquer un tunnel DNS.
SPEC = {
    "duration":         (True,  0.0,  86400.0, False),
    "dst_port":         (False, 1,    65535,   True),
    "src_bytes":        (True,  0,    None,    True),
    "dst_bytes":        (True,  0,    None,    True),
    "src_pkts":         (True,  1,    None,    True),
    "dst_pkts":         (True,  1,    None,    True),
    "conn_count":       (True,  1,    100000,  True),
    "iat_mean":         (True,  0.0,  86400.0, False),
    "iat_cv":           (True,  0.0,  5.0,     False),
    "duration_cv":      (True,  0.0,  5.0,     False),
    "dns_qry_count":    (True,  0,    100000,  True),
    "dns_qlen_mean":    (True,  0.0,  63.0,    False),
    "dns_entropy":      (True,  0.0,  6.0,     False),
    "dns_unique_ratio": (True,  0.0,  1.0,     False),
}

# Budget de perturbation relatif maximal par variable (fraction de la valeur
# initiale, |delta| <= budget * |x0| + eps). Garantit la plausibilite.
REL_BUDGET = 0.25
ABS_EPS = 1e-6


def mutable_features() -> list[str]:
    return [f for f in NUMERIC_FEATURES if SPEC[f][0]]


def project(x: np.ndarray, x0: np.ndarray, feature_names: list[str]) -> np.ndarray:
    """Projette `x` dans le domaine admissible autour de `x0`.

    - respecte les bornes [lo, hi] de chaque variable ;
    - borne la perturbation a REL_BUDGET * |x0| (plausibilite) ;
    - fige les variables immuables a leur valeur initiale ;
    - arrondit les variables entieres.
    """
    x = x.astype(float).copy()
    for j, name in enumerate(feature_names):
        mutable, lo, hi, is_int = SPEC[name]
        if not mutable:
            x[j] = x0[j]
            continue
        budget = REL_BUDGET * abs(x0[j]) + ABS_EPS
        lo_b, hi_b = x0[j] - budget, x0[j] + budget
        x[j] = np.clip(x[j], lo_b, hi_b)
        if is_int:
            # L'arrondi doit rester DANS la fenetre budgetaire : on arrondit
            # puis on re-clippe sur les entiers admissibles [ceil(lo), floor(hi)].
            ilo, ihi = np.ceil(lo_b), np.floor(hi_b)
            if ilo > ihi:                 # budget trop serre pour bouger
                x[j] = round(x0[j])
            else:
                x[j] = min(max(round(x[j]), ilo), ihi)
        # domaine admissible de la variable (peut re-restreindre)
        if lo is not None:
            x[j] = max(x[j], lo if not is_int else np.ceil(lo))
        if hi is not None:
            x[j] = min(x[j], hi if not is_int else np.floor(hi))
    return x


def is_valid(x: np.ndarray, x0: np.ndarray, feature_names: list[str]) -> bool:
    """Verifie qu'un vecteur respecte toutes les contraintes."""
    for j, name in enumerate(feature_names):
        mutable, lo, hi, is_int = SPEC[name]
        if not mutable:
            if abs(x[j] - x0[j]) > 1e-6:
                return False
            continue
        budget = REL_BUDGET * abs(x0[j]) + ABS_EPS
        if x[j] < x0[j] - budget - 1e-6 or x[j] > x0[j] + budget + 1e-6:
            return False
        if lo is not None and x[j] < lo - 1e-6:
            return False
        if hi is not None and x[j] > hi + 1e-6:
            return False
    return True
