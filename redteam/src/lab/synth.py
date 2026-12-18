"""Generateur de donnees synthetiques du laboratoire (reproductible).

Scenarios offensifs *comportementaux* (plus interessants pour la detection IA
que des attaques a signature comme le brute force) :

  - C2 BEACONING   : un implant rappelle son serveur a intervalles reguliers
                     (faible variabilite des inter-arrivees) avec du jitter.
  - DNS TUNNELING  : canal cache via DNS (noms de requete longs, haute entropie).
  - SLOW EXFIL     : exfiltration lente et discrete (fort uplink, bas debit).

Deux jeux de donnees :

1. FLOWS   -> flux reseau etiquetes (normal / c2_beacon / dns_tunnel / slow_exfil)
   pour les modeles de detection du module E (robustesse) et le handoff Blue (R1).

2. DOMAINS -> noms de domaine etiquetes (benign / dga / dns_tunnel) avec des
   caracteristiques caractere (longueur, entropie, ratio chiffres...) pour
   l'assistant IA du module A (classification + priorisation).

Tout est synthetique : AUCUNE donnee reelle, aucun secret, aucun paquet envoye,
aucune exfiltration reelle (seuls des MOTIFS de trafic sont modelises a des fins
de detection). Graine fixee pour la reproductibilite.
"""
from __future__ import annotations

import math

import numpy as np
import pandas as pd

PROTOS = ["tcp", "udp", "icmp"]
SERVICES = ["http", "https", "dns", "ftp", "other"]
ATTACK_TYPES = ["normal", "c2_beacon", "dns_tunnel", "slow_exfil"]

# Caracteristiques numeriques (contraintes metier definies dans constraints.py).
NUMERIC_FEATURES = [
    "duration", "dst_port", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts",
    "conn_count", "iat_mean", "iat_cv", "duration_cv",
    "dns_qry_count", "dns_qlen_mean", "dns_entropy", "dns_unique_ratio",
]
CATEGORICAL_FEATURES = ["proto", "service"]


def _clip(a, lo, hi):
    return np.clip(a, lo, hi)


def shannon_entropy(s: str) -> float:
    """Entropie de Shannon (base 2) des caracteres d'une chaine."""
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ===========================================================================
# 1) FLUX RESEAU
# ===========================================================================
def generate_flows(n: int = 12000, seed: int = 1337) -> pd.DataFrame:
    """Genere `n` flux etiquetes avec un desequilibre de classes realiste."""
    rng = np.random.default_rng(seed)
    weights = {"normal": 0.74, "c2_beacon": 0.11, "dns_tunnel": 0.09, "slow_exfil": 0.06}
    labels = rng.choice(list(weights), size=n, p=list(weights.values()))
    rows = []
    for atk in labels:
        if atk == "normal":
            service = rng.choice(SERVICES, p=[0.34, 0.33, 0.18, 0.05, 0.10])
            is_dns = service == "dns"
            proto = "udp" if is_dns else rng.choice(["tcp", "udp"], p=[0.9, 0.1])
            dst_port = {"http": 80, "https": 443, "dns": 53, "ftp": 21,
                        "other": int(rng.integers(1024, 65535))}[service]
            row = dict(
                proto=proto, service=service, dst_port=dst_port,
                duration=float(_clip(rng.lognormal(1.2, 1.1), 0, 3600)),
                src_bytes=int(_clip(rng.lognormal(6.2, 1.3), 0, 5_000_000)),
                dst_bytes=int(_clip(rng.lognormal(7.2, 1.4), 0, 8_000_000)),
                src_pkts=int(_clip(rng.lognormal(2.3, 0.9), 1, 50_000)),
                dst_pkts=int(_clip(rng.lognormal(2.6, 1.0), 1, 60_000)),
                conn_count=int(_clip(rng.poisson(6), 1, 10_000)),
                iat_mean=float(_clip(rng.lognormal(3.0, 1.2), 0, 86_400)),
                iat_cv=float(_clip(rng.normal(0.95, 0.35), 0.05, 5)),   # irregulier
                duration_cv=float(_clip(rng.normal(0.9, 0.3), 0.02, 5)),
                dns_qry_count=int(_clip(rng.poisson(12), 0, 100_000)) if is_dns else 0,
                dns_qlen_mean=float(_clip(rng.normal(15, 5), 0, 63)) if is_dns else 0.0,
                dns_entropy=float(_clip(rng.normal(3.0, 0.4), 0, 6)) if is_dns else 0.0,
                dns_unique_ratio=float(_clip(rng.beta(2, 3), 0, 1)) if is_dns else 0.0,
            )
        elif atk == "c2_beacon":  # rappels periodiques reguliers (faible iat_cv)
            service = rng.choice(["https", "http"], p=[0.75, 0.25])
            dst_port = 443 if service == "https" else 80
            row = dict(
                proto="tcp", service=service, dst_port=dst_port,
                duration=float(_clip(rng.normal(1.5, 0.4), 0.1, 30)),
                src_bytes=int(_clip(rng.normal(900, 250), 50, 50_000)),   # petit, constant
                dst_bytes=int(_clip(rng.normal(1200, 300), 50, 80_000)),
                src_pkts=int(_clip(rng.normal(8, 2), 1, 2000)),
                dst_pkts=int(_clip(rng.normal(9, 2), 1, 2000)),
                conn_count=int(_clip(rng.normal(120, 30), 10, 10_000)),   # beaucoup de rappels
                iat_mean=float(_clip(rng.choice([30, 60, 120, 300]) + rng.normal(0, 3), 1, 86_400)),
                iat_cv=float(_clip(rng.normal(0.08, 0.04), 0.01, 5)),     # TRES regulier
                duration_cv=float(_clip(rng.normal(0.12, 0.05), 0.02, 5)),
                dns_qry_count=0, dns_qlen_mean=0.0, dns_entropy=0.0, dns_unique_ratio=0.0,
            )
        elif atk == "dns_tunnel":  # canal cache DNS : requetes longues, haute entropie
            row = dict(
                proto="udp", service="dns", dst_port=53,
                duration=float(_clip(rng.lognormal(3.5, 0.9), 1, 3600)),
                src_bytes=int(_clip(rng.lognormal(8.5, 0.8), 1000, 2_000_000)),  # fort uplink
                dst_bytes=int(_clip(rng.lognormal(6.5, 0.8), 100, 500_000)),
                src_pkts=int(_clip(rng.normal(400, 120), 20, 50_000)),
                dst_pkts=int(_clip(rng.normal(380, 120), 20, 50_000)),
                conn_count=int(_clip(rng.normal(60, 20), 5, 10_000)),
                iat_mean=float(_clip(rng.lognormal(1.0, 0.8), 0, 86_400)),
                iat_cv=float(_clip(rng.normal(0.7, 0.3), 0.05, 5)),
                dns_qry_count=int(_clip(rng.normal(500, 150), 50, 100_000)),
                dns_qlen_mean=float(_clip(rng.normal(52, 6), 20, 63)),    # noms tres longs
                dns_entropy=float(_clip(rng.normal(4.2, 0.25), 0, 6)),    # haute entropie
                dns_unique_ratio=float(_clip(rng.normal(0.96, 0.04), 0, 1)),
            )
        else:  # slow_exfil : lent et discret, fort uplink
            service = rng.choice(["https", "ftp", "other"], p=[0.6, 0.2, 0.2])
            dst_port = {"https": 443, "ftp": 21,
                        "other": int(rng.integers(1024, 65535))}[service]
            row = dict(
                proto="tcp", service=service, dst_port=dst_port,
                duration=float(_clip(rng.lognormal(5.5, 0.8), 60, 86_400)),  # tres long
                src_bytes=int(_clip(rng.lognormal(9.5, 0.9), 5000, 5_000_000)),  # gros uplink
                dst_bytes=int(_clip(rng.lognormal(5.0, 0.8), 50, 100_000)),
                src_pkts=int(_clip(rng.normal(300, 100), 20, 50_000)),
                dst_pkts=int(_clip(rng.normal(120, 50), 10, 50_000)),
                conn_count=int(_clip(rng.normal(4, 2), 1, 10_000)),         # peu de connexions
                iat_mean=float(_clip(rng.lognormal(4.5, 0.9), 0, 86_400)),  # bas debit
                iat_cv=float(_clip(rng.normal(0.5, 0.25), 0.05, 5)),
                duration_cv=float(_clip(rng.normal(0.6, 0.25), 0.02, 5)),
                dns_qry_count=0, dns_qlen_mean=0.0, dns_entropy=0.0, dns_unique_ratio=0.0,
            )
        row.setdefault("duration_cv", float(_clip(rng.normal(0.8, 0.3), 0.02, 5)))
        row["attack_type"] = atk
        row["label"] = 0 if atk == "normal" else 1
        rows.append(row)

    df = pd.DataFrame(rows)
    df = _add_realistic_overlap(df, rng)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df[CATEGORICAL_FEATURES + NUMERIC_FEATURES + ["attack_type", "label"]]


def _add_realistic_overlap(df: pd.DataFrame, rng) -> pd.DataFrame:
    """Recouvrement realiste entre classes (sinon F1 ~1.0 irrealiste).

    - bruit gaussien proportionnel sur chaque variable numerique ;
    - 35% d'attaques "furtives" rapprochees du profil normal (ex. beacon avec
      fort jitter -> iat_cv eleve ; tunnel avec entropie reduite par padding).
    """
    df = df.copy()
    normal_mean = df.loc[df.label == 0, NUMERIC_FEATURES].mean()
    for col in NUMERIC_FEATURES:
        if col == "dst_port":
            continue
        df[col] = df[col] + rng.normal(0, 0.08 * (np.abs(df[col]) + 1e-6))

    atk_idx = df.index[df.label == 1].to_numpy()
    stealth = rng.choice(atk_idx, size=int(0.45 * len(atk_idx)), replace=False)
    for i in stealth:
        alpha = rng.uniform(0.55, 0.9)
        for col in NUMERIC_FEATURES:
            if col == "dst_port":
                continue
            df.at[i, col] = (1 - alpha) * df.at[i, col] + alpha * normal_mean[col]

    # re-projection dans des domaines coherents
    for col in ["iat_cv", "duration_cv", "dns_unique_ratio"]:
        df[col] = df[col].clip(lower=0)
    df["dns_unique_ratio"] = df["dns_unique_ratio"].clip(0, 1)
    df["dns_entropy"] = df["dns_entropy"].clip(0, 6)
    df["dns_qlen_mean"] = df["dns_qlen_mean"].clip(0, 63)
    for col in ["src_bytes", "dst_bytes"]:
        df[col] = df[col].clip(lower=0).round()
    for col in ["src_pkts", "dst_pkts", "conn_count", "dns_qry_count"]:
        df[col] = df[col].clip(lower=0).round()
    df["duration"] = df["duration"].clip(lower=0)
    df["iat_mean"] = df["iat_mean"].clip(lower=0)
    return df


# ===========================================================================
# 2) NOMS DE DOMAINE (assistant IA, module A)
# ===========================================================================
_WORDS = [
    "cloud", "secure", "login", "mail", "shop", "news", "video", "music",
    "data", "store", "home", "world", "money", "health", "travel", "game",
    "photo", "social", "learn", "bank", "market", "media", "sport", "food",
    "auto", "house", "green", "blue", "fast", "smart", "global", "center",
    "group", "team", "service", "support", "office", "digital", "online", "web",
]
_TLDS = [".com", ".net", ".org", ".io", ".co", ".info", ".biz", ".xyz"]
_CONS = "bcdfghjklmnpqrstvwxyz"
_HEX = "0123456789abcdef"
_B32 = "abcdefghijklmnopqrstuvwxyz234567"


def domain_features(domain: str) -> dict:
    """Caracteristiques caractere d'un nom de domaine (pour le classifieur A2)."""
    name = domain.lower()
    core = name.split(".")[0] if "." in name else name  # 1er label (sous-domaine)
    labels = name.split(".")
    letters = [c for c in name if c.isalpha()]
    vowels = sum(c in "aeiou" for c in name)
    digits = sum(c.isdigit() for c in name)
    # plus longue suite de consonnes
    run = max_run = 0
    for c in name:
        if c in _CONS:
            run += 1; max_run = max(max_run, run)
        else:
            run = 0
    return dict(
        length=len(name),
        entropy=round(shannon_entropy(core), 4),
        digit_ratio=round(digits / max(1, len(name)), 4),
        vowel_ratio=round(vowels / max(1, len(letters) or 1), 4),
        max_consonant_run=max_run,
        unique_char_ratio=round(len(set(name)) / max(1, len(name)), 4),
        num_labels=len(labels),
        longest_label_len=max(len(l) for l in labels),
    )


def _benign_domain(rng) -> str:
    k = rng.integers(1, 3)
    name = "".join(rng.choice(_WORDS, size=k))
    # confusion : 20% de domaines benins "techniques" (CDN/hash) longs et entropiques
    if rng.random() < 0.20:
        h = "".join(rng.choice(list(_HEX), size=rng.integers(8, 16)))
        name = f"{h}.{rng.choice(_WORDS)}"
    return name + str(rng.choice(_TLDS))


def _dga_domain(rng) -> str:
    # 15% de DGA "dictionnaire" (plus difficiles), sinon aleatoire consonnes+chiffres
    if rng.random() < 0.15:
        name = "".join(rng.choice(_WORDS, size=rng.integers(2, 4)))
        name += "".join(rng.choice(list("0123456789"), size=rng.integers(0, 3)))
    else:
        alphabet = list(_CONS + "0123456789")
        name = "".join(rng.choice(alphabet, size=rng.integers(11, 22)))
    return name + str(rng.choice(_TLDS))


def _tunnel_domain(rng) -> str:
    enc = _HEX if rng.random() < 0.5 else _B32
    label = "".join(rng.choice(list(enc), size=rng.integers(32, 60)))
    base = rng.choice(_WORDS)
    return f"{label}.{base}{rng.choice(_TLDS)}"


def generate_domains(n: int = 3000, seed: int = 1337) -> pd.DataFrame:
    """Genere des domaines etiquetes (benign / dga / dns_tunnel) + priorite.

    La priorite (0..4) n'est pas une simple fonction d'un seuil : elle depend de
    la classe ET de signaux secondaires avec du bruit, de sorte qu'une regle
    simple (seuil d'entropie/longueur) soit depassable par un modele appris (A4).
    """
    rng = np.random.default_rng(seed + 11)
    weights = {"benign": 0.6, "dga": 0.28, "dns_tunnel": 0.12}
    classes = rng.choice(list(weights), size=n, p=list(weights.values()))
    rows = []
    for cls in classes:
        if cls == "benign":
            dom = _benign_domain(rng)
        elif cls == "dga":
            dom = _dga_domain(rng)
        else:
            dom = _tunnel_domain(rng)
        feats = domain_features(dom)
        # priorite latente (bruitee) a partir de la classe + signaux
        base = {"benign": 0.3, "dga": 3.0, "dns_tunnel": 4.0}[cls]
        score = base
        if cls != "benign" and feats["digit_ratio"] > 0.25:
            score += 0.5
        if cls == "benign" and feats["entropy"] > 3.3:   # benins "techniques"
            score += 0.4                                  # un peu plus suspects
        if feats["length"] > 40:
            score += 0.3
        score += rng.normal(0, 0.5)
        priority = int(_clip(round(score), 0, 4))
        rows.append(dict(domain=dom, domain_class=cls, priority=priority, **feats))
    return pd.DataFrame(rows)


if __name__ == "__main__":
    f = generate_flows(2000)
    print(f["attack_type"].value_counts())
    print(f[["service", "iat_cv", "dns_entropy", "src_bytes"]].head())
    d = generate_domains(1000)
    print(d["domain_class"].value_counts())
    print(d[["domain", "domain_class", "entropy", "length", "priority"]].head(8).to_string())
