"""7.7 - Mini-exemple de classification avec le SECOND framework (binome Red).

Le cahier des charges (7.7) demande que chaque equipe implemente un MLP
principal avec un framework (ici le binome Blue utilise TensorFlow/Keras pour
le MLP principal du module C) et DECOUVRE le second framework via un petit
exemple. Ce fichier est la contribution Red Team : un mini-MLP en PyTorch,
entraine sur un sous-ensemble du jeu de flux, pour comparer rapidement avec les
modeles classiques.

Objectif pedagogique (pas d'integration complete) : montrer la boucle
d'entrainement PyTorch (tenseurs, forward, loss, backward, step) sur des
donnees tabulaires de securite.

Robustesse d'execution : si PyTorch n'est pas installe, un repli NumPy
("from scratch", meme architecture et meme boucle de descente de gradient)
s'execute afin que l'experience reste reproductible. Sur une machine disposant
de torch, c'est le chemin PyTorch qui est utilise (voir requirements.txt).
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from common.utils import OUTPUTS, TRACES, banner, set_seed, write_json
from lab.synth import NUMERIC_FEATURES


def _load_xy(seed: int):
    df = pd.read_csv(TRACES / "flows.csv")
    X = df[NUMERIC_FEATURES].to_numpy(float)
    y = df["label"].to_numpy(int)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3,
                                          random_state=seed, stratify=y)
    sc = StandardScaler().fit(Xtr)
    return sc.transform(Xtr), sc.transform(Xte), ytr, yte


# ---------------------------------------------------------------------------
# Chemin PyTorch
# ---------------------------------------------------------------------------
def run_torch(seed: int) -> dict:
    import torch
    import torch.nn as nn
    torch.manual_seed(seed)
    Xtr, Xte, ytr, yte = _load_xy(seed)
    Xtr_t = torch.tensor(Xtr, dtype=torch.float32)
    ytr_t = torch.tensor(ytr, dtype=torch.float32).unsqueeze(1)
    Xte_t = torch.tensor(Xte, dtype=torch.float32)

    model = nn.Sequential(
        nn.Linear(Xtr.shape[1], 32), nn.ReLU(),
        nn.Linear(32, 16), nn.ReLU(),
        nn.Linear(16, 1),
    )
    opt = torch.optim.Adam(model.parameters(), lr=1e-2)
    loss_fn = nn.BCEWithLogitsLoss()
    losses = []
    for epoch in range(60):
        opt.zero_grad()
        out = model(Xtr_t)
        loss = loss_fn(out, ytr_t)
        loss.backward()
        opt.step()
        losses.append(float(loss))
    with torch.no_grad():
        prob = torch.sigmoid(model(Xte_t)).numpy().ravel()
    pred = (prob >= 0.5).astype(int)
    return dict(framework="pytorch", epochs=60,
                final_loss=round(losses[-1], 4),
                f1=round(float(f1_score(yte, pred, zero_division=0)), 4),
                accuracy=round(float((pred == yte).mean()), 4))


# ---------------------------------------------------------------------------
# Repli NumPy "from scratch" (meme architecture, meme boucle)
# ---------------------------------------------------------------------------
def run_numpy(seed: int) -> dict:
    rng = np.random.default_rng(seed)
    Xtr, Xte, ytr, yte = _load_xy(seed)
    ytr_c = ytr.reshape(-1, 1).astype(float)

    def init(a, b):
        return rng.normal(0, np.sqrt(2 / a), size=(a, b)), np.zeros((1, b))

    W1, b1 = init(Xtr.shape[1], 32)
    W2, b2 = init(32, 16)
    W3, b3 = init(16, 1)
    relu = lambda z: np.maximum(0, z)
    sig = lambda z: 1 / (1 + np.exp(-z))
    lr = 0.05
    losses = []
    for epoch in range(300):
        z1 = Xtr @ W1 + b1; a1 = relu(z1)
        z2 = a1 @ W2 + b2; a2 = relu(z2)
        z3 = a2 @ W3 + b3; p = sig(z3)
        p = np.clip(p, 1e-7, 1 - 1e-7)
        loss = -np.mean(ytr_c * np.log(p) + (1 - ytr_c) * np.log(1 - p))
        losses.append(float(loss))
        n = len(Xtr)
        dz3 = (p - ytr_c) / n
        dW3 = a2.T @ dz3; db3 = dz3.sum(0, keepdims=True)
        da2 = dz3 @ W3.T; dz2 = da2 * (z2 > 0)
        dW2 = a1.T @ dz2; db2 = dz2.sum(0, keepdims=True)
        da1 = dz2 @ W2.T; dz1 = da1 * (z1 > 0)
        dW1 = Xtr.T @ dz1; db1 = dz1.sum(0, keepdims=True)
        for Wg, g in [(W3, dW3), (W2, dW2), (W1, dW1)]:
            Wg -= lr * g
        b3 -= lr * db3; b2 -= lr * db2; b1 -= lr * db1

    a1 = relu(Xte @ W1 + b1); a2 = relu(a1 @ W2 + b2)
    pred = (sig(a2 @ W3 + b3).ravel() >= 0.5).astype(int)
    return dict(framework="numpy_fallback", epochs=300,
                final_loss=round(losses[-1], 4),
                f1=round(float(f1_score(yte, pred, zero_division=0)), 4),
                accuracy=round(float((pred == yte).mean()), 4))


def run() -> dict:
    seed = set_seed()
    banner("7.7 - Mini-exemple second framework (PyTorch) - Red Team")
    try:
        import torch  # noqa: F401
        res = run_torch(seed)
    except Exception as exc:  # torch absent -> repli reproductible
        print(f"  [info] PyTorch indisponible ({type(exc).__name__}) -> repli NumPy.")
        res = run_numpy(seed)
    write_json(res, OUTPUTS / "mini_framework.json")
    print(f"  framework={res['framework']}  F1={res['f1']:.3f}  "
          f"acc={res['accuracy']:.3f}  (loss finale {res['final_loss']})")
    print(f"[ok] -> {OUTPUTS / 'mini_framework.json'}")
    return res


if __name__ == "__main__":
    run()
