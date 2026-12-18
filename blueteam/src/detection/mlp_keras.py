"""Module C / 7.7 - MLP PRINCIPAL (TensorFlow / Keras).

A IMPLEMENTER. C'est votre MLP principal (Red a fait le mini-exemple du 2e
framework en PyTorch -> vous prenez Keras). Comparez-le aux modeles classiques.
"""
from __future__ import annotations

from common.paths import OUTPUTS, load_flows


def build_model(input_dim: int):
    """TODO : un MLP Keras simple, p. ex.
        Dense(64, relu) -> Dense(32, relu) -> Dense(1, sigmoid)
        loss='binary_crossentropy', optimizer='adam',
        metrics=[Precision, Recall].
    (installer : pip install tensorflow)
    """
    raise NotImplementedError("TODO 7.7 : definir le MLP Keras")


def run():
    """TODO :
      1. preparer les donnees (module data.prepare) ;
      2. entrainer le MLP (early stopping conseille) ;
      3. evaluer (F1, matrice de confusion) sur le test et sur le jeu NON VU ;
      4. comparer au LogReg/RF/IsolationForest -> tableau comparatif (livrable).
    """
    df = load_flows()
    print(f"[MLP Keras] donnees : {df.shape}")
    raise NotImplementedError("TODO 7.7 : entrainement + comparaison")


if __name__ == "__main__":
    run()
