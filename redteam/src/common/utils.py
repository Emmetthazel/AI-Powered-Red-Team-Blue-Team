"""Utilitaires communs au binome Red Team : chemins, graine, perimetre, I/O.

Aucune dependance lourde. Centralise la lecture du perimetre autorise afin
qu'aucun script offensif ne puisse viser une cible non documentee.
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import yaml

# ---------------------------------------------------------------------------
# Chemins du projet
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parents[2]          # .../redteam
CONFIG = ROOT / "config" / "lab_perimeter.yaml"
DATA = ROOT / "data"
TRACES = DATA / "traces"
OUTPUTS = ROOT / "outputs"
FIGURES = OUTPUTS / "figures"
REPORTS = ROOT / "reports"

for _d in (DATA, TRACES, OUTPUTS, FIGURES, REPORTS):
    _d.mkdir(parents=True, exist_ok=True)


def load_perimeter(path: Path = CONFIG) -> dict[str, Any]:
    """Charge le fichier de perimetre autorise."""
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def set_seed(seed: int | None = None) -> int:
    """Fixe la graine pour numpy et random (reproductibilite)."""
    if seed is None:
        seed = int(load_perimeter().get("random_seed", 1337))
    random.seed(seed)
    np.random.seed(seed)
    return seed


# ---------------------------------------------------------------------------
# Garde-fou de perimetre
# ---------------------------------------------------------------------------
class PerimeterError(RuntimeError):
    """Levee quand une action viserait une cible hors perimetre autorise."""


@dataclass
class Perimeter:
    targets: dict[str, dict]
    networks: list[str]

    @classmethod
    def load(cls) -> "Perimeter":
        cfg = load_perimeter()
        targets = {t["host"]: t for t in cfg.get("authorized_targets", [])}
        nets = cfg.get("authorized_networks", [])
        return cls(targets=targets, networks=nets)

    def is_authorized(self, host: str, scope: str | None = None) -> bool:
        """Vrai si `host` est explicitement autorise (et couvre `scope`)."""
        if host in self.targets:
            if scope is None:
                return True
            return scope in self.targets[host].get("scopes", [])
        # Autorise aussi un hote appartenant a une plage 'laboratoire' declaree.
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(n, strict=False) for n in self.networks)

    def require(self, host: str, scope: str | None = None) -> None:
        """Leve PerimeterError si l'hote n'est pas autorise."""
        if not self.is_authorized(host, scope):
            raise PerimeterError(
                f"Cible '{host}' (scope={scope}) HORS PERIMETRE autorise. "
                f"Action refusee. Cibles autorisees : {sorted(self.targets)} "
                f"+ reseaux {self.networks}."
            )


# ---------------------------------------------------------------------------
# I/O pratiques
# ---------------------------------------------------------------------------
def dump_pickle(obj: Any, path: Path) -> Path:
    """Ecrit un pickle de maniere durable (flush + fsync).

    Necessaire sur les systemes de fichiers a cache differe (ex. dossier
    partage VMware vmhgfs-fuse) ou une lecture immediate peut sinon tomber sur
    un fichier tronque.
    """
    import os
    import pickle
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        pickle.dump(obj, fh)
        fh.flush()
        os.fsync(fh.fileno())
    return path


def write_json(obj: Any, path: Path) -> Path:
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False, default=str)
        fh.flush()
        os.fsync(fh.fileno())
    return path


def read_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def banner(msg: str) -> None:
    line = "=" * max(60, len(msg) + 4)
    print(f"\n{line}\n  {msg}\n{line}")
