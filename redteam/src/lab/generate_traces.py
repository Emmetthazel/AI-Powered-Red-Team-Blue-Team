"""Mise en place du laboratoire et collecte des traces (activite propre Red).

Deux scenarios offensifs *comportementaux* (A1), plus interessants pour la
detection IA que des attaques a signature :

  S1 = BALISAGE C2 (beaconing) : un implant rappelle son serveur a intervalles
       reguliers avec du jitter. Trace -> S1_c2_beacon.jsonl
  S2 = TUNNELING DNS / DGA     : requetes DNS encodant un canal cache + domaines
       generes algorithmiquement. Trace -> S2_dns_tunnel.jsonl

Produits pour le binome Blue (handoff R1) :
  - data/traces/flows.csv       : flux etiquetes (dataset de detection)
  - data/traces/domains.csv     : domaines etiquetes (entree assistant A2)
  - data/traces/domains_lab.csv : domaines reellement observes dans S2
  - data/traces/handoff_manifest.json

Modes (config/lab_perimeter.yaml) :
  * replay (defaut) : traces synthetiques reproductibles, aucune action reseau.
    Les scenarios comportementaux sont, par nature, MODELISES (aucun paquet
    envoye, aucune exfiltration reelle).
  * live            : enrichit le contexte par une reconnaissance nmap -sV
    limitee a une cible AUTORISEE (garde-fou Perimeter.require), puis rejoue
    les scenarios comportementaux.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET

import numpy as np
import pandas as pd

from common.utils import (TRACES, Perimeter, PerimeterError, banner, load_perimeter,
                          set_seed, write_json)
from lab.synth import (domain_features, generate_domains, generate_flows,
                       _benign_domain, _dga_domain, _tunnel_domain)

T0 = dt.datetime(2026, 11, 20, 9, 0, 0)


def _ts(offset_s: float) -> str:
    return (T0 + dt.timedelta(seconds=float(offset_s))).isoformat()


# ---------------------------------------------------------------------------
# S1 - Balisage C2 (beaconing periodique avec jitter)
# ---------------------------------------------------------------------------
def scenario_c2_beacon(c2_host: str, seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    events: list[dict] = []
    interval = float(rng.choice([30, 60, 120]))      # periode nominale (s)
    jitter = 0.08                                    # +/- 8% (balise discrete)
    n = int(rng.integers(80, 160))
    t = 0.0
    for i in range(n):
        step = interval * (1 + rng.uniform(-jitter, jitter))
        t += step
        events.append(dict(
            ts=_ts(t), scenario="S1", phase="beacon", src="10.8.0.2", dst=c2_host,
            event="c2_callback", proto="tcp", service="https", dst_port=443,
            interval_s=round(step, 2),
            src_bytes=int(max(60, rng.normal(900, 150))),
            dst_bytes=int(max(60, rng.normal(1200, 200))),
        ))
    intervals = [e["interval_s"] for e in events]
    cv = float(np.std(intervals) / (np.mean(intervals) + 1e-9))
    events.insert(0, dict(ts=_ts(0), scenario="S1", phase="summary",
                          event="beacon_profile", nominal_interval_s=interval,
                          n_callbacks=n, observed_iat_cv=round(cv, 4),
                          note="iat_cv faible => periodicite = signal fort pour l'IA"))
    return events


# ---------------------------------------------------------------------------
# S2 - Tunneling DNS + domaines DGA
# ---------------------------------------------------------------------------
def scenario_dns_tunnel(tunnel_base: str, seed: int) -> tuple[list[dict], pd.DataFrame]:
    rng = np.random.default_rng(seed + 1)
    events, observed = [], []
    t = 0.0
    # Melange realiste de requetes : benignes, DGA (malware), tunnel (exfil simulee)
    plan = (["benign"] * 180) + (["dga"] * 60) + ["tunnel"] * 80
    rng.shuffle(plan)
    for kind in plan:
        t += float(rng.exponential(0.2))
        if kind == "benign":
            dom = _benign_domain(rng); qtype = rng.choice(["A", "AAAA"])
        elif kind == "dga":
            dom = _dga_domain(rng); qtype = "A"
        else:
            dom = _tunnel_domain(rng); qtype = "TXT"   # TXT = typique du tunneling
        feats = domain_features(dom)
        events.append(dict(ts=_ts(t), scenario="S2", phase="dns_query", src="10.8.0.2",
                           dst="10.8.0.1", event="dns_query", proto="udp", dst_port=53,
                           qname=dom, qtype=qtype, kind=kind,
                           qlen=feats["length"], entropy=feats["entropy"]))
        observed.append(dict(domain=dom, observed_kind=kind, source="lab", **feats))
    return events, pd.DataFrame(observed)


# ---------------------------------------------------------------------------
# Mode LIVE (optionnel) : reconnaissance nmap limitee au perimetre autorise
# ---------------------------------------------------------------------------
def nmap_recon(target: str, perim: Perimeter, seed: int) -> list[dict] | None:
    perim.require(target, scope="recon")
    if shutil.which("nmap") is None:
        print("[live] nmap introuvable -> contexte recon ignore.")
        return None
    xml_out = TRACES / f"nmap_{target.replace('.', '_')}.xml"
    cmd = ["nmap", "-sV", "-T3", "--top-ports", "100", "-oX", str(xml_out), target]
    print(f"[live] {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True, timeout=600,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"[live] nmap a echoue ({exc}) -> contexte recon ignore.")
        return None
    events, t = [], 0.0
    for host in ET.parse(xml_out).getroot().findall("host"):
        for port in host.findall("./ports/port"):
            st = port.find("state"); svc = port.find("service")
            t += 0.5
            events.append(dict(ts=_ts(t), scenario="S0", phase="recon_context",
                               dst=target, event="port_probe",
                               dst_port=int(port.get("portid")), proto=port.get("protocol"),
                               state=st.get("state") if st is not None else "unknown",
                               service=svc.get("name") if svc is not None else "unknown"))
    return events


def _dump(events: list[dict], name: str):
    path = TRACES / name
    with open(path, "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    return path


def main() -> None:
    cfg = load_perimeter()
    ap = argparse.ArgumentParser(description="Collecte de traces du laboratoire (Red Team).")
    ap.add_argument("--mode", choices=["replay", "live"],
                    default=cfg["execution"]["default_mode"])
    ap.add_argument("--target", default=cfg["authorized_targets"][0]["host"])
    ap.add_argument("--seed", type=int, default=cfg["random_seed"])
    args = ap.parse_args()
    seed = set_seed(args.seed)
    perim = Perimeter.load()

    banner(f"Collecte de traces | mode={args.mode} | cible={args.target}")
    try:
        perim.require(args.target, scope="recon")
    except PerimeterError as exc:
        raise SystemExit(f"[ABANDON] {exc}")

    # Contexte recon optionnel (live)
    if args.mode == "live":
        ctx = nmap_recon(args.target, perim, seed)
        if ctx:
            _dump(ctx, "S0_recon_context.jsonl")
            print(f"[ok] contexte recon : {len(ctx)} evenements")

    # S1 - balisage C2
    s1 = scenario_c2_beacon(args.target, seed)
    p1 = _dump(s1, "S1_c2_beacon.jsonl")
    # S2 - tunneling DNS / DGA
    s2, observed = scenario_dns_tunnel(args.target, seed)
    p2 = _dump(s2, "S2_dns_tunnel.jsonl")
    observed.to_csv(TRACES / "domains_lab.csv", index=False)

    # Datasets
    flows = generate_flows(seed=seed)
    flows.to_csv(TRACES / "flows.csv", index=False)
    domains = generate_domains(seed=seed)
    domains.to_csv(TRACES / "domains.csv", index=False)

    manifest = dict(
        generated_at=dt.datetime.now().isoformat(timespec="seconds"),
        mode=args.mode, target=args.target, seed=seed,
        scenarios=[
            dict(id="S1", name="Balisage C2 (beaconing periodique + jitter)",
                 trace=p1.name, n_events=len(s1),
                 observed_iat_cv=s1[0].get("observed_iat_cv")),
            dict(id="S2", name="Tunneling DNS + domaines DGA",
                 trace=p2.name, n_events=len(s2),
                 n_queries=int(len(observed))),
        ],
        datasets=dict(
            flows=dict(file="flows.csv", rows=int(len(flows)),
                       positives=int(flows["label"].sum()),
                       classes=flows["attack_type"].value_counts().to_dict()),
            domains=dict(file="domains.csv", rows=int(len(domains)),
                         classes=domains["domain_class"].value_counts().to_dict()),
        ),
        note="Motifs de trafic 100% synthetiques/modelises. Aucun paquet envoye, "
             "aucune exfiltration reelle, aucun secret.",
    )
    write_json(manifest, TRACES / "handoff_manifest.json")

    print(f"[ok] S1 balisage C2 : {len(s1)} evenements "
          f"(iat_cv={s1[0].get('observed_iat_cv')}) -> {p1}")
    print(f"[ok] S2 tunneling DNS : {len(s2)} evenements, "
          f"{len(observed)} domaines -> {p2}")
    print(f"[ok] flows.csv : {len(flows)} lignes ({int(flows['label'].sum())} attaques)")
    print(f"[ok] domains.csv : {len(domains)} domaines")
    print(f"[ok] manifeste -> {TRACES / 'handoff_manifest.json'}")


if __name__ == "__main__":
    main()
