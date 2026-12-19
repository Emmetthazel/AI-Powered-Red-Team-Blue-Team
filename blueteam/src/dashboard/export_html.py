"""Version de secours du dashboard : une page HTML unique (sans Streamlit).

    PYTHONPATH=src python3 -m dashboard.export_html
puis ouvrir outputs/dashboard.html dans le navigateur.
"""
from __future__ import annotations

import html

import pandas as pd

from common.paths import OUTPUTS
from dashboard.loaders import charger, matrice, resume_flux, tableau_defense


def _table(df: pd.DataFrame | None, nom: str) -> str:
    if df is None:
        return f"<p class='warn'>Resultat manquant : {html.escape(nom)}</p>"
    return df.to_html(index=False, border=0, classes="t")


def _barres(serie: pd.Series) -> str:
    """Graphique en barres horizontales en HTML/CSS pur."""
    maxi = float(serie.max()) or 1.0
    lignes = "".join(
        f"<div class='r'><span class='l'>{html.escape(str(k))}</span>"
        f"<span class='b' style='width:{100 * float(v) / maxi:.0f}%'></span>"
        f"<span class='v'>{v}</span></div>" for k, v in serie.items())
    return f"<div class='g'>{lignes}</div>"


def run() -> None:
    d = charger()
    parts = ["<h1>Blue Team : detecter, repondre, resister</h1>",
             "<p class='c'>Laboratoire isole, donnees synthetiques, reponses simulees.</p>"]

    parts.append("<h2>1. Donnees et scenarios</h2>")
    if d["flows"] is not None:
        f = d["flows"]
        parts.append(f"<p><b>{len(f)}</b> flux, dont <b>{int(f['label'].sum())}</b> attaques "
                     f"({f['label'].mean():.1%}).</p>")
        parts.append(_barres(f["attack_type"].value_counts()))
        parts.append(_table(resume_flux(f), "moyennes"))
    else:
        parts.append(_table(None, "flows.csv"))

    parts.append("<h2>2. Predictions et alertes</h2>")
    if d["comparaison"] is not None:
        parts.append(_table(d["comparaison"], "model_comparison.csv"))
        parts.append(_barres(d["comparaison"].set_index("modele")["f1_unseen"]))
    else:
        parts.append(_table(None, "model_comparison.csv"))
    if d["supervise"]:
        parts.append("<h3>Matrice de confusion (Random Forest, flux jamais vus)</h3>")
        parts.append(matrice(d["supervise"]["RandomForest"]["unseen"]["confusion"])
                     .to_html(border=0, classes="t"))
    parts.append(_table(d["alertes"], "audit_log.jsonl"))

    parts.append("<h2>3. SOAR et audit</h2>")
    if d["audit"]:
        e = d["audit"][0]
        parts.append(f"<p>Exemple : <b>{html.escape(e['prediction'])}</b>, priorite "
                     f"<b>{e['priority']}/4</b>, playbook <code>{e['playbook']}</code>.</p>")
        parts.append(_table(pd.DataFrame(e["actions"]), "actions"))
    if d["rl"]:
        parts.append(f"<p>Agent de triage : recompense {d['rl']['recompense_apprise']} "
                     f"contre {d['rl']['recompense_reference']} pour 'toujours escalader'.</p>")

    parts.append("<h2>4. Avant / apres defense</h2>")
    if d["defense"]:
        t = tableau_defense(d["defense"])
        parts.append(_table(t, "defense"))
        parts.append(_barres(t.set_index("situation")["rappel"]))
    else:
        parts.append(_table(None, "defense_before_after.json"))

    css = ("body{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem}"
           ".t{border-collapse:collapse;margin:.6rem 0}.t td,.t th{padding:.3rem .7rem;"
           "border-bottom:1px solid #ddd;text-align:left}.c{color:#666}.warn{color:#b45309}"
           ".r{display:flex;align-items:center;gap:.6rem;margin:.2rem 0}.l{width:230px}"
           ".b{height:14px;background:#2563eb;border-radius:3px;display:inline-block}"
           ".v{color:#444;font-size:.85rem}")
    page = (f"<!doctype html><html lang='fr'><meta charset='utf-8'>"
            f"<title>Dashboard Blue Team</title><style>{css}</style><body>"
            + "\n".join(parts) + "</body></html>")
    (OUTPUTS / "dashboard.html").write_text(page, encoding="utf-8")
    print("[dashboard] page generee : outputs/dashboard.html (ouvre-la dans le navigateur)")


if __name__ == "__main__":
    run()
