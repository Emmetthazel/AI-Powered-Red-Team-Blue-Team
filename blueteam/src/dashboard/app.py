"""Dashboard Streamlit : flux -> prediction -> alerte priorisee -> playbook SOAR
-> journal d'audit, + comparaison avant / apres defense.

Lancement (depuis le dossier blueteam) :
    python3 -m streamlit run src/dashboard/app.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # rend `src/` importable

import pandas as pd
import streamlit as st

from dashboard.loaders import charger, matrice, resume_flux, tableau_defense


def a_generer(nom: str, commande: str) -> None:
    st.warning(f"Resultat manquant : {nom}. Lance d'abord : `{commande}`")


def onglet_donnees(d: dict) -> None:
    st.subheader("Les donnees et les 2 scenarios du binome Red")
    if d["flows"] is None:
        return a_generer("flows.csv", "cd redteam && PYTHONPATH=src python3 run_all.py")
    flows = d["flows"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Flux au total", f"{len(flows):,}".replace(",", " "))
    c2.metric("Attaques", int(flows["label"].sum()))
    c3.metric("Part d'attaques", f"{flows['label'].mean():.1%}")

    st.markdown("**Repartition par type de trafic**")
    st.bar_chart(flows["attack_type"].value_counts())

    st.markdown("**Scenarios offensifs (laboratoire isole, donnees synthetiques)**")
    if d["manifest"]:
        st.dataframe(pd.DataFrame(d["manifest"]["scenarios"]).fillna("-").astype(str), hide_index=True)
    st.caption("S1 = balise C2 (trafic tres regulier). S2 = tunnel DNS / DGA "
               "(noms de domaine longs et aleatoires). L'exfiltration lente est un "
               "troisieme motif present dans les flux.")

    st.markdown("**Ce qui distingue les attaques (moyennes par type)** : `iat_cv` faible "
                "= trafic regulier (C2), `dns_entropy` elevee = noms aleatoires (tunnel DNS), "
                "`src_bytes` eleve = beaucoup de donnees envoyees (exfiltration).")
    st.dataframe(resume_flux(flows), hide_index=True)

    if d["dictionnaire"] is not None:
        with st.expander("Dictionnaire des variables (B2)"):
            st.dataframe(d["dictionnaire"], hide_index=True)
    if d["split"]:
        with st.expander("Decoupage train / validation / test (B4)"):
            st.dataframe(pd.DataFrame(d["split"]).T.rename(
                columns={"lignes": "lignes", "part_attaques": "part d'attaques"}))


def onglet_predictions(d: dict) -> None:
    st.subheader("Predictions du detecteur et alertes priorisees")
    if d["comparaison"] is None:
        return a_generer("model_comparison.csv", "voir l'etape 2c (Colab)")
    st.markdown("**Comparaison des 4 modeles sur des flux jamais vus (F1)**")
    st.dataframe(d["comparaison"], hide_index=True)
    st.bar_chart(d["comparaison"].set_index("modele")["f1_unseen"])

    if d["supervise"]:
        modele = st.selectbox("Matrice de confusion du modele :",
                              ["RandomForest", "LogisticRegression"])
        st.dataframe(matrice(d["supervise"][modele]["unseen"]["confusion"]))
        st.caption("Les 'attaques ratees' (faux negatifs) sont plus graves que les "
                   "fausses alertes : une attaque non vue reste active.")

    st.markdown("**Alertes produites par le detecteur (module D, entree)**")
    if d["alertes"] is None:
        return a_generer("audit_log.jsonl", "PYTHONPATH=src python3 -m soar.orchestrator")
    st.dataframe(d["alertes"], hide_index=True)


def onglet_soar(d: dict) -> None:
    st.subheader("Playbooks SOAR (actions SIMULEES) et journal d'audit")
    if d["audit"] is None:
        return a_generer("audit_log.jsonl", "PYTHONPATH=src python3 -m soar.orchestrator")
    ids = [e["alert_id"] for e in d["audit"]]
    choix = st.selectbox("Choisir une alerte :", ids)
    e = next(x for x in d["audit"] if x["alert_id"] == choix)
    st.markdown(f"**{e['prediction']}** | priorite **{e['priority']}/4** | "
                f"playbook `{e['playbook']}`")
    st.caption(f"Justification : {e['justification']}")
    st.dataframe(pd.DataFrame(e["actions"])[["action", "details", "simule"]],
                 hide_index=True)
    st.info("Decision humaine : simulee. Aucune action reelle n'est executee.")

    with st.expander("Journal d'audit complet (D5)"):
        st.dataframe(pd.DataFrame([{
            "heure (UTC)": x["ts"], "alerte": x["alert_id"], "priorite": x["priority"],
            "playbook": x["playbook"], "decision humaine": x["human_decision"],
            "resultat": x["result"]} for x in d["audit"]]), hide_index=True)

    if d["rl"]:
        st.markdown("**Agent de triage (apprentissage par renforcement)**")
        c1, c2 = st.columns(2)
        c1.metric("Recompense moyenne : agent", d["rl"]["recompense_apprise"])
        c2.metric("Reference : toujours escalader", d["rl"]["recompense_reference"])
        with st.expander("Politique apprise"):
            st.dataframe(pd.DataFrame(d["rl"]["politique_apprise"].items(),
                                      columns=["situation", "action choisie"]),
                         hide_index=True)


def onglet_defense(d: dict) -> None:
    st.subheader("Avant / apres la defense adversariale")
    if d["defense"] is None:
        return a_generer("defense_before_after.json",
                         "PYTHONPATH=src python3 -m defense.adversarial_defense")
    df = tableau_defense(d["defense"])
    c1, c2, c3 = st.columns(3)
    c1.metric("Rappel apres l'attaque", df.loc[1, "rappel"])
    c2.metric("Rappel avec la defense", df.loc[2, "rappel"],
              delta=round(df.loc[2, "rappel"] - df.loc[1, "rappel"], 4))
    c3.metric("Faux negatifs restants", df.loc[2, "faux negatifs"])
    # Numeros dans les noms : Streamlit trie les barres par ordre alphabetique
    court = ["1. Base, propres", "2. Base, attaque", "3. Durci, attaque", "4. Durci, propres"]
    st.caption("Rappel (part des attaques detectees) dans chaque situation")
    st.bar_chart(pd.Series(df["rappel"].values, index=court, name="rappel"))
    st.dataframe(df, hide_index=True)
    if d["rapport_defense"]:
        with st.expander("Rapport de defense complet"):
            st.markdown(d["rapport_defense"])


def main() -> None:
    st.set_page_config(page_title="Blue Team - IA et cybersecurite", layout="wide")
    st.title("Blue Team : detecter, repondre, resister")
    st.caption("Laboratoire isole, donnees synthetiques, toutes les reponses sont simulees.")
    d = charger()
    t1, t2, t3, t4 = st.tabs(["1. Donnees et scenarios", "2. Predictions et alertes",
                              "3. SOAR et audit", "4. Avant / apres defense"])
    with t1:
        onglet_donnees(d)
    with t2:
        onglet_predictions(d)
    with t3:
        onglet_soar(d)
    with t4:
        onglet_defense(d)


main()
