"""Generation automatique des rapports a partir des metriques reelles.

Lit les fichiers outputs/*.json produits par le pipeline et ecrit :
  - reports/RESULTS.md            : tableaux de metriques consolides
  - reports/robustness_report.md  : rapport de robustesse (cote attaque, E1-E4)

Les chiffres ne sont JAMAIS saisis a la main : ils proviennent des executions,
ce qui garantit que le rapport reste coherent avec le code.
"""
from __future__ import annotations

from datetime import date

from common.utils import OUTPUTS, REPORTS, read_json


def _load(name):
    p = OUTPUTS / name
    return read_json(p) if p.exists() else None


def _md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def build_results() -> str:
    a = _load("moduleA_assistant.json")
    e1 = _load("moduleE1_detectors.json")
    e2 = _load("moduleE2_adversarial.json")
    e4 = _load("moduleE4_before_after.json")
    mf = _load("mini_framework.json")
    L = [f"# Resultats - Binome Red Team\n",
         f"_Genere automatiquement le {date.today().isoformat()} a partir des "
         f"executions (outputs/*.json)._\n"]

    if a:
        L.append("## Module A - Assistant IA : detection de domaines DGA / tunnel (A2 / A4)\n")
        if a.get("models"):
            L.append("Classification multi-classes (benign / dga / dns_tunnel) :\n")
            rows = [[v["name"], v["accuracy"], v["macro_f1"]]
                    for v in a["models"].values()]
            L.append(_md_table(["Modele", "Accuracy", "Macro-F1"], rows))
            L.append("")
        L.append("**A4 — detection binaire (benign vs malicious) :**\n")
        rows = [[k, v["accuracy"], v["macro_f1"]] for k, v in a["comparison_A4"].items()]
        L.append(_md_table(["Methode", "Accuracy", "Macro-F1"], rows))
        L.append(f"\n> L'assistant IA depasse la regle simple (seuil "
                 f"entropie/longueur) et la selection manuelle : il generalise aux "
                 f"domaines jamais vus (DGA/tunnel) et evite les faux positifs sur "
                 f"les domaines benins 'techniques' (CDN/hash) a forte entropie.\n")
        if a.get("action_plan"):
            L.append("**Domaines prioritaires observes au labo (top 15) :**\n")
            rows = [[p["domain"], p["ai_class"], p["confidence"], p["ai_priority"]]
                    for p in a["action_plan"]]
            L.append(_md_table(["Domaine", "Classe IA", "Confiance", "Priorite"], rows))
            L.append("")

    if e1:
        L.append("## Module E1 - Detecteurs (jeu propre)\n")
        rows = [[k, v["precision"], v["recall"], v["f1"], v["accuracy"]]
                for k, v in e1["clean_metrics"].items()]
        L.append(_md_table(["Modele", "Precision", "Rappel", "F1", "Accuracy"], rows))
        L.append(f"\n_{e1['n_train']} ex. entrainement / {e1['n_test']} test._\n")

    if e2:
        L.append("## Module E2/E3 - Attaque adversariale contrainte\n")
        rows = [
            ["Detecteur cible", e2["target"]],
            ["Echantillons attaques", e2["n_attacked"]],
            ["Evasions reussies", f"{e2['n_evaded']} ({e2['evasion_rate']*100:.1f}%)"],
            ["Exemples valides (E3)", f"{e2['pct_valid']*100:.1f}%"],
            ["Perturbation L-inf relative moyenne", e2["mean_linf_rel"]],
            ["Budget relatif par variable", e2["rel_budget"]],
            ["Iterations moyennes", e2["mean_iters"]],
        ]
        L.append(_md_table(["Indicateur", "Valeur"], rows))
        L.append("")

    if e4:
        L.append("## Module E4 - Avant / Apres (detecteur " + e4["target"] + ")\n")
        b, af = e4["before_full"], e4["after_full"]
        rows = [
            ["Rappel (attaque)", b["recall_attack"], af["recall_attack"],
             e4["delta_full"]["recall_attack"]],
            ["Precision (attaque)", b["precision_attack"], af["precision_attack"],
             e4["delta_full"]["precision_attack"]],
            ["F1", b["f1"], af["f1"], e4["delta_full"]["f1"]],
            ["Taux de faux negatifs", b["fn_rate"], af["fn_rate"],
             e4["delta_full"]["fn_rate"]],
            ["Accuracy", b["accuracy"], af["accuracy"], e4["delta_full"]["accuracy"]],
        ]
        L.append(_md_table(["Metrique", "Avant", "Apres", "Delta"], rows))
        L.append("\n![avant/apres](../outputs/figures/moduleE4_before_after.png)\n")

    if mf:
        L.append("## 7.7 - Mini-exemple second framework\n")
        L.append(_md_table(["Framework", "F1", "Accuracy", "Loss finale"],
                           [[mf["framework"], mf["f1"], mf["accuracy"], mf["final_loss"]]]))
        L.append("")
    return "\n".join(L)


def build_robustness_report() -> str:
    e1 = _load("moduleE1_detectors.json")
    e2 = _load("moduleE2_adversarial.json")
    e4 = _load("moduleE4_before_after.json")
    if not (e1 and e2 and e4):
        return "# Rapport de robustesse\n\n_(Executer le pipeline d'abord.)_\n"

    tgt = e2["target"]
    b, af = e4["before_full"], e4["after_full"]
    ba, aa = e4["before_on_attacked"], e4["after_on_attacked"]
    clean = e1["clean_metrics"][tgt]

    return f"""# Rapport de robustesse adversariale - Binome Red Team

**Projet :** AI-Powered Red Team & Blue Team - EMSI 5e annee CIR
**Binome Red Team :** Abdelkhalek AIT-IDIR & Zineb BOULAHBACH
**Perimetre :** modules E1 a E4 (menace, perturbations, mesure). La defense
(E5/E6) et l'evaluation finale conjointe relevent du binome Blue.
**Genere le :** {date.today().isoformat()} (chiffres issus des executions).

---

## 1. Menace adversariale (E1)

**Scenario d'attaque : evasion comportementale (test-time evasion).** Un
attaquant dont le trafic malveillant (balise C2, tunnel DNS, exfiltration lente)
est detecte cherche a le faire passer pour du trafic **normal**, afin de
maximiser les **faux negatifs**. Il applique des techniques d'evasion reelles :
ajout de **jitter** pour casser la regularite d'une balise, **padding** des
tailles, et **reduction d'entropie** des noms DNS (bourrage par mots courants).

- **Modele cible :** detecteur `{tgt}` (reseau de neurones, module E1), qui
  atteint sur le jeu propre P={clean['precision']}, R={clean['recall']},
  F1={clean['f1']}.
- **Connaissances de l'attaquant :** boite noire. Seule la sortie de
  probabilite du detecteur est observee (aucun acces aux poids ni aux
  gradients). Hypothese realiste pour un attaquant qui sonde un service de
  detection.
- **Capacite de l'attaquant :** il ne modifie que des caracteristiques qu'il
  controle (regularite `iat_cv`, cadence, volumes, longueur/entropie des noms
  DNS), dans des limites plausibles. Il ne peut pas changer la nature du service
  ni le port vise.

## 2. Perturbations valides et contraintes metier (E2/E3)

L'attaque est une **recherche gloutonne sans gradient (zeroth-order)** adaptee
aux modeles non differentiables : a chaque iteration on echantillonne des
perturbations des variables mutables, on les **projette dans le domaine
admissible**, et on retient celle qui reduit le plus la probabilite predite
d'attaque, jusqu'a basculement (proba < 0.5).

**Contraintes imposees (E3) — garantes de la validite :**

- **Variables immuables :** `{', '.join(e2['immutable_features'])}` (changer le
  service/port reviendrait a mener une autre attaque).
- **Variables mutables :** {', '.join(e2['mutable_features'])}.
- **Domaines respectes :** taux dans [0,1], compteurs entiers bornes, octets et
  paquets positifs, etc.
- **Budget de plausibilite :** |delta| <= {e2['rel_budget']} x |valeur initiale|
  par variable (norme L-inf relative).

**Verification :** {e2['pct_valid']*100:.0f}% des exemples adversariaux generes
respectent l'integralite des contraintes (perturbation L-inf relative moyenne =
{e2['mean_linf_rel']}, soit a la limite du budget).

## 3. Resultats avant / apres (E4)

Sur **l'ensemble du jeu de test** :

| Metrique | Avant (clean) | Apres (adversarial) | Delta |
| --- | --- | --- | --- |
| Rappel (attaque) | {b['recall_attack']} | {af['recall_attack']} | {e4['delta_full']['recall_attack']} |
| Precision (attaque) | {b['precision_attack']} | {af['precision_attack']} | {e4['delta_full']['precision_attack']} |
| F1 | {b['f1']} | {af['f1']} | {e4['delta_full']['f1']} |
| Taux de faux negatifs | {b['fn_rate']} | {af['fn_rate']} | {e4['delta_full']['fn_rate']} |
| Accuracy | {b['accuracy']} | {af['accuracy']} | {e4['delta_full']['accuracy']} |

Sur **les seuls flux attaques** (ceux que l'attaquant a tente d'evader), le
rappel du detecteur chute de {ba['recall_attack']} a {aa['recall_attack']} :
l'attaque reussit a evader **{e2['n_evaded']} / {e2['n_attacked']}**
echantillons ({e2['evasion_rate']*100:.1f}%) tout en restant valide.

![Avant/Apres](../outputs/figures/moduleE4_before_after.png)

## 4. Lecture et limites

- Le taux de faux negatifs passe de {b['fn_rate']} a {af['fn_rate']} : meme une
  perturbation **bornee et plausible** suffit a degrader sensiblement un
  detecteur performant. C'est le risque principal a traiter cote defense.
- L'attaque est volontairement **conservatrice** (boite noire, budget strict).
  Un budget plus large ou une attaque a gradient (modeles differentiables)
  augmenterait l'evasion : borne **basse** de la menace.
- Les modeles d'**ensemble d'arbres** (RandomForest) se sont montres plus
  resistants a cette perturbation continue : piste a confirmer (transferabilite).
- Donnees synthetiques/rejouees : les ordres de grandeur sont realistes mais la
  reproduction sur UNSW-NB15 / CIC-IDS2017 est recommandee pour generaliser.

## 5. Passage de relais au binome Blue (E5/E6)

Pistes de defense a evaluer ensemble :

1. **Validation / contraintes d'entree** : rejeter les flux incoherents.
2. **Entrainement adversarial** : reinjecter ces exemples (fournis dans
   `outputs/adversarial.pkl`) dans l'entrainement du detecteur.
3. **Detection de derive** et sur-echantillonnage des cas "low & slow".
4. Mesure avant/apres defense a refaire sur **ce meme** jeu adversarial.

_Artefacts fournis :_ `outputs/adversarial.pkl` (exemples), `outputs/detectors.pkl`
(modeles cibles), `outputs/moduleE*.json` (metriques).
"""


def run() -> None:
    (REPORTS / "RESULTS.md").write_text(build_results(), encoding="utf-8")
    (REPORTS / "robustness_report.md").write_text(build_robustness_report(),
                                                  encoding="utf-8")
    print(f"[ok] rapports generes -> {REPORTS / 'RESULTS.md'} ; "
          f"{REPORTS / 'robustness_report.md'}")


if __name__ == "__main__":
    run()
