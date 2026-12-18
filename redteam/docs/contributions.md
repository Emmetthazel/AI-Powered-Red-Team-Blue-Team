# Fiche de contributions — Binome Red Team (R5)

**Projet :** AI-Powered Red Team & Blue Team — EMSI 5e annee CIR
**Binome Red Team :** Abdelkhalek AIT-IDIR & Zineb BOULAHBACH

Le travail est reparti entre les deux membres tout en gardant une
**comprehension croisee** (R4) : chacun sait expliquer la partie de l'autre.

## Repartition par exigence

| ID | Exigence | Responsable principal | Appui | Artefact |
| --- | --- | --- | --- | --- |
| A1 | Choix des 2 scenarios comportementaux + perimetre | Abdelkhalek | Zineb | `config/lab_perimeter.yaml`, `scenarios/` |
| — | Mise en place labo + collecte traces (C2, DNS) | Abdelkhalek | Zineb | `src/lab/generate_traces.py` |
| A2 | Assistant IA : detection domaines DGA / tunnel | Zineb | Abdelkhalek | `src/assistant/ai_assistant.py` |
| A4 | Comparaison IA vs regle (seuil entropie) vs manuel | Zineb | Abdelkhalek | `src/assistant/baseline_rule.py`, `reports/RESULTS.md` |
| A3 | Fiches scenario (Annexe B) | Abdelkhalek | Zineb | `scenarios/scenario_0*.md` |
| E1 | Menace d'evasion + entrainement detecteurs | Abdelkhalek | Zineb | `src/robustness/train_detector.py` |
| E2 | Attaque d'evasion comportementale (jitter/padding/entropie) | Zineb | Abdelkhalek | `src/robustness/adversarial.py` |
| E3 | Contraintes metier / validite | Zineb | Abdelkhalek | `src/robustness/constraints.py` |
| E4 | Mesure avant/apres | Abdelkhalek | Zineb | `src/robustness/evaluate.py` |
| 7.7 | Mini-exemple PyTorch (2e framework) | Abdelkhalek | Zineb | `src/frameworks/mini_example_pytorch.py` |
| — | Rapport de robustesse | Zineb | Abdelkhalek | `reports/robustness_report.md` |

## Boucle d'amelioration documentee (R3)
1. **Red attaque** : evasion comportementale contrainte contre le detecteur MLP
   (jitter de balise, padding, reduction d'entropie DNS) — E2 ; degradation
   mesuree du rappel et hausse des faux negatifs (E4).
2. **Blue mesure et corrige** : defense (E5/E6) a partir des exemples fournis
   (`outputs/adversarial.pkl`) — entrainement adversarial / validation d'entree.
3. **Red reessaie** : relance de l'attaque sur le detecteur durci et nouvelle
   comparaison avant/apres (a mener conjointement, semaine 6).

## Handoff vers le binome Blue (R1, R2)
- Traces et datasets remis : `data/traces/` (+ `handoff_manifest.json`).
- Le binome Blue evalue ses detecteurs sur des scenarios Red **non utilises**
  pour l'entrainement (R2) — les splits sont fixes par graine pour eviter les
  fuites (B5).
