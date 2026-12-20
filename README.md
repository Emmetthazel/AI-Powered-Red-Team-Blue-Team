# AI-Powered Red Team & Blue Team

Projet de fin de module **IA pour la cybersecurite** — EMSI, 5e annee CIR.

**Depot :** https://github.com/Emmetthazel/AI-Powered-Red-Team-Blue-Team

Chaine complete, dans un laboratoire isole et autorise : **tester → detecter →
repondre → resister**. L'IA est utilisee des deux cotes — pour preparer et
analyser les tests offensifs (Red), et pour detecter, prioriser et repondre (Blue).

> ⚠️ **Perimetre & ethique.** Tous les essais sont limites a un laboratoire isole
> et a des cibles autorisees. Le mode par defaut rejoue des donnees synthetiques
> (aucun paquet reel, aucune exfiltration, aucun secret dans le depot).

## Structure du depot

| Dossier                           | Partie        | Contenu                                                                                                                                                                         | Etat      |
| --------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| [`redteam/`](redteam/README.md)   | **Red Team**  | Attaques comportementales (balisage C2, tunneling DNS/DGA, exfil lente), assistant IA de detection de domaines, attaque adversariale & robustesse (E1–E4), mini-exemple PyTorch | ✅ Complet |
| [`blueteam/`](blueteam/README.md) | **Blue Team** | Preparation des donnees (B), detection IA (C), SOAR (D), mini-RL (7.6), defense adversariale (E5/E6), dashboard                                                                 | ✅ Complet |

Chaque partie a son propre `README.md`, ses dependances et son `run_all.py`.

## Equipe

- **Binome Red Team :** Abdelkhalek AIT-IDIR & Zineb BOULAHBACH
- **Binome Blue Team :** Asmae KADDAR & Malak BELBACHIR

## Demarrage rapide

```bash
git clone https://github.com/Emmetthazel/AI-Powered-Red-Team-Blue-Team.git
cd AI-Powered-Red-Team-Blue-Team

# --- Partie Red (deja fonctionnelle) ---
cd redteam
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python run_all.py        # genere traces, modeles, exemples adv., rapports
cd ..

# --- Partie Blue (a implementer) ---
cd blueteam
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python run_all.py        # affiche l'avancement [OK]/[A FAIRE]
```

> Le binome Blue s'appuie sur les livrables Red (flux, domaines, exemples
> adversariaux) : lancer `redteam/run_all.py` **avant** de demarrer Blue. L'acces
> a ces livrables est deja cable dans `blueteam/src/common/paths.py`.

## Architecture fonctionnelle

```
 Red : scenarios offensifs comportementaux  ─┐
       (balise C2, tunnel DNS/DGA, exfil)    │  traces + datasets (handoff R1)
                                             ▼
 Blue: preparation -> detection IA -> alertes priorisees -> playbooks SOAR
                                             │
 Robustesse : Red attaque (evasion) -> Blue defend -> re-mesure avant/apres (R3)
```

## Documents cles

- Cahier des charges : `Projet-AI.pdf`
- Rapport de robustesse (Red) : [`redteam/reports/robustness_report.md`](redteam/reports/robustness_report.md)
- Resultats (Red) : [`redteam/reports/RESULTS.md`](redteam/reports/RESULTS.md)
- Journal d'experiences (Red) : [`redteam/reports/experiment_journal.md`](redteam/reports/experiment_journal.md)
- Fiche de contributions : [`redteam/docs/contributions.md`](redteam/docs/contributions.md)
