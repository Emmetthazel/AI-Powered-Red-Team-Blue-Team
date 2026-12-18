# Binome Red Team — AI-Powered Red Team & Blue Team

Partie **Red Team** du projet de fin de module *IA pour la cybersecurite*
(EMSI, 5e annee CIR).

**Binome Red Team :** Abdelkhalek AIT-IDIR & Zineb BOULAHBACH
**Modules couverts :** A (Red Team assistee par IA, A1–A4), E1–E4 (attaque
adversariale), mise en place du laboratoire + collecte de traces, et le
mini-exemple du second framework (7.7).

> ⚠️ **Perimetre & ethique.** Tous les essais sont limites au laboratoire isole
> et aux cibles autorisees declarees dans [`config/lab_perimeter.yaml`](config/lab_perimeter.yaml).
> Le mode par defaut (`replay`) ne touche aucun reseau : il rejoue des traces
> synthetiques reproductibles. Aucun secret ni donnee reelle dans ce depot.

## Scenarios choisis (attaques *comportementales*, pas a signature)

Le binome a volontairement ecarte les attaques « simples » (brute force, sondes
HTTP) — detectables par signature, sans interet pour un projet **IA** — au
profit de comportements que seul le ML detecte efficacement :

- **S1 — Balisage C2 (beaconing)** : rappels periodiques + jitter (`iat_cv`).
- **S2 — Tunneling DNS / DGA** : canal cache + domaines generes (entropie, longueur).
- **+ `slow_exfil`** : exfiltration lente et discrete (3e classe du dataset).

## Chaine Red Team

```
 [S1 balisage C2]            collecte de traces            dataset flows.csv
 [S2 tunneling DNS/DGA] ──►  (replay / live nmap ctx) ──►  + domains.csv ──► handoff Blue (R1)
                                     │
                                     ▼
            Module A : assistant IA de detection DGA / tunnel (A2)
            + comparaison IA / regle (seuil) / manuel (A4)
                                     │
   Module E1 : entrainer detecteurs ─┤
   Module E2/E3 : evasion comportementale contrainte (jitter/padding/entropie)
   Module E4 : mesure avant / apres  ─► reports/robustness_report.md
```

## Installation

```bash
cd redteam
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
# (optionnel) chemin PyTorch reel pour le mini-exemple 7.7 :
# pip install torch --index-url https://download.pytorch.org/whl/cpu
```

> ⚠️ **Dossier partage VMware / VirtualBox (`vmhgfs-fuse`, `vboxsf`).** Ces
> systemes de fichiers ne supportent pas les liens symboliques, et `venv` echoue
> alors avec `Error: [Errno 95] Operation not supported: 'lib' -> '.../venv/lib64'`.
> Creez le venv **hors** du dossier partage (dans votre home), puis lancez le
> code depuis le projet :
>
> ```bash
> rm -rf venv                        # nettoyer un venv partiel eventuel
> python3 -m venv ~/iacyber-venv     # home = FS normal (symlinks OK)
> source ~/iacyber-venv/bin/activate
> pip install -r requirements.txt
> ```
>
> Le code et les donnees peuvent, eux, rester dans le dossier partage.

## Lancement

```bash
# Pipeline complet, reproductible (mode replay) :
PYTHONPATH=src python run_all.py

# Recon reelle nmap sur une cible AUTORISEE du perimetre :
PYTHONPATH=src python run_all.py --mode live --target 10.8.0.100

# Sauter l'etape d'attaque (couteuse) si deja calculee :
PYTHONPATH=src python run_all.py --skip-attack
```

Chaque etape est aussi executable seule, p. ex. :
```bash
PYTHONPATH=src python src/robustness/adversarial.py
```

## Arborescence

| Chemin | Role |
| --- | --- |
| `config/lab_perimeter.yaml` | Perimetre autorise, cibles, regles de securite |
| `src/common/utils.py` | Chemins, graine, **garde-fou de perimetre**, I/O |
| `src/lab/synth.py` | Generateur de donnees synthetiques (flux comportementaux + domaines) |
| `src/lab/generate_traces.py` | Collecte de traces (S1 C2, S2 DNS ; replay/live) |
| `src/assistant/ai_assistant.py` | **A2** detection domaines DGA/tunnel ; **A4** comparaison |
| `src/assistant/baseline_rule.py` | Regle simple (seuil entropie/longueur, baseline A4) |
| `src/robustness/train_detector.py` | **E1** detecteurs (LogReg, RF, MLP) |
| `src/robustness/constraints.py` | **E3** contraintes metier + projection |
| `src/robustness/adversarial.py` | **E2** attaque d'evasion contrainte (boite noire) |
| `src/robustness/evaluate.py` | **E4** metriques avant/apres |
| `src/frameworks/mini_example_pytorch.py` | **7.7** mini-MLP PyTorch (repli NumPy) |
| `src/report/generate.py` | Generation des rapports a partir des metriques |
| `scenarios/` | **A3** fiches scenario (Annexe B) |
| `reports/` | `robustness_report.md`, `RESULTS.md`, `experiment_journal.md` |
| `docs/contributions.md` | **R5** fiche de contributions |
| `data/traces/` | Traces + datasets (handoff Blue, R1) |
| `outputs/` | Modeles, metriques JSON, figures |

## Resultats

Les chiffres sont **generes automatiquement** depuis les executions :
voir [`reports/RESULTS.md`](reports/RESULTS.md) et le rapport de robustesse
[`reports/robustness_report.md`](reports/robustness_report.md).

En resume (graine 1337, mode replay) :
- **A2/A4** : l'assistant IA classe les domaines (benign/dga/dns_tunnel, macro-F1
  ~0.98) et **depasse nettement** la regle simple (seuil entropie/longueur) et la
  selection manuelle.
- **E4** : une evasion comportementale **bornee et 100% valide** (jitter, padding,
  reduction d'entropie ; budget L-inf relatif 0.25) degrade le rappel du
  detecteur MLP et multiplie les faux negatifs — base de la boucle d'amelioration
  avec le binome Blue. Chiffres exacts dans `reports/robustness_report.md`.

## Remise au binome Blue (R1/R2)
`data/traces/handoff_manifest.json` liste les traces et datasets fournis. Les
splits sont fixes par graine pour eviter les fuites (B5) ; le binome Blue evalue
ses detecteurs sur des scenarios non vus a l'entrainement (R2).
