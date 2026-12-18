# Journal d'experiences — Binome Red Team (L2)

> Conserve aussi les pistes abandonnees, les echecs et ce qu'ils nous ont appris.

## Semaine 1 — Cadrage
- Decision : tout rendre **reproductible** par defaut (mode `replay`) et reserver
  le mode `live` (nmap) aux cibles explicitement autorisees du perimetre.
- Mise en place du garde-fou `Perimeter.require()` : aucun outil ne peut viser
  une cible absente de `config/lab_perimeter.yaml`.

## Semaine 2 — Scenarios et traces
- 1er choix : S1 (recon + brute force) et S2 (tests HTTP basiques).
- **Reorientation (retour enseignant) :** ces attaques « a signature » sont peu
  interessantes pour un projet **IA** (une regle/signature suffit). Pivot vers
  des attaques **comportementales**, là ou le ML apporte une vraie valeur :
  - **S1 = balisage C2** (periodicite + jitter → `iat_cv`) ;
  - **S2 = tunneling DNS / DGA** (features caractere : entropie, longueur...).
  - 3e classe ajoutee au dataset : **exfiltration lente** (`slow_exfil`).
  Lecon : choisir des scenarios ou « la regle ne suffit pas » (cf. cours).

## Semaine 3-4 — Assistant IA (A2/A4)
- Assistant = **classifieur de domaines** (benign / dga / dns_tunnel) a partir de
  features caractere (entropie, longueur, ratio chiffres, suites de consonnes...).
- Pour que la comparaison A4 ait du sens, ajout de **domaines benins
  "techniques"** (CDN/hash, forte entropie) qui piegent la regle de seuil : l'IA
  les classe correctement là ou le seuil genere des faux positifs. Resultat : IA
  ~0.98 vs regle simple ~0.90 (voir `RESULTS.md`).
- Lecon : la detection DGA/tunnel est un cas d'ecole ou l'IA bat les signatures
  (domaines jamais vus).

## Semaine 5-6 — Robustesse adversariale (E1-E4)
- **Probleme :** detecteurs a F1 ~1.0 (classes trop separables) ⇒ aucune frontiere
  a attaquer. Correctif : injection d'un **recouvrement realiste** (bruit + 35%
  d'attaques « low & slow » rapprochees du profil normal). Detecteurs ramenes a
  des niveaux realistes (LogReg ~0.97).
- **Bug marquant (contraintes E3) :** l'arrondi des variables entieres apres
  projection pouvait sortir du budget (`budget=2.5+1e-6` → borne `7.4999` →
  `round`=7 alors que la valeur initiale valait 10, budget 2.5). Seuls ~5% des
  exemples etaient valides. Correctif : arrondir **dans** la fenetre entiere
  `[ceil(lo), floor(hi)]`. Resultat : **100%** d'exemples valides. Lecon : les
  contraintes de validite doivent etre testees, pas supposees.
- Choix d'une attaque **boite noire sans gradient** : fonctionne contre MLP et
  RandomForest (non differentiable), au prix d'une evasion plus modeste —
  assume comme borne **basse** de la menace.

## Pistes abandonnees / a explorer
- **ART / CleverHans** (E6) : non integre cote Red (outils penses surtout pour
  l'image / le gradient) ; une experience reproductible equivalente a ete
  implementee a la place, conformement a E6.
- **Attaque a gradient** sur un modele differentiable (torch) : piste a tester
  pour majorer la menace.
- **Transferabilite** vers RandomForest : premiers signes de robustesse accrue
  des ensembles d'arbres, a quantifier.
