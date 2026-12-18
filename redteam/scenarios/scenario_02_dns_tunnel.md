# Fiche scenario S2 — Tunneling DNS & domaines DGA

> Format Annexe B (exigence A3). Binome Red Team : Abdelkhalek AIT-IDIR & Zineb BOULAHBACH.

| Champ | Valeur |
| --- | --- |
| Identifiant | **S2** |
| Modules couverts | A1, A2, A3, A4 ; alimente E1–E4 |
| Cible / resolveur (perimetre) | resolveur du laboratoire `10.8.0.1` via hote `10.8.0.100` |
| Type de scenario (A1) | Scenario *equivalent propose et valide* (section 5) — canal cache DNS |
| Mode par defaut | `replay` (requetes modelisees, aucune resolution reelle) |
| Trace produite | `data/traces/S2_dns_tunnel.jsonl` ; domaines : `domains_lab.csv` |

## 1. Hypothese
Un malware utilise le **DNS comme canal cache** : il encode des donnees dans des
sous-domaines (requetes `TXT` tres longues, a haute entropie) et/ou contacte des
**domaines generes algorithmiquement (DGA)**. Ces noms ne figurent dans aucune
liste noire (jamais vus), ce qui met en echec la detection par signatures mais
se prete tres bien a une **classification caractere par IA** (entropie, longueur,
ratio de chiffres, suites de consonnes...).

## 2. Pourquoi ce scenario est « interessant »
- **Zero signature** : domaines inedits à chaque execution (DGA) ou encodage
  unique (tunnel).
- Probleme ML riche : classification multi-classes **benign / dga / dns_tunnel**
  a partir de features caractere — l'assistant IA (A2) excelle là où un seuil
  d'entropie echoue (faux positifs sur les domaines CDN/hash legitimes).
- Prolonge l'adversarial (E) : l'attaquant **reduit l'entropie** (padding par
  mots du dictionnaire) pour evader → levier du module E.

## 3. Contexte et securite
- Laboratoire isole ; **aucune requete DNS reelle n'est emise** (mode `replay`) :
  les noms et motifs sont generes localement. **Aucune exfiltration reelle** —
  seuls des MOTIFS sont modelises a des fins de detection.
- Aucune donnee reelle ni secret.

## 4. Evenements attendus
| Type de requete | Exemple de `qname` | Signature attendue |
| --- | --- | --- |
| Benigne | `cloudstore.com` | entropie faible, nom court |
| DGA | `6q0fgd5mscf.org` | entropie moyenne/haute, peu de voyelles |
| Tunnel DNS | `c79f23...be3d.service.co` (TXT) | nom tres long (≈ 50+), entropie > 4 |

## 5. Preuves observees (trace rejouee, graine 1337)
- 320 requetes DNS horodatees, melange ~180 benignes / 60 DGA / 80 tunnel.
- Features caractere extraites de chaque `qname` (longueur, entropie...).
- Les domaines observes (`domains_lab.csv`) sont priorises par l'assistant (A2) :
  voir le plan d'action dans `reports/RESULTS.md`.

## 6. Contribution de l'IA (A2) et comparaison (A4)
- L'assistant classe chaque domaine (benign/dga/dns_tunnel) et priorise
  l'investigation. En detection binaire, il **depasse nettement** la regle simple
  (seuil entropie/longueur) et la selection manuelle (voir `reports/RESULTS.md`).
- **Limite** : les DGA « dictionnaire » (mots concatenes) restent les plus durs ;
  une evaluation sur un jeu public (ex. domaines Alexa/Majestic + familles DGA
  connues) affinerait la generalisation.
