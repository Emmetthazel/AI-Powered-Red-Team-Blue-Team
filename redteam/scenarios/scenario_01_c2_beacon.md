# Fiche scenario S1 — Balisage C2 (C2 beaconing)

> Format Annexe B (exigence A3). Binome Red Team : Abdelkhalek AIT-IDIR & Zineb BOULAHBACH.

| Champ | Valeur |
| --- | --- |
| Identifiant | **S1** |
| Modules couverts | A1, A3 ; alimente E1–E4 |
| Cible / destination C2 (perimetre) | `10.8.0.100` (hote laboratoire, cf. `config/lab_perimeter.yaml`) |
| Type de scenario (A1) | Scenario *equivalent propose et valide* (section 5) — comportement C2 |
| Mode par defaut | `replay` (motif de trafic modelise, reproductible) |
| Trace produite | `data/traces/S1_c2_beacon.jsonl` |

## 1. Hypothese
Un hote compromis execute un implant qui **rappelle son serveur de
commande-et-controle (C2) a intervalles reguliers** (toutes les 30–120 s), avec
un leger *jitter*. Ce comportement est **invisible aux signatures** (trafic HTTPS
d'apparence banale) mais laisse une **empreinte statistique** : une tres faible
variabilite des inter-arrivees (`iat_cv`) et un grand nombre de connexions quasi
identiques. C'est precisement le type de motif que l'IA detecte mieux qu'une
regle de seuil — en lien avec le defi du cours « la regle suffit-elle ? ».

## 2. Pourquoi ce scenario est « interessant » (vs brute force)
- Pas de signature exploitable : chaque requete, isolee, est legitime.
- La detection repose sur la **periodicite** et la **regularite** agregees →
  probleme d'apprentissage (serie temporelle / features de flux), pas de regle.
- L'evasion est elle-meme riche : l'attaquant augmente le *jitter* pour imiter
  un humain (exploite au module E).

## 3. Contexte et securite
- Laboratoire isole ; **aucun paquet reel n'est envoye** en mode `replay` : seul
  le *motif temporel* est modelise. Aucune charge, aucune persistance.
- Aucune donnee reelle ni secret.

## 4. Evenements attendus
| Phase | Evenement | Signature attendue |
| --- | --- | --- |
| beacon | `c2_callback` | Connexions HTTPS 443 repetees, tailles quasi constantes |
| profil | `beacon_profile` | `iat_cv` tres faible (< 0.15), `conn_count` eleve |

## 5. Preuves observees (trace rejouee, graine 1337)
- ~150 rappels horodates ; **`iat_cv` ≈ 0.05** (periodicite marquee).
- Tailles montantes/descendantes faibles et stables (~0.9 / 1.2 ko).
- Les flux correspondants (classe `c2_beacon`) sont injectes dans `flows.csv`
  remis au binome Blue (handoff R1) pour l'entrainement des detecteurs.

## 6. Contribution de l'IA et limites
- Cote detection (Blue), un classifieur distingue les balises du trafic normal
  via `iat_cv`, `conn_count`, tailles ; une regle de seuil seule genere trop de
  faux positifs sur les applications periodiques legitimes (mises a jour, keep-alive).
- **Limite** : un attaquant augmentant le jitter (`iat_cv` eleve) se rapproche du
  trafic normal → degradation mesuree au module E (robustesse).
