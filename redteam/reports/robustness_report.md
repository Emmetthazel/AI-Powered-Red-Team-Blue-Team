# Rapport de robustesse adversariale - Binome Red Team

**Projet :** AI-Powered Red Team & Blue Team - EMSI 5e annee CIR
**Binome Red Team :** Abdelkhalek AIT-IDIR & Zineb BOULAHBACH
**Perimetre :** modules E1 a E4 (menace, perturbations, mesure). La defense
(E5/E6) et l'evaluation finale conjointe relevent du binome Blue.
**Genere le :** 2026-12-19 (chiffres issus des executions).

---

## 1. Menace adversariale (E1)

**Scenario d'attaque : evasion comportementale (test-time evasion).** Un
attaquant dont le trafic malveillant (balise C2, tunnel DNS, exfiltration lente)
est detecte cherche a le faire passer pour du trafic **normal**, afin de
maximiser les **faux negatifs**. Il applique des techniques d'evasion reelles :
ajout de **jitter** pour casser la regularite d'une balise, **padding** des
tailles, et **reduction d'entropie** des noms DNS (bourrage par mots courants).

- **Modele cible :** detecteur `mlp` (reseau de neurones, module E1), qui
  atteint sur le jeu propre P=0.9967, R=0.9957,
  F1=0.9962.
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

- **Variables immuables :** `dst_port, proto, service` (changer le
  service/port reviendrait a mener une autre attaque).
- **Variables mutables :** duration, src_bytes, dst_bytes, src_pkts, dst_pkts, conn_count, iat_mean, iat_cv, duration_cv, dns_qry_count, dns_qlen_mean, dns_entropy, dns_unique_ratio.
- **Domaines respectes :** taux dans [0,1], compteurs entiers bornes, octets et
  paquets positifs, etc.
- **Budget de plausibilite :** |delta| <= 0.25 x |valeur initiale|
  par variable (norme L-inf relative).

**Verification :** 100% des exemples adversariaux generes
respectent l'integralite des contraintes (perturbation L-inf relative moyenne =
0.25, soit a la limite du budget).

## 3. Resultats avant / apres (E4)

Sur **l'ensemble du jeu de test** :

| Metrique | Avant (clean) | Apres (adversarial) | Delta |
| --- | --- | --- | --- |
| Rappel (attaque) | 0.9957 | 0.8734 | -0.1223 |
| Precision (attaque) | 0.9967 | 0.9963 | -0.0004 |
| F1 | 0.9962 | 0.9308 | -0.0654 |
| Taux de faux negatifs | 0.0043 | 0.1266 | 0.1223 |
| Accuracy | 0.9981 | 0.9667 | -0.0314 |

Sur **les seuls flux attaques** (ceux que l'attaquant a tente d'evader), le
rappel du detecteur chute de 1.0 a 0.8588 :
l'attaque reussit a evader **113 / 800**
echantillons (14.1%) tout en restant valide.

![Avant/Apres](../outputs/figures/moduleE4_before_after.png)

## 4. Lecture et limites

- Le taux de faux negatifs passe de 0.0043 a 0.1266 : meme une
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
