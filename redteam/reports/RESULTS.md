# Resultats - Binome Red Team

_Genere automatiquement le 2026-12-19 a partir des executions (outputs/*.json)._

## Module A - Assistant IA : detection de domaines DGA / tunnel (A2 / A4)

Classification multi-classes (benign / dga / dns_tunnel) :

| Modele | Accuracy | Macro-F1 |
| --- | --- | --- |
| RandomForest (assistant IA) | 0.98 | 0.9829 |
| LogisticRegression (reference IA) | 0.9867 | 0.9885 |

**A4 — detection binaire (benign vs malicious) :**

| Methode | Accuracy | Macro-F1 |
| --- | --- | --- |
| RandomForest (IA) | 0.98 | 0.9793 |
| LogisticRegression (IA) | 0.9867 | 0.9861 |
| Regle simple (entropie/longueur) | 0.9033 | 0.8971 |
| Selection manuelle naive | 0.7644 | 0.7451 |

> L'assistant IA depasse la regle simple (seuil entropie/longueur) et la selection manuelle : il generalise aux domaines jamais vus (DGA/tunnel) et evite les faux positifs sur les domaines benins 'techniques' (CDN/hash) a forte entropie.

**Domaines prioritaires observes au labo (top 15) :**

| Domaine | Classe IA | Confiance | Priorite |
| --- | --- | --- | --- |
| 4sav7bqojl2ykqrl6s7rzxyv6sehax6d4feyhhu54dik6xxi4.market.org | dns_tunnel | 1.0 | 4 |
| ypdy5zxbxq3zu27udi6t2xulfql57l3sysi.data.com | dns_tunnel | 1.0 | 4 |
| e5bd2869a26ad2b74e0a30b8f30acf14f611f5d40f6171eef.music.io | dns_tunnel | 1.0 | 4 |
| 585a5d379bb605cb8aac9cd5f1573b50de5d7d9bc6ce06f7f1828ef4.login.co | dns_tunnel | 1.0 | 4 |
| 1f4753d2b9a24ded9fde0c7c492e72dc82b52b00ab.global.org | dns_tunnel | 1.0 | 4 |
| e57a2066d142b488f5d82d1389229031ef5.shop.co | dns_tunnel | 1.0 | 4 |
| bstbc4y7waywo3l5lvedqpsnm7z4yf2mbdemn53lf432.mail.com | dns_tunnel | 1.0 | 4 |
| 4c65bb1c1480142942c001e49b26d6f73d0e75ac915.world.io | dns_tunnel | 1.0 | 4 |
| h2kj3einlukt43vwhiyw6rv7bocbvtungcoxvcjddsyjmcrp7.auto.io | dns_tunnel | 1.0 | 4 |
| xwpr72hzell6c5astyo4vagwayjklbup3kpnnsulj.group.net | dns_tunnel | 1.0 | 4 |
| 5e2ab4699a220d9c6056d8b080779ded0beba962a08a56f5ce6b2c1a.green.io | dns_tunnel | 1.0 | 4 |
| 2g5qmzykrfmbm737zwasflc6ftvyl7jzutrgyszmv2ind.video.xyz | dns_tunnel | 1.0 | 4 |
| fe8496e370ebbf4e50d67c513d0a843e.travel.xyz | dns_tunnel | 1.0 | 4 |
| 053acc2b96c4f99081d2d971d3086cdc45.mail.net | dns_tunnel | 1.0 | 4 |
| 33vg3y5q4yutj2lrsx32nbjptcyvfgc4qaqkhae5hz.video.net | dns_tunnel | 1.0 | 4 |

## Module E1 - Detecteurs (jeu propre)

| Modele | Precision | Rappel | F1 | Accuracy |
| --- | --- | --- | --- | --- |
| logreg | 0.9753 | 0.9816 | 0.9784 | 0.9889 |
| rf | 1.0 | 0.9989 | 0.9995 | 0.9997 |
| mlp | 0.9967 | 0.9957 | 0.9962 | 0.9981 |

_8400 ex. entrainement / 3600 test._

## Module E2/E3 - Attaque adversariale contrainte

| Indicateur | Valeur |
| --- | --- |
| Detecteur cible | mlp |
| Echantillons attaques | 800 |
| Evasions reussies | 113 (14.1%) |
| Exemples valides (E3) | 100.0% |
| Perturbation L-inf relative moyenne | 0.25 |
| Budget relatif par variable | 0.25 |
| Iterations moyennes | 52.32 |

## Module E4 - Avant / Apres (detecteur mlp)

| Metrique | Avant | Apres | Delta |
| --- | --- | --- | --- |
| Rappel (attaque) | 0.9957 | 0.8734 | -0.1223 |
| Precision (attaque) | 0.9967 | 0.9963 | -0.0004 |
| F1 | 0.9962 | 0.9308 | -0.0654 |
| Taux de faux negatifs | 0.0043 | 0.1266 | 0.1223 |
| Accuracy | 0.9981 | 0.9667 | -0.0314 |

![avant/apres](../outputs/figures/moduleE4_before_after.png)

## 7.7 - Mini-exemple second framework

| Framework | F1 | Accuracy | Loss finale |
| --- | --- | --- | --- |
| numpy_fallback | 0.9474 | 0.9742 | 0.0704 |
