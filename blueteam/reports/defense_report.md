# Rapport de defense adversariale (E5)

## Menace
Le binome Red maquille des flux d'attaque (perturbations plausibles, contraintes
metier respectees) pour tromper un MLP : c'est une attaque d'**evasion**. Elle
fait monter les faux negatifs, c'est-a-dire les attaques non detectees.

## Defense : entrainement adversarial
On reentraine un MLP (64, 32) en ajoutant aux donnees d'origine des exemples
maquilles avec leur vraie etiquette. **Protocole sans fuite** : le jeu adversarial
de Red est coupe en deux ; une moitie sert a durcir le modele, l'autre moitie
(1800 flux dont 399 maquilles) sert uniquement a mesurer.

## Resultats (moitie d'evaluation)
| Situation | Rappel | Faux negatifs | F1 |
|---|---|---|---|
| Modele de base, donnees propres | 0.9913 | 0.0087 | 0.9935 |
| Modele de base, apres l'attaque | 0.8615 | 0.1385 | 0.9234 |
| **Modele durci, apres l'attaque** | **0.9957** | **0.0043** | **0.9946** |
| Modele durci, donnees propres | 1.0 | 0.0 | 0.9968 |

Effet de l'attaque : rappel 0.9913 -> 0.8615 (-0.130).
Effet de la defense : rappel 0.8615 -> 0.9957 (+0.134),
sans perte sur les donnees propres (0.9913 -> 1.0).

Robustesse (5 graines differentes) : rappel apres attaque
0.9125 -> 0.9926 avec la defense ; la defense fait
mieux dans 5/5 essais.

## Observation : le Random Forest du module C
Face a la meme attaque (conçue contre un MLP), le Random Forest garde un rappel de
0.9978 (contre 1.0 sans attaque) : l'attaque
ne se transfere presque pas a ce modele. Un attaquant qui connaitrait le modele
visé adapterait son attaque ; ce resultat ne prouve donc pas que le RF soit
invulnerable.

## Boucle R3 (Red attaque, Blue corrige, Red reessaie)
Le modele durci est sauvegarde dans `blueteam/outputs/hardened_detector.pkl`.
**Action pour le binome Red** : relancer leur attaque d'evasion contre ce modele
(et non contre l'ancien MLP) puis nous transmettre le nouveau taux d'evasion. Si
l'attaque reussit de nouveau, on recommence un tour de durcissement.

## Limites
- Donnees synthetiques ; l'entrainement adversarial protege surtout contre le
  type d'attaque deja vu (un attaquant adaptatif peut contourner la defense).
- Un seul type d'attaque (evasion sans gradient, cible MLP) ; pas de test E6 avec
  ART ou CleverHans (experience equivalente reproductible ici).
