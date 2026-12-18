# Blue Team — Specification d'implementation (executable par un agent IA)

> **AGENT : lis ce document en entier, puis implemente les taches DANS L'ORDRE
> (Etape 1 → 6).** Chaque etape indique le fichier exact a editer, les fonctions
> a ecrire (avec signatures), l'algorithme, les artefacts a produire et un
> critere d'acceptation verifiable. Apres chaque etape, execute
> `PYTHONPATH=src python run_all.py` et verifie qu'elle passe de `[A FAIRE]` a
> `[OK]`. N'invente pas de donnees ; n'effectue aucune action reseau reelle ;
> toutes les reponses SOAR sont simulees. Ne modifie jamais le dossier `redteam/`.

## 0. Contexte et regles

- Projet : chaine *detecter → repondre → resister* pour la cybersecurite, cote
  defense. Le binome Red a deja livre donnees, scenarios et exemples adversariaux.
- Langage : Python 3.11+. Style : fonctions pures quand possible, graine fixe
  `SEED=1337`, aucune valeur en dur non justifiee.
- **Contraintes imperatives :**
  1. Entrainer les transformations (scaler/encodeur) **uniquement sur le train**.
  2. Faire l'evaluation finale sur `get_unseen_flows(seed=2024)` (jamais vu).
  3. Toute action de reponse est **simulee** (champ `simule=True`).
  4. Ne pas se fier a l'accuracy seule ; rapporter precision/rappel/F1/matrice.

## 1. Setup (a executer une fois)

```bash
git clone https://github.com/Emmetthazel/AI-Powered-Red-Team-Blue-Team.git
cd AI-Powered-Red-Team-Blue-Team/blueteam
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
# generer les livrables Red si absents :
cd ../redteam && pip install -r requirements.txt && PYTHONPATH=src python run_all.py && cd ../blueteam
PYTHONPATH=src python run_all.py   # doit afficher 0/7, chargement Red OK
```

## 2. API d'acces aux livrables Red (DEJA CABLE — utilise tel quel)

`src/common/paths.py` fournit (ne pas reimplementer) :

| Fonction | Retour |
| --- | --- |
| `load_flows()` | `DataFrame` flux etiquetes (schema ci-dessous) |
| `load_domains()` | `DataFrame` domaines etiquetes |
| `load_adversarial()` | `dict` : `X_te`, `X_adv`, `y_te`, `attacked_idx` |
| `load_red_detectors()` | `dict` : `logreg`, `rf`, `mlp` (Pipelines sklearn Red) |
| `get_unseen_flows(seed=2024)` | `DataFrame` flux memes scenarios, **autre graine** |
| `OUTPUTS`, `REPORTS` | `Path` ou ecrire tes sorties |

### Schemas exacts (ne pas deviner)

**flows.csv / `load_flows()`** — 18 colonnes :
- categorielles : `proto` ∈ {tcp,udp}, `service` ∈ {http,https,dns,ftp,other}
- numeriques (14) : `duration, dst_port, src_bytes, dst_bytes, src_pkts,
  dst_pkts, conn_count, iat_mean, iat_cv, duration_cv, dns_qry_count,
  dns_qlen_mean, dns_entropy, dns_unique_ratio`
- cibles : `attack_type` ∈ {normal,c2_beacon,dns_tunnel,slow_exfil}, `label` ∈ {0,1}
  (0 = normal, 1 = attaque)

**domains.csv / `load_domains()`** — 11 colonnes :
`domain` (str), `domain_class` ∈ {benign,dga,dns_tunnel}, `priority` ∈ 0..4,
`length, entropy, digit_ratio, vowel_ratio, max_consonant_run,
unique_char_ratio, num_labels, longest_label_len` (numeriques).

**`load_adversarial()`** — dict :
- `X_te` : `DataFrame` (3600, 16) propre (2 cat + 14 num, **pas** de label)
- `X_adv` : `DataFrame` (3600, 16) = `X_te` avec les flux attaques perturbes
- `y_te` : `np.ndarray` (3600,) ∈ {0,1}
- `attacked_idx` : `np.ndarray` (800,) = indices des flux d'attaque perturbes

Constante partagee : `NUMERIC_FEATURES` et `CATEGORICAL_FEATURES` importables via
`from lab.synth import NUMERIC_FEATURES, CATEGORICAL_FEATURES` (chemin Red deja
ajoute au `sys.path` par `paths.py`).

---

## ETAPE 1 — Module B : preparation des donnees
**Fichier :** `src/data/prepare.py`

Implemente :

```python
def build_data_dictionary(df) -> pd.DataFrame
def clean(df) -> pd.DataFrame
def make_preprocessor() -> sklearn.compose.ColumnTransformer
def split(df, seed=1337) -> dict   # {"X_train","X_val","X_test","y_train","y_val","y_test"}
def run() -> None
```

Algorithme :
1. `build_data_dictionary` : retourne un DataFrame `[variable, type, plage,
   description]` couvrant les 16 features. Sauver en `OUTPUTS/data_dictionary.csv`.
2. `clean` : supprimer doublons ; verifier absence de NaN ; ne PAS encoder ici
   (l'encodage va dans le preprocessor pour eviter la fuite).
3. `make_preprocessor` : `ColumnTransformer([OneHotEncoder(handle_unknown=
   "ignore") sur CATEGORICAL_FEATURES, StandardScaler() sur NUMERIC_FEATURES])`.
4. `split` : `X = df[CATEGORICAL_FEATURES+NUMERIC_FEATURES]`, `y = df["label"]`.
   train/val/test = 60/20/20 stratifies sur `y`, `random_state=seed`.
5. `run` : charge `load_flows()`, applique clean, construit le dictionnaire et le
   split, sauve le dictionnaire. Ne leve plus `NotImplementedError`.

Acceptation : `run()` s'execute sans erreur ; `OUTPUTS/data_dictionary.csv`
existe avec >= 16 lignes ; le split est stratifie (memes proportions de `label`).

## ETAPE 2 — Module C : detection
**Fichiers :** `src/detection/supervised.py`, `unsupervised.py`, `mlp_keras.py`

### 2a. `supervised.py`
```python
def metrics(y_true, y_pred) -> dict   # {precision,recall,f1,accuracy,confusion}
def train_and_eval(seed=1337) -> dict
def run() -> None
```
1. Donnees via `data.prepare` (preprocessor fit sur train uniquement).
2. Entrainer `LogisticRegression(max_iter=1000, class_weight="balanced")` et
   `RandomForestClassifier(n_estimators=200, class_weight="balanced",
   random_state=seed)` dans un `Pipeline(preprocessor, clf)`.
3. Evaluer sur test ET sur `get_unseen_flows(2024)` (preprocessor deja fit).
4. Sauver `OUTPUTS/detection_supervised.json` : metriques par modele et par jeu.
5. Sauver le meilleur pipeline (F1 sur unseen) via pickle dans
   `OUTPUTS/best_detector.pkl` (reutilise aux etapes 3 et 5).

Acceptation : F1 (RandomForest, jeu unseen) ≥ 0.90 ; `best_detector.pkl` et
`detection_supervised.json` existent ; le JSON contient une matrice de confusion.

### 2b. `unsupervised.py`
```python
def run() -> None
```
1. `IsolationForest(contamination="auto", random_state=1337)` entraine sur les
   flux **normaux** du train (apres preprocessor).
2. Scorer le test ; convertir en label anomalie (1 = anomalie) ; comparer aux
   `label` reels (rappel sur attaques, taux de fausses alertes).
3. Sauver `OUTPUTS/detection_unsupervised.json` + lister 5 exemples d'anomalies.
   Ecrire un commentaire (C3) : le score seul n'est pas une preuve.

Acceptation : `run()` s'execute ; JSON produit avec rappel/fausses alertes.

### 2c. `mlp_keras.py` (MLP principal, 7.7)
```python
def build_model(input_dim) -> keras.Model
def run() -> None
```
1. `pip install tensorflow` (deja dans requirements). MLP :
   `Dense(64,relu) → Dropout(0.2) → Dense(32,relu) → Dense(1,sigmoid)`,
   `loss="binary_crossentropy"`, `optimizer="adam"`,
   `metrics=["accuracy", Precision, Recall]`, `EarlyStopping(patience=5)`.
2. Entrainer sur train (preprocessor fit sur train), evaluer sur test + unseen.
3. Sauver `OUTPUTS/detection_mlp.json` et un tableau comparatif
   `OUTPUTS/model_comparison.csv` (LogReg, RF, IsolationForest, MLP : F1 sur unseen).

Acceptation : `model_comparison.csv` existe avec 1 ligne par modele ; F1 MLP ≥ 0.90.

## ETAPE 3 — Module D : SOAR
**Fichiers :** `src/soar/playbooks.py`, `src/soar/orchestrator.py`

### 3a. `playbooks.py` — 2 playbooks, actions simulees
Chaque playbook prend `alert: dict` et retourne `list[dict]`, chaque action =
`{"action","details","simule":True}`.
- `playbook_c2_beacon` : actions `enrich_destination`, `open_ticket`,
  `propose_block` (fictif), `escalate`.
- `playbook_dns_tunnel` : actions `check_domain_entropy`, `request_analysis`,
  `escalate`.

### 3b. `orchestrator.py`
```python
def prioritize(alert) -> int        # 0..4
def handle_alert(alert) -> dict      # entree de journal d'audit
def run(alerts=None) -> None
```
1. `prioritize` : `round(4 * alert["confidence"])` module par la gravite du
   type (`dns_tunnel`/`slow_exfil` = +1, borne a 4). Documenter la regle.
2. `handle_alert` : calcule la priorite, choisit `PLAYBOOKS[alert["attack_type"]]`
   (fallback : escalade simple), execute les actions, retourne
   `{ts, event, prediction, priority, justification, human_decision:"simulee",
   actions, result:"simule"}`.
3. `run` : si `alerts is None`, construit les alertes a partir du detecteur
   (`OUTPUTS/best_detector.pkl`) applique a un echantillon de flux attaques ;
   ecrit le journal horodate en `OUTPUTS/audit_log.jsonl` (1 ligne JSON/alerte).

Acceptation : `audit_log.jsonl` contient >= 10 entrees, chacune avec les 2
playbooks representes et `result:"simule"`.

## ETAPE 4 — Mini-RL (7.6)
**Fichier :** `src/rl/triage_agent.py`
```python
def reward(true_label, action, confidence_level) -> float
def train_q_learning(episodes=5000, seed=0) -> tuple[dict, list]  # (Q, rewards)
def evaluate_policy(Q) -> dict
def run() -> None
```
Etats discrets `(gravite∈{0,1,2}, confiance∈{0,1,2})`. Actions
{ignorer,analyser,escalader}. Recompenses : escalader vraie attaque +10 ;
ignorer vraie attaque -10 ; ignorer normal +1 ; analyser -1 ; escalader normal -2.
Q-learning tabulaire (`alpha=0.1, gamma=0.9, epsilon=0.1`). Comparer la recompense
moyenne a la politique de reference "toujours escalader".
Sauver `OUTPUTS/rl_results.json` (recompense apprise vs reference).

Acceptation : `rl_results.json` montre recompense_apprise ≥ recompense_reference.

## ETAPE 5 — Defense adversariale (E5/E6)
**Fichier :** `src/defense/adversarial_defense.py`
```python
def measure(model, X, y) -> dict     # {recall, fn_rate, f1, accuracy}
def defend_adversarial_training(seed=1337) -> dict
def run() -> None
```
1. `adv = load_adversarial()`.
2. Baseline = `best_detector.pkl` (Etape 2). Mesurer :
   - `avant` = `measure(baseline, adv["X_te"], adv["y_te"])`
   - `apres` = `measure(baseline, adv["X_adv"], adv["y_te"])` (doit etre degrade)
3. **Entrainement adversarial** : reentrainer le meme type de modele en ajoutant
   `adv["X_adv"]` (avec `adv["y_te"]`) au jeu d'entrainement d'origine.
4. `defense` = `measure(modele_durci, adv["X_adv"], adv["y_te"])`.
5. Sauver `OUTPUTS/defense_before_after.json` avec les 3 blocs + les deltas.
6. Ecrire dans `REPORTS/defense_report.md` un court texte : effet mesure + note
   R3 (redonner le modele durci a Red pour relancer l'attaque).

Acceptation : `defense["recall"] > apres["recall"]` (la defense remonte le rappel
degrade) ; `defense_before_after.json` et `defense_report.md` existent.

## ETAPE 6 — Dashboard (integration)
**Fichier :** `src/dashboard/app.py` (Streamlit)
4 onglets : (1) donnees + 2 scenarios Red, (2) predictions + alertes priorisees,
(3) playbook SOAR + `audit_log.jsonl`, (4) avant/apres defense
(`defense_before_after.json`). Lancement : `streamlit run src/dashboard/app.py`.
Acceptation : l'app demarre sans erreur et affiche les 4 onglets.

---

## Verification finale (l'agent doit obtenir ceci)
```
PYTHONPATH=src python run_all.py
# >>> Avancement : 7/7 etapes implementees (0 restantes).
```
Artefacts attendus dans `outputs/` : `data_dictionary.csv`,
`detection_supervised.json`, `best_detector.pkl`, `detection_unsupervised.json`,
`detection_mlp.json`, `model_comparison.csv`, `audit_log.jsonl`, `rl_results.json`,
`defense_before_after.json` ; et `reports/defense_report.md`.

## Repartition humaine (si equipe)
- Membre 1 : Etapes 1–2 ; Membre 2 : Etapes 3–5 ; commun : Etape 6 + rapport.
