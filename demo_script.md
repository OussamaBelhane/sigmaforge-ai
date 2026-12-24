# SigmaForge AI - Script de démonstration (7 minutes)

> [!IMPORTANT] Objectif
> Montrer en direct les six fonctionnalités obligatoires (F1 à F6) sur des données réelles, avec un LLM local, sans aucun résultat préparé à l'avance. Chaque chiffre affiché à l'écran est calculé pendant la démo.

## 0. Préparation (avant le chrono)

À faire la veille ou juste avant, hors chrono :

```bash
systemctl --user status ollama      # le service doit être actif
ollama list                         # llama3.2:3b doit apparaître (2,0 Go)
cd /home/invictus/sigmaforge/app
../venv/bin/python -m pytest -q     # 93 tests verts (moins d'une minute)
```

Le jour de la démo :

```bash
/home/invictus/sigmaforge/run_demo.sh
```

> [!WARNING] Fermez les applications lourdes
> Fermez les machines virtuelles (QEMU/VirtualBox) et les navigateurs inutiles avant de commencer. Une génération Ollama prend 40 à 90 s sur un CPU déchargé, mais peut dépasser 4 minutes si la mémoire est saturée. Le client attend jusqu'à 300 s.

## 1. Chronologie (7 minutes)

### 0:00 – 0:45 · Onglet Scénario

- Sélectionner **SC04_etendu** (T1136.001, création de compte local), scénario absent des mesures.
- Commenter les métriques affichées : **253 événements, 2 attaques, 251 normaux**, traces OTRF réelles.
- Cliquer **Utiliser ce scénario**.
- Message clé : « Les événements viennent du dépôt OTRF/Security-Datasets, commit épinglé, checksums SHA-256 vérifiés. Aucun événement n'est synthétique. »

### 0:45 – 1:30 · Onglet Retrieval (F1)

- Cliquer **Rechercher** (k = 4).
- Résultat en moins d'une seconde : 4 règles SigmaHQ classées, avec scores.
- Message clé : « L'index contient 3 777 règles SigmaHQ. Les 5 règles cibles ont été retirées avant la construction de l'index, c'est le garde-fou anti-fuite. La preuve est dans `holdout_manifest.json`, avec les empreintes SHA-256. »
- Ouvrir l'expander **Manifeste de fuite** pour montrer le manifeste réel.

### 1:30 – 3:30 · Onglet Brouillon (F2 + F3)

- Cliquer **Produire un brouillon (Ollama local)**.
- Pendant l'attente (40 à 90 s), parler de l'architecture :
  - « Le modèle tourne en local, llama3.2:3b via Ollama, aucune API cloud, aucune clé. »
  - « Le prompt contient les événements annotés : les lignes malveillantes servent d'exemples positifs. »
  - « Le YAML brut du LLM reste visible, puis un nettoyage déterministe corrige les erreurs de format connues (modificateurs numériques, échappements YAML). »
- À l'arrivée du résultat : les 4 drapeaux de validation s'affichent (YAML, Schéma, pySigma, Sous-ensemble). Montrer le YAML brut et le YAML nettoyé côte à côte si demandé.

### 3:30 – 4:30 · Onglet Tests (F4)

- Cliquer **Exécuter les tests**.
- Le score TP/FP/TN/FN s'affiche, calculé par le matcher pySigma sur les 253 événements.
- Message clé : « Le score est mesuré, pas affirmé. Le résultat peut varier d'une exécution à l'autre : le modèle 3B n'est pas parfaitement déterministe, c'est documenté dans nos notes. »

### 4:30 – 5:15 · Onglet Export (F6)

- Cliquer **Télécharger la règle YAML**.
- Message clé : « Chaque run écrit ses preuves dans un dossier horodaté `runs/` : YAML, JSON, rapport. Rien n'est perdu. »

### 5:15 – 6:00 · Synthèse architecture

- Montrer la barre latérale : les 7 étapes du pipeline, le statut Ollama connecté.
- Récapituler F1 à F6 en pointant chaque onglet.
- « La validation en 4 drapeaux est un prérequis : aucune sortie LLM n'entre dans les tests sans être validée. »

### 6:00 – 7:00 · Limites et questions

Limites à énoncer soi-même (le cahier p. 2 demande cette capacité) :

1. **Modèle 3B sur CPU** : le rappel varie selon les scénarios (F1 entre 0,44 et 1,00 sur SC04, 0 TP sur SC02/SC03/SC05 lors du test final). C'est un vrai résultat de llama3.2:3b, pas un échec caché.
2. **Peu de positifs par scénario** (1 à 7) : les métriques sont illustratives, pas statistiquement robustes.
3. **Ablation de fuite** : mesurée avec le générateur gabarit (témoin déterministe), pas encore relancée avec le LLM.

## 2. Plan de secours

- Si la génération dépasse 2 minutes : continuer à parler de l'architecture, ne jamais interrompre le processus.
- Si Ollama est injoignable : la barre latérale affiche l'erreur réelle. Redémarrer le service : `systemctl --user restart ollama`. Le bouton **Gabarit déterministe** n'est PAS un plan de secours pour la démo : il est réservé aux tests et affiche un avertissement explicite.
- Si un faux positif apparaît dans l'onglet Tests : c'est l'occasion de montrer le bouton **F5 · Réviser** (révision par Ollama avec différentiel v1 vers v2).

## 3. Chiffres à retenir

Jeu actif (v2, 24/12/2026) : 7 208 événements, 69 attaques. SC02 : 13 attaques sur 13, 0 fausse alerte, F1 = 1,00. Une règle utilisable sur cinq.

Chiffres du jeu v1, vérifiés le 21/12/2026 :

| Mesure | Valeur |
|---|---|
| Tests unitaires | 92 (60 Lot A + 19 Lot C + 14 Lot B) |
| Corpus SigmaHQ | 3 782 règles lues, 3 777 indexées, 5 cibles exclues |
| Événements OTRF | 983 (14 positifs, 969 négatifs), labels attribués automatiquement par la règle cible |
| Recall@4 hybride | 0,80 sur 20 requêtes annotées |
| Génération Ollama | 76 à 140 s sur CPU selon la charge |
| Score live SC04 (21/12, 232 événements) | TP=1, FP=0, TN=231, FN=0, F1=1,00 |
