# GNN-SDN-APT Detection

## Sujet du mémoire

**Détection et mitigation automatisées des comportements APT par Graph Neural Networks dans un environnement SDN.**

Prototype de recherche M2 : collecte de statistiques OpenFlow, transformation en graphes temporels, comparaison d'une baseline classique avec GCN/GAT, puis génération d'alertes et réponse SDN contrôlée dans un laboratoire Mininet.

## Architecture

```mermaid
flowchart LR
    A[Mininet<br/>hôtes 10.0.0.0/24] --> B[Open vSwitch<br/>OpenFlow 1.3]
    B --> C[Ryu<br/>flow_stats.csv]
    C --> D[Ingestion SIEM<br/>SQLite incrémental]
    D --> E[Corrélation<br/>fan-out + règles APT<br/>mapping ATT&CK]
    C --> F[Features<br/>graphes temporels]
    F --> G[RF / GCN / GAT<br/>score de menace]
    E --> H[(Incidents<br/>open → closed)]
    G --> H
    G --> I[Décision<br/>alerte par défaut]
    I -. optionnel, double activation .-> J[Blocage OpenFlow temporaire]
    H --> K[Tableau de bord local<br/>+ latences de mitigation]
```

Deux détecteurs complémentaires alimentent le même registre d'incidents : des **règles explicables** (comportement dans le temps, tags MITRE ATT&CK) et des **modèles appris** (baseline Random Forest, GCN, GAT sur graphes temporels).

## État du dépôt

| Élément | État |
|---|---|
| Pipeline flux → features → graphes → modèles, alertes, décisions | implémenté et testé (données synthétiques) |
| SIEM léger : ingestion incrémentale, incidents, cycle de vie, tableau de bord | implémenté et testé |
| Règles APT multi-étapes + mapping ATT&CK, scénario `apt_slow` | implémenté ; testé sur capture synthétique et faux réseau |
| Outils d'évaluation : délai de détection, IC bootstrap par blocs, export Markdown, évaluation des règles par rejeu, gel de jeu de données | implémenté et testé |
| Intégration réelle Mininet / OVS / Ryu | **à valider** dans une VM Linux |
| Métriques RF/GCN/GAT sur captures annotées réelles | **à produire** |
| Mesure de la mitigation (latence, faux blocages) | **à mesurer** |

Aucune performance n'est revendiquée avant la validation expérimentale : les données synthétiques vérifient le fonctionnement du logiciel, pas la détection d'APT réelles.

## Installation Python

Sous Linux/VM Linux, avec Mininet, Open vSwitch et Ryu installés :

    python3 -m venv --system-site-packages .venv
    source .venv/bin/activate
    pip install -e ".[dev]"

Pour les modèles GNN :

    pip install -e ".[ml]"

## Démarrer le laboratoire

Terminal 1 :

    ryu-manager --ofp-tcp-listen-port 6653 sdn/ryu_app.py

Terminal 2 :

    sudo -E .venv/bin/python simulation/topology.py

Dans la CLI Mininet :

    scenarios
    scenario normal
    scenario recon
    scenario lateral
    scenario exfil
    scenario apt_slow
    scenario benign_mix

`benign_mix` génère du trafic normal irrégulier pour calibrer les faux positifs. `apt_slow` enchaîne quatre étapes lentes et annotées (découverte, balisage, mouvement latéral, exfiltration factice) en environ cinq minutes. Ces scénarios restent confinés aux hôtes privés 10.0.0.0/24. Les tentatives TCP sont bornées et n'exécutent pas d'exploits. Le transfert de données utilise des octets factices vers un récepteur dans la topologie.

## Smoke test hors Mininet

Pour vérifier tout le pipeline sans attendre d'avoir accès à une VM SDN, le dépôt fournit un captureur synthétique marqué comme tel :

    python scripts/run_demo.py --output-dir data/demo

Cette commande génère une capture fictive et ses annotations, prépare les features et les graphes temporels, entraîne la baseline Random Forest et écrit les rapports dans data/demo/reports/. Pour inclure aussi GCN et GAT :

    pip install -e ".[ml]"
    python scripts/run_demo.py --output-dir data/demo --with-gnn --epochs 3

**Important :** les métriques de ce smoke test servent uniquement à vérifier le fonctionnement du logiciel. Elles ne représentent pas la performance du détecteur sur de vraies attaques ou des APT. Pour l'évaluation du mémoire, utiliser des données collectées et annotées dans le labo ou un dataset public adapté.

## Démarrer tout le laboratoire en une commande

Prérequis : `tmux`, l'environnement Ryu (`~/venvs/ryu39`) et l'environnement du projet (`.venv`).

    scripts/lab.sh start                 # Ryu, puis Mininet, puis détection et tableau de bord
    scripts/lab.sh status                # état de la session, des ports et de la capture
    scripts/lab.sh stop                  # arrête tout proprement (fige tes données avant)

Le script ouvre une session `tmux` avec un onglet par terminal (`A-ryu`, `B-mininet`, `C-commandes`, `D-live`, `E-dashboard`), lance Ryu en premier et ne démarre Mininet que lorsque Ryu écoute. Changer d'onglet : `Ctrl+B` puis `0` à `4` ; quitter sans rien arrêter : `Ctrl+B` puis `d`. Options : `--model baseline|gcn|gat`, `--no-live`, `--apt-gap SEC`, `--benign-gap SEC`, `--mitigation` (exige aussi `mitigation.enabled: true`).

## Règles APT multi-étapes (sans Mininet)

Rejouer une campagne synthétique « low and slow » à travers la corrélation SIEM :

    python scripts/run_apt_demo.py --output-dir data/apt_demo --clean

Le script affiche les incidents persistés : scan lent qui échappe à la règle fan-out (T1046), beaconing (T1071), chaîne de mouvement latéral (T1021), exfiltration par fenêtre (T1041) et incident de chaîne multi-tactiques. Détails, seuils et limites : [docs/13_apt_rules_attack_mapping.md](docs/13_apt_rules_attack_mapping.md).

## Comment l'IA intervient dans le pipeline

L'IA n'est pas un chatbot : ce sont des modèles de classification entraînés sur des exemples de trafic annotés. Une ligne de décision correspond à un hôte source dans une fenêtre temporelle.

1. Ryu écrit les statistiques OpenFlow dans le fichier de flux.
2. Le pipeline calcule les caractéristiques et construit un graphe par fenêtre : les hôtes sont les nœuds, les communications sont les arêtes.
3. Le modèle attribue à chaque hôte source un score entre 0 et 1. La Random Forest utilise les caractéristiques de l'hôte ; GCN et GAT exploitent aussi les relations entre hôtes.
4. Le seuil configuré convertit le score en décision. Par défaut, le service génère seulement des alertes ; le blocage SDN est une option séparée et désactivée par défaut.

### Essayer le cycle complet avec les données synthétiques

La démonstration inclut les modèles GCN et GAT si l'extra ML est installé :

    pip install -e ".[ml]"
    python scripts/run_demo.py --output-dir data/demo --with-gnn --epochs 3

Pour entraîner un modèle sur les données préparées du laboratoire, après avoir collecté et annoté suffisamment de fenêtres normales et suspectes :

    gnn-sdn-apt prepare
    gnn-sdn-apt train-gnn --model gcn --epochs 100 --calibrate-threshold

L'inférence continue peut alors utiliser ce modèle :

    gnn-sdn-apt-live --model gcn --interval 5

Pour GAT, remplacer `gcn` par `gat`. Pour la baseline, entraîner avec `gnn-sdn-apt train-baseline --calibrate-threshold`, puis lancer `gnn-sdn-apt-live --model baseline --interval 5`.

Le modèle chargé en direct doit avoir été entraîné sur le même schéma de caractéristiques. Les alertes et décisions sont écrites dans les chemins définis dans `config/config.yaml`. Le score est une estimation apprise à partir des données d'entraînement, pas une preuve qu'une APT est présente. Les performances ne sont pas validées tant que le pipeline n'a pas été évalué sur des captures annotées et séparées chronologiquement.

## Figer et évaluer une campagne de mesure

    gnn-sdn-apt freeze-dataset --out-dir data/frozen/session_01 --note "benign + apt_slow"
    gnn-sdn-apt verify-dataset --dir data/frozen/session_01
    gnn-sdn-apt evaluate-rules --raw-input data/frozen/session_01/flow_stats.csv --labels data/frozen/session_01/scenario_labels.csv

`evaluate-rules` rejoue la capture par tranches de temps : il rapporte, pour chaque étape annotée, la règle qui la détecte et le délai, ainsi que les faux positifs sur trafic bénin annoté. Procédure complète : [docs/14_collection_protocol.md](docs/14_collection_protocol.md).

## Importer un dataset public horodaté

L'importeur générique convertit notamment des CSV de type CICFlowMeter/UNSW vers le schéma du projet. Les labels de catégorie d'attaque deviennent « normal vs attaque » et ne doivent pas être décrits comme des labels APT spécifiques.

    gnn-sdn-apt import-csv --input /chemin/vers/dataset.csv --output data/raw/public_flows.csv
    gnn-sdn-apt prepare --raw-input data/raw/public_flows.csv --labels data/raw/no_lab_annotations.csv

## Entraîner et comparer les modèles

Après la collecte de flux et l'annotation des scénarios :

    gnn-sdn-apt prepare
    gnn-sdn-apt inspect
    gnn-sdn-apt train-baseline --calibrate-threshold
    gnn-sdn-apt train-gnn --model gcn --epochs 100 --calibrate-threshold
    gnn-sdn-apt train-gnn --model gat --epochs 100 --calibrate-threshold
    gnn-sdn-apt compare --markdown reports/model_comparison.md
    gnn-sdn-apt detection-delay --scores data/processed/alerts.jsonl

`detection-delay` mesure, pour chaque attaque annotée, le temps jusqu'à la première alerte sur l'hôte concerné ; une attaque manquée reste dans le dénominateur et les alertes hors annotation sont comptées comme fausses alertes. L'API Python expose aussi `bootstrap_metric_ci` (intervalle de confiance, avec rééchantillonnage par blocs pour les fenêtres corrélées). Les commandes GCN/GAT requièrent l'extra ML. Il faut collecter suffisamment de fenêtres annotées comprenant les deux classes avant l'entraînement. Avec --calibrate-threshold et suffisamment de snapshots, un seuil est choisi sur une partition chronologique de validation séparée. Si ce découpage n'est pas viable, le seuil configuré est conservé et indiqué dans le rapport. Les métriques sont sauvegardées dans reports/.

## Inférence et mitigation optionnelle

Après avoir entraîné le modèle :

    gnn-sdn-apt-live --model baseline --interval 5

Les alertes et décisions sont écrites dans data/processed/. En cas de blocage expérimental, les latences décision-action sont résumées par gnn-sdn-apt summarize-mitigation. La mitigation SDN est désactivée par défaut et requiert une activation explicite dans le YAML ainsi que GNN_SDN_MITIGATION=1 dans l'environnement du contrôleur. Les blocs n'acceptent que des sources du sous-réseau de laboratoire et expirent après 60 secondes. Ne pas l'activer sur un réseau de production.

## Documentation

- docs/01_conception.md — problématique et objectifs
- docs/02_architecture.md — architecture technique
- docs/03_methodologie.md — méthodologie
- docs/04_dataset.md — données et graphes
- docs/05_scenarios.md — scénarios
- docs/06_roadmap.md — état d'avancement
- docs/08_execution.md — procédure d'exécution complète
- docs/09_evaluation_protocol.md — protocole expérimental
- docs/10_data_dictionary.md — dictionnaire des données
- docs/11_siem_lightweight_design.md — conception du SIEM léger
- docs/12_siem_module.md — ingestion et corrélation SIEM
- docs/13_apt_rules_attack_mapping.md — règles APT, mapping ATT&CK, limites
- docs/14_collection_protocol.md — collecte, gel du jeu de données, mesures, calibration
- docs/15_dashboard.md — tableau de bord SIEM : pages, API, sécurité, limites

## Vérifications et tests

    python scripts/check_environment.py
    python -m compileall -q src simulation sdn scripts
    pytest -q

GitHub Actions lance également les tests unitaires à chaque push et pull request. Les tests de bout en bout nécessitent Mininet, Open vSwitch et Ryu sur une VM Linux ; ils ne peuvent pas être certifiés par les tests Python unitaires seuls.

## SIEM léger — ingestion, stockage, corrélation et supervision

Une première couche SIEM indépendante de Mininet/Ryu est disponible :

- normalisation des événements réseau vers un schéma canonique UTC ;
- stockage append-only JSONL pour l'audit ;
- stockage SQLite des événements et incidents ;
- corrélation explicable des connexions vers plusieurs destinations dans une fenêtre temporelle.

Exemple d'utilisation :

```python
from gnn_sdn_apt.siem import JsonlEventStore, SQLiteSiemStore, correlate_events

event = {"timestamp": 1700000000, "ip_src": "10.0.0.1",
         "ip_dst": "10.0.0.2", "ip_proto": 6, "byte_count": 1200}
JsonlEventStore("data/siem/events.jsonl").append(event)
store = SQLiteSiemStore("data/siem/siem.db")
stored = store.add_event(event)
findings = correlate_events([stored], window_seconds=60, min_distinct_destinations=5)
```

Le service `gnn-sdn-apt-live` ingère également les lignes Ryu de `flow_stats.csv` dans `data/siem/siem.db`, met à jour les incidents corrélés et persiste les scores baseline/GCN/GAT dépassant le seuil. L'ingestion est incrémentale : le curseur est conservé dans SQLite, les lignes incomplètes sont différées et le service détecte les rotations/troncatures du CSV. Le paramètre `siem.enabled` permet de désactiver cette ingestion. Un tableau de bord local en lecture seule est disponible :

    gnn-sdn-apt-dashboard --host 127.0.0.1 --port 8080

Ouvrir ensuite `http://127.0.0.1:8080`. Le tableau de bord est une application web locale sans dépendance externe : vue d'ensemble (indicateurs, activité, sévérités), incidents filtrables avec export CSV et page de détail (preuves, chronologie, ATT&CK), hôtes avec graphe des communications et score de risque, matrice MITRE ATT&CK, alertes des modèles, événements et mitigation. Détails, définitions, API et limites : [docs/15_dashboard.md](docs/15_dashboard.md). Le changement de statut d'un incident est possible via une API authentifiée, désactivée par défaut :

    export GNN_SDN_DASHBOARD_TOKEN="<au moins 16 caractères>"
    gnn-sdn-apt-dashboard --host 127.0.0.1 --enable-status-api

    curl -X POST http://127.0.0.1:8080/api/incidents/<id>/status \
         -H "Authorization: Bearer $GNN_SDN_DASHBOARD_TOKEN" \
         -H "Content-Type: application/json" -d '{"status": "investigating"}'

L'API n'est acceptée que sur une interface loopback (pas de TLS) et ne touche jamais aux règles OpenFlow. Voir [docs/12_siem_module.md](docs/12_siem_module.md). La règle fan-out et les scores modèles sont des indicateurs, pas une preuve d'APT. Les événements non annotés conservent le label `-1`. Le dashboard n'offre aucune action de mitigation.
