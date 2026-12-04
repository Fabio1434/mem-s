# 14 — Protocole de collecte et de validation dans la VM Linux

Objectif : produire un jeu de données annoté, figé et reproductible, puis en tirer les premières mesures réelles (règles APT, modèles, mitigation). Aucun chiffre de ce protocole n'est un résultat : ce sont des étapes et des critères de décision.

## 0. Préparation (une fois)

1. Installer Mininet, Open vSwitch, Ryu, puis `pip install -e ".[dev,ml]"`.
2. `python scripts/check_environment.py` doit passer.
3. Vérifier l'horloge de la VM (`timedatectl`) : les annotations et les flux partagent la même horloge ; une dérive fausse tous les délais.
4. Commiter le code : le manifeste de gel enregistre le commit et l'état `dirty`.

## 1. Valider d'abord que la chaîne fonctionne (smoke test réel)

1. Terminal 1 : `ryu-manager --ofp-tcp-listen-port 6653 sdn/ryu_app.py`.
2. Terminal 2 : `sudo -E .venv/bin/python simulation/topology.py` (le `pingAll` initial doit réussir).
3. Dans la CLI : `scenario normal`, puis vérifier que `data/raw/flow_stats.csv` grossit et que `data/raw/scenario_labels.csv` contient des lignes.
4. `gnn-sdn-apt-live --once` : l'ingestion SIEM doit lire des événements (`events_read > 0`).
5. **Point critique à observer :** les ports TCP fermés (scénarios `recon`, `lateral`, `apt_slow`) produisent-ils bien des entrées dans les statistiques de flux ? Si l'application Ryu n'installe pas d'entrée pour un SYN refusé, ces étapes seront invisibles et les règles correspondantes ne pourront pas se déclencher : c'est un résultat à documenter, pas un bug à masquer.

## 2. Collecter par sessions indépendantes

Réinitialiser entre sessions (`python scripts/reset_lab_data.py`, puis redémarrer Ryu et la topologie) pour que chaque session soit autonome et datée.

| Type de session | Contenu | Rôle |
|---|---|---|
| Bénigne | `scenario benign_mix`, répété, plusieurs durées | taux de faux positifs des règles et des modèles |
| Attaque simple | `recon`, `lateral`, `exfil` séparément, avec des périodes normales entre | baseline des modèles |
| Campagne lente | `scenario apt_slow` | règles APT, délai de détection |

Règles : une scénario par session ou avec des pauses bénignes ; ne jamais mélanger des sessions de jours différents dans une seule fenêtre ; garder les sessions dans l'ordre chronologique pour le découpage entraînement / validation / test.

### Combien de répétitions ?

Ce n'est pas qu'une question de confort : l'incertitude dépend directement de n.

- Si **toutes** les n attaques sont détectées, la borne haute à 95 % du taux d'échec est d'environ **3/n** (règle des trois). Avec 10 répétitions, on ne peut pas exclure un taux d'échec jusqu'à ~30 % ; avec 30, ~10 %.
- Même raisonnement pour les faux positifs : si **aucun** faux positif n'est observé sur T heures de trafic bénin, le taux reste compatible avec jusqu'à ~**3/T par heure**. Quelques minutes de trafic bénin ne prouvent presque rien.
- Rapporter ces bornes plutôt qu'un « 100 % » est plus défendable devant un jury.

## 3. Figer le jeu de données

    gnn-sdn-apt freeze-dataset --out-dir data/frozen/session_YYYYMMDD --note "description"
    gnn-sdn-apt verify-dataset --dir data/frozen/session_YYYYMMDD

Le gel copie la capture, les annotations et la configuration en lecture seule, calcule les SHA-256 et enregistre commit Git, versions Python/bibliothèques et statistiques d'annotation. `verify-dataset` échoue (code 1) si un fichier a changé. **Figer avant tout entraînement ou réglage de seuil.** Archiver aussi la sortie de `scenario ...` utilisée.

## 4. Mesurer

Règles APT (sur les données gelées) :

    gnn-sdn-apt evaluate-rules --raw-input data/frozen/<run>/flow_stats.csv --labels data/frozen/<run>/scenario_labels.csv

Le rapport donne, par étape annotée, les règles qui l'ont détectée et le délai de détection (résolution = `--step`), puis les faux positifs sur trafic annoté bénin, ramenés à l'heure. Les hôtes sans annotation sont comptés « non étiquetés », jamais comme faux positifs. Une étape détectée par aucune règle appropriée reste dans le dénominateur.

Modèles : `gnn-sdn-apt prepare`, `train-baseline`, `train-gnn` (GCN et GAT) avec `--calibrate-threshold`, puis `compare --markdown` et `detection-delay`. Seuils réglés sur la validation uniquement ; test final consulté une seule fois.

Mitigation (optionnel, laboratoire uniquement) : activer la double condition, déclencher une attaque, puis `gnn-sdn-apt summarize-mitigation` ; mesurer aussi l'impact sur le trafic légitime pendant le blocage.

## 5. Recalibrer les seuils des règles

Procédure : lancer `evaluate-rules` sur les sessions bénignes **de calibration**, ajuster `siem.apt_rules` (seuils, `allowlist_hosts`), puis **ré-évaluer sur des sessions différentes** (test). Régler et évaluer sur les mêmes données donnerait des chiffres optimistes. Consigner chaque changement de seuil et la raison.

## 6. Ce qu'il faut documenter dans le mémoire

- le périmètre exact de visibilité (statistiques de flux OpenFlow, topologie à 5 hôtes) ;
- les étapes invisibles ou mal vues (point critique de la section 1) ;
- les bornes d'incertitude (section 2) et la méthode de bootstrap par blocs ;
- la différence entre règles (explicables, seuils réglés à la main) et modèles (appris) ;
- les évasions possibles (docs/13) : un attaquant qui connaît les seuils peut les contourner.
