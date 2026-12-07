# 15 — Tableau de bord SIEM

Application web locale, servie par `gnn-sdn-apt-dashboard`, sans dépendance externe (ni CDN, ni police distante) : elle fonctionne hors ligne dans le laboratoire. Thème sombre ou clair selon le système.

    gnn-sdn-apt-dashboard --host 127.0.0.1 --port 8080

## Pages

| Page | Contenu |
|---|---|
| Vue d'ensemble | indicateurs (incidents actifs, critiques + élevés, hôtes concernés, événements, alertes modèle, blocages), courbe d'activité avec marqueurs d'incidents, incidents par sévérité, règles et tactiques les plus fréquentes, sources les plus actives, derniers incidents |
| Incidents | filtres (statut, gravité, hôte, règle, ATT&CK, texte), tri, pagination, export CSV ; l'état des filtres est dans l'URL (lien partageable) |
| Détail d'un incident | résumé, tags ATT&CK, preuves, chronologie des changements de statut, destinations contactées, incidents liés, événements associés ; changement de statut si l'API est activée |
| Hôtes | graphe des communications (nœuds colorés par gravité), inventaire trié par risque, page de détail par hôte |
| MITRE ATT&CK | matrice des 14 tactiques d'entreprise avec les techniques observées ; un clic filtre les incidents |
| Alertes modèle | flux `alerts.jsonl` (score, modèle, seuil) |
| Événements | recherche par hôte ou texte libre, pagination |
| Mitigation | blocages appliqués par le contrôleur et latences décision → action |

Une vue sans JavaScript reste disponible sur `/lite`.

## Définitions

- **Fenêtre de temps** : mesurée à partir de la **dernière observation** de la base, pas de l'horloge, pour qu'une capture rejouée ou figée affiche encore des graphiques.
- **Incident actif** : tout incident dont le statut n'est pas `closed`.
- **Score de risque d'un hôte** : somme, sur ses incidents actifs, de *poids de gravité × confiance*, plafonnée à 100. Poids : critique 40, élevée 25, moyenne 12, faible 5. C'est un classement relatif, pas une probabilité.
- **Incident « modèle »** : alerte au-dessus du seuil (`MODEL-<NOM>-THRESHOLD`). Il n'a pas d'événements rattachés : la page de détail affiche l'activité de l'hôte dans les 2 minutes autour de l'alerte, **étiquetée comme contexte** et non comme preuve.

## API (JSON, lecture seule sauf mention)

| Route | Paramètres |
|---|---|
| `GET /api/health` | état, capacités (`write_enabled`), dernier événement |
| `GET /api/overview` | `window` (secondes, `0` = tout) |
| `GET /api/timeline` | `window`, `bucket` |
| `GET /api/incidents` | `status`, `severity`, `host`, `rule`, `attack`, `q`, `sort`, `order`, `limit`, `offset`, `window`, `format=csv` ; total dans l'en-tête `X-Total-Count` |
| `GET /api/incidents/<id>` et `/history` | détail complet ; historique |
| `GET /api/events` | `host`, `q`, `window`, `limit`, `offset` |
| `GET /api/hosts`, `/api/graph`, `/api/attack`, `/api/alerts`, `/api/mitigation` | |
| `POST /api/incidents/<id>/status` | jeton Bearer ; seulement avec `--enable-status-api` |

Les paramètres sont validés strictement (valeurs autorisées, motifs, bornes) ; une valeur invalide renvoie `400`.

## Sécurité

- **Politique CSP stricte** sur l'interface : aucun script ni style en ligne, aucune origine externe (`default-src 'none'; script-src 'self'; connect-src 'self'`), pas d'intégration dans une frame. En-têtes `nosniff`, `no-referrer`, `no-store` ; aucun en-tête CORS.
- **Aucune injection HTML** : tout texte provenant des données est inséré avec `textContent` (jamais `innerHTML`). Un test vérifie qu'un incident contenant `<img onerror=…>` ou `<script>` reste du texte inerte.
- **SQL** : requêtes paramétrées ; tri et colonnes sur liste blanche ; les caractères `%`, `_` et `\` des recherches sont traités littéralement.
- **Export CSV** : les cellules commençant par `=`, `+`, `-`, `@` sont neutralisées contre l'injection de formules.
- **Écriture** : désactivée par défaut ; jeton de 16 caractères minimum, comparé en temps constant, interface locale uniquement. Dans l'interface, le jeton reste en mémoire (ni URL, ni stockage du navigateur).
- **Pas de chiffrement ni d'authentification en lecture** : ne l'expose jamais hors de `127.0.0.1`. Pour la consulter depuis un autre poste, utilise un tunnel SSH (`ssh -L 8080:127.0.0.1:8080 …`).

## Limites connues

- Dimensionné pour un laboratoire : la liste des incidents est lue en entier à chaque requête d'analyse ; le graphe est limité à 40 hôtes et 150 liaisons (aperçu signalé) ; la courbe s'appuie sur les 20 000 observations les plus récentes pour le graphe et sur des agrégats SQL pour l'activité.
- Les alertes modèle sont lues dans les 2 derniers Mo de `alerts.jsonl`.
- L'actualisation automatique (5 s) est suspendue pendant la saisie et quand l'onglet est masqué.
- La correspondance ATT&CK est **indicative** (voir `docs/13`).
- Les graphiques sont dessinés en SVG simple (pas de zoom ni de survol détaillé au-delà de l'info-bulle native).

## Tests

    pytest tests/test_dashboard_data.py tests/test_dashboard_server.py     # analyses, API, sécurité
    cd tests/ui && npm install && npm test                                 # interface (jsdom), optionnel

Le second jeu charge la vraie interface contre un vrai serveur et vérifie chaque page, les filtres, le changement de statut authentifié, l'actualisation et l'injection de contenu hostile.
