# Benchmark RF vs GCN/GAT (données synthétiques)

Reproduire : `python scripts/run_benchmark.py --seeds 0 1 2 3 4 5 6 7 8 9`
(résultats mis en cache par seed dans `reports/benchmark/cache/`, tableau dans `reports/benchmark/benchmark.md`).

## Ce que ce benchmark est — et n'est pas

Les données sont **synthétiques**. Deux scénarios sont générés volontairement :

* `tabular` (témoin) : l'attaque est un scan large visible dans les compteurs de l'hôte. La RF doit très bien faire.
* `relational` : l'attaque est une chaîne de mouvement latéral lente (A→B→C→…→externe) dont chaque flux ressemble à du trafic poste-à-poste normal. Ce scénario **encode l'hypothèse du mémoire** ; il montre quand un GNN peut aider, pas que c'est vrai sur de vraies APT.

## Règles d'équité

Même découpage chronologique 60/20/20 pour tous ; même budget d'hyperparamètres (2 configurations, choisies sur la PR-AUC de validation) ; seuil choisi sur la validation uniquement ; la RF peut recevoir la même information de graphe que les GNN (agrégats de voisinage 1 et 2 sauts + contexte temporel) ; plusieurs seeds ; ablations « sans arêtes » et « arêtes mélangées ».

## Résultats (5 seeds, PR-AUC moyenne ± écart-type)

| Modèle | relational | tabular |
|---|---|---|
| RF (features hôte) | 0.344 ± 0.115 | 1.000 |
| RF + agrégats de voisinage | 0.440 ± 0.102 | 1.000 |
| GCN d'origine | 0.502 ± 0.086 | 0.977 |
| GAT d'origine | 0.521 ± 0.089 | 0.989 |
| GCN+ | 0.672 ± 0.056 | 1.000 |
| GAT+ | 0.771 ± 0.075 | 0.997 |
| GCN+ sans arêtes / arêtes mélangées | 0.396 / 0.273 | – |
| GAT+ sans arêtes / arêtes mélangées | 0.388 / 0.243 | – |

Lecture : dans le scénario relationnel, GCN+/GAT+ dépassent la RF avec agrégats et l'effet disparaît sans les vraies arêtes (le gain vient donc du graphe). Dans le scénario témoin, la RF est au plafond : les GNN ne peuvent au mieux que l'égaler.

## Limites

* 5 seeds : le test de Wilcoxon ne peut pas descendre sous p = 0,0625 ; viser ≥ 10 seeds. Seulement ~22 à 38 nœuds suspects en test par seed.
* Les features n'incluent pas l'identité des ports (admin ou non).
* Dans le GAT, les features d'arêtes ne modulent que l'attention : un nœud à un seul voisin entrant n'en tient pas compte.
* Une première version de GCN+ utilisait `add_self_loops=False`, ce qui annule les messages des sources sans arête entrante ; corrigé (self-loops activés), ancien tableau dans `reports/benchmark/old/`.
* À refaire sur les captures réelles du labo ou un dataset public avant toute conclusion pour le mémoire.
