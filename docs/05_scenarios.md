# 05 — Scénarios expérimentaux

## Scénario normal

Les hôtes réalisent des communications légitimes vers les services prévus.

## A — Reconnaissance

Un hôte produit un comportement de découverte contrôlé et mesurable.

## B — Compromission simulée

Une transition d'état est représentée par des communications réseau correspondant à une compromission, sans dépendre d'une vulnérabilité réelle.

## C — Mouvement latéral

Un hôte considéré comme compromis tente d'établir de nouvelles relations avec plusieurs hôtes internes.

## D — Exfiltration simulée

Un volume de données contrôlé est transféré vers un point de sortie prévu dans le laboratoire.

## E — Chaîne multi-étapes

Combiner plusieurs étapes afin d'étudier si la représentation temporelle et relationnelle permet de mieux identifier le comportement global.

Implémentation : `scenario apt_slow` (Mininet) enchaîne découverte lente (une cible toutes les 30 s), balisage régulier h1→h5, chaîne SMB h1→h2→h3 puis transfert factice h3→h5, avec une annotation par étape (`apt_stage1_…` à `apt_stage4_…`). L'écart entre cibles se règle par `GNN_SDN_APT_GAP`. Équivalent synthétique hors Mininet : `generate_apt_capture`. Non validé dans Mininet à ce jour.

Tous les scénarios sont destinés exclusivement au laboratoire de recherche.
