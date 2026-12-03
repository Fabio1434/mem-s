# 13 — Règles de corrélation APT et mapping MITRE ATT&CK

Les règles multi-étapes (`gnn_sdn_apt.apt_rules`) complètent la règle fan-out : elles observent le comportement **dans le temps**, là où une fenêtre unique ne voit rien. Elles tournent sur les événements déjà centralisés dans SQLite (historique configurable, 3600 s par défaut, mesuré depuis la dernière observation pour rester rejouable) et ne modifient jamais les règles OpenFlow.

## Règles

| Règle | Comportement observé | ATT&CK (indicatif) | Gravité |
|---|---|---|---|
| `SDN-RECON-FANOUT-001` | ≥ N destinations distinctes dans une fenêtre glissante de 60 s (N = 5 par défaut de la bibliothèque, 4 dans `config.yaml` : la topologie n'a que 4 cibles possibles par hôte) | TA0007 Discovery · T1046 | medium/high |
| `SDN-RECON-SLOW-001` | ≥ 4 destinations sur ≥ 120 s **sans** jamais atteindre le seuil fan-out | TA0007 · T1046 | medium |
| `SDN-C2-BEACON-001` | ≥ 6 nouvelles connexions src→dst:port, intervalle moyen ≥ 5 s, gigue (CV) ≤ 0,2 | TA0011 Command and Control · T1071 | high |
| `SDN-LATERAL-CHAIN-001` | A→B puis B→C (C≠A) sur ports d'administration (22, 135, 445, 3389, 5985) en ≤ 600 s | TA0008 Lateral Movement · T1021 | high |
| `SDN-EXFIL-VOLUME-001` | ≥ 100 ko vers une destination en 300 s, ≥ 5× le volume retour | TA0010 Exfiltration · T1041 | high |
| `SDN-APT-CHAIN-001` | un même hôte cumule ≥ 2 tactiques ATT&CK distinctes | multi-tactiques | high (2) / critical (≥ 3) |

La règle de chaîne attribue la tactique « mouvement latéral » à l'hôte pivot **et** à l'hôte d'origine de la chaîne, afin de relier reconnaissance, balisage et latéralisation d'un même hôte compromis.

Tous les seuils sont dans `siem.apt_rules` (`config/config.yaml`). Ce sont des valeurs de laboratoire pour la topologie à 5 hôtes : ils doivent être recalibrés sur du trafic bénin avant toute conclusion.

## Principes de conception

- **Fenêtre glissante, pas tranches d'horloge.** Une rafale n'est jamais coupée par une frontière de minute : avec des tranches fixes, un scan de 9 s à cheval sur une frontière était vu comme deux petits groupes et passait sous le seuil.
- **Un flux n'est pas une connexion.** Les compteurs OpenFlow sont cumulatifs : interroger 30 fois le même flux ne produit pas 30 connexions. Les flux sont regroupés par 5-uplet ; un nouveau port source éphémère compte comme une nouvelle connexion.
- **Volume par fenêtre glissante, pas cumul.** Un cumul sur toute la durée finirait par dépasser n'importe quel seuil pour un client légitime.
- **Réponses de service exclues du volume sortant.** Un serveur qui répond (port source < 1024, port destination éphémère) envoie légitimement plus qu'il ne reçoit.
- **Explicabilité.** Chaque incident porte ses preuves (`evidence`), les identifiants d'événements et un résumé lisible. Les identifiants sont stables (UUID v5) : rejouer l'ingestion met à jour l'incident sans le dupliquer, et le statut posé par l'analyste est conservé.

## Limites connues (à discuter dans le mémoire)

- **Le mapping ATT&CK est indicatif.** La télémétrie de flux ne permet pas de confirmer une technique ; elle montre un comportement compatible avec elle.
- **Faux positifs attendus :** tâches planifiées et supervision (périodiques → beaconing), sauvegardes ou mises à jour (volume sortant), administrateurs légitimes (chaîne SMB/SSH). Utiliser `allowlist_hosts` et mesurer le taux de faux positifs sur du trafic bénin réel.
- **Faux négatifs attendus :** beaconing avec forte gigue ; exfiltration où l'attaquant *sert* les données depuis un port local ; trafic chiffré lent sur de très longues durées ; attaques hors du périmètre de visibilité OpenFlow.
- **Un attaquant qui connaît les seuils peut les contourner** (fragmenter l'exfiltration sous 100 ko par fenêtre, ajouter de la gigue). Ces règles élèvent le coût de l'évasion ; elles ne l'empêchent pas.
- **Validation.** Les tests reposent sur une capture synthétique (`generate_apt_capture`) et un faux réseau. Aucune de ces règles n'est validée sur un vrai trafic Mininet/Ryu à ce jour.

## Reproduire la démonstration

    python scripts/run_apt_demo.py --output-dir data/apt_demo --clean

Le script génère la capture multi-étapes, l'ingère et affiche les incidents. Dans Mininet, `scenario apt_slow` produit une chaîne équivalente avec annotations par étape (`GNN_SDN_APT_GAP` règle l'écart entre cibles, 30 s par défaut).
