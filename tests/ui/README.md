# Tests de l'interface du tableau de bord

Ces tests chargent la vraie interface dans un navigateur simulé (jsdom) contre un vrai serveur
rempli par la capture APT synthétique. Ils vérifient chaque page, les filtres, le changement de
statut authentifié, l'actualisation, l'état « serveur arrêté » et surtout qu'un contenu hostile
(`<img onerror=...>`, `<script>`) reste du texte inerte.

Ils sont **optionnels** (Node 18 ou plus requis) et ne sont pas lancés par `pytest` :

    cd tests/ui
    npm install
    npm test

Résultat attendu : `17 réussis, 0 échoués`.
