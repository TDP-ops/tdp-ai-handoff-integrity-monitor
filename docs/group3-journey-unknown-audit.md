# Groupe 3 — DAG, branches et retries : traitement des quatre UNKNOWN historiques

**Périmètre vérifié dans le code :** `dag_diamond_in_any_order`, `retry_bounded_legitimate`, `retry_out_of_order_presentation` et le parcours DAG cohérent sans preuve de réception indépendante (test de permutation des frontières).

Les contrôles existants dans `dag.py` vérifient déjà la présence des branches, les liens, l'identité/version des artefacts, les réémissions, le contenu inchangé des retries et les limites du contrat. Ces vérifications n'impliquent **pas** automatiquement la réception distante.

L'adaptateur `handoff_monitor/journey_scope.py` expose désormais deux dimensions :

- `journey_integrity_status=PASS_SCOPED` seulement si chaque frontière a été observée et validée localement, sans alarme ni contrôle local indéterminé ; `ALERT` pour une violation démontrée ; `UNKNOWN` si les observations nécessaires manquent.
- `custody_status=UNKNOWN` tant que les preuves indépendantes de réception distante ne sont pas réunies. Le `verdict` historique est conservé sans faux `PASS`.

Tests : `tests/test_lot5_group3_journey_scope.py`, y compris ordre des frontières inversé, réception locale complète, retry autorisé et branche manquante. Les quatre scénarios originaux du corpus restent `UNKNOWN` sans données supplémentaires : ce sont des abstentions justifiées, et non des « erreurs corrigées » sur les mêmes entrées.

**Clôture technique conditionnée à GitHub Actions vert.** Ce groupe ne démontre ni déploiement sur plusieurs machines ni identité indépendante du récepteur.
