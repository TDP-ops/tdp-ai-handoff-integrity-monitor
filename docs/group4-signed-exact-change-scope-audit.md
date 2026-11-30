# Audit du périmètre exact des modifications — 30 novembre 2026

## Résultat de la vérification

La signature `tdp-policy-grant-v1` authentifie une autorisation d’événement `modified`, liée à l’artefact, au contrat, à l’étape et à l’événement. Elle ne contient **ni identifiants précis des colonnes supprimables ni identifiants/anciennes et nouvelles valeurs des cellules DOCX autorisées**.

Les revues `structural_reviews[*].allowed_removed` et `table_reviews[*].allowed_changes` sont fournies par l’appelant. Elles peuvent être des instructions indépendantes de confiance dans une intégration future, mais **leur liaison cryptographique à la signature n’est pas vérifiée par l’API actuelle**.

## Correction ciblée

Dans `compare_handoff_with_policy_validated`, les changements observés et admis par ces listes ne peuvent plus être déclarés `PASS_SCOPED` au seul motif que la signature de l’événement est valide :

- Colonnes ou pages supprimées : `UNKNOWN / SIGNED_REMOVAL_SCOPE_UNVERIFIED`.
- Cellules DOCX modifiées : `UNKNOWN / SIGNED_TABLE_CHANGE_SCOPE_UNVERIFIED`.
- Changements non permis, journaux contradictoires ou signatures invalides : les `ALERT` existants restent prioritaires.
- Aucun changement constaté : les contrôles `PASS_SCOPED` d'absence de modification restent possibles.

Les validateurs individuels `review_structural_removals` et `review_docx_tables` ne changent pas : ils appliquent encore une liste d’autorisations que le vérificateur doit maîtriser. **Il ne faut pas confondre leur résultat avec un périmètre signé.**

## Critère de clôture

Cette faille de classification est bloquée sans ajouter de dépendance ni modifier le format de signature existant. Pour produire ultérieurement un `PASS_SCOPED` *de portée signée*, il faudra un nouveau contrat/version de grant authentifiant les éléments précis, des tests positifs et adversariaux, et une politique de migration explicite. Ne pas créer artificiellement un `PASS` pour éliminer un `UNKNOWN`.

Tests modifiés : `tests/test_lot5_group4_structural_changes.py` et `tests/test_lot5_group4_docx_tables.py`. Vérifier CI du dernier commit.

## Mise à jour — signature versionnée v2

Le format `tdp-policy-grant-v2` signe désormais `change_scope` sous un domaine Ed25519 distinct, en conservant la signature v1 et sa compatibilité de vérification :

- `{"type":"removed_items","items":["amount"]}` : liste triée et non vide des identifiants exacts de colonnes/pages autorisés.
- `{"type":"docx_cells","changes":[{"cell":"table:0/row:1/cell:1","before":"25","after":"26"}]}` : cellules et paires exactes avant/après, ordonnées et non ambiguës.
- Dans `compare_handoff_with_policy_validated`, un `PASS_SCOPED` sur une modification réelle exige maintenant une signature v2 vérifiée et une correspondance **exacte** avec la liste utilisée par le contrôleur. Une divergence donne `ALERT`; une ancienne signature v1 donne `UNKNOWN`.
- Une signature v2 ne garantit toujours que l'autorisation exacte de l'opération observée, et non la provenance autonome du fichier, la validité sémantique, l'absence de tout autre changement ou une réception distante.

Test nouveau : `tests/test_signed_v2_exact_change_scope.py`, incluant accord exact, discordance, falsification, ancien grant v1 et formes invalides.

**Mise en service :** le service autonome de politique doit émettre les grants v2 avant exécution, avec sa clé privée hors du dépôt. Aucune signature v1 n'est convertie silencieusement. Les intégrateurs doivent fournir explicitement la preuve v2 appropriée. La CI du dernier SHA doit être verte avant clôture.
