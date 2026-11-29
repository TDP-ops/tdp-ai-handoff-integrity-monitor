# Groupe 4 — intégrité des formules Excel (sans recalcul)

## Benchmark et choix

Les références du benchmark TDP (lot 2) conduisent à garder un moteur déterministe, indépendant, sans importer une plateforme ou un interpréteur tiers. Le format OOXML sépare l'expression d'une formule (élément `f`) de sa valeur éventuellement enregistrée (`v`, `t=e` pour un résultat d'erreur). Une valeur mise en cache n'est pas une preuve qu'Excel a recalculé le classeur.

## Implémentation

- `xlsx_formula_integrity.py` examine les feuilles XLSX prises en charge, les cellules, les expressions et les codes d'erreur enregistrés, sans exécuter les formules.
- Compare A → B par cellule `feuille!adresse`. Une différence non explicitement prévue dans `allowed_formula_changes` entraîne `ALERT / FORMULA_CHANGED_UNAUTHORIZED`.
- Une modification explicitement prévue ne vaut pas preuve cryptographique : la liste doit provenir de la règle approuvée par le vérificateur, **jamais de la déclaration de l'agent B**. Le contrôle de l'autorisation signée des modifications demeure distinct (`policy_evidence.py`).
- Une erreur Excel observée (`#REF!`, `#DIV/0!`, `#VALUE!`, etc.) entraîne `ALERT / EXCEL_ERROR_OBSERVED` avec cellule, rôle (A/B) et code original. Un `#REF!` réel dans l'expression déclenche `EXPLICIT_BROKEN_REFERENCE`.
- Une formule provenant d'un classeur externe ou un type de formule non couvert produit `UNKNOWN` **avec motif spécifique**. Cela ne veut pas dire que la formule est erronée.
- `format_handoff.py` inclut la vérification des formules dans le verdict principal des fichiers XLSX observés.
- Les contrôles existants de feuilles et colonnes restent inchangés. Pas de dépendance ou de service externe ajouté.

## Périmètre exact

Le contrôle ne calcule aucun résultat, n'établit pas si une valeur en cache est fraîche, ne résout pas les dépendances internes/externes, ne juge pas la logique métier des formules et ne prouve pas la réception distante.

Tests : `tests/test_lot5_group4_xlsx_formula_integrity.py` (formule identique, altération non autorisée, modification explicitement autorisée, erreur Excel, référence cassée, occurrence textuelle non trompeuse, dépendance externe, preuve manquante et journal incohérent).

La validation finale exige GitHub Actions vert sur le dernier SHA.
