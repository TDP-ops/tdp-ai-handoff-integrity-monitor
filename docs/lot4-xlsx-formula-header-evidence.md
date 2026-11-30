# Lot 4 — En-têtes Excel issus de formules (30 novembre 2026)

## Décision

Conserver la vérification déterministe des **formules stockées**, observer séparément leur valeur en cache, et **ne jamais assimiler une valeur en cache à un résultat recalculé ou vérifié**. Le calcul indépendant et les services Excel/LibreOffice ne font pas partie de cette tranche.

## Implantation

- `handoff_monitor/xlsx_structure.py` reste le validateur strict des **noms de colonnes littéraux**. Une cellule d'en-tête avec `<f>` demeure non vérifiable par ce validateur : aucune rétrogradation de sécurité.
- `handoff_monitor/xlsx_formula_integrity.py` (existant) vérifie les expressions de formule, les changements non autorisés, les références explicites brisées et les codes d'erreur Excel enregistrés. Il ne recalcule pas.
- `handoff_monitor/xlsx_formula_headers.py` (nouveau) observe les cellules de la première ligne dotées de `<f>`, ainsi que la **présence** de leur `<v>` en cache, sans utiliser cette valeur comme nom de colonne réel.
- `compare_handoff_with_format_health` expose `formula_header_results` et `formula_header_status` par artefact / feuille pour chaque exigence `xlsx_required_columns`. Cette intégration reste **opt-in**, les anciennes interfaces ne changent pas.

## Résultats

| Observation | Interprétation |
|---|---|
| Formule inchangée, cache présent ou absent | `formula_status=PASS_SCOPED` pour la formule ; `formula_header_status=UNKNOWN` / `FORMULA_HEADER_VALUE_UNVERIFIED` pour le **libellé calculé** |
| Formule changée sans autorisation | `ALERT` via `FORMULA_CHANGED_UNAUTHORIZED` |
| Erreur Excel enregistrée et reconnue | `ALERT` via `EXCEL_ERROR_OBSERVED` |
| Aucune cellule calculée dans l'en-tête | `PASS_SCOPED / NO_FORMULA_HEADERS_OBSERVED` pour le contrôle de présence des formules seulement |
| B non observable, feuille non prise en charge | `UNKNOWN` explicite |

Un `PASS_SCOPED` de l'intégrité des formules ne signifie ni que le calcul est correct ni que les noms de colonnes demandés sont présents. Aucune promesse de fidélité sémantique ou de preuve indépendante de réception.

## Tests

`tests/test_group4_xlsx_formula_headers.py` : ancien `UNKNOWN` conservé, formule et cache identiques, cache absent, cache différent, formule changée, erreur Excel, absence de B, en-têtes littéraux.

**Validation finale :** GitHub Actions doit être confirmé vert pour le dernier commit avant clôture du point.
