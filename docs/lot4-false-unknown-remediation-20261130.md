# Lot 4 — correction ciblée des faux UNKNOWN (30 novembre 2026)

## Changements de code

`handoff_monitor/format_health.py` réutilise les observations bornées du format et classifie comme `ALERT` uniquement des violations concrètement observables :

| Cas historique | Nouveau résultat **dans le comparateur enrichi** |
|---|---|
| `csv_duplicate_header` | `DUPLICATE_CSV_HEADER` |
| `json_duplicate_keys` | `DUPLICATE_JSON_KEYS` (violation du **contrat TDP strict** de clés uniques, pas affirmation sur toute implémentation JSON) |
| `xlsx_missing_worksheet_part` | `XLSX_WORKSHEET_PART_MISSING` (lien de feuille déclaré vers membre ZIP absent) |
| `sqlite_not_database` | `NOT_SQLITE_DATABASE` (signature SQLite absente) |
| `text_invalid_encoding` | `INVALID_TEXT_UTF8` (UTF-8 attendu) |

L'interface `compare_handoff_with_format_health` applique maintenant les contrôles `db_schema` et `text`, en plus de CSV, JSON, XLSX, PNG et WAV. `PRAGMA quick_check` reste une vérification SQLite **locale, en lecture seule et bornée** ; elle ne valide pas les données métier ni la réception.

## Tests et garanties

`tests/test_group4_false_unknown_remediation.py` : cinq erreurs démontrables dans le verdict principal, SQLite sain, preuve destinataire absente et conteneur XLSX OLE non couvert. `tests/test_group4_unknown_reconciliation.py` relie six autres cas historiques aux diagnostics préexistants.

Le comparateur historique `compare_handoff_validated` reste inchangé ; ses tests `UNKNOWN` sont toujours des gardes de compatibilité. Les nouvelles classifications s'obtiennent **explicitement** par `compare_handoff_with_format_health`. Il est donc incorrect d'affirmer que les 11 cas ont disparu du benchmark historique ou que tous les chemins d'exécution en bénéficient.

## État quantitatif limité

Parmi les **31** cas `UNKNOWN` de formats recensés dans `docs/lot4-final-unknown-audit-20261130.md` :
- **11** ont maintenant un contrôle de corruption typé dans le comparateur enrichi (6 existants + 5 ici), sous réserve du CI actuel ;
- **11** restent liés à l'absence de preuve B et **doivent rester indéterminés** tant qu'aucune preuve indépendante ne peut trancher ;
- **9** autres restent hors couverture ou ambiguës (PDF, extracteur inconnu, en-tête Excel calculé, tableaux DOCX dans l'extracteur de paragraphes, etc.).

Ces catégories sont un **audit statique de scénarios**, pas un décompte du benchmark Lot 4 global exécuté ni un taux de production. Les 66 UNKNOWN historiques du benchmark complet n'ont pas été recalculés.

## Suite avant clôture

- Vérifier CI sur le dernier commit.
- Valider la politique d'activation des comparateurs enrichis sans modifier silencieusement l'API historique.
- Auditer la liaison cryptographique du périmètre **exact des modifications autorisées** aux grants signés.
- Conserver les vrais `UNKNOWN` lorsque le système ne possède pas l'observation, le bon extracteur ou l'autorité de conclure.
