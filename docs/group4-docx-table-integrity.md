# Groupe 4 — tableaux Word (DOCX), contrôle structurel ciblé

## Objectif
Contrôler les cellules des tableaux Word simples pendant A → B, sans confondre une modification autorisée avec une perte accidentelle et sans reproduire Microsoft Word.

## Implémentation
- `handoff_monitor/docx_table_integrity.py` lit les véritables octets du DOCX borné, ses tableaux de premier niveau dans `word/document.xml`, puis le texte des cellules ordinaires `w:tbl/w:tr/w:tc/w:p/w:r/w:t`.
- Comparaison par `table:<index>/row:<index>/cell:<index>`; valeur absente = `None`, cellule vide = `""`.
- Toute modification observée exige un journal de l'agent `{item, reason}` correspondant exactement aux cellules modifiées **et** une liste d'anciens/nouveaux contenus `allowed_changes` fournie par le vérificateur, **non par l'agent lui-même**.
- L'adaptateur `handoff_monitor/policy_handoff.py` accepte `table_reviews` pour les événements `modified` et réutilise les autorisations de politique signées déjà vérifiées. Pas de seconde logique d'autorisation.
- Cellule perdue, changée ou ajoutée sans autorisation → `ALERT / DOCX_TABLE_CHANGE_NOT_AUTHORIZED`; journal absent ou incohérent → `ALERT / TABLE_CHANGE_LOG_MISMATCH`.
- Changements précis autorisés et justifiés → `PASS_SCOPED` sur le **texte des cellules simples** ; la réception distante et la fidélité globale du document ne sont jamais certifiées.
- Pas de preuve de politique → `UNKNOWN / TABLE_CHANGE_AUTHORIZATION_UNVERIFIED`.
- Tableau imbriqué, fusionné, objets spéciaux, champs et révisions suivies hors du sous-ensemble explicitement interprété → `UNKNOWN / DOCX_TABLE_STRUCTURE_UNOBSERVABLE`.

## Limites
Les coordonnées positionnelles ne constituent pas des identifiants métier stables à travers l'insertion ou la suppression de lignes; dans un réagencement, une correspondance cellule-à-cellule peut devenir ambiguë. Les transformations complexes demandent une identification métier indépendante ou un autre extracteur. Aucun contenu client, service externe ni bibliothèque de rendu Word n'est ajouté.

## Régressions
`tests/test_lot5_group4_docx_tables.py`: changement autorisé, changement non autorisé, cellule supprimée, journal absent, politique non vérifiée, tableau inchangé, tableau fusionné, tableau imbriqué, archive invalide et raccordement à une autorisation de modification signée.

Validation finale : CI GitHub Actions du dernier commit, non présumée.
