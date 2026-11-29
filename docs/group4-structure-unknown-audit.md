# Groupe 4 — transformations structurelles et fichiers illisibles

## 1. Suppressions A → B (PDF/CSV/XLSX)
- Composant : `handoff_monitor/structural_changes.py`.
- Le vérificateur compare des observations réelles avant/après : colonnes CSV, en-têtes d'une feuille XLSX, ou identité par empreinte du flux de contenu des pages d'un **PDF simple pris en charge**.
- L'agent fournit un journal `{item, reason}` ; le vérificateur fournit indépendamment la liste exacte `allowed_removed`. Une justification rédigée par l'agent ne constitue jamais son autorisation.
- Le contrôle exige une autorisation de modification déjà vérifiée cryptographiquement via `policy_evidence.py`, raccordée par `policy_handoff.py` avec `structural_reviews`.
- Suppression constatée, expliquée, correspondante à la liste autorisée, sans autre changement structurel non évalué → `PASS_SCOPED` pour ces seuls identifiants ; aucune garantie sur les lignes, cellules, sens ou livraison distante.
- Suppression non expliquée → `ALERT / REMOVAL_UNEXPLAINED`.
- Suppression expliquée mais non autorisée → `ALERT / REMOVAL_NOT_PERMITTED`.
- Journal incompatible avec les différences réelles → `ALERT / REMOVAL_LOG_DISAGREES_WITH_FILE`.
- Colonnes ajoutées ou pages ajoutées nécessitant une évaluation distincte → `UNKNOWN / ADDED_COLUMNS_REQUIRE_SEPARATE_REVIEW`.
- PDF moderne, comprimé, chiffré, rendu non déterminable, ou pages indiscernables → `UNKNOWN / STRUCTURE_NOT_OBSERVABLE`. L'empreinte du flux simple n'est pas une identité visuelle/semantique universelle.

## 2. Fichiers mal formés
- `handoff_monitor/format_health.py` : diagnostics bornés pour JSON, CSV UTF-8 et packages ZIP XLSX.
- `handoff_monitor/format_handoff.py` : utilise les mêmes fichiers que le comparateur de handoff ; une invalidité démontrée passe en `ALERT` sur le verdict principal, même si les octets envoyés/reçus sont identiques.
- Fichier non observé → `UNKNOWN`, format non pris en charge → `UNKNOWN`, classeur OLE potentiellement chiffré → `UNKNOWN`; ne pas inventer de corruption.
- `PASS_SCOPED` des tests de syntaxe ne signifie ni un contenu correct ni une livraison distante authentifiée.

## 3. Tests ajoutés
- `tests/test_lot5_group4_structural_changes.py` (suppressions PDF, CSV, XLSX autorisées/non autorisées).
- `tests/test_lot5_group4_format_health.py` (fichiers invalides et format non pris en charge).
- `tests/test_lot5_group4_format_handoff.py` (intégration au verdict principal).

## 4. Limites de clôture
Cette tranche ne convertit pas automatiquement tous les 27 UNKNOWN historiques : une absence de preuve B ou un extracteur non pris en charge reste indéterminée. L'acceptation est conditionnée à la CI verte du dernier commit. Une validation PDF généralisée et la fidélité sémantique des modifications restent hors de ce contrôle déterministe ciblé.
