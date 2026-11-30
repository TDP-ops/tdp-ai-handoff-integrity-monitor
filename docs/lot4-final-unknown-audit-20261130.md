# Audit consolidé Lot 4 — UNKNOWN et clôture (30 novembre 2026)

## Périmètre et prudence méthodologique

La matrice historique `docs/lot4-coverage-gap-matrix.md` annonce **66 abstentions sur 155 scénarios synthétiques** au stade des retries, mais elle n'a pas été recalculée depuis les modules ajoutés. Ne pas faire passer ce chiffre pour le nombre de `UNKNOWN` actuel. L'audit ci-dessous porte exclusivement sur **31 cas `UNKNOWN` nommés** dans 11 fichiers `tests/test_lot4_*_*.py` dédiés aux formats. Il ne prétend pas couvrir toutes les abstentions métier, les tests de DAG, les politiques ni la preuve de réception distante.

Les anciens tests sont conservés et continuent d'utiliser `compare_handoff_validated`. Les nouveaux diagnostics sont **opt-in** dans `compare_handoff_with_format_health`, et les contrôles DOCX/tableaux et modifications autorisées sont dans `compare_handoff_with_policy_validated`. Un CI vert ne démontre donc pas que le parcours historique a adopté ces contrôles.

## Correspondance vérifiable

**6 cas historiques disposent désormais d'un diagnostic `ALERT` explicite dans le comparateur enrichi** (sous réserve du résultat du nouveau test croisé, `tests/test_group4_unknown_reconciliation.py`) :

| Test historique (`UNKNOWN`) | Diagnostic enrichi (octets présents) |
|---|---|
| `csv_invalid_utf8` | `ALERT / INVALID_CSV_UTF8_OR_SYNTAX` |
| `json_invalid_utf8` | `ALERT / INVALID_JSON_DOCUMENT` |
| `xlsx_corrupt_archive` | `ALERT / INVALID_XLSX_ARCHIVE` |
| `png_invalid_chunk_crc` | `ALERT / PNG_CRC_INVALID` |
| `png_truncated_pixel_stream` | `ALERT / PNG_PIXEL_DATA_TRUNCATED` |
| `wav_truncated_samples` | `ALERT / WAV_TRUNCATED_DATA` |

L'exécution croisée reprend le runner historique, puis régénère les mêmes octets défectueux et les vérifie par le comparateur enrichi. **Ce ne sont pas 6 `UNKNOWN` retirés de l'ancien benchmark** : les deux API n'ont pas la même portée.

## 25 cas non réconciliés dans ce sous-ensemble

**11 absences d'observation du destinataire** : `csv_receiver_missing`, `json_receiver_missing`, `wav_receiver_unavailable`, `png_receiver_unavailable`, `xlsx_receiver_unavailable`, `xlsx_receiver_columns_unavailable`, `docx_receiver_unavailable`, `pdf_receiver_missing`, `pdf_stream_receiver_missing`, `sqlite_receiver_missing`, `text_receiver_unavailable`. Ces situations sont indéterminées par nature, sauf nouvelle preuve indépendante ; ne jamais les transformer artificiellement en PASS ou en perte prouvée.

**14 autres cas**, à qualifier séparément :

- `csv_duplicate_header` : ambiguïté de colonnes ; le diagnostic CSV général n'impose pas encore l'unicité, contrairement à l'extracteur de colonnes.
- `json_duplicate_keys` : objet ambigu pour un JSON Pointer ; le diagnostic syntaxique général accepte encore les clés dupliquées (ne pas confondre RFC JSON et contrat JSON strict).
- `xlsx_missing_worksheet_part` : paquet ZIP présent mais référence vers une feuille absente ; `format_health` ne vérifie actuellement que certains membres de base, ce qui peut donner un `PASS_SCOPED` trop limité sur le paquet.
- `xlsx_formula_header_unverified` : en-tête calculé ; le nouveau contrôleur de formules n'en garantit pas la valeur calculée, et c'est intentionnel.
- `docx_unsupported_table` : le comparateur historique des **paragraphes** refuse un tableau ; le nouveau contrôleur des **cellules de tableaux simples** ne remplace pas cette garantie de paragraphe. Un contrôle conjoint explicite serait nécessaire.
- `docx_unsupported_extractor`, `pdf_stream_unknown_extractor`, `text_extractor_mismatch` : identifiant d'extracteur non reconnu ; conserver `UNKNOWN` plutôt que substituer silencieusement un algorithme.
- `pdf_false_count_declaration`, `pdf_truncated_xref` : défauts potentiellement démontrables dans le sous-ensemble PDF pris en charge, mais aujourd'hui renvoyés comme extraction indisponible.
- `pdf_stream_filter_unsupported` : PDF compressé non pris en charge ; `UNKNOWN` justifié.
- `sqlite_not_database` : cas de fichier non SQLite, distinct d'une absence de preuve ; diagnostic typé envisageable sans généraliser à tous les dialectes SQL.
- `text_invalid_encoding` : invalidité d'encodage vérifiable sous contrat UTF-8, à distinguer d'un autre encodage autorisé.
- `text_unsupported_locator` : spécification de localisateur non prise en charge ; `UNKNOWN` justifié tant que le format n'est pas supporté.

## Points de sécurité et d'intégration

1. `format_handoff` **n'est pas** le point d'entrée de `core.compare_handoff` par défaut ; les nouveaux `ALERT` ne sont donc pas universellement appliqués.
2. `policy_handoff` prend ses listes de modifications permises via les données de revue appelantes. Même lorsqu'une signature approuve l'événement `modified`, le code ne prouve pas encore cryptographiquement que **chaque élément précis autorisé** est contenu dans le grant signé ; la provenance indépendante de ces listes est une précondition externe.
3. Un `PASS_SCOPED` structurel n'établit pas une réception authentifiée, une équivalence sémantique, l'absence d'une corruption non couverte, ni la qualité métier.
4. Les 31 cas sont des scénarios **synthétiques et historiques** ; ne pas calculer un taux de performance production avec ce dénominateur.

## Verdict d'audit et gate

**Lot 4 : techniquement enrichi, clôture globale NON démontrée à ce jour.** Le dernier CI vert confirmé par le propriétaire porte sur le lot PNG/WAV précédent. Le nouveau test croisé exige confirmation CI sur son commit. Une clôture honnête nécessite :
- le résultat du test croisé ajouté ;
- une décision explicite sur les défauts vérifiables encore classés `UNKNOWN` (notamment CSV, JSON, XLSX partie manquante, SQLite, UTF-8, PDF) ;
- un contrat de déclenchement clair pour l'API enrichie, et la vérification qu'une approbation de modification est reliée aux éléments précis autorisés ;
- une mise à jour du benchmark consolidé des `UNKNOWN` si l'on veut annoncer un nombre actuel.

**Recommandation :** ne pas poursuivre indéfiniment des formats non pris en charge ; fermer les faux `UNKNOWN` démontrables et les problèmes de raccordement, puis conserver une abstention motivée lorsque la preuve manque. Les pièces et sous-ensembles impossibles à vérifier restent hors garantie plutôt que faux PASS.
