# Groupe 1 — preuve de réception A → B : audit des 14 UNKNOWN historiques

**Périmètre :** corpus synthétique Lot 4, non identique aux états opérationnels de Lot 5.

## Inventaire exécutable

Le test `tests/test_lot5_group1_receiver_unknown_audit.py` reproduit exactement les 14 abstentions historiques :

- Observation de base (2) : `missing_receiver_bytes`, `receiver_not_checked`.
- Contrôles typés avec preuve côté B absente (11) : CSV, JSON, WAV, PNG, feuilles XLSX, colonnes XLSX, DOCX, pages PDF, hash de page PDF, SQLite, segments texte.
- Chaîne multi-agents (1) : `valid_two_hop_no_remote_custody`.

**Diagnostic :** ces cas ont été écrits *sans attestation récepteur*. Le code d'origine doit continuer à renvoyer `UNKNOWN` sur ces entrées. Les remplacer mécaniquement par `PASS` ou `NOT_RECEIVED` serait incorrect.

## Mécanisme correctif déjà en place

- `receiver_check.py` : constat local B `PASS_LOCAL`, `NOT_RECEIVED`, `INCOMPLETE`, `INTEGRITY_MISMATCH`, etc.
- `receiver_outcome.py` : signature du constat par B et vérification de signature contre une clé approuvée.
- `receiver_registry.py` : vérification, rejet des signatures non fiables et anti-rejeu.
- `custody.py` : `outcome_reports` raccordés au verdict principal; échec signé B → `ALERT` et code exact; succès signé B → `VERIFIED_LOCAL_RECEIPTS` sans `PASS` global abusif.
- `tests/test_lot5_custody_signed_outcomes.py` : tests dédiés des issues positives et négatives, report manquant, signature falsifiée et incompatibilité de preuves.

## Critère de clôture vérifiable

1. CI verte sur le commit contenant les nouveaux tests de groupe.
2. Les 14 cas historiques restent `UNKNOWN` **sans preuve B**, par conception.
3. Les tests Lot 5 attestent une classification explicite pour les constats **signés et vérifiés** de B.
4. Il reste à tester sur des frontières de sécurité réellement indépendantes avant d'affirmer une réception distante authentifiée. Une signature locale n'indique pas seule quelle étape du transport a échoué.

**Mesure :** 14 scénarios historiques inventoriés; 0 conversion revendiquée dans le corpus ancien sans ajout de preuve. La diminution du compteur global de 66 nécessite une réévaluation avec preuves B injectées et une matrice de vérité terrain distincte.

## Référentiel de validation du rejeu enrichi (14.1.4)

Attentes fixées avant exécution du rejeu authentifié, indépendamment des verdicts du moteur. Les entrées historiques sans preuve restent inchangées et doivent rester UNKNOWN.

| Scénario | Attendu avec preuve complète et valide | Contrôle indépendant |
| --- | --- | --- |
| missing_receiver_bytes | PASS | Octets reçus identiques, signature B valide |
| receiver_not_checked | PASS | Nouvelle observation B authentifiée, octets identiques |
| csv_receiver_missing | PASS | CSV valide et structure requise respectée |
| json_receiver_missing | PASS | JSON valide et structure requise respectée |
| text_receiver_unavailable | PASS | Segments requis présents |
| wav_receiver_unavailable | PASS | Structure audio requise respectée |
| png_receiver_unavailable | PASS | Dimensions requises respectées |
| xlsx_receiver_unavailable | PASS | Feuilles requises présentes |
| xlsx_receiver_columns_unavailable | PASS | Colonnes requises présentes |
| sqlite_receiver_missing | PASS | Schéma requis respecté |
| docx_receiver_unavailable | PASS | Paragraphes requis présents |
| pdf_receiver_missing | PASS | Pages requises présentes |
| pdf_stream_receiver_missing | PASS | Empreintes de pages conformes |
| valid_two_hop_no_remote_custody | PASS | Deux transferts authentifiés et continuité des octets au relais B |

PASS est une cible conditionnelle du scénario synthétique enrichi, pas une prédiction du résultat actuel. Une signature valide seule ne suffit pas : vérifier les mesures réelles, les exigences du contrat et les preuves nécessaires à chaque contrôle. Une preuve absente ou insuffisante doit rester UNKNOWN; une violation démontrée doit produire ALERT. Si le rejeu ne fournit pas la preuve requise, enregistrer cette lacune sans forcer le verdict ni changer rétroactivement l'attendu. Les signatures locales ne prouvent pas une indépendance opérationnelle distante. Ne pas modifier les 13 conversions déjà établies ni le corpus historique de 155 cas. Aucun nouveau compteur UNKNOWN ne sera publié avant validation.
