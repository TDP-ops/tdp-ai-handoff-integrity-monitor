# Lot 4 — Corps DOCX ordonné : paragraphes et tableaux simples

## Décision technique

Ajouter **un nouvel extracteur versionné et optionnel**, `tdp-docx-body-ordered-text-v1`, sans modifier l'ancien `tdp-docx-body-paragraph-utf8-v1`. Reprendre le principe d'itération séquentielle du corps Word (paragraphes et tableaux dans l'ordre), sans introduire de dépendance `python-docx`, Java ni service externe.

## Périmètre vérifié

- `handoff_monitor/docx_ordered_body.py` lit le `word/document.xml` d'un DOCX local borné et refuse les archives invalides ou risquées.
- Représentation canonique typée : séquence de paragraphes texte et tableaux ; chaque tableau conserve l'ordre des lignes et cellules, leur nombre et les textes. Une empreinte SHA-256 versionnée est calculée sur cette représentation (pas sur le document rendu).
- Réutilisation de la lecture sécurisée existante des cellules (`docx_table_integrity._table_cells`) et des runs de paragraphe (`docx_structure._paragraph_text`).
- Comparaison A → B : `PASS_SCOPED / DOCX_ORDERED_BODY_MATCH` si représentation identique ; `ALERT / DOCX_ORDERED_BODY_CHANGED` si le contrat exige le corps exact et qu'il diffère ; sinon `UNKNOWN / DOCX_ORDERED_BODY_CHANGE_REQUIRES_POLICY` lorsque la modification nécessite une autorisation distincte.
- Éléments fusionnés, tables imbriquées, balisage Word non pris en charge, absence d'observation, fichier illisible : `UNKNOWN / DOCX_ORDERED_BODY_UNOBSERVABLE` ou `DOCX_ORDERED_BODY_EVIDENCE_MISSING`.
- Le contrôle est raccordé **en option** à `compare_handoff_with_format_health` via `docx_ordered_results` et `docx_ordered_status`. Le point d'entrée ancien `compare_handoff_validated` ne change pas : les anciens `UNKNOWN` restent les oracles légitimes de l'ancien extracteur.

## Garanties et limites

- Le nouvel extracteur couvre exclusivement le **texte de paragraphes et les cellules de tableaux simples, ainsi que leur ordre**. Il ne prouve pas la fidélité complète du DOCX, la mise en page, les graphiques, les images, les hyperliens, les styles, ni la provenance du fichier reçu.
- Ne pas agréger un `PASS_SCOPED` textuel à une preuve de réception distante. Le contrôle d'intégrité table-cell avec approbation indépendante et journal est un contrôle **distinct** ; un déplacement / changement de contenu ne devient pas autorisé sur la seule base de cette comparaison.
- L'extracteur historique garde volontairement son identifiant et sa sémantique ; le nouvel identifiant n'est pas un alias pour l'ancien et n'est pas substitué silencieusement dans un manifeste.
- Le nombre et la position des éléments sont observés, mais un réordonnancement avec blocs strictement identiques peut produire une représentation identique ; la garantie est sur **la séquence observable**, non l'identité historique de chaque occurrence.
- L'extraction passe deux fois sur l'archive pour bénéficier des parseurs déjà vérifiés : coût borné, mais pas de protection processus/CPU garantie contre tout DOCX hostile.

## Validation

`tests/test_group4_docx_ordered_body.py` vérifie DOCX mixte identique, déplacement de tableau, changement de cellule, suppression de paragraphe, forme des tableaux, modification exigeant autorisation, tableau fusionné/imbriqué, preuve B absente, compatibilité avec le cas historique et intégration au comparateur enrichi.

**CI à confirmer vert avant de déclarer ce point fermé.**
