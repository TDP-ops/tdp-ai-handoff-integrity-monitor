# Groupe 2 — contrôle avant/après des transformations A → B → C

## Chaîne de contrôle implémentée (texte UTF-8, périmètre déterministe)

1. L'autorisation de modifier est vérifiée par `policy_evidence.py`, via une signature et une clé d'émetteur préapprouvée par le vérificateur.
2. `transform_integrity.py` compare les octets observés avant/après à leurs empreintes attendues, lit le texte, puis vérifie les obligations de conservation déclarées et les faits monétaires pris en charge.
3. `policy_handoff.py` relie l'autorisation au contrôle avant/après avec `transform_reviews` : un fait contractuel perdu ou contredit produit `ALERT` avec code; une autorisation manquante ou une reformulation ambiguë reste `UNKNOWN`; les obligations précisément contrôlées peuvent obtenir `PASS_SCOPED`.
4. `compare_journey_validated` conserve sa validation existante des transitions B → C. Le résultat B, son identité/version et son empreinte deviennent les références de la transmission suivante, à fournir dans les preuves de fichier de chaque frontière.

## Exemple

- A transmet : « Budget projet : 120000 EUR ».
- B est autorisé à reformuler.
- Si B transmet « Budget projet : 150000 EUR », `REQUIRED_FACT_LOST_OR_CHANGED / ALERT`.
- Si B conserve « Budget projet : 120000 EUR », `PASS_SCOPED` uniquement pour cette obligation contractuelle.
- Sans preuve vérifiable de l'autorisation ou sans obligations de conservation, jamais de `PASS` général.

## Limites prouvables

Cette implémentation **ne démontre pas encore la fidélité sémantique complète** d'une synthèse/traduction libre, la légitimité réelle de la provenance des clés hors du banc de test, ni la livraison distante entre machines. Une obligation textuelle paraphrasée nécessite une revue sémantique (`UNKNOWN`), et les tests du corpus historique sans preuve restent inchangés.

Tests ajoutés : `test_lot5_transform_integrity.py` et `test_lot5_transform_handoff_integration.py`. **État GitHub Actions du dernier SHA à vérifier avant clôture.**
