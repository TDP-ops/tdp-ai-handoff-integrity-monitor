# Lot 4 — PDF complexe, fallback déterministe (30 novembre 2026)

## Architecture acceptée

1. Conserver **sans modification** l'extracteur strict TDP `handoff_monitor/pdf_structure.py` et ses résultats historiques.
2. Ajouter, uniquement dans l'adaptateur **opt-in** `compare_handoff_with_format_health`, `handoff_monitor/pdf_fallback.py` utilisant `pypdf==5.9.0` (licence BSD-3-Clause) pour les contenus PDF standards complexes, les flux `FlateDecode` et les références croisées que l'extracteur TDP ne sait pas traiter.
3. Le fallback travaille sur les octets locaux A et B et retourne des hachages des flux **décodés** de chaque page, sans OCR, sans service externe et sans transfert client.
4. `ALERT` uniquement pour un défaut démontrable du format (xref classique pointant hors cible, déclaration du nombre de pages contradictoire) ou une différence structurelle **observée** A→B (nombre de pages / octets de flux décodés). Une altération de flux A→B n'est pas nécessairement une violation : l'éventuelle transformation autorisée relève d'une politique **indépendamment vérifiée**. `PASS_SCOPED` ne représente jamais l'intégrité visuelle/sémantique totale ni la preuve de réception distante.
5. `UNKNOWN` pour PDF chiffrés, preuve absente, dépendance non installée, échec non caractérisé, dépassement de limites et formes indécidables. Aucun `ALERT` inventé sur une exception générique de parseur.

## Évolution du code

- `handoff_monitor/pdf_fallback.py` — `observe_pdf_pages`, `compare_pdf_observations`.
- `handoff_monitor/format_handoff.py` — PDF ajouté au `format_results`, `pdf_results` / `pdf_status` pour comparaison ciblée A→B.
- `requirements-pdf-fallback.txt` — `pypdf==5.9.0`, licence BSD-3-Clause ; CI installe cette dépendance.
- `tests/test_group4_pdf_fallback.py` — cas PDF 1.x correct, nombre de pages incohérent, xref cassé, `FlateDecode` correct/changé, filtre corrompu, absence de B et intégration au verdict.

## Risques, limites, maintenabilité

- **Nouvelle dépendance** : pypdf Python en lecture locale, aucune facture API, aucune dépendance à un service commercial ; les mises à jour doivent être contrôlées (licence, sécurité, régressions).
- **PDF hostile** : limites d'entrée de 8 Mio / 1 000 pages et limites **après** décodage. Le décodage par une bibliothèque tierce peut consommer de la mémoire/CPU **avant** que la limite après décodage soit vérifiée. Pour des fichiers non fiables, la mise en production nécessite une isolation stricte du processus, quotas CPU/mémoire et timeouts. Ne pas considérer cette adaptation comme sûre pour PDF hostiles sans ces garanties.
- **Pas d'équivalence visuelle** : une page peut référencer images, polices, annotations, ressources, calques et états graphiques que le hash du flux décodé ne couvre pas. Deux documents différents peuvent avoir des flux identiques ; ne jamais affirmer leur identité complète.
- **Compatibilité** : aucun changement aux tests historiques ni au comparateur général. Les nouveaux diagnostics sont opt-in et n'effacent pas les `UNKNOWN` de l'ancien benchmark.
- **Validation** : GitHub Actions du dernier commit à confirmer par le propriétaire ; ne pas clôturer sur la seule création de code.

Référence de licence : https://pypi.org/project/pypdf/5.9.0/
