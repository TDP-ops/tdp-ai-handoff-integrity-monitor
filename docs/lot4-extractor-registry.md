# Lot 4 — Registre TDP des extracteurs (30 novembre 2026)

## Décision

Benchmark des principes Apache Tika (registre / compatibilité), Unstructured (stratégies d'extraction) et Docling (pipelines distincts) : adaptation **sans installer ces systèmes**. La sécurité de l'intégrité dépend de la stabilité de la représentation, pas seulement de la capacité à ouvrir un document.

## Implémentation

- `handoff_monitor/extractor_registry.py` : registre fermé et immuable, uniquement trois identifiants et contrats déjà utilisés dans TDP : texte / `text_required_segment_sha256`, DOCX / `docx_required_paragraph_sha256`, PDF / `pdf_required_page_sha256`.
- `handoff_monitor/structure.py` : les trois extracteurs existants consultent la même validation ; aucun changement aux fonctions de hachage ou parsing.
- Identifiant absent du registre, y compris version supposée plus récente : `UNKNOWN / EXTRACTOR_NOT_REGISTERED`.
- Identifiant approuvé mais appliqué au mauvais format ou à une autre opération : `UNKNOWN / EXTRACTOR_INCOMPATIBLE`.
- Identifiant exact et opération compatible : exécution de l'extracteur existant ; aucun `PASS` issu de la seule validation du registre.
- Aucun alias, réécriture d'identifiant, mise à niveau silencieuse, chargement dynamique ou extension du registre par l'agent.
- Les anciens findings `UNVERIFIABLE` restent présents pour la rétrocompatibilité. Le code typé supplémentaire explique l'abstention.

## Portée / limites

Les trois scénarios historiques `docx_unsupported_extractor`, `pdf_stream_unknown_extractor`, `text_extractor_mismatch` demeurent **UNKNOWN légitimes**, maintenant avec raison précise. Ne pas annoncer « 3 UNKNOWN supprimés » : ils étaient déjà corrects. Les futures migrations entre versions nécessiteront leur propre déclaration d'équivalence vérifiée, un identifiant versionné explicite, des tests avant autorisation, et ne sont **pas** implémentées ici.

Tests : `tests/test_group4_extractor_registry.py` vérifie les trois anciennes abstentions, les trois parcours positifs, la mauvaise association format/extracteur, l'immuabilité du registre et l'absence de migration automatique.

**Gate :** vérifier GitHub Actions sur le dernier commit avant validation.
