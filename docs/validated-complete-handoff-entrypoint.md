# API validée recommandée — contrôles locaux consolidés

## Point d'entrée

`from handoff_monitor import compare_handoff_complete_validated`

Ce point d'entrée est le **chemin recommandé pour une nouvelle intégration mono-handoff**. Il effectue d'abord la validation des manifestes et des preuves locales, puis agrège les diagnostics disponibles : défauts de formats, PDF décodés, structure DOCX ordonnée, formules et en-têtes XLSX.

```python
from handoff_monitor import compare_handoff_complete_validated

result = compare_handoff_complete_validated(
    plan, sent, received,
    sender_files=sender_paths, receiver_files=receiver_paths)
```

Un défaut observé peut faire évoluer le verdict vers `ALERT`. Un contrôle `PASS_SCOPED` ne transforme **jamais** un `UNKNOWN` lié à l'absence de preuve de réception en `PASS`.

## Compatibilité et portée

- `compare_handoff_validated` et `compare_handoff` ne changent pas : ils servent encore aux consommateurs historiques et au benchmark statique de 155 scénarios (69 violations, 20 témoins, 66 abstentions).
- Le nouvel entrypoint **n'est pas activé automatiquement** par les anciens appels. Les consommateurs devront migrer explicitement ; ne pas annoncer que le parcours principal actuellement déployé utilise les enrichissements sans vérifier ses appels.
- Pas d'authentification de provenance distante, pas de calcul Excel, pas d'analyse visuelle Word/PDF et pas d'équivalence sémantique complète.
- Les revues de modifications avec signature et politique restent dans `compare_handoff_with_policy_validated` : elles ne sont pas fusionnées automatiquement. Les autorisations exactes sont un contrôle indépendant.
- Un ancien `UNKNOWN` dans les 155 scénarios ne prouve pas qu'une fonctionnalité enrichie manque : les interfaces évaluées sont différentes. Il faut distinguer les `UNKNOWN` justifiés de la couverture qui reste à améliorer.

## Gate

Tests de chemin public : `tests/test_complete_handoff_entrypoint.py`. Exiger CI vert sur le dernier commit avant de déclarer le raccordement validé.
