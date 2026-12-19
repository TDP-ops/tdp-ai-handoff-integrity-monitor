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

## Résultats intermédiaires du rejeu authentifié — 19 décembre 2026

Référence immuable : [commit 3303b86](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/commit/3303b86cd13bee261d1e4109644bb9726829194f), [CI nº 679](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/50491433123), étape 8 du job Repository hygiene. Exécution terminée avec succès.

### Résultats individuels

| Scénario | Historique sans preuve | Rejeu authentifié | Signatures vérifiées |
| --- | --- | --- | --- |
| missing_receiver_bytes | UNKNOWN | UNKNOWN | 2/2 |
| receiver_not_checked | UNKNOWN | UNKNOWN | 2/2 |
| csv_receiver_missing | UNKNOWN | PASS | 2/2 |
| json_receiver_missing | UNKNOWN | PASS | 2/2 |
| text_receiver_unavailable | UNKNOWN | PASS | 2/2 |
| wav_receiver_unavailable | UNKNOWN | PASS | 2/2 |
| png_receiver_unavailable | UNKNOWN | PASS | 2/2 |
| xlsx_receiver_unavailable | UNKNOWN | PASS | 2/2 |
| xlsx_receiver_columns_unavailable | UNKNOWN | PASS | 2/2 |
| sqlite_receiver_missing | UNKNOWN | PASS | 2/2 |
| docx_receiver_unavailable | UNKNOWN | UNKNOWN | 2/2 |
| pdf_receiver_missing | UNKNOWN | PASS | 2/2 |
| pdf_stream_receiver_missing | UNKNOWN | PASS | 2/2 |
| valid_two_hop_no_remote_custody | UNKNOWN | UNKNOWN | 4/4 |

Bilan observé : 10 PASS, 4 UNKNOWN, 0 ALERT; 30/30 résultats d'authentification au statut `VERIFIED_SIGNATURE`. Ces signatures proviennent d'un transport local synthétique avec clés de test; elles ne démontrent pas une indépendance opérationnelle distante.

### Écarts à diagnostiquer

| Scénario | Constat dans le rapport de rejeu |
| --- | --- |
| missing_receiver_bytes | MATCHING_COLLECTED_TRANSFER_OBSERVATIONS et RECEIVER_PATH_RESOLVED_BY_SIGNED_ARRIVAL à PASS, verdict global UNKNOWN |
| receiver_not_checked | MATCHING_COLLECTED_TRANSFER_OBSERVATIONS et RECEIVER_CHECK_CONFIRMED_BY_SIGNED_ARRIVAL à PASS, verdict global UNKNOWN |
| docx_receiver_unavailable | MATCHING_COLLECTED_TRANSFER_OBSERVATIONS, STRUCTURE_CONFIRMED_BY_SIGNED_ARRIVAL et RECEIVER_PATH_RESOLVED_BY_SIGNED_ARRIVAL à PASS, verdict global UNKNOWN |
| valid_two_hop_no_remote_custody | Quatre signatures vérifiées, liste findings globale vide, verdict global UNKNOWN |

Ces constats ne constituent pas encore un diagnostic causal. La CI vérifie actuellement l'exécution du rejeu, sans imposer les 14 verdicts conditionnels attendus. Les quatre écarts restent ouverts.

### Non-régression

Sur la même exécution CI : 589 tests automatisés réussis; corpus historique de 155 scénarios inchangé dans ses résultats agrégés (69 TP, 20 TN, 0 FP, 0 FN, 66 abstentions non scorées). La vérification du paquet statique a également réussi, y compris les assertions relatives aux 13 défauts de format déjà confirmés par rejeu enrichi. Aucune régression constatée sur ces contrôles; les abstentions ne sont pas comptées comme des classifications négatives.

Le suivi distinct des rejeux enrichis passe provisoirement de 53 à 43 cas non résolus (66 historiques moins 13 défauts déjà confirmés et 10 nouveaux PASS). Le corpus historique reste à 66 UNKNOWN sans preuve supplémentaire. Ce décompte intermédiaire ne remplace pas les métriques publiques consolidées.

### Reproduction

Dans un checkout du commit de référence, avec les dépendances installées conformément à `.github/workflows/ci.yml`, exécuter :

```sh
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
.venv/bin/python scripts/measure_lot4_adversarial.py
.venv/bin/python scripts/measure_lot4_adversarial.py --authenticated-reception-replay
```

Le dernier rapport contient la section `authenticated_reception_replay`, séparée des scores historiques. Les identifiants et signatures générés avec des clés de test éphémères peuvent varier; comparer les verdicts, codes de constat et statuts d'authentification, non les signatures brutes.


## Cartographie actualisée — 14.3.1

Référence : [CI nº 684](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/50495219622), commit `b1f8f26f75199def84b51ad34d092f2abd567d2c`. Les assertions des 14 verdicts attendus sont actives et la CI est verte.

| Groupe de scénarios | UNKNOWN historiques | PASS après rejeu enrichi | Restant à traiter dans ce groupe |
| --- | ---: | ---: | ---: |
| Observation de base | 2 | 2 | 0 |
| Contrôles typés | 11 | 11 | 0 |
| Chaîne multi-agents | 1 | 1 | 0 |
| Total groupe 1 | 14 | 14 | 0 |

Les 14 identifiants du référentiel 14.1.4 ont tous retourné PASS dans cette exécution, sans UNKNOWN ni ALERT. Les résultats intermédiaires ci-dessus sont conservés comme historique et ne représentent plus l'état courant du rejeu.

| Suivi des 66 abstentions historiques | Nombre |
| --- | ---: |
| Défauts de format déjà confirmés par rejeu enrichi | 13 |
| Réceptions validées par rejeu authentifié synthétique | 14 |
| Cas restant à traiter | 39 |
| Total historique | 66 |

Le corpus historique de 155 scénarios conserve ses 66 UNKNOWN sans preuve supplémentaire. Le compteur de 39 concerne exclusivement le suivi des cas restant à traiter après les deux campagnes de rejeu; il ne constitue ni un nouveau score du corpus historique ni une mesure de performance en production. Les 14 PASS sont conditionnés aux preuves du transport local synthétique, et non à une réception distante indépendante.


## Documentation technique finale — 14.3.2

Le rejeu enrichi utilise les interfaces publiques `ObservedSender`, `ObservedReceiver` et `verify_collected_transfers`. Les observations de départ et d'arrivée sont produites à partir des octets effectivement transmis dans un tampon local, signées avec des clés Ed25519 de test et collectées depuis des journaux JSONL associés au registre de confiance. Les preuves sont rapprochées des manifestes et des fichiers émetteurs. Pour A → B → C, les octets reçus au relais servent au second envoi.

Corrections validées :
- [186e82a](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/commit/186e82a24e0bbd42a32a1189325858bacadb1fe7) : consolidation du verdict en présence de contrôles génériques non applicables; le DOCX passe.
- [4ce014b](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/commit/4ce014bb90d7b1db6fb9df39e1f9209703100c55) : transmission des chemins émetteurs au vérificateur du rejeu multi-agents.
- [7aa3c70](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/commit/7aa3c70661fa5d6cd44c05702fd4c75c07ce0fa3) : PNG synthétiques valides dans les deux rejeux de base, avec empreintes et tailles recalculées; les fixtures historiques restent inchangées.
- [b1f8f26](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/commit/b1f8f26f75199def84b51ad34d092f2abd567d2c) : assertions automatiques des 14 verdicts PASS attendus dans le rejeu enrichi.

La commande de reproduction ci-dessus avec `--authenticated-reception-replay` échoue désormais si un des 14 verdicts diffère de PASS. La CI nº 684 confirme 589 tests réussis, 14 PASS enrichis, les 13 défauts de format précédemment confirmés et les résultats agrégés historiques inchangés. Le verdict reste calculé par le moteur; les assertions ne le remplacent pas.

Limites : validation synthétique locale, sans démonstration d'indépendance des environnements distants ni estimation de performance en production. Les preuves insuffisantes et les violations restent soumises aux contrôles du moteur. Le suivi des 39 autres abstentions relève du chantier suivant. La clôture documentaire reste conditionnée à la CI du commit final.
