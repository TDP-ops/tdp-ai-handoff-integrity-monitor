# Groupe 4 — diagnostics de corruption PNG et WAV PCM

## Décision issue du benchmark

Approches pertinentes : contrôle CRC/blocs/flux PNG (pngcheck, Pillow) ; structure RIFF/format PCM, tailles et alignement d'échantillons WAV (Python `wave`, outils de validation audio). Réutiliser le motif de validation **sans copier de code externe** ni introduire de bibliothèque de décodage général.

## Implémentation

- `handoff_monitor/media_format_health.py` : lecture locale bornée (PNG 8 Mio, WAV 16 Mio) ; distingue `ALERT` pour corruption objectivement reconnue et `UNKNOWN` pour formats absents, indisponibles ou non couverts.
- PNG : signature, blocs, CRC, ordre critique, `IEND`, flux zlib, dimensions/données de lignes et filtres du sous-ensemble RGB8/RGBA8 non entrelacé.
- PNG : `PNG_CRC_INVALID`, `PNG_PIXEL_DATA_TRUNCATED`, `PNG_PIXEL_DATA_INVALID`, etc. ; palette/interlace non prises en charge = `PNG_PIXEL_LAYOUT_UNSUPPORTED` (`UNKNOWN`), **pas** corruption.
- WAV : RIFF/WAVE, tailles annoncées des blocs, `fmt `, `data`, données présentes, alignement et cohérence des paramètres PCM ; codes `WAV_TRUNCATED_DATA`, `WAV_SAMPLE_ALIGNMENT_INVALID`, etc. ; codec non-PCM = `WAV_CODEC_UNSUPPORTED` (`UNKNOWN`).
- `handoff_monitor/format_handoff.py` : contrôles activés pour les types manifestes `image` et `audio` sur A et B ; tout `ALERT` avéré élève le verdict principal à `ALERT`, sans produire de `PASS` global à partir d'un contrôle de syntaxe.
- `media_defect_observations` distingue défaut observé chez A et B, seulement B, seulement A ou origine indéterminable. Il ne prétend pas localiser la cause exacte de la corruption pendant le transport.
- Tests synthétiques : `tests/test_lot5_group4_media_format_health.py` — CRC PNG, pixels tronqués, PNG non couvert, WAV PCM valide, WAV tronqué, codec non pris en charge, preuve indisponible, défaut sur les deux points et défaut observé uniquement chez B.

## Compatibilité et limite de preuve

Les tests historiques attendent toujours `UNKNOWN` dans le comparateur structurel initial. Le diagnostic corrigé est **opt-in** via `compare_handoff_with_format_health`, pour préserver le comportement des clients existants et éviter de changer silencieusement des oracles historiques. Il ne couvre pas les PNG palettisés/entrelacés, tous les codecs WAV, la qualité perceptuelle ni la preuve de réception indépendante. La présence d'un défaut identique chez A et B ne démontre pas une altération par le transfert.

La validation nécessite GitHub Actions vert sur le dernier commit.
